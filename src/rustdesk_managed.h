#pragma once

// Included only by the Windows entry point, after windows.h.
#include <algorithm>
#include <array>
#include <charconv>
#include <cstdio>
#include <cstdlib>
#include <fcntl.h>
#include <filesystem>
#include <io.h>
#include <shlobj.h>
#include <tlhelp32.h>

#include "audio.h"
#include "config.h"
#include "rustdesk_managed_config.h"

namespace platf::dxgi {
  int init();
}

namespace rustdesk_managed {
  using namespace std::chrono_literals;
  constexpr std::size_t max_record = 8 * 1024 * 1024;

  struct stream_profile {
    int width = 1280;
    int height = 720;
    int fps = 30;
    int kbps = 4000;
    bool announce = false;
  };

  inline std::optional<int> decimal(std::string_view text) {
    if (text.empty() || text.size() > 5 || text.find_first_not_of("0123456789") != text.npos) return std::nullopt;
    int number = 0;
    const auto end = text.data() + text.size();
    const auto [ptr, error] = std::from_chars(text.data(), end, number);
    return error == std::errc {} && ptr == end ? std::optional<int>(number) : std::nullopt;
  }

  inline std::optional<stream_profile> parse_stream_profile(int argc, char *argv[]) {
    if (argc == 3) return stream_profile {};
    if (argc != 7) return std::nullopt;
    const auto width = decimal(argv[3]);
    const auto height = decimal(argv[4]);
    const auto fps = decimal(argv[5]);
    const auto kbps = decimal(argv[6]);
    if (!((width == 1280 && height == 720) || (width == 1920 && height == 1080)) ||
        !(fps == 30 || fps == 60) || !kbps || *kbps < 500 || *kbps > 50000) return std::nullopt;
    return stream_profile {*width, *height, *fps, *kbps, true};
  }


  inline std::filesystem::path managed_directory() {
    PWSTR program_files = nullptr;
    if (FAILED(SHGetKnownFolderPath(FOLDERID_ProgramFilesX64, KF_FLAG_DEFAULT_PATH, nullptr, &program_files))) return {};
    auto free_path = util::fail_guard([&]() { CoTaskMemFree(program_files); });
    return std::filesystem::path(program_files) / L"RustDesk";
  }

  inline bool native_start_blocked() {
    const auto install = managed_directory();
    wchar_t image[32768];
    const auto size = GetModuleFileNameW(nullptr, image, _countof(image));
    if (install.empty() || !size || size >= _countof(image)) return true;
    const std::filesystem::path module {image};
    const auto in_install = [&install](const std::filesystem::path &path) {
      for (auto parent = path.parent_path(); !parent.empty();) {
        if (CompareStringOrdinal(parent.c_str(), -1, install.c_str(), -1, TRUE) == CSTR_EQUAL) return true;
        auto next = parent.parent_path();
        if (next == parent) break;
        parent = std::move(next);
      }
      return false;
    };
    if (in_install(module)) return true;
    // Also resolve an alias to the managed executable, e.g. an 8.3 path or junction.
    std::error_code ec;
    const auto resolved = std::filesystem::canonical(module, ec);
    if (ec) return true;
    auto resolved_path = resolved.native();
    if (resolved_path.starts_with(L"\\\\?\\")) resolved_path.erase(0, 4);
    return in_install(resolved_path);
  }

  [[noreturn]] inline void
  stop(unsigned status) {
    // The driver, an audio endpoint, or WriteFile may be blocked. This mode never
    // changes the display mode or default audio sink, and must not wait for them.
    TerminateProcess(GetCurrentProcess(), status);
    std::abort();
  }

  inline bool
  trusted_launcher(HANDLE lease, HANDLE output) {
    DWORD lease_server = 0, output_server = 0;
    if (lease == output || GetFileType(lease) != FILE_TYPE_PIPE || GetFileType(output) != FILE_TYPE_PIPE ||
        !GetNamedPipeServerProcessId(lease, &lease_server) ||
        !GetNamedPipeServerProcessId(output, &output_server) || lease_server != output_server) {
      return false;
    }

    DWORD parent_pid = 0;
    const auto snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snapshot == INVALID_HANDLE_VALUE) return false;
    PROCESSENTRY32W entry {};
    entry.dwSize = sizeof(entry);
    for (BOOL more = Process32FirstW(snapshot, &entry); more; more = Process32NextW(snapshot, &entry)) {
      if (entry.th32ProcessID == GetCurrentProcessId()) {
        parent_pid = entry.th32ParentProcessID;
        break;
      }
    }
    CloseHandle(snapshot);
    if (!parent_pid || parent_pid != lease_server) return false;

    const auto parent = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, parent_pid);
    if (!parent) return false;
    auto close_parent = util::fail_guard([&]() { CloseHandle(parent); });
    FILETIME parent_start {}, child_start {}, unused1 {}, unused2 {}, unused3 {};
    if (WaitForSingleObject(parent, 0) != WAIT_TIMEOUT ||
        !GetProcessTimes(parent, &parent_start, &unused1, &unused2, &unused3) ||
        !GetProcessTimes(GetCurrentProcess(), &child_start, &unused1, &unused2, &unused3) ||
        CompareFileTime(&parent_start, &child_start) > 0) {
      return false;
    }

    wchar_t image[32768];
    DWORD count = _countof(image);
    if (!QueryFullProcessImageNameW(parent, 0, image, &count)) return false;
    const auto install = managed_directory();
    if (install.empty()) return false;
    const auto executable = install / L"rustdesk.exe";
    if (CompareStringOrdinal(image, static_cast<int>(count), executable.c_str(), -1, TRUE) != CSTR_EQUAL) return false;
    // Trust the administrator-managed Program Files install, not an arbitrary
    // executable with the expected basename or a junction into a writable tree.
    if (!trusted_directories(install)) return false;
    file_handle launcher {CreateFileW(executable.c_str(), READ_CONTROL | FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
      nullptr, OPEN_EXISTING, open_reparse, nullptr)};
    BY_HANDLE_FILE_INFORMATION info {};
    return launcher.value != INVALID_HANDLE_VALUE && GetFileType(launcher.value) == FILE_TYPE_DISK &&
           GetFileInformationByHandle(launcher.value, &info) && info.nNumberOfLinks == 1 &&
           !(info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) && trusted_acl(launcher.value, modify | write_data);
  }

  inline void
  watch_lease(HANDLE pipe) {
    auto last = std::chrono::steady_clock::now();
    for (;;) {
      DWORD available = 0;
      if (!PeekNamedPipe(pipe, nullptr, 0, nullptr, &available, nullptr)) stop(0);
      if (std::chrono::steady_clock::now() - last >= 10s) stop(0);
      if (available) {
        unsigned char bytes[64];
        DWORD read = 0;
        if (!ReadFile(pipe, bytes, std::min<DWORD>(available, sizeof(bytes)), &read, nullptr) || !read) stop(0);
        if (!std::all_of(bytes, bytes + read, [](auto byte) { return byte == 1; })) stop(2);
        last = std::chrono::steady_clock::now();
      }
      Sleep(25);
    }
  }

  inline bool
  write_all(HANDLE pipe, const void *data, std::size_t size) {
    auto next = static_cast<const unsigned char *>(data);
    while (size) {
      DWORD written = 0;
      if (!WriteFile(pipe, next, static_cast<DWORD>(size), &written, nullptr) || !written) return false;
      next += written;
      size -= written;
    }
    return true;
  }

  inline void
  emit(HANDLE output, std::uint8_t kind, const void *data, std::size_t size) {
    if (!size || size >= max_record) stop(3);
    const auto length = size + 1;
    const std::uint8_t header[] {
      static_cast<std::uint8_t>(length), static_cast<std::uint8_t>(length >> 8),
      static_cast<std::uint8_t>(length >> 16), static_cast<std::uint8_t>(length >> 24), kind
    };
    if (!write_all(output, header, sizeof(header)) || !write_all(output, data, size)) stop(0);
  }

  inline std::string
  access_unit(video::packet_raw_t &packet) {
    if (packet.data_size() == 0 || packet.data_size() >= max_record) return {};
    std::string unit(reinterpret_cast<const char *>(packet.data()), packet.data_size());
    // The native RTP sender applies these encoder-specific SPS/PPS fixes before
    // sending. Preserve those fixes without emitting any RTP-specific framing.
    if (packet.is_idr() && packet.replacements) {
      for (const auto &replacement : *packet.replacements) {
        if (replacement.old.empty()) continue;
        const auto pos = unit.find(replacement.old);
        if (pos != std::string::npos) unit.replace(pos, replacement.old.size(), replacement._new);
      }
    }
    return unit;
  }

  inline bool
  has_idr_headers(std::string_view unit) {
    // Require decoder configuration and an actual IDR in every key unit.
    unsigned seen = 0;
    constexpr std::string_view prefix("\0\0\1", 3);
    for (auto pos = unit.find(prefix); pos != unit.npos && pos + prefix.size() < unit.size(); pos = unit.find(prefix, pos + prefix.size())) {
      const auto type = static_cast<unsigned char>(unit[pos + prefix.size()]) & 0x1f;
      seen |= 1u << type;
    }
    constexpr unsigned required = (1u << 5) | (1u << 7) | (1u << 8);
    return (seen & required) == required;
  }

  inline bool
  divert_stdout() {
    const auto stderr_handle = GetStdHandle(STD_ERROR_HANDLE);
    const int stderr_fd = _fileno(stderr);
    const int stdout_fd = _fileno(stdout);
    // A GUI/service process can have no CRT descriptor (-2), even if the
    // Win32 standard handles exist. Never pass a negative descriptor to _dup2.
    if (stderr_handle && stderr_handle != INVALID_HANDLE_VALUE && GetFileType(stderr_handle) != FILE_TYPE_UNKNOWN &&
        stdout_fd >= 0 && stderr_fd >= 0 && _dup2(stderr_fd, stdout_fd) == 0) {
      return SetStdHandle(STD_OUTPUT_HANDLE, stderr_handle) != FALSE;
    }
    const auto sink = CreateFileW(L"NUL", GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
      nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (sink == INVALID_HANDLE_VALUE) return false;
    // CRT ownership is separate from the Win32 standard handle; _dup2 may
    // close the old CRT stdout handle. Keep the Win32 sink for process lifetime.
    if (stdout_fd >= 0) {
      HANDLE crt_sink = nullptr;
      const auto self = GetCurrentProcess();
      if (!DuplicateHandle(self, sink, self, &crt_sink, 0, FALSE, DUPLICATE_SAME_ACCESS)) {
        CloseHandle(sink);
        return false;
      }
      const int sink_fd = _open_osfhandle(reinterpret_cast<std::intptr_t>(crt_sink), _O_WRONLY | _O_BINARY);
      if (sink_fd < 0) {
        CloseHandle(crt_sink);
        CloseHandle(sink);
        return false;
      }
      const int redirected = _dup2(sink_fd, stdout_fd);
      if (sink_fd != stdout_fd) _close(sink_fd);
      if (redirected != 0) {
        CloseHandle(sink);
        return false;
      }
    }
    if (SetStdHandle(STD_OUTPUT_HANDLE, sink)) return true;
    CloseHandle(sink);
    return false;
  }

  inline int
  stream(stream_profile profile) {
    const auto lease = GetStdHandle(STD_INPUT_HANDLE);
    const auto output = GetStdHandle(STD_OUTPUT_HANDLE);
    if (!trusted_launcher(lease, output)) {
      std::fputs("Sunshine managed stream: rejected launcher or pipe handles\n", stderr);
      return 2;
    }

    // Keep a dedicated handle for binary records and divert incidental CRT and
    // Win32 stdout from the capture stack to stderr.
    HANDLE media = nullptr;
    const auto self = GetCurrentProcess();
    if (!DuplicateHandle(self, output, self, &media, 0, FALSE, DUPLICATE_SAME_ACCESS)) return 2;
    if (!divert_stdout()) {
      CloseHandle(media);
      return 2;
    }
    std::thread(watch_lease, lease).detach();

    if (!SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_APPLICATION_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32) ||
        !platf::initialize_user_registry()) stop(3);
    auto log = logging::init(2, {}, false, true);
    mail::man = std::make_shared<safe::mail_raw_t>();
    task_pool.start(1);
    config::audio.install_steam_drivers = false;
    config::video.hevc_mode = 1;
    config::video.av1_mode = 1;
    const auto configured = load_stream_bitrate();
    if (!configured) {
      std::fputs("Sunshine managed stream: invalid or inaccessible sunshine.conf max_bitrate\n", stderr);
      stop(2);
    }
    const int configured_kbps = *configured;
    config::set_host_max_bitrate_kbps(configured_kbps);
    if (configured_kbps > 0) profile.kbps = std::min(configured_kbps, profile.kbps);
    std::fprintf(stderr, "Sunshine managed stream: max_bitrate=%d kbps, effective=%d kbps\n", configured_kbps, profile.kbps);

    // platf::init also changes the default playback device in some cases.
    const auto com = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    if (FAILED(com) || platf::dxgi::init() || video::probe_encoders(std::nullopt, false) != 0) stop(3);
    const auto video_packets = mail::man->queue<video::packet_t>(mail::video_packets);
    const auto audio_packets = mail::man->queue<audio::packet_t>(mail::audio_packets);
    auto session_mail = std::make_shared<safe::mail_raw_t>();
    auto idr = session_mail->event<bool>(mail::idr);

    std::thread([session_mail, profile] {
      video::config_t video_config {};
      video_config.width = profile.width;
      video_config.height = profile.height;
      video_config.framerate = profile.fps;
      video_config.bitrate = profile.kbps;
      video_config.slicesPerFrame = 1;
      video_config.numRefFrames = 1;
      video::capture(session_mail, video_config, 1, std::nullopt, 1024);
      stop(3);
    }).detach();
    std::thread([session_mail] {
      audio::config_t audio_config {};
      audio_config.packetDuration = 5;
      audio_config.channels = 2;
      audio_config.observe_default_sink_only = true;
      audio_config.flags.set(audio::config_t::HOST_AUDIO);
      audio_config.flags.set(audio::config_t::CONTINUOUS_AUDIO);
      audio::capture(session_mail, audio_config, 1);
    }).detach();

    bool need_idr = true;
    bool profile_pending = profile.announce;
    std::int64_t last_frame = 0;
    for (;;) {
      // Single writer: video and audio must not interleave their record bytes.
      if (auto frame = video_packets->pop(2ms)) {
        auto &packet = *frame;
        if (!need_idr && packet.frame_index() != last_frame + 1) {
          need_idr = true;
          if (!packet.is_idr()) idr->raise(true);
        }
        if (!need_idr || packet.is_idr()) {
          const auto unit = access_unit(packet);
          if (unit.size() >= max_record) stop(3);
          if (!std::string_view(unit).starts_with(std::string_view("\0\0\1", 3)) &&
              !std::string_view(unit).starts_with(std::string_view("\0\0\0\1", 4))) stop(3);
          if (packet.is_idr() && !has_idr_headers(unit)) {
            std::fputs("Sunshine managed stream: encoder IDR lacks Annex-B SPS/PPS/IDR NALs\n", stderr);
            stop(3);
          }
          if (profile_pending) {
            // Wait for an actual encoder output with decoder configuration.
            // This record acknowledges the profile; it is not a media frame.
            std::array<std::uint8_t, 16> payload {};
            std::size_t pos = 0;
            for (const auto value : {profile.width, profile.height, profile.fps, profile.kbps}) {
              for (unsigned shift = 0; shift < 32; shift += 8) {
                payload[pos++] = static_cast<std::uint8_t>(static_cast<std::uint32_t>(value) >> shift);
              }
            }
            emit(media, 3, payload.data(), payload.size());
            profile_pending = false;
          }
          emit(media, 1, unit.data(), unit.size());
          need_idr = false;
          last_frame = packet.frame_index();
        }
      }
      for (int i = 0; i < 8 && audio_packets->peek(); ++i) {
        if (auto audio = audio_packets->pop(0ms)) {
          if (profile_pending) continue;
          const auto &payload = audio->second;
          emit(media, 2, payload.begin(), payload.size());
        }
      }
    }
  }

  inline int
  run(int argc, char *argv[]) {
    if (argc >= 3 && std::string_view(argv[2]) == "stream") {
      const auto profile = parse_stream_profile(argc, argv);
      if (!profile) {
        std::fputs("Sunshine managed stream: invalid stream profile\n", stderr);
        return 2;
      }
      return stream(*profile);
    }
    return run_config(argc, argv);
  }
}  // namespace rustdesk_managed
