/**
 * @file src/rustdesk_managed_config.h
 * @brief One-shot, administrator-only host configuration for the RustDesk-managed launcher.
 * Ported from Sunshine-kanade/Sunshine-master/src/rustdesk_managed.h.
 */
#pragma once

// standard includes
#include <charconv>
#include <exception>
#include <filesystem>
#include <iostream>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

// local includes
#include "config.h"
#include "platform/common.h"

#ifdef _WIN32
  #include <random>
  #include <windows.h>
  #include <aclapi.h>
  #include <sddl.h>
#endif

namespace rustdesk_managed {
  /** @brief The sole managed configuration key. */
  inline constexpr char key[] = "max_bitrate";
  /** @brief Maximum bytes accepted from the existing configuration. */
  inline constexpr size_t max_config_bytes = 1024 * 1024;

  /** @brief Parse a decimal bitrate in kbps, including 0 (no ceiling). */
  inline std::optional<int> bitrate(std::string_view text) {
    if (text.empty() || text.size() > 6 || text.front() < '0' || text.front() > '9') {
      return std::nullopt;
    }
    int number = 0;
    const auto end = text.data() + text.size();
    const auto [ptr, ec] = std::from_chars(text.data(), end, number);
    if (ec != std::errc {} || ptr != end || (number != 0 && (number < 500 || number > 100000))) {
      return std::nullopt;
    }
    return number;
  }

  /** @brief Reject embedded NULs and bare carriage returns before using the native parser. */
  inline bool supported_text(std::string_view text) {
    if (text.size() > max_config_bytes || text.find('\0') != text.npos) {
      return false;
    }
    for (auto pos = text.find('\r'); pos != text.npos; pos = text.find('\r', pos + 1)) {
      if (pos + 1 == text.size() || text[pos + 1] != '\n') {
        return false;
      }
    }
    return true;
  }

  /** @brief Read the effective managed value with Sunshine's first-occurrence parser. */
  inline std::optional<int> effective_bitrate(std::string_view text) {
    if (!supported_text(text)) {
      return std::nullopt;
    }
    const auto vars = config::parse_config(text);
    const auto found = vars.find(key);
    if (found == vars.end()) {
      return 0;
    }
    return bitrate(found->second);
  }

  /** @brief Prepend one managed override, replacing only a previously generated leading override. */
  inline std::optional<std::string> updated_config(std::string_view text, int number) {
    constexpr std::string_view prefix = "# RustDesk-managed max_bitrate override\nmax_bitrate = ";
    if (!supported_text(text) || !bitrate(std::to_string(number))) {
      return std::nullopt;
    }
    auto original = config::parse_config(text);
    auto body = text;
    if (body.starts_with(prefix)) {
      const auto end = body.find('\n', prefix.size());
      if (end != body.npos && bitrate(body.substr(prefix.size(), end - prefix.size()))) {
        body.remove_prefix(end + 1);
      }
    }
    // Keep the marker/override header in LF so the next managed write can recognize it.
    auto result = std::string {prefix} + std::to_string(number) + "\n";
    result.append(body);
    if (effective_bitrate(result) != number) {
      return std::nullopt;
    }
    auto updated = config::parse_config(result);
    original.erase(key);
    updated.erase(key);
    if (original != updated) {
      return std::nullopt;
    }
    return result;
  }

  /** @brief Emit a fixed machine-readable error (never include private path or configuration data). */
  inline int failure(const char *code) {
    std::cout << "{\"ok\":false,\"error\":\"" << code << "\"}\n";
    return 1;
  }

  /** @brief Emit the effective persisted value, not the value of a running stream. */
  inline int success(int number) {
    std::cout << "{\"ok\":true,\"key\":\"max_bitrate\",\"value\":" << number
              << ",\"applies\":\"next_stream\",\"restart_required\":true}\n";
    return 0;
  }

#ifdef _WIN32
  /** @brief Own a Win32 file handle without copying it. */
  struct file_handle {
    HANDLE value;  ///< The owned Win32 handle or INVALID_HANDLE_VALUE.
    /** @brief Adopt a handle. */
    explicit file_handle(HANDLE handle): value {handle} {}
    file_handle(const file_handle &) = delete;
    file_handle &operator=(const file_handle &) = delete;
    /** @brief Release the handle if valid. */
    ~file_handle() {
      if (value != INVALID_HANDLE_VALUE) {
        CloseHandle(value);
      }
    }
  };

  /** @brief Check the active token, rejecting a filtered administrator token without prompting. */
  inline bool authorized() {
    alignas(DWORD) BYTE sid[SECURITY_MAX_SID_SIZE];
    DWORD size = sizeof(sid);
    BOOL authorized = FALSE;
    return CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr, sid, &size) &&
           CheckTokenMembership(nullptr, sid, &authorized) && authorized;
  }

  /** @brief Reject files or directories whose owner or dangerous allow ACEs are not trusted. */
  inline bool trusted_acl(HANDLE handle, DWORD denied_rights, SE_OBJECT_TYPE object_type = SE_FILE_OBJECT) {
    PSID owner = nullptr;
    PACL acl = nullptr;
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    if (GetSecurityInfo(handle, object_type, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, &owner, nullptr, &acl, nullptr, &descriptor) != ERROR_SUCCESS) {
      return false;
    }
    const auto trusted = [](PSID sid) {
      // Windows Resource Protection owns some standard installation ancestors.
      return sid && (IsWellKnownSid(sid, WinBuiltinAdministratorsSid) || IsWellKnownSid(sid, WinLocalSystemSid));
    };
    PSID installer = nullptr;
    ConvertStringSidToSidW(L"S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464", &installer);
    const auto trusted_sid = [&](PSID sid) {
      return trusted(sid) || (sid && installer && EqualSid(sid, installer));
    };
    bool safe = acl && trusted_sid(owner);
    for (DWORD index = 0; safe && index < acl->AceCount; ++index) {
      void *entry = nullptr;
      if (!GetAce(acl, index, &entry)) {
        safe = false;
        break;
      }
      const auto &header = *static_cast<ACE_HEADER *>(entry);
      if (header.AceFlags & INHERIT_ONLY_ACE) {
        continue;
      }
      if (header.AceType == ACCESS_ALLOWED_ACE_TYPE) {
        auto &ace = *static_cast<ACCESS_ALLOWED_ACE *>(entry);
        // CREATOR OWNER is an inheritance placeholder, not a logon principal.
        // On a registry ancestor (including HKLM\SOFTWARE), Windows can leave
        // it on a container-inherit ACE without INHERIT_ONLY. Every actual
        // descendant/key and its concrete owner are separately checked.
        const bool creator_template = object_type == SE_REGISTRY_KEY &&
          (header.AceFlags & CONTAINER_INHERIT_ACE) && IsWellKnownSid(&ace.SidStart, WinCreatorOwnerSid);
        safe = !(ace.Mask & denied_rights) || trusted_sid(&ace.SidStart) || creator_template;
      } else if (header.AceType != ACCESS_DENIED_ACE_TYPE) {
        safe = false;
      }
    }
    LocalFree(installer);
    LocalFree(descriptor);
    return safe;
  }

  inline constexpr DWORD config_share = FILE_SHARE_READ | FILE_SHARE_WRITE;
  inline constexpr DWORD open_reparse = FILE_FLAG_OPEN_REPARSE_POINT;
  inline constexpr DWORD modify = DELETE | WRITE_DAC | WRITE_OWNER | GENERIC_ALL | GENERIC_WRITE;
  inline constexpr DWORD write_data = FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_EA | FILE_WRITE_ATTRIBUTES;

  inline bool valid_install_path(const std::filesystem::path &path) {
    const auto drive = path.root_name().native();
    if (!path.is_absolute() || drive.size() != 2 || drive[1] != L':' || !path.has_filename()) return false;
    if (!((drive[0] >= L'A' && drive[0] <= L'Z') || (drive[0] >= L'a' && drive[0] <= L'z'))) return false;
    for (const auto &part : path.relative_path()) {
      const auto &name = part.native();
      if (name.empty() || name.back() == L'.' || name.back() == L' ' || name.find_first_of(L":*?\"<>|") != name.npos ||
          std::any_of(name.begin(), name.end(), [](wchar_t ch) { return ch < L' '; })) return false;
    }
    return GetDriveTypeW(path.root_path().c_str()) == DRIVE_FIXED;
  }

  inline bool trusted_directory(const std::filesystem::path &directory, DWORD denied_rights) {
    file_handle folder {CreateFileW(directory.c_str(), FILE_READ_ATTRIBUTES | READ_CONTROL, config_share, nullptr, OPEN_EXISTING, open_reparse | FILE_FLAG_BACKUP_SEMANTICS, nullptr)};
    BY_HANDLE_FILE_INFORMATION info {};
    return folder.value != INVALID_HANDLE_VALUE && GetFileInformationByHandle(folder.value, &info) &&
           (info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) == FILE_ATTRIBUTE_DIRECTORY && trusted_acl(folder.value, denied_rights);
  }

  inline bool trusted_directories(const std::filesystem::path &directory) {
    if (!directory.is_absolute() || directory.root_name().native().size() != 2) return false;
    std::vector<std::filesystem::path> ancestors;
    for (auto parent = directory.parent_path(); !parent.empty();) {
      ancestors.push_back(parent);
      const auto next = parent.parent_path();
      if (next == parent) break;
      parent = next;
    }
    for (auto it = ancestors.rbegin(); it != ancestors.rend(); ++it) {
      // Windows volume roots may allow creating siblings but not replacing the
      // protected child. All non-root installation directories must be read-only to users.
      const DWORD rights = *it == it->root_path() ? FILE_WRITE_ATTRIBUTES : write_data;
      if (!trusted_directory(*it, modify | rights | FILE_DELETE_CHILD)) return false;
    }
    return trusted_directory(directory, modify | write_data | FILE_DELETE_CHILD);
  }

  inline bool read_config_text(HANDLE file, std::string &text) {
    BY_HANDLE_FILE_INFORMATION info {};
    if (file == INVALID_HANDLE_VALUE || GetFileType(file) != FILE_TYPE_DISK || !GetFileInformationByHandle(file, &info) ||
        (info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) || info.nNumberOfLinks != 1 ||
        info.nFileSizeHigh != 0 || info.nFileSizeLow > max_config_bytes || !trusted_acl(file, modify | write_data)) return false;
    text.resize(info.nFileSizeLow);
    DWORD read = 0;
    return ReadFile(file, text.data(), static_cast<DWORD>(text.size()), &read, nullptr) && read == text.size() && supported_text(text);
  }

  inline std::filesystem::path module_image() {
    wchar_t image[32768];
    const auto count = GetModuleFileNameW(nullptr, image, _countof(image));
    if (!count || count >= _countof(image)) return {};
    return std::filesystem::path {std::wstring_view(image, count)};
  }

  inline bool trusted_image_file(HANDLE file) {
    BY_HANDLE_FILE_INFORMATION info {};
    return file != INVALID_HANDLE_VALUE && GetFileType(file) == FILE_TYPE_DISK &&
           GetFileInformationByHandle(file, &info) && info.nNumberOfLinks == 1 &&
           !(info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) &&
           trusted_acl(file, modify | write_data);
  }

  inline std::filesystem::path config_path() {
    const auto image = module_image();
    if (!valid_install_path(image) || !trusted_directories(image.parent_path())) return {};
    file_handle file {CreateFileW(image.c_str(), READ_CONTROL | FILE_READ_ATTRIBUTES, config_share,
      nullptr, OPEN_EXISTING, open_reparse, nullptr)};
    if (!trusted_image_file(file.value)) return {};
    return image.parent_path() / L"config" / L"sunshine.conf";
  }

  inline std::optional<int> load_stream_bitrate() {
    try {
      const auto path = config_path();
      if (path.empty() || !trusted_directories(path.parent_path())) return std::nullopt;
      file_handle file {CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, open_reparse, nullptr)};
      std::string text;
      return read_config_text(file.value, text) ? effective_bitrate(text) : std::nullopt;
    } catch (const std::exception &) {
      return std::nullopt;
    }
  }

  /** @brief Stage in the same directory and replace without bypassing destination ACL checks. */
  inline bool replace_config(const std::filesystem::path &path, const std::string &contents) {
    auto temp = path;
    std::random_device random;
    temp += L".rustdesk-" + std::to_wstring(random()) + L"-" + std::to_wstring(random()) + L".tmp";
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    // Never expose the staged config (which can contain secrets) via permissive inherited ACLs.
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(L"O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)", SDDL_REVISION_1, &descriptor, nullptr)) {
      return false;
    }
    SECURITY_ATTRIBUTES attributes {sizeof(SECURITY_ATTRIBUTES), descriptor, FALSE};
    bool ready = false;
    {
      file_handle staged {CreateFileW(temp.c_str(), GENERIC_WRITE, 0, &attributes, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr)};
      LocalFree(descriptor);
      if (staged.value == INVALID_HANDLE_VALUE) {
        return false;
      }
      DWORD written = 0;
      ready = WriteFile(staged.value, contents.data(), static_cast<DWORD>(contents.size()), &written, nullptr) &&
              written == contents.size() && FlushFileBuffers(staged.value);
    }
    if (ready && ReplaceFileW(path.c_str(), temp.c_str(), nullptr, 0, nullptr, nullptr)) {
      return true;
    }
    DeleteFileW(temp.c_str());
    return false;
  }
#endif

  /** @brief Dispatch only the isolated managed commands; never fall through to native startup. */
  inline int run_config(int argc, char *argv[]) {
    if (argc == 3 && std::string_view {argv[2]} == "capabilities") {
#ifdef _WIN32
      if (!authorized()) return failure("access_denied");
      std::cout << R"({"ok":true,"protocol":2,"fields":[{"key":"max_bitrate","unit":"kbps","min":500,"max":100000,"zero":"unlimited","applies":"next_stream"}],"profiles":[{"width":1280,"height":720,"fps":[30,60]},{"width":1920,"height":1080,"fps":[30,60]}],"requested_bitrate":{"unit":"kbps","min":500,"max":50000}})" << '\n';
      return 0;
#else
      return failure("unsupported_platform");
#endif
    }
    const bool get = argc == 4 && std::string_view {argv[2]} == "get-config" && std::string_view {argv[3]} == key;
    const bool set = argc == 5 && std::string_view {argv[2]} == "set-config" && std::string_view {argv[3]} == key;
    if (!get && !set) {
      return failure("invalid_arguments");
    }
    const auto requested = set ? bitrate(argv[4]) : std::nullopt;
    if (set && !requested) {
      return failure("invalid_value");
    }
#ifdef _WIN32
    if (!authorized()) {
      return failure("access_denied");
    }
    try {
      const auto path = config_path();
      if (path.empty() || !trusted_directories(path.parent_path())) return failure("config_unavailable");
      file_handle file {CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, open_reparse, nullptr)};
      std::string text;
      if (!read_config_text(file.value, text)) {
        return failure("config_unavailable");
      }
      const auto current = effective_bitrate(text);
      if (get) {
        return current ? success(*current) : failure("invalid_config_value");
      }
      if (current == requested) {
        return success(*requested);
      }
      const auto updated = updated_config(text, *requested);
      if (!updated || !replace_config(path, *updated)) {
        return failure("config_write_failed");
      }
      return success(*requested);
    } catch (const std::exception &) {
      return failure("config_unavailable");
    }
#else
    return failure("unsupported_platform");
#endif
  }
}  // namespace rustdesk_managed
