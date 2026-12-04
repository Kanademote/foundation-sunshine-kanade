#pragma once

#include <bcrypt.h>
#include <sddl.h>
#include <vector>

#if __has_include("kanademote_portable_pins.h")
#include "kanademote_portable_pins.h"
#endif

namespace rustdesk_managed {
  inline bool portable_tokens_match(HANDLE parent) {
    HANDLE a = nullptr, b = nullptr;
    auto cleanup = util::fail_guard([&] { if (a) CloseHandle(a); if (b) CloseHandle(b); });
    if (!OpenProcessToken(parent, TOKEN_QUERY, &a) || !OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &b)) return false;
    auto read = [](HANDLE token, TOKEN_INFORMATION_CLASS type) {
      DWORD size = 0;
      GetTokenInformation(token, type, nullptr, 0, &size);
      std::vector<unsigned char> bytes(size);
      if (!size || !GetTokenInformation(token, type, bytes.data(), size, &size)) bytes.clear();
      return bytes;
    };
    for (const auto token : {a, b}) {
      TOKEN_ELEVATION elevation {};
      DWORD size = 0;
      if (!GetTokenInformation(token, TokenElevation, &elevation, sizeof(elevation), &size) || elevation.TokenIsElevated) return false;
      const auto integrity = read(token, TokenIntegrityLevel);
      if (integrity.empty()) return false;
      const auto sid = reinterpret_cast<const TOKEN_MANDATORY_LABEL *>(integrity.data())->Label.Sid;
      if (!IsValidSid(sid) || !*GetSidSubAuthorityCount(sid) ||
          *GetSidSubAuthority(sid, *GetSidSubAuthorityCount(sid) - 1) != SECURITY_MANDATORY_MEDIUM_RID) return false;
    }
    const auto user_a = read(a, TokenUser), user_b = read(b, TokenUser);
    DWORD session_a = 0, session_b = 0, used = 0;
    return !user_a.empty() && !user_b.empty() &&
      EqualSid(reinterpret_cast<const TOKEN_USER *>(user_a.data())->User.Sid,
               reinterpret_cast<const TOKEN_USER *>(user_b.data())->User.Sid) &&
      GetTokenInformation(a, TokenSessionId, &session_a, sizeof(session_a), &used) && session_a != 0 &&
      GetTokenInformation(b, TokenSessionId, &session_b, sizeof(session_b), &used) && session_a == session_b;
  }

  inline bool portable_hash_matches(HANDLE file, std::string_view expected) {
    BCRYPT_ALG_HANDLE provider = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    auto cleanup = util::fail_guard([&] { if (hash) BCryptDestroyHash(hash); if (provider) BCryptCloseAlgorithmProvider(provider, 0); });
    if (BCryptOpenAlgorithmProvider(&provider, BCRYPT_SHA256_ALGORITHM, nullptr, 0) < 0 ||
        BCryptCreateHash(provider, &hash, nullptr, 0, nullptr, 0, 0) < 0) return false;
    std::array<unsigned char, 65536> chunk;
    for (;;) {
      DWORD read = 0;
      if (!ReadFile(file, chunk.data(), chunk.size(), &read, nullptr)) return false;
      if (!read) break;
      if (BCryptHashData(hash, chunk.data(), read, 0) < 0) return false;
    }
    std::array<unsigned char, 32> digest;
    if (BCryptFinishHash(hash, digest.data(), digest.size(), 0) < 0 || expected.size() != 64) return false;
    constexpr std::string_view hex = "0123456789abcdef";
    for (size_t i = 0; i < digest.size(); ++i) {
      if (expected[2*i] != hex[digest[i] >> 4] || expected[2*i+1] != hex[digest[i] & 15]) return false;
    }
    return true;
  }

  inline bool verify_portable_runtime(const std::filesystem::path &root) {
#ifdef KANADEMOTE_PORTABLE_PINS
    static std::vector<HANDLE> pinned;
    if (!pinned.empty()) return true;
    std::vector<HANDLE> handles;
    auto cleanup = util::fail_guard([&] { for (const auto handle : handles) CloseHandle(handle); });
    for (const auto &entry : kKanademotePortablePins) {
      const auto file = root / entry.path;
      if (std::filesystem::canonical(file).lexically_normal() != (std::filesystem::canonical(root) / entry.path).lexically_normal()) return false;
      const auto handle = CreateFileW(file.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
      if (handle == INVALID_HANDLE_VALUE) return false;
      handles.push_back(handle);
      FILE_ATTRIBUTE_TAG_INFO info {};
      if (!GetFileInformationByHandleEx(handle, FileAttributeTagInfo, &info, sizeof(info)) ||
          (info.FileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) ||
          !portable_hash_matches(handle, entry.sha256)) return false;
    }
    pinned.swap(handles);
    return !pinned.empty();
#else
    (void)root;
    return false;
#endif
  }
}
