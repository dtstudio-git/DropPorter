#pragma once

#include "DropPorterRequestFile.h"
#include <filesystem>
#include <vector>

namespace dropporter::session_files {

// Held by the app for the whole transfer. Windows releases it if the app exits.
inline HANDLE LockRequest(const std::filesystem::path& directory) noexcept {
    return CreateFileW(directory.c_str(), FILE_LIST_DIRECTORY, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
        OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
}

// Removes the whole directory without looking at what it holds. The open handle
// fails on a locked request and keeps the path from being swapped meanwhile.
// Anything left behind is removed by a later call.
inline bool RemoveTree(const std::filesystem::path& root, void (*validate)(const std::filesystem::path&) = nullptr) noexcept {
    const HANDLE pin = CreateFileW(root.c_str(), DELETE | FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE,
        nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (pin == INVALID_HANDLE_VALUE) return false;
    bool removed = false;
    try {
        BY_HANDLE_FILE_INFORMATION info{};
        if (GetFileInformationByHandle(pin, &info) && (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) &&
            !(info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) {
            if (validate) validate(root);
            std::vector<std::filesystem::path> children;
            for (const auto& entry : std::filesystem::directory_iterator(root)) children.push_back(entry.path());
            for (const auto& child : children) {
                std::error_code ignored;
                std::filesystem::remove_all(child, ignored);
            }
            FILE_DISPOSITION_INFO disposition{TRUE};
            removed = SetFileInformationByHandle(pin, FileDispositionInfo, &disposition, sizeof(disposition)) != FALSE;
        }
    } catch (...) {}
    CloseHandle(pin);
    return removed;
}

// The runtime removes its private directory once the Wi-Fi no longer depends on
// it. A request without that directory has nothing left to do.
inline void RemoveUnusedRequests(const std::filesystem::path& sessions) noexcept {
    try {
        std::vector<std::filesystem::path> unused;
        std::error_code error;
        for (std::filesystem::directory_iterator it(sessions, error), end; it != end && !error; it.increment(error)) {
            auto name = it->path().filename().native();
            if (!request_file::ValidDirectory(name)) continue;
            name.resize(name.size() - request_file::DirectorySuffix.size());
            if (GetFileAttributesW((sessions / name).c_str()) == INVALID_FILE_ATTRIBUTES &&
                GetLastError() == ERROR_FILE_NOT_FOUND) unused.push_back(it->path());
        }
        for (const auto& directory : unused) (void)RemoveTree(directory);
    } catch (...) {}
}

}
