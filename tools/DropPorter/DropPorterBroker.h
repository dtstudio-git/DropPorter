#pragma once
// Wire contract between the WPF bridge (unelevated owner) and the elevated
// "DropPorterRuntime.exe --broker <ownerPid> <token>" process. The broker starts the
// runtime for "--request <path>" on behalf of its owner, so UAC is asked once per
// app run instead of once per transfer. The runtime still validates every request.
#include <windows.h>
#include <string>
#include "DropPorterSupervisorState.h"

namespace dropporter::broker {
constexpr DWORD kRequestMagic = 0x33424444;  // "DDB3"
constexpr DWORD kReplyMagic = 0x32424444;    // "DDB2"
constexpr DWORD kMaxParameterChars = 32767;
constexpr DWORD kConnectTimeoutMs = 30000;
constexpr DWORD kReplyTimeoutMs = 30000;

// Request message: header followed by parameterChars UTF-16 code units (no terminator).
struct RequestHeader {
    DWORD magic;
    DWORD parameterChars;
    WORD recoveryTag;
    WORD reserved;
};
// Reply message. process is a handle value valid in the owner process
// (SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION), or 0 with error set.
struct Reply {
    DWORD magic;
    DWORD error;
    ULONGLONG process;
};

// When the owner lost the reply, the broker exits with the tagged result of
// the recovery it waited for. An ordinary exit or older tag is not proof.
constexpr DWORD kRecoveryExitTag = 0x52000000;
inline DWORD RecoveryExitCode(WORD tag, DWORD code) {
    return kRecoveryExitTag | (static_cast<DWORD>(tag) << 8) | supervisor::NormalizeRecoveryExit(code);
}
inline bool IsRecoveryExitCode(WORD tag, DWORD code) {
    return tag != 0 && (code & 0xffffff00) == RecoveryExitCode(tag, 0);
}

inline std::wstring PipeName(const std::wstring& token) { return L"\\\\.\\pipe\\DropPorter-broker-" + token; }

inline bool IsToken(const std::wstring& token) {
    if (token.size() != 32) return false;
    for (const wchar_t ch : token) if (!((ch >= L'0' && ch <= L'9') || (ch >= L'a' && ch <= L'f'))) return false;
    return true;
}
}
