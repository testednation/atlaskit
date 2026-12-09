// Drift check: the machine-side form of --snapshot.
//
// --snapshot answers "does this machine still match the manifest?" and exits 3 when it does
// not. That is only useful if something asks the question regularly. This file installs one
// scheduled task that runs the check once a day and appends the answer to
// %ProgramData%\AtlasKit\drift.log.
//
// Two deliberate choices:
//  * the task runs a small .cmd wrapper, not the exe directly, because schtasks cannot carry
//    a redirection in /TR and the wrapper keeps the quoting honest;
//  * the task runs as the invoking user (schtasks without /RU), so HKCU verify= checks see
//    the real user hive instead of SYSTEM's. The price is that it only fires while that user
//    is logged on, which is the right trade for a per-user drift check.
#include "atlas.h"
#include "engine.h"

namespace ak {

static const wchar_t* kTaskName = L"AtlasKitDriftCheck";

std::wstring driftCheckTaskName() { return kTaskName; }

// Run a tool and keep its combined output: schtasks reports through text, and swallowing it
// would leave "the task was not created" with no reason.
static bool runTool(const std::wstring& cmdline, std::wstring& out, DWORD& code) {
    std::vector<wchar_t> buf(cmdline.begin(), cmdline.end());
    buf.push_back(0);
    SECURITY_ATTRIBUTES sa{sizeof(sa), nullptr, TRUE};
    HANDLE rd = nullptr, wr = nullptr;
    if (!CreatePipe(&rd, &wr, &sa, 0)) return false;
    SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESHOWWINDOW | STARTF_USESTDHANDLES;
    si.wShowWindow = SW_HIDE;
    si.hStdOutput = wr;
    si.hStdError = wr;

    PROCESS_INFORMATION pi{};
    BOOL started = CreateProcessW(nullptr, buf.data(), nullptr, nullptr, TRUE, CREATE_NO_WINDOW,
                                  nullptr, nullptr, &si, &pi);
    CloseHandle(wr);
    if (!started) {
        CloseHandle(rd);
        return false;
    }
    char chunk[512];
    DWORD got = 0;
    while (ReadFile(rd, chunk, sizeof(chunk), &got, nullptr) && got > 0)
        out.append(chunk, chunk + got);
    CloseHandle(rd);
    WaitForSingleObject(pi.hProcess, 120000);
    code = 1;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return true;
}

static std::wstring exePath() {
    wchar_t buf[MAX_PATH * 2] = {0};
    DWORD n = GetModuleFileNameW(nullptr, buf, (DWORD)(sizeof(buf) / sizeof(buf[0])));
    if (!n) return L"";
    return std::wstring(buf, n);
}

// The wrapper writes the answer down even when nobody is watching. "exit=0" is the clean
// line; anything else is drift, and the mismatches above it say which action changed.
static std::wstring wrapperText() {
    std::wstring log = dataDir() + L"\\drift.log";
    return format(
        L"@echo off\r\n"
        L"rem AtlasKit drift check - written by \"AtlasKit.exe --drift-check on\".\r\n"
        L"rem Safe to delete: --drift-check off removes the task and this file.\r\n"
        L"setlocal\r\n"
        L"set \"AKLOG=%s\"\r\n"
        L"set \"AKEXE=%s\"\r\n"
        L"echo.>>\"%%AKLOG%%\"\r\n"
        L"echo ==== %%DATE%% %%TIME%% ====>>\"%%AKLOG%%\"\r\n"
        L"\"%%AKEXE%%\" --snapshot >>\"%%AKLOG%%\" 2>&1\r\n"
        L"set RC=%%ERRORLEVEL%%\r\n"
        L"echo exit=%%RC%%>>\"%%AKLOG%%\"\r\n"
        L"if not \"%%RC%%\"==\"0\" echo DRIFT: a verify= check no longer holds - see the "
        L"MISMATCH lines above>>\"%%AKLOG%%\"\r\n"
        L"exit /b %%RC%%\r\n",
        log.c_str(), exePath().c_str());
}

// cmd.exe reads .cmd files as ANSI/UTF-8, never as UTF-16: writing the wide text directly
// produced a file full of NUL bytes that cmd refused to run.
static bool writeWrapper(const std::wstring& path, const std::wstring& text) {
    int need = WideCharToMultiByte(CP_ACP, 0, text.c_str(), (int)text.size(), nullptr, 0,
                                   nullptr, nullptr);
    if (need <= 0) return false;
    std::string ansi((size_t)need, '\0');
    WideCharToMultiByte(CP_ACP, 0, text.c_str(), (int)text.size(), &ansi[0], need, nullptr,
                        nullptr);
    HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    DWORD wrote = 0;
    bool ok = WriteFile(h, ansi.data(), (DWORD)ansi.size(), &wrote, nullptr) != FALSE;
    CloseHandle(h);
    return ok;
}

bool installDriftCheck(bool on, const std::wstring& dailyTime, std::wstring& status) {
    std::wstring dir = dataDir();
    std::wstring cmdPath = dir + L"\\drift-check.cmd";

    if (!on) {
        std::wstring out;
        DWORD code = 0;
        if (!runTool(L"schtasks.exe /Delete /TN " + std::wstring(kTaskName) + L" /F", out, code) ||
            code != 0) {
            // Absent is the desired end state too, so a missing task is not an error.
            if (out.find(L"cannot find") != std::wstring::npos || code == 0) {
                DeleteFileW(cmdPath.c_str());
                status = L"drift check is not installed (nothing to remove)";
                return true;
            }
            status = L"schtasks /Delete failed: " + trim(out);
            return false;
        }
        DeleteFileW(cmdPath.c_str());
        status = L"drift check removed: task " + std::wstring(kTaskName) + L" and " + cmdPath;
        return true;
    }

    if (!ensureDir(dir)) {
        status = L"cannot create " + dir;
        return false;
    }
    if (!writeWrapper(cmdPath, wrapperText())) {
        status = L"cannot write " + cmdPath + L" (" + strerr(GetLastError()) + L")";
        return false;
    }

    std::wstring when = dailyTime.empty() ? L"09:00" : dailyTime;
    std::wstring cmd = L"schtasks.exe /Create /TN " + std::wstring(kTaskName) + L" /TR \"" +
                       cmdPath + L"\" /SC DAILY /ST " + when + L" /RL HIGHEST /F";
    std::wstring out;
    DWORD code = 0;
    if (!runTool(cmd, out, code) || code != 0) {
        status = L"schtasks /Create failed: " + trim(out);
        return false;
    }
    status = format(L"drift check installed: task %s runs daily at %s, log %s\\drift.log",
                    kTaskName, when.c_str(), dir.c_str());
    return true;
}

} // namespace ak
