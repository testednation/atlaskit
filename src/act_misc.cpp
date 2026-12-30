// File/dir deletion, power schemes, process kill and OS-tool runs.
// The deletion path is allow-listed on purpose: the corpus' 611 `rd` calls include
// System32/WinSxS/DriverStore targets, which is a broken install, not an optimization.
#include "atlas.h"
#include "engine.h"
#include <powrprof.h>
#include <tlhelp32.h>
#include <sstream>

namespace ak {

static std::wstring expand(const std::wstring& in) { return expandEnv(in); }

// The 64-bit Program Files tree, whatever drive Windows is on. %PROGRAMFILES% cannot answer this
// from a 32-bit build (it expands to Program Files (x86)), so profiles get a token of their own.
static std::wstring programFiles64() {
    wchar_t win[MAX_PATH];
    UINT n = GetWindowsDirectoryW(win, MAX_PATH);
    if (n > 0 && n < MAX_PATH) {
        std::wstring w(win, n);
        size_t slash = w.find(L'\\');
        std::wstring drive = slash == std::wstring::npos ? w : w.substr(0, slash);
        return drive + L"\\Program Files";
    }
    return L"C:\\Program Files";
}

std::wstring expandEnv(const std::wstring& in) {
    static const std::wstring kPf64 = L"%PROGRAMFILES64%";
    std::wstring s = in;
    size_t at = 0;
    while ((at = s.find(kPf64, at)) != std::wstring::npos) {
        std::wstring root = programFiles64();
        s.replace(at, kPf64.size(), root);
        at += root.size();
    }
    DWORD need = ExpandEnvironmentStringsW(s.c_str(), nullptr, 0);
    if (need == 0) return s;
    std::wstring out(need, L'\0');
    DWORD n = ExpandEnvironmentStringsW(s.c_str(), &out[0], need);
    if (n > 0 && n <= need) {
        out.resize(n - 1);
        return out;
    }
    return s;
}

static const wchar_t* kAllowedRoots[] = {
    L"%TEMP%", L"%WINDIR%\\Temp", L"%WINDIR%\\SoftwareDistribution\\Download",
    L"%WINDIR%\\Prefetch", L"%LOCALAPPDATA%\\Temp", L"%PROGRAMDATA%\\Microsoft\\Windows\\WER",
    L"%PROGRAMDATA%\\Microsoft\\Windows\\Caches", L"%LOCALAPPDATA%\\CrashDumps",
    // Defender Remover 13's own deletion targets (files_removal.bat and its SmartScreen step).
    // They are listed one by one so the guard stays a whitelist: adding them does not make the
    // rest of Program Files or System32 deletable, and the boot-critical check still runs first.
    L"%PROGRAMDATA%\\Microsoft\\Windows Defender", L"%PROGRAMFILES64%\\Windows Defender",
    L"%PROGRAMFILES64%\\Windows Defender Advanced Threat Protection",
    L"%PROGRAMFILES(X86)%\\Windows Defender", L"%WINDIR%\\System32\\smartscreen.exe",
    L"%WINDIR%\\System32\\smartscreen.dll", L"%WINDIR%\\System32\\smartscreenps.dll",
    // User Choice Protection Driver (UCPD): AUTO_START FSFilter Activity Monitor, never boot-start.
    L"%WINDIR%\\System32\\drivers\\UCPD.sys",
    // Elevate Tweaks 1.1.39 explicit FILE-delete targets (OneDrive, Edge, CEIP, Cleanup, Defender).
    L"%PROGRAMDATA%\\Microsoft OneDrive", L"%USERPROFILE%\\OneDrive",
    L"%LOCALAPPDATA%\\Microsoft\\OneDrive",
    L"%WINDIR%\\System32\\OneDriveSetup.exe", L"%WINDIR%\\SysWOW64\\OneDriveSetup.exe",
    L"%PROGRAMFILES(X86)%\\Microsoft\\EdgeUpdate", L"%PROGRAMFILES(X86)%\\Microsoft\\EdgeCore",
    L"%PROGRAMFILES(X86)%\\Microsoft\\Edge", L"%PROGRAMFILES(X86)%\\Microsoft\\EdgeWebView",
    L"%LOCALAPPDATA%\\Microsoft\\Edge", L"%PROGRAMDATA%\\Microsoft\\EdgeUpdate",
    L"%WINDIR%\\System32\\config\\systemprofile\\AppData\\Roaming\\Microsoft\\Internet Explorer\\Quick Launch\\Microsoft Edge.lnk",
    L"%PROGRAMDATA%\\Microsoft\\Windows\\Start Menu\\Programs\\Microsoft Edge.lnk",
    L"%SYSTEMDRIVE%\\Users\\Public\\Desktop\\Microsoft Edge.lnk",
    L"%APPDATA%\\Microsoft\\Internet Explorer\\Quick Launch\\Microsoft Edge.lnk",
    L"%APPDATA%\\Microsoft\\Internet Explorer\\Quick Launch\\User Pinned\\TaskBar\\Microsoft Edge.lnk",
    L"%WINDIR%\\System32\\CompatTelRunner.exe", L"%WINDIR%\\System32\\AggregatorHost.exe",
    L"%SYSTEMDRIVE%\\PerfLogs", L"%SYSTEMDRIVE%\\inetpub",
    L"%WINDIR%\\System32\\SecurityHealthSystray.exe", L"%WINDIR%\\System32\\SecurityHealthService.exe",
    L"%WINDIR%\\System32\\SecurityHealthAgent.dll", L"%WINDIR%\\System32\\SecurityHealthHost.exe",
    L"%WINDIR%\\System32\\SecurityHealthCore.dll", L"%WINDIR%\\System32\\SecurityHealthProxyStub.dll",
    L"%WINDIR%\\System32\\SecurityHealthUdk.dll",
    L"%WINDIR%\\System32\\drivers\\WdNisDrv.sys",
    L"%PROGRAMDATA%\\Microsoft\\Windows Defender Advanced Threat Protection",
    L"%PROGRAMFILES64%\\Microsoft Update Health Tools", L"%PROGRAMFILES64%\\PCHealthCheck",
};

// Lexically resolve the path before any guard compares it. Without this, a profile could write
// "%TEMP%\..\..\Windows" and pass a prefix check while the filesystem acted on the resolved
// path. GetFullPathNameW also works for a target that does not exist yet.
static std::wstring normalizePath(const std::wstring& in) {
    std::wstring p = expandEnv(in);
    wchar_t buf[32768];
    DWORD n = GetFullPathNameW(p.c_str(), 32768, buf, nullptr);
    return (n > 0 && n < 32768) ? std::wstring(buf, n) : p;
}

// Path prefix, not string prefix: "...\\Windows Defender-extra" is a sibling, not the folder.
static bool underRoot(const std::wstring& p, const std::wstring& root) {
    if (root.empty() || p.size() < root.size()) return false;
    if (p.compare(0, root.size(), root) != 0) return false;
    return p.size() == root.size() || p[root.size()] == L'\\';
}

bool pathAllowedForDelete(const std::wstring& path, std::wstring& why) {
    std::wstring p = lower(normalizePath(path));
    for (const wchar_t* r : kAllowedRoots) {
        if (underRoot(p, lower(expand(r)))) return true;
    }
    why = L"refused: outside the deletion allow-list (this is how the corpus broke installs)";
    return false;
}

static bool allowedRoot(const std::wstring& path, std::wstring& why) {
    return pathAllowedForDelete(path, why);
}

// Exact non-boot-critical files that live inside otherwise boot-critical directories:
//   UCPD.sys        -- User Choice Protection Driver (AUTO_START FSFilter, never boot-start)
//   WdNisDrv.sys    -- Defender Network Inspection driver (DEMAND_START)
//   Microsoft Edge.lnk under systemprofile Quick Launch (a shortcut, not a registry hive)
// Everything else under \Windows\System32\drivers and \Windows\System32\config stays refused.
static bool exactNonBootException(const std::wstring& normLower) {
    static const wchar_t* kExact[] = {
        L"%WINDIR%\\System32\\drivers\\UCPD.sys",
        L"%WINDIR%\\System32\\drivers\\WdNisDrv.sys",
        L"%WINDIR%\\System32\\config\\systemprofile\\AppData\\Roaming\\Microsoft\\Internet Explorer\\Quick Launch\\Microsoft Edge.lnk",
    };
    for (const wchar_t* e : kExact)
        if (normLower == lower(normalizePath(e))) return true;
    return false;
}

// Boot/driver critical locations are never touched, whatever the profile says.
bool pathBootCritical(const std::wstring& path) {
    std::wstring p = lower(normalizePath(path));
    if (exactNonBootException(p)) return false;
    const wchar_t* bad[] = {L"\\windows\\system32\\drivers", L"\\windows\\system32\\config",
                            L"\\winsxs", L"\\driverstore", L"\\windows\\system32\\winload"};
    for (const wchar_t* b : bad)
        if (p.find(b) != std::wstring::npos) return true;
    return false;
}

static bool bootCritical(const std::wstring& path) { return pathBootCritical(path); }

// regReadString hands REG_DWORD back as 0x00000001, so comparing it to the literal "1" is
// always false. Accept either spelling, and treat two numbers as equal when they are equal.
static bool sameRegText(const std::wstring& got, const wchar_t* want) {
    std::wstring g = trim(got), w = want;
    if (lower(g) == lower(w)) return true;
    wchar_t* e1 = nullptr;
    wchar_t* e2 = nullptr;
    unsigned long long gv = _wcstoui64(g.c_str(), &e1, 0);
    unsigned long long wv = _wcstoui64(w.c_str(), &e2, 0);
    return e1 && *e1 == 0 && e2 && *e2 == 0 && !g.empty() && !w.empty() && gv == wv;
}

// A directory action removes the whole tree: RemoveDirectoryW alone only ever succeeds on an
// empty folder, which made every real cleanup report "the directory is not empty".
static bool removeTree(const std::wstring& dir, int& files, int& dirs, int& links) {
    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileW((dir + L"\\*").c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return true;
    bool ok = true;
    do {
        if (!wcscmp(fd.cFileName, L".") || !wcscmp(fd.cFileName, L"..")) continue;
        std::wstring child = dir + L"\\" + fd.cFileName;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) {
            // A junction or symlink is a link, not a container. Recursing into it deleted files
            // outside the allow-list, which made a link in %TEMP% a way around the guard.
            if (RemoveDirectoryW(child.c_str()) || DeleteFileW(child.c_str())) ++links;
            else ok = false;
        } else if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            if (removeTree(child, files, dirs, links) && RemoveDirectoryW(child.c_str())) ++dirs;
            else ok = false;
        } else {
            if (fd.dwFileAttributes & (FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_HIDDEN |
                                       FILE_ATTRIBUTE_SYSTEM))
                SetFileAttributesW(child.c_str(), FILE_ATTRIBUTE_NORMAL);
            if (DeleteFileW(child.c_str())) ++files;
            else ok = false;
        }
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    return ok;
}

// A 32-bit build would follow WOW64 redirection and read System32 as SysWOW64. These paths mean
// exactly what they say, so redirection is off for the duration of the action.
struct Wow64FsGuard {
    PVOID old = nullptr;
    bool on = false;
    Wow64FsGuard() { on = Wow64DisableWow64FsRedirection(&old) != FALSE; }
    ~Wow64FsGuard() { if (on) Wow64RevertWow64FsRedirection(old); }
};

bool targetIsLink(const Action& a) {
    if (a.kind != K_DIR) return false;
    DWORD attrs = GetFileAttributesW(expandEnv(a.filePath).c_str());
    return attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_REPARSE_POINT);
}

bool execFileAction(const Action& a, Journal& j, std::wstring& status) {
    Wow64FsGuard wow;
    std::wstring path = expand(a.filePath);
    // Policy first, always. A special case that ran before these two gates once let a profile
    // delete a junction anywhere on disk, because the link branch skipped the allow-list.
    if (bootCritical(path)) {
        status = L"REFUSED: boot-critical path";
        return false;
    }
    std::wstring why;
    if (!allowedRoot(path, why)) {
        status = why;
        return false;
    }
    if (!fileExists(path)) {
        status = L"absent (n/a)";
        return true;
    }
    if (a.kind == K_DIR) {
        // The action may name a junction itself: remove the link and stop. Enumerating it would
        // list the target's contents and delete them.
        DWORD attrs = GetFileAttributesW(path.c_str());
        if (attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_REPARSE_POINT)) {
            j.add({L"dir", path, L"", L"", L"link"});
            if (RemoveDirectoryW(path.c_str())) {
                status = L"removed the link only; its target is untouched";
                return true;
            }
            status = L"cannot remove link: " + strerr(GetLastError());
            return false;
        }
    }
    if (a.kind == K_DIR) {
        // The journal records the folder itself, so undo can recreate it (empty). Its contents are
        // gone for good, which is why the action is shown as only partly undoable.
        j.add({L"dir", path, L"", L"", L""});
        int files = 0, dirs = 0, links = 0;
        bool treeOk = removeTree(path, files, dirs, links);
        SetFileAttributesW(path.c_str(), FILE_ATTRIBUTE_NORMAL);
        bool gone = RemoveDirectoryW(path.c_str()) != 0;
        DWORD last = gone ? ERROR_SUCCESS : GetLastError();
        if (!gone && last == ERROR_ACCESS_DENIED) {
            std::wstring acl;
            if (grantAdminFileAccess(path, acl)) {
                removeTree(path, files, dirs, links);
                gone = RemoveDirectoryW(path.c_str()) != 0;
                last = gone ? ERROR_SUCCESS : GetLastError();
            }
        }
        status = format(L"removed %d file(s) in %d subdir(s)", files, dirs);
        if (links) status += format(L", %d link(s)", links);
        if (gone || last == ERROR_PATH_NOT_FOUND || last == ERROR_FILE_NOT_FOUND) return true;
        // Something is still there: say so, and count it as a failure so the summary shows it.
        status += L", folder left: " + strerr(last);
        return treeOk && files > 0;
    }
    SetFileAttributesW(path.c_str(), FILE_ATTRIBUTE_NORMAL);
    BOOL ok = DeleteFileW(path.c_str());
    if (!ok) {
        DWORD e = GetLastError();
        if (e == ERROR_PATH_NOT_FOUND || e == ERROR_FILE_NOT_FOUND) {
            status = L"absent (n/a)";
            return true;
        }
        if (e == ERROR_ACCESS_DENIED) {
            std::wstring acl;
            if (grantAdminFileAccess(path, acl)) {
                SetFileAttributesW(path.c_str(), FILE_ATTRIBUTE_NORMAL);
                ok = DeleteFileW(path.c_str());
                if (ok) {
                    j.add({L"file", path, L"", L"", L""});
                    return true;
                }
                e = GetLastError();
            }
        }
        // A loaded driver (such as UCPD.sys) or mapped system DLL refuses direct deletion until
        // the next boot. Queue it via PendingFileRenameOperations and journal `delboot` so --undo
        // can cancel the queued delete before rebooting.
        if (e == ERROR_SHARING_VIOLATION || e == ERROR_LOCK_VIOLATION || e == ERROR_ACCESS_DENIED) {
            if (MoveFileExW(path.c_str(), nullptr, MOVEFILE_DELAY_UNTIL_REBOOT)) {
                j.add({L"delboot", path, L"", L"", L""});
                status = L"locked now - queued for deletion at the next reboot";
                return true;
            }
        }
        status = L"delete failed: " + strerr(e);
        return false;
    }
    j.add({L"file", path, L"", L"", L""});
    return true;
}

static bool parseGuid(const std::wstring& s, GUID& g) {
    return SUCCEEDED(CLSIDFromString(s.c_str(), &g));
}

bool execPower(const Action& a, Journal& j, std::wstring& status) {
    GUID want{};
    if (!parseGuid(a.powerScheme, want)) {
        status = L"bad scheme GUID: " + a.powerScheme;
        return false;
    }
    GUID* cur = nullptr;
    if (PowerGetActiveScheme(nullptr, &cur) == ERROR_SUCCESS && cur) {
        wchar_t oldStr[64] = {0};
        StringFromGUID2(*cur, oldStr, 64);
        j.add({L"power", oldStr, L"", L"", L""});
        LocalFree(cur);
    }
    DWORD r = PowerSetActiveScheme(nullptr, &want);
    if (r != ERROR_SUCCESS) {
        status = L"PowerSetActiveScheme failed: " + strerr(r);
        return false;
    }
    return true;
}

static bool matchWild(const std::wstring& text, const std::wstring& pat) {
    size_t ti = 0, pi = 0, star = std::wstring::npos, match = 0;
    while (ti < text.size()) {
        if (pi < pat.size() && (pat[pi] == L'?' || towlower(pat[pi]) == towlower(text[ti]))) {
            ++ti; ++pi;
        } else if (pi < pat.size() && pat[pi] == L'*') {
            star = pi++; match = ti;
        } else if (star != std::wstring::npos) {
            pi = star + 1; ti = ++match;
        } else {
            return false;
        }
    }
    while (pi < pat.size() && pat[pi] == L'*') ++pi;
    return pi == pat.size();
}

bool execProc(const Action& a, Journal& j, std::wstring& status) {
    std::wstring name = a.procName;
    bool hasWild = name.find(L'*') != std::wstring::npos || name.find(L'?') != std::wstring::npos;
    if (!hasWild && lower(name).find(L".exe") == std::wstring::npos) name += L".exe";
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) {
        status = L"snapshot failed";
        return false;
    }
    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    int killed = 0;
    if (Process32FirstW(snap, &pe)) {
        do {
            bool hit = hasWild ? matchWild(pe.szExeFile, name)
                               : (_wcsicmp(pe.szExeFile, name.c_str()) == 0);
            if (!hit) continue;
            HANDLE p = OpenProcess(PROCESS_TERMINATE, FALSE, pe.th32ProcessID);
            if (p) {
                if (TerminateProcess(p, 0)) killed++;
                CloseHandle(p);
            }
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    j.add({L"proc", name, L"", L"", L""});
    status = format(L"%d process(es) terminated", killed);
    return true;
}

// Runs an OS tool, captures its output, and puts it in the status line so a
// "run" action reports what happened instead of assuming success.
bool execRun(const Action& a, Journal& j, std::wstring& status) {
    std::wstring cmdline = expand(a.cmd);
    std::wstring cl = lower(cmdline);

    // Runtime BSOD & recovery safety guards (protect even custom/third-party profiles).
    if (cl.find(L"usn") != std::wstring::npos && cl.find(L"deletejournal") != std::wstring::npos) {
        wchar_t winDir[MAX_PATH] = {0};
        wchar_t sysDrive = L'c';
        if (GetWindowsDirectoryW(winDir, MAX_PATH) >= 2) sysDrive = (wchar_t)towlower(winDir[0]);
        std::wstring osVol = std::wstring(1, sysDrive) + L":";
        if (cl.find(osVol) != std::wstring::npos) {
            status = L"REFUSED: deleting the NTFS USN journal on the OS drive risks 0x24/0x7E filter stalls";
            return false;
        }
    }
    if (cl.find(L"bcdedit") != std::wstring::npos && cl.find(L"recoveryenabled") != std::wstring::npos &&
        (cl.find(L" no") != std::wstring::npos || cl.find(L" off") != std::wstring::npos)) {
        status = L"REFUSED: disabling Windows RE (recoveryenabled no) removes the crash recovery safety net";
        return false;
    }
    if (cl.find(L"disable-pnpdevice") != std::wstring::npos) {
        status = L"REFUSED: live Disable-PnpDevice on system/ACPI/PCI hardware risks 0x7E/0x9F BSOD";
        return false;
    }
    if (cl.find(L"dmaremappingcompatible") != std::wstring::npos) {
        status = L"REFUSED: blanket DmaRemappingCompatible=0 across Services risks 0xE6/0x1C8 DMA BSOD";
        return false;
    }
    // Secure Boot pre-flight avoidance: Windows rejects testsigning/nointegritychecks/flightsigning
    // when UEFI Secure Boot is enabled; surface an actionable explanation instead of a cryptic BCD error.
    if (cl.find(L"bcdedit") != std::wstring::npos &&
        ((cl.find(L"testsigning") != std::wstring::npos && cl.find(L" on") != std::wstring::npos) ||
         (cl.find(L"nointegritychecks") != std::wstring::npos && cl.find(L" on") != std::wstring::npos) ||
         (cl.find(L"flightsigning") != std::wstring::npos && cl.find(L" on") != std::wstring::npos))) {
        bool sbPresent = false;
        std::wstring sbVal = regReadString(
            L"HKLM\\SYSTEM\\CurrentControlSet\\Control\\SecureBoot\\State",
            L"UEFISecureBootEnabled", sbPresent);
        if (sbPresent && sameRegText(sbVal, L"1")) {
            status = L"BLOCKED by UEFI Secure Boot: disable Secure Boot in UEFI/BIOS first to enable BCD "
                     L"testsigning/nointegritychecks/flightsigning (user-mode code signing policies still apply with Secure Boot ON)";
            return false;
        }
    }

    // CreateProcessW does not consult PATH for the program name, so resolve the
    // first token here (SearchPathW covers System32 and PATH) and use the full path.
    size_t sp = cmdline.find(L' ');
    std::wstring exeName = sp == std::wstring::npos ? cmdline : cmdline.substr(0, sp);
    std::wstring rest = sp == std::wstring::npos ? L"" : cmdline.substr(sp);
    if (exeName.find(L'\\') == std::wstring::npos && exeName.find(L'/') == std::wstring::npos) {
        std::wstring resolved = resolveTool(exeName);
        if (resolved.empty()) {
            j.add({L"run", cmdline, L"", L"", L""});
            status = L"not installed on this PC: " + exeName +
                     L" (the Windows feature that provides it is not enabled)";
            return false;
        }
        exeName = resolved;
    }
    std::wstring full = L"\"" + exeName + L"\"" + rest;
    std::vector<wchar_t> buf(full.begin(), full.end());
    buf.push_back(0);

    SECURITY_ATTRIBUTES sa{sizeof(sa), nullptr, TRUE};
    HANDLE rd = nullptr, wr = nullptr;
    if (!CreatePipe(&rd, &wr, &sa, 0)) {
        status = L"CreatePipe failed: " + strerr(GetLastError());
        return false;
    }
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
        DWORD e = GetLastError();
        CloseHandle(rd);
        status = L"CreateProcessW failed: " + strerr(e);
        return false;
    }

    std::string raw;
    char chunk[512];
    DWORD got = 0;
    while (ReadFile(rd, chunk, sizeof(chunk), &got, nullptr) && got > 0) raw.append(chunk, got);
    CloseHandle(rd);

    DWORD waited = WaitForSingleObject(pi.hProcess, 300000);
    DWORD code = 0;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);

    j.add({L"run", cmdline, L"", L"", L""});

    std::wstring text;
    for (char c : raw) text.push_back((wchar_t)(unsigned char)c);
    // trim trailing blanks and cap the size so the log stays readable
    while (!text.empty() && (text.back() == L'\n' || text.back() == L'\r' || text.back() == L' '))
        text.pop_back();
    if (text.size() > 1500) text = text.substr(0, 1500) + L"\n…";
    if (waited == WAIT_TIMEOUT) {
        status = L"timed out after 300s";
        return false;
    }
    status = format(L"exit %lu", (unsigned long)code);
    if (!text.empty()) status += L"\n" + text;
    return code == 0;
}
bool execFeature(const Action& a, Journal& j, std::wstring& status) {
    // Run through DISM API would need feature name in taskPath; kept as OS-tool for v1.
    Action run = a;
    run.kind = K_RUN;
    run.cmd = L"dism.exe /online /norestart /disable-feature:" + a.taskPath;
    return execRun(run, j, status);
}

// System Restore off. Written as ordinary registry values so the journal can put them back.
// data=on re-enables it (used by undo).
bool execRestore(const Action& a, Journal& j, std::wstring& status) {
    bool disable = !(lower(a.regData) == L"on" || lower(a.regData) == L"0");
    struct Key {
        const wchar_t* path;
        const wchar_t* value;
        const wchar_t* onVal;
        const wchar_t* offVal;
    };
    // DisableSR under Policies is the documented "Turn off System Restore" policy;
    // the CurrentVersion copy is what older builds read. Set both, journal both.
    const Key keys[] = {
        {L"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\SystemRestore", L"DisableSR", L"1", L"0"},
        {L"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\SystemRestore", L"DisableConfig", L"1", L"0"},
        {L"HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\SystemRestore", L"DisableSR", L"1", L"0"},
    };
    int written = 0;
    std::wstring firstError;
    for (const Key& k : keys) {
        std::wstring st;
        if (regWrite(k.path, k.value, L"dword", disable ? k.onVal : k.offVal, &j, st))
            ++written;
        else if (firstError.empty())
            firstError = std::wstring(k.value) + L": " + st;
    }
    if (written == 0) {
        status = L"could not write the System Restore policy (" + firstError + L")";
        return false;
    }
    // Existing snapshots stay on disk either way: the policy stops new checkpoints only.
    bool present = false;
    std::wstring now = regReadString(L"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\SystemRestore",
                                     L"DisableSR", present);
    if (disable) {
        status = format(L"System Restore disabled (%d/%d values) — existing restore points untouched",
                        written, (int)(sizeof(keys) / sizeof(keys[0])));
        return present && sameRegText(now, L"1");
    }
    status = format(L"System Restore re-enabled (%d/%d values)", written,
                    (int)(sizeof(keys) / sizeof(keys[0])));
    return true;
}

} // namespace ak




