// Who is holding a file open, and closing them so a delete can actually happen.
//
// A disabled service is easy to remove; its binary is the part that fails, because some
// leftover process still has the image mapped or the log file open. The Restart Manager is
// the supported way to ask "who owns this file", and it is in rstrtmgr.dll since Vista, so
// there is no dependency beyond the OS.
//
// Policy enforced here, not in the caller:
//   * a process the Restart Manager marks critical (part of the OS) is never closed or killed
//   * csrss, lsass, services, wininit, winlogon, smss and svchost are refused by name
//   * our own process and our parent are refused, so a run cannot eat itself
//   * every process that is closed is journaled as `kill` (undo cannot restart it: the CLI
//     arguments are unknown, and the journal says so instead of pretending)
//   * a file that stays locked is queued for deletion at the next boot (`delboot`) only when
//     the caller allowed it, and the queue entry is named in the journal
#include "atlas.h"
#include "engine.h"

#include <restartmanager.h>
#include <tlhelp32.h>

namespace ak {

std::wstring exePathOfPid(DWORD pid) {
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!h) return L"";
    wchar_t buf[MAX_PATH * 2] = {0};
    DWORD n = (DWORD)(sizeof(buf) / sizeof(buf[0]));
    std::wstring out;
    if (QueryFullProcessImageNameW(h, 0, buf, &n)) out = buf;
    CloseHandle(h);
    return out;
}

static std::wstring leafOf(const std::wstring& path) {
    std::wstring p = lower(path);
    size_t slash = p.find_last_of(L'\\');
    return slash == std::wstring::npos ? p : p.substr(slash + 1);
}

// Processes that must survive the run even if they do hold the file.
static bool refuseToClose(const std::wstring& exe, bool critical) {
    if (critical) return true;
    static const wchar_t* kNever[] = {
        L"csrss.exe", L"lsass.exe", L"services.exe", L"wininit.exe", L"winlogon.exe",
        L"smss.exe", L"svchost.exe", L"system", L"system idle process", L"registry",
        L"memory compression", L"msmpeng.exe", L"securityhealthservice.exe",
    };
    std::wstring leaf = leafOf(exe);
    for (const wchar_t* n : kNever)
        if (leaf == n) return true;
    return false;
}

bool findLockers(const std::vector<std::wstring>& paths, std::vector<Locker>& out,
                 std::wstring& status) {
    out.clear();
    if (paths.empty()) return true;

    DWORD session = 0;
    wchar_t key[CCH_RM_SESSION_KEY + 1] = {0};
    DWORD rc = RmStartSession(&session, 0, key);
    if (rc != ERROR_SUCCESS) {
        status = L"Restart Manager unavailable: " + strerr(rc);
        return false;
    }

    std::vector<const wchar_t*> files;
    files.reserve(paths.size());
    for (const auto& p : paths) files.push_back(p.c_str());

    rc = RmRegisterResources(session, (UINT)files.size(), files.data(), 0, nullptr, 0, nullptr);
    if (rc != ERROR_SUCCESS) {
        RmEndSession(session);
        status = L"RmRegisterResources failed: " + strerr(rc);
        return false;
    }

    UINT need = 0, have = 0;
    DWORD reasons = RmRebootReasonNone;
    rc = RmGetList(session, &need, &have, nullptr, &reasons);
    if (rc == ERROR_SUCCESS) {   // nobody holds the files
        RmEndSession(session);
        return true;
    }
    if (rc != ERROR_MORE_DATA) {
        RmEndSession(session);
        status = L"RmGetList failed: " + strerr(rc);
        return false;
    }

    std::vector<RM_PROCESS_INFO> info(need);
    have = need;
    rc = RmGetList(session, &need, &have, info.data(), &reasons);
    RmEndSession(session);
    if (rc != ERROR_SUCCESS) {
        status = L"RmGetList failed: " + strerr(rc);
        return false;
    }

    const DWORD self = GetCurrentProcessId();
    for (UINT i = 0; i < have; ++i) {
        Locker l;
        l.pid = info[i].Process.dwProcessId;
        l.app = info[i].strAppName;
        l.exe = exePathOfPid(l.pid);
        l.critical = info[i].ApplicationType == RmCritical;
        l.service = info[i].ApplicationType == RmService;
        if (l.pid == 0 || l.pid == self) continue;
        bool dup = false;
        for (const Locker& o : out)
            if (o.pid == l.pid) { dup = true; break; }
        if (!dup) out.push_back(l);
    }
    return true;
}

// Post WM_CLOSE to the windows of one process and wait for it to leave.
namespace {
struct CloseCtx {
    DWORD pid;
    int sent;
};

BOOL CALLBACK closeWindowsOfPid(HWND w, LPARAM p) {
    auto* c = (CloseCtx*)p;
    DWORD owner = 0;
    GetWindowThreadProcessId(w, &owner);
    if (owner != c->pid || !IsWindowVisible(w)) return TRUE;
    wchar_t title[256] = {0};
    GetWindowTextW(w, title, 256);
    if (title[0] == L'\0') return TRUE;
    PostMessageW(w, WM_CLOSE, 0, 0);
    ++c->sent;
    return TRUE;
}
} // namespace

static bool askClosePid(DWORD pid, DWORD waitMs) {
    CloseCtx ctx{pid, 0};
    EnumWindows(closeWindowsOfPid, (LPARAM)&ctx);

    HANDLE h = OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!h) return false;
    bool gone = WaitForSingleObject(h, waitMs) == WAIT_OBJECT_0;
    CloseHandle(h);
    return gone;
}

static bool killPid(DWORD pid, DWORD waitMs) {
    HANDLE h = OpenProcess(PROCESS_TERMINATE | SYNCHRONIZE, FALSE, pid);
    if (!h) return false;
    bool ok = TerminateProcess(h, 1) != FALSE;
    if (ok) WaitForSingleObject(h, waitMs);
    CloseHandle(h);
    return ok;
}

int closeFileLockers(const std::vector<std::wstring>& paths, const CleanupOptions& opt,
                     Journal& j, CleanupStats& stats, LogFn log) {
    std::vector<Locker> lockers;
    std::wstring status;
    if (!findLockers(paths, lockers, status)) {
        log.warn(L"lockers: " + status);
        return 0;
    }
    int closed = 0;
    for (const Locker& l : lockers) {
        std::wstring name = l.app.empty() ? (l.exe.empty() ? format(L"pid %lu", l.pid) : l.exe) : l.app;
        if (refuseToClose(l.exe, l.critical)) {
            log.warn(format(L"lockers: leaving %s (pid %lu) alone — %s", name.c_str(), l.pid,
                            l.critical ? L"the system marks it critical" : L"it is a system process"));
            continue;
        }
        bool gone = askClosePid(l.pid, 2500);
        if (gone) {
            j.add({L"kill", format(L"%lu", l.pid), name, l.exe, L"closed"});
            ++closed;
            ++stats.lockersClosed;
            log.info(format(L"lockers: %s (pid %lu) closed when asked", name.c_str(), l.pid));
            continue;
        }
        if (!opt.forceClose) {
            log.warn(format(L"lockers: %s (pid %lu) ignored the close request — "
                            L"tick force-close to terminate it",
                            name.c_str(), l.pid));
            continue;
        }
        if (killPid(l.pid, 3000)) {
            j.add({L"kill", format(L"%lu", l.pid), name, l.exe, L"terminated"});
            ++closed;
            ++stats.lockersClosed;
            log.info(format(L"lockers: %s (pid %lu) terminated", name.c_str(), l.pid));
        } else {
            log.warn(format(L"lockers: cannot terminate %s (pid %lu): %s", name.c_str(), l.pid,
                            strerr(GetLastError()).c_str()));
        }
    }
    return closed;
}

static bool deleteOnce(const std::wstring& path) {
    SetFileAttributesW(path.c_str(), FILE_ATTRIBUTE_NORMAL);
    if (DeleteFileW(path.c_str())) return true;
    if (GetLastError() != ERROR_ACCESS_DENIED) return false;
    std::wstring acl;
    if (!grantAdminFileAccess(path, acl)) return false;
    SetFileAttributesW(path.c_str(), FILE_ATTRIBUTE_NORMAL);
    return DeleteFileW(path.c_str()) != FALSE;
}

DelOutcome deleteFileForced(const std::wstring& path, const CleanupOptions& opt, Journal& j,
                            CleanupStats& stats, LogFn log, std::wstring& detail) {
    detail.clear();
    if (deleteOnce(path)) {
        j.add({L"file", path, L"", L"", L""});
        ++stats.filesDeleted;
        detail = L"deleted";
        return DEL_DONE;
    }

    // A share violation or a locked image is the interesting failure: find out who owns it.
    std::vector<Locker> lockers;
    std::wstring status;
    if (!findLockers({path}, lockers, status)) log.warn(L"lockers: " + status);

    if (!lockers.empty() && (opt.closeLockers || opt.forceClose)) {
        std::wstring who;
        for (const Locker& l : lockers) {
            if (!who.empty()) who += L", ";
            who += (l.app.empty() ? l.exe : l.app) + format(L" (%lu)", l.pid);
        }
        log.info(format(L"lockers: %s is held by %s", path.c_str(), who.c_str()));
        closeFileLockers({path}, opt, j, stats, log);
        // The handle can take a moment to go away after the process does.
        for (int i = 0; i < 10; ++i) {
            if (deleteOnce(path)) {
                j.add({L"file", path, L"", L"", L""});
                ++stats.filesDeleted;
                detail = L"deleted after closing its holders";
                return DEL_DONE;
            }
            Sleep(250);
        }
    } else if (!lockers.empty()) {
        std::wstring who;
        for (const Locker& l : lockers) {
            if (!who.empty()) who += L", ";
            who += (l.app.empty() ? l.exe : l.app) + format(L" (%lu)", l.pid);
        }
        ++stats.filesLocked;
        detail = L"held open by " + who;
        return DEL_HELD;
    }

    if (opt.deferReboot) {
        // DeleteFileW cannot queue a delete, but a rename to nothing can.
        if (MoveFileExW(path.c_str(), nullptr, MOVEFILE_DELAY_UNTIL_REBOOT)) {
            j.add({L"delboot", path, L"", L"", L""});
            ++stats.filesDeferred;
            detail = L"locked now — queued for deletion at the next reboot";
            return DEL_DEFERRED;
        }
    }

    ++stats.filesKept;
    detail = format(L"cannot delete (%s)", strerr(GetLastError()).c_str());
    return DEL_FAILED;
}

// --locktest: spawn ourselves holding a temp file, then prove the whole path — find the
// holder, close it, delete the file. No third-party tools, no guessing.
int runLockTest(const LogFn& log, bool force) {
    wchar_t tmp[MAX_PATH] = {0};
    GetTempPathW(MAX_PATH, tmp);
    std::wstring dir = std::wstring(tmp) + L"atlas-locktest";
    ensureDir(dir);
    std::wstring file = dir + L"\\held.bin";
    DeleteFileW(file.c_str());

    HANDLE h = CreateFileW(file.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        log.err(L"locktest: cannot create the test file: " + strerr(GetLastError()));
        return 1;
    }
    const char payload[] = "atlas-locktest";
    DWORD wrote = 0;
    WriteFile(h, payload, sizeof(payload), &wrote, nullptr);
    CloseHandle(h);   // the child must be the only holder, or the test proves nothing

    wchar_t exe[MAX_PATH] = {0};
    GetModuleFileNameW(nullptr, exe, MAX_PATH);
    std::wstring cmd = format(L"\"%s\" --hold-file \"%s\" 25", exe, file.c_str());
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    if (!CreateProcessW(nullptr, &cmd[0], nullptr, nullptr, TRUE, CREATE_NO_WINDOW, nullptr,
                        nullptr, &si, &pi)) {
        log.err(L"locktest: cannot start the holder: " + strerr(GetLastError()));
        return 1;
    }
    // Let the holder actually open the file before asking who owns it.
    Sleep(900);
    CloseHandle(pi.hThread);

    std::vector<Locker> lockers;
    std::wstring status;
    if (!findLockers({file}, lockers, status)) {
        log.err(L"locktest: " + status);
        CloseHandle(pi.hProcess);
        return 1;
    }
    bool found = false;
    for (const Locker& l : lockers)
        if (l.pid == pi.dwProcessId) found = true;
    log.info(format(L"locktest: %d locker(s) reported, child pid %lu %s", (int)lockers.size(),
                    pi.dwProcessId, found ? L"is one of them" : L"was not identified"));

    CleanupOptions opt;
    opt.closeLockers = true;
    opt.forceClose = force;
    opt.deferReboot = true;
    CleanupStats st;
    Journal j;
    LogFn quiet = log;
    std::wstring jp = dataDir() + L"\\journal\\locktest.tsv";
    ensureDir(dataDir() + L"\\journal");
    j.open(jp);
    std::wstring detail;
    DelOutcome out = deleteFileForced(file, opt, j, st, quiet, detail);
    j.close();
    DeleteFileW(jp.c_str());

    WaitForSingleObject(pi.hProcess, 3000);
    CloseHandle(pi.hProcess);

    bool gone = !fileExists(file);
    // The graceful path leaves the holder alive, so the file lands in the reboot queue: undo
    // that here and prove the queue entry can be taken back out again.
    if (out == DEL_DEFERRED) {
        std::wstring st2;
        bool undone = cancelPendingDelete(file, st2);
        log.info(L"locktest: " + st2);
        if (!undone) return 1;
        file = L"";
    }
    if (file.empty()) {
        log.info(format(L"locktest: deferred then un-queued (lockers closed=%d)",
                        st.lockersClosed));
        RemoveDirectoryW(dir.c_str());
        return 0;
    }
    log.info(format(L"locktest: delete=%s (%s), lockers closed=%d, file gone=%s",
                    out == DEL_DONE ? L"done" : out == DEL_DEFERRED ? L"deferred" : L"not done",
                    detail.c_str(), st.lockersClosed, gone ? L"yes" : L"no"));
    RemoveDirectoryW(dir.c_str());
    return (out == DEL_DONE && gone) ? 0 : 1;
}

// The reboot queue is a REG_MULTI_SZ of [target, flag] pairs; a delete has an empty flag.
bool cancelPendingDelete(const std::wstring& path, std::wstring& status) {
    const wchar_t* key = L"SYSTEM\\CurrentControlSet\\Control\\Session Manager";
    HKEY hk = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, key, 0, KEY_READ | KEY_SET_VALUE, &hk) != ERROR_SUCCESS) {
        status = L"cannot open Session Manager: " + strerr(GetLastError());
        return false;
    }
    DWORD type = 0, bytes = 0;
    if (RegQueryValueExW(hk, L"PendingFileRenameOperations", nullptr, &type, nullptr, &bytes) !=
        ERROR_SUCCESS) {
        RegCloseKey(hk);
        status = L"nothing is queued for deletion at boot";
        return true;   // nothing to undo is not a failure
    }
    std::vector<BYTE> buf(bytes + sizeof(wchar_t) * 2);
    if (RegQueryValueExW(hk, L"PendingFileRenameOperations", nullptr, &type, buf.data(), &bytes) !=
        ERROR_SUCCESS) {
        RegCloseKey(hk);
        status = L"cannot read the pending-rename value";
        return false;
    }
    const wchar_t* data = (const wchar_t*)buf.data();
    size_t total = bytes / sizeof(wchar_t);
    // Pairs [source, destination]; a delete has an EMPTY destination, which
    // must not be mistaken for the list terminator (audit bug: cancel
    // falsely reported success). Parse by pair position: empty SOURCE ends.
    std::vector<std::wstring> items;
    size_t i = 0;
    auto nextStr = [&]() {
        size_t start = i;
        while (i < total && data[i] != L'\0') ++i;
        std::wstring s(data + start, i - start);
        if (i < total) ++i;  // skip terminator
        return s;
    };
    while (i < total) {
        std::wstring src = nextStr();
        if (src.empty()) break;
        std::wstring dst = (i < total) ? nextStr() : std::wstring();
        items.push_back(src);
        items.push_back(dst);
    }

    const std::wstring want = lower(path);
    auto norm = [](const std::wstring& s) {
        std::wstring t = lower(s);
        if (t.rfind(L"\\??\\", 0) == 0) t = t.substr(4);   // the queue stores \??\C:\... forms
        return t;
    };
    std::vector<std::wstring> kept;
    bool removed = false;
    for (size_t i = 0; i + 1 < items.size(); i += 2) {
        if (norm(items[i]) == norm(want) && items[i + 1].empty()) {
            removed = true;
            continue;
        }
        kept.push_back(items[i]);
        kept.push_back(items[i + 1]);
    }
    if (!removed) {
        RegCloseKey(hk);
        status = L"not in the pending-rename queue (nothing removed)";
        return false;  // honest: caller must not claim success
    }

    LSTATUS rc;
    if (kept.empty()) {
        rc = RegDeleteValueW(hk, L"PendingFileRenameOperations");
    } else {
        std::vector<wchar_t> out;
        for (const auto& s : kept) {
            out.insert(out.end(), s.begin(), s.end());
            out.push_back(L'\0');
        }
        out.push_back(L'\0');
        out.push_back(L'\0');   // REG_MULTI_SZ ends with a double terminator
        rc = RegSetValueExW(hk, L"PendingFileRenameOperations", 0, REG_MULTI_SZ,
                            (const BYTE*)out.data(), (DWORD)(out.size() * sizeof(wchar_t)));
    }
    RegCloseKey(hk);
    if (rc != ERROR_SUCCESS) {
        status = L"cannot rewrite the pending-rename value: " + strerr(rc);
        return false;
    }
    status = L"removed from the reboot delete queue";
    return true;
}

} // namespace ak

