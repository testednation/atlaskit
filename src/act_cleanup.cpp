// Cleanup pass: find services that are *already* disabled and remove them entirely,
// optionally with the binary each one points at.
//
// Rules enforced here (not in the profile):
//   * only SERVICE_WIN32 services whose current start type is Disabled
//   * never a core service (RPC, DCOM, power, profiles, logon...) even if disabled
//   * a binary shared with any service that stays behind is never deleted
//   * the removal is journaled as "svcdel" and undo re-creates the service (disabled)
#include "atlas.h"
#include "engine.h"
#include "runner.h"
#include "deferred.h"

namespace ak {

static const wchar_t* startNameOf(DWORD v) {
    switch (v) {
    case SERVICE_BOOT_START: return L"boot";
    case SERVICE_SYSTEM_START: return L"system";
    case SERVICE_AUTO_START: return L"auto";
    case SERVICE_DEMAND_START: return L"manual";
    case SERVICE_DISABLED: return L"disabled";
    default: return L"?";
    }
}

static DWORD startOf(const std::wstring& s) {
    if (s == L"boot") return SERVICE_BOOT_START;
    if (s == L"system") return SERVICE_SYSTEM_START;
    if (s == L"auto") return SERVICE_AUTO_START;
    if (s == L"manual") return SERVICE_DEMAND_START;
    return SERVICE_DISABLED;
}

// Services Windows needs to start a session. Disabled or not, they are not deleted.
static bool coreService(const std::wstring& name) {
    static const wchar_t* kCore[] = {
        L"RpcSs", L"RpcEptMapper", L"DcomLaunch", L"Power", L"PlugPlay", L"ProfSvc", L"SamSs",
        L"LsaSrv", L"gpsvc", L"EventLog", L"Schedule", L"Winmgmt", L"CryptSvc", L"TrustedInstaller",
        L"BrokerInfrastructure", L"SystemEventsBroker", L"UserManager", L"StateRepository",
        L"EventSystem", L"COMSysApp", L"nsi", L"BFE", L"mpssvc", L"LSM", L"CoreMessagingRegistrar",
        L"SecurityHealthService", L"WinDefend", L"wscsvc", L"KeyIso", L"msiserver", L"DiagTrack",
    };
    for (const wchar_t* c : kCore)
        if (_wcsicmp(name.c_str(), c) == 0) return true;
    return false;
}

// Never delete these binaries, whatever a disabled service points at.
static bool protectedFile(const std::wstring& path) {
    static const wchar_t* kProtected[] = {
        L"kernel32.dll", L"kernelbase.dll", L"ntdll.dll", L"svchost.exe", L"lsass.exe", L"csrss.exe",
        L"winlogon.exe", L"services.exe", L"smss.exe", L"wininit.exe", L"explorer.exe", L"cmd.exe",
        L"powershell.exe", L"conhost.exe", L"dllhost.exe", L"rundll32.exe", L"regsvr32.exe",
        L"msiexec.exe", L"taskhostw.exe", L"sihost.exe", L"userinit.exe", L"regedit.exe",
        L"advapi32.dll", L"user32.dll", L"shell32.dll", L"gdi32.dll", L"msvcrt.dll", L"ucrtbase.dll",
        L"combase.dll", L"ole32.dll", L"rpcrt4.dll", L"sechost.dll", L"bcrypt.dll", L"crypt32.dll",
        L"win32k.sys", L"ntoskrnl.exe", L"hal.dll", L"win32u.dll",
        // System Restore / DTC / installers keep working even when their service is disabled
        L"vssvc.exe", L"msdtc.exe", L"dism.exe", L"trustedinstaller.exe",
    };
    std::wstring leaf = lower(expandEnv(path));
    size_t slash = leaf.find_last_of(L'\\');
    if (slash != std::wstring::npos) leaf = leaf.substr(slash + 1);
    for (const wchar_t* p : kProtected)
        if (leaf == p) return true;
    return false;
}

// "C:\Program Files\X\y.exe -k foo" / "\"C:\a b\c.exe\" /svc" / "\SystemRoot\System32\z.sys"
static std::wstring parseImageFile(const std::wstring& raw) {
    std::wstring s = trim(expandEnv(raw));
    if (s.empty()) return L"";
    if (startsWith(s, L"\\??\\")) s = s.substr(4);
    if (iStartsWith(s, L"\\SystemRoot\\"))
        s = expandEnv(L"%SystemRoot%\\") + s.substr(12);
    if (s[0] == L'"') {
        size_t e = s.find(L'"', 1);
        return e == std::wstring::npos ? s.substr(1) : s.substr(1, e - 1);
    }
    // Unquoted paths may contain spaces: take the longest prefix that exists on disk.
    size_t pos = 0;
    while (pos < s.size()) {
        size_t sp = s.find(L' ', pos);
        std::wstring cand = sp == std::wstring::npos ? s : s.substr(0, sp);
        if (fileExists(cand)) return cand;
        if (sp == std::wstring::npos) break;
        pos = sp + 1;
    }
    size_t sp = s.find(L' ');
    return sp == std::wstring::npos ? s : s.substr(0, sp);
}

namespace {
struct SvcInfo {
    std::wstring name, display, imagePath, imageFile;
    DWORD start = 0;
};

// Every SERVICE_WIN32 service with its start type and (resolved) binary path.
static bool collectAll(std::vector<SvcInfo>& out, std::wstring& status) {
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr,
                                   SC_MANAGER_ENUMERATE_SERVICE | SC_MANAGER_CONNECT);
    if (!scm) {
        status = L"OpenSCManagerW failed: " + strerr(GetLastError());
        return false;
    }
    DWORD bytes = 0, count = 0, resume = 0;
    EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_STATE_ALL, nullptr, 0,
                          &bytes, &count, &resume, nullptr);
    if (bytes == 0) bytes = 512 * 1024;
    std::vector<BYTE> buf(bytes + 64 * 1024);

    DWORD got = 0;
    resume = 0;
    BOOL ok = EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_STATE_ALL,
                                    buf.data(), (DWORD)buf.size(), &got, &count, &resume, nullptr);
    if (!ok && GetLastError() == ERROR_MORE_DATA) {
        buf.resize(got);
        resume = 0;
        ok = EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_STATE_ALL,
                                   buf.data(), (DWORD)buf.size(), &got, &count, &resume, nullptr);
    }
    if (!ok) {
        status = L"EnumServicesStatusExW failed: " + strerr(GetLastError());
        CloseServiceHandle(scm);
        return false;
    }

    auto* arr = (ENUM_SERVICE_STATUS_PROCESSW*)buf.data();
    for (DWORD i = 0; i < count; ++i) {
        SvcInfo si;
        if (arr[i].lpServiceName) si.name = arr[i].lpServiceName;
        if (arr[i].lpDisplayName) si.display = arr[i].lpDisplayName;
        SC_HANDLE svc = OpenServiceW(scm, si.name.c_str(), SERVICE_QUERY_CONFIG);
        if (!svc) continue;
        DWORD need = 0;
        QueryServiceConfigW(svc, nullptr, 0, &need);
        std::vector<BYTE> cfg(need ? need : 8192);
        if (QueryServiceConfigW(svc, (QUERY_SERVICE_CONFIGW*)cfg.data(), (DWORD)cfg.size(), &need)) {
            auto* q = (QUERY_SERVICE_CONFIGW*)cfg.data();
            si.start = q->dwStartType;
            if (q->lpBinaryPathName) si.imagePath = q->lpBinaryPathName;
            si.imageFile = parseImageFile(si.imagePath);
        }
        CloseServiceHandle(svc);
        out.push_back(si);
    }
    CloseServiceHandle(scm);
    return true;
}
} // namespace

// Per-user service instances are named <template>_<lsa-pid>; they come back by themselves.
static bool perUserInstance(const std::wstring& name) {
    size_t us = name.find_last_of(L'_');
    if (us == std::wstring::npos || us + 1 >= name.size()) return false;
    for (size_t i = us + 1; i < name.size(); ++i)
        if (name[i] < L'0' || name[i] > L'9') return false;
    return true;
}

static bool underWindowsDir(const std::wstring& path) {
    std::wstring win = lower(expandEnv(L"%WINDIR%"));
    std::wstring p = lower(expandEnv(path));
    return !win.empty() && p.rfind(win + L"\\", 0) == 0;
}

bool listDisabledServices(std::vector<DisabledService>& out, std::wstring& status) {
    out.clear();
    std::vector<SvcInfo> all;
    if (!collectAll(all, status)) return false;
    for (const SvcInfo& s : all) {
        if (s.start != SERVICE_DISABLED) continue;
        if (coreService(s.name)) continue;
        if (perUserInstance(s.name)) continue;
        DisabledService d;
        d.name = s.name;
        d.displayName = s.display;
        d.imagePath = s.imagePath;
        d.imageFile = s.imageFile;
        d.fileExists = !d.imageFile.empty() && fileExists(d.imageFile);
        d.systemFile = !d.imageFile.empty() && underWindowsDir(d.imageFile);
        if (d.fileExists) {
            std::wstring lf = lower(d.imageFile);
            for (const SvcInfo& o : all) {
                if (_wcsicmp(o.name.c_str(), s.name.c_str()) == 0) continue;
                if (lower(o.imageFile) == lf) { d.fileBusy = true; break; }
            }
        }
        out.push_back(d);
    }
    return true;
}

// Open a record, stop it, delete it. Returns what the journal needs to put it back.
static bool deleteServiceRecord(SC_HANDLE scm, const std::wstring& name, std::wstring& start,
                                std::wstring& imagePath, std::wstring& display) {
    SC_HANDLE svc = OpenServiceW(scm, name.c_str(),
                                 SERVICE_QUERY_CONFIG | SERVICE_CHANGE_CONFIG | SERVICE_STOP |
                                     DELETE | SERVICE_QUERY_STATUS);
    if (!svc) return false;
    DWORD need = 0, st = (DWORD)-1;
    QueryServiceConfigW(svc, nullptr, 0, &need);
    std::vector<BYTE> cfg(need ? need : 8192);
    if (QueryServiceConfigW(svc, (QUERY_SERVICE_CONFIGW*)cfg.data(), (DWORD)cfg.size(), &need)) {
        auto* q = (QUERY_SERVICE_CONFIGW*)cfg.data();
        st = q->dwStartType;
        if (q->lpBinaryPathName) imagePath = q->lpBinaryPathName;
        if (q->lpDisplayName) display = q->lpDisplayName;
    }
    start = startNameOf(st);
    DWORD svcType = 0;
    if (QueryServiceConfigW(svc, (QUERY_SERVICE_CONFIGW*)cfg.data(), (DWORD)cfg.size(), &need))
        svcType = ((QUERY_SERVICE_CONFIGW*)cfg.data())->dwServiceType;
    if (isBootCriticalService(name) || svcType == SERVICE_KERNEL_DRIVER ||
        svcType == SERVICE_FILE_SYSTEM_DRIVER) {
        CloseServiceHandle(svc);
        return false;  // drivers go through two-phase deferred removal only
    }
    SERVICE_STATUS ss{};
    if (QueryServiceStatus(svc, &ss) && ss.dwCurrentState != SERVICE_STOPPED)
        ControlService(svc, SERVICE_CONTROL_STOP, &ss);
    bool ok = DeleteService(svc) != FALSE;
    CloseServiceHandle(svc);
    return ok;
}

int repairDeadRecords(Journal& j, CleanupStats& stats, LogFn log, bool dryRun) {
    std::vector<DisabledService> left;
    std::wstring status;
    if (!listDisabledServices(left, status)) {
        log.err(status);
        return -1;
    }
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) {
        log.err(L"OpenSCManagerW failed: " + strerr(GetLastError()));
        return -1;
    }
    int gone = 0, stuck = 0;
    for (const DisabledService& d : left) {
        if (d.fileExists) continue;
        if (coreService(d.name)) continue; // the same rules as the removal pass
        if (!d.imageFile.empty() && protectedFile(d.imageFile)) continue;
        if (dryRun) {
            ++gone;
            log.info(format(L"DRY  record %-29s delete", d.name.c_str()));
            continue;
        }
        std::wstring start, imagePath, display;
        if (deleteServiceRecord(scm, d.name, start, imagePath, display)) {
            j.add({L"svcdel", d.name, start, imagePath, display});
            ++stats.deleted;
            ++gone;
            log.info(format(L"cleanup: removed dead record %s - its binary is gone", d.name.c_str()));
        } else {
            ++stuck;
            log.warn(format(L"cleanup: %s points at a missing binary (%s) and would not go away - "
                            L"re-enable the feature it belongs to, or run SFC /scannow",
                            d.name.c_str(),
                            d.imageFile.empty() ? L"no binary path" : d.imageFile.c_str()));
        }
    }
    CloseServiceHandle(scm);
    if (dryRun)
        log.info(format(L"records: %d dead record(s) would be removed", gone));
    else if (gone || stuck)
        log.info(format(L"records: %d dead record(s) removed, %d left in place", gone, stuck));
    return gone;
}

bool removeDisabledServices(Journal& j, const CleanupOptions& opt, CleanupStats& stats,
                            LogFn log, ProgressFn progress) {
    std::vector<DisabledService> items;
    std::wstring status;
    if (!listDisabledServices(items, status)) {
        log.err(status);
        return false;
    }
    if (items.empty()) {
        log.info(L"cleanup: no disabled services to remove");
        return true;
    }

    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE);
    if (!scm) {
        log.err(L"OpenSCManagerW failed: " + strerr(GetLastError()));
        return false;
    }

    int walked = 0;
    const int walkTotal = (int)items.size();
    for (const DisabledService& d : items) {
        if (cancelRequested()) {
            log.warn(L"cleanup: cancelled - stopping cleanly, journal stays valid");
            stats.skipped += walkTotal - walked;
            break;
        }
        if (progress) progress(walked++, walkTotal);
        yieldBetweenActions();
        SC_HANDLE svc = OpenServiceW(scm, d.name.c_str(),
                                     SERVICE_QUERY_CONFIG | SERVICE_CHANGE_CONFIG | SERVICE_STOP |
                                         DELETE | SERVICE_QUERY_STATUS);
        if (!svc) {
            log.warn(format(L"cleanup: %s — cannot open (%s)", d.name.c_str(),
                            strerr(GetLastError()).c_str()));
            ++stats.skipped;
            continue;
        }
        // Re-check under the same handle: the scan and the change must not disagree.
        DWORD need = 0, start = (DWORD)-1, svcType = 0;
        QueryServiceConfigW(svc, nullptr, 0, &need);
        std::vector<BYTE> cfg(need ? need : 8192);
        std::wstring imagePath, display;
        if (QueryServiceConfigW(svc, (QUERY_SERVICE_CONFIGW*)cfg.data(), (DWORD)cfg.size(), &need)) {
            auto* q = (QUERY_SERVICE_CONFIGW*)cfg.data();
            start = q->dwStartType;
            svcType = q->dwServiceType;
            if (q->lpBinaryPathName) imagePath = q->lpBinaryPathName;
            if (q->lpDisplayName) display = q->lpDisplayName;
        }
        if (isBootCriticalService(d.name) || svcType == SERVICE_KERNEL_DRIVER ||
            svcType == SERVICE_FILE_SYSTEM_DRIVER) {
            log.warn(format(L"cleanup: %s is a kernel/filesystem driver or boot-critical — left alone (0x7E guard)",
                            d.name.c_str()));
            CloseServiceHandle(svc);
            ++stats.skipped;
            continue;
        }
        if (start != SERVICE_DISABLED) {
            log.warn(format(L"cleanup: %s is %s now — left alone", d.name.c_str(),
                            startNameOf(start)));
            CloseServiceHandle(svc);
            ++stats.skipped;
            continue;
        }

        SERVICE_STATUS ss{};
        if (QueryServiceStatus(svc, &ss) && ss.dwCurrentState != SERVICE_STOPPED)
            ControlService(svc, SERVICE_CONTROL_STOP, &ss);

        runLogStepStart(L"cleanup." + d.name, L"Delete disabled service",
                        d.name + L" binary=" + d.imageFile);
        ULONGLONG delStart = GetTickCount64();
        if (!DeleteService(svc)) {
            runLogStepDone(L"cleanup." + d.name, false,
                           GetTickCount64() - delStart, L"DeleteService failed");
            log.err(format(L"cleanup: DeleteService(%s) failed: %s", d.name.c_str(),
                           strerr(GetLastError()).c_str()));
            CloseServiceHandle(svc);
            ++stats.failed;
            continue;
        }
        CloseServiceHandle(svc);
        // journal: name, old start, binary, display name — enough to re-create it
        j.add({L"svcdel", d.name, startNameOf(start), imagePath, display});
        ++stats.deleted;
        runLogStepDone(L"cleanup." + d.name, true, GetTickCount64() - delStart,
                       L"service record deleted");
        log.info(format(L"cleanup: removed service %s", d.name.c_str()));

        if (opt.files == CLEANUP_SERVICES_ONLY) continue;
        if (!d.fileExists) continue;
        if (d.fileBusy) {
            log.info(format(L"cleanup: kept %s (another service uses it)", d.imageFile.c_str()));
            ++stats.filesKept;
            continue;
        }
        if (d.systemFile && opt.files != CLEANUP_FILES_ALL) {
            log.info(format(L"cleanup: kept %s (Windows-owned; needs --delete-system-files)",
                            d.imageFile.c_str()));
            ++stats.filesKept;
            continue;
        }
        if (protectedFile(d.imageFile) || pathBootCritical(d.imageFile)) {
            log.info(format(L"cleanup: kept %s (protected system file)", d.imageFile.c_str()));
            ++stats.filesKept;
            continue;
        }
        std::wstring detail;
        DelOutcome out = deleteFileForced(d.imageFile, opt, j, stats, log, detail);
        switch (out) {
        case DEL_DONE:
            log.info(format(L"cleanup: %s — %s", detail.c_str(), d.imageFile.c_str()));
            break;
        case DEL_DEFERRED:
            log.info(format(L"cleanup: %s — %s", detail.c_str(), d.imageFile.c_str()));
            break;
        case DEL_HELD:
            ++stats.filesKept;
            log.info(format(L"cleanup: kept %s (%s)", d.imageFile.c_str(), detail.c_str()));
            break;
        default:
            ++stats.filesKept;
            log.warn(format(L"cleanup: %s — %s", detail.c_str(), d.imageFile.c_str()));
            break;
        }
    }

    CloseServiceHandle(scm);

    // Windows can write a service record back immediately after DeleteService succeeds - the
    // Search service (WSearch) does exactly that - and when the same pass deleted the binary,
    // the record points at a file that no longer exists: a Disabled service that can never
    // start, and a boot-time failure waiting to be logged. Undo cannot restore a deleted file,
    // so the record is the part that can still be cleaned up. Same repair for anything an
    // earlier run left behind (--cleanup-records runs it on its own).
    repairDeadRecords(j, stats, log, false);
    if (progress) progress(walkTotal, walkTotal);
    return stats.failed == 0;
}

// Used by undo to put a removed service back (in the disabled state it had).
bool recreateService(const std::wstring& name, const std::wstring& start,
                     const std::wstring& imagePath, const std::wstring& display,
                     std::wstring& status) {
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CREATE_SERVICE);
    if (!scm) {
        status = L"OpenSCManagerW failed: " + strerr(GetLastError());
        return false;
    }
    SC_HANDLE svc = CreateServiceW(
        scm, name.c_str(), display.empty() ? name.c_str() : display.c_str(),
        SERVICE_CHANGE_CONFIG | SERVICE_QUERY_CONFIG | DELETE | SERVICE_STOP | SERVICE_START,
        SERVICE_WIN32_OWN_PROCESS, startOf(start), SERVICE_ERROR_NORMAL, imagePath.c_str(), nullptr,
        nullptr, nullptr, nullptr, nullptr);
    if (!svc) {
        DWORD e = GetLastError();
        CloseServiceHandle(scm);
        if (e == ERROR_SERVICE_EXISTS) {
            status = L"service already exists";
            return true;
        }
        status = format(L"CreateServiceW(%s) failed: %s", name.c_str(), strerr(e).c_str());
        return false;
    }
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    status = L"service re-created (start=" + start + L")";
    return true;
}

} // namespace ak
