// See deferred.h. Clean-room; no third-party code/text/assets.
#include "deferred.h"
#include "runner.h"
#include <cstdio>
#include <set>
#include <map>

namespace ak {
namespace {

int runCapture(const std::wstring& cmdline, std::wstring& out) {
    out.clear();
    std::wstring cmd = cmdline;
    STARTUPINFOW si{}; si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    if (!CreateProcessW(nullptr, &cmd[0], nullptr, nullptr, FALSE,
                        CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi))
        return -1;
    WaitForSingleObject(pi.hProcess, 60000);
    DWORD rc = 1;
    GetExitCodeProcess(pi.hProcess, &rc);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return (int)rc;
}
bool ci(const std::wstring& hay, const wchar_t* needle) {
    return lower(hay).find(lower(needle)) != std::wstring::npos;
}

// Service names that are kernel drivers / minifilters / filter-adjacent:
// touching these live is the 0x7E class. Shared spirit with bsodRiskyAction.
const wchar_t* kFilterSvc[] = {
    L"wdfilter", L"wdboot", L"wdnisdrv", L"wdnis", L"windefend", L"sense",
    L"securityhealthservice", L"bfe", L"mpssvc", L"eventlog", L"ucpd",
    L"cldflt", L"bindflt", L"wcifs", L"wof", L"fileinfo", L"storqosflt",
    L"luafv", L"npsvctrig", L"trkwks", L"wfp", L"mpsdrv", L"tdx", L"netbt",
    L"rdyboost", L"usbstor", L"storahci", L"stornvme",
};
bool isFilterSvc(const std::wstring& name) {
    std::wstring n = lower(name);
    for (const wchar_t* s : kFilterSvc) if (n == s) return true;
    return false;
}
// Extract <name> from ...\Services\<name>[\...]
std::wstring serviceFromPath(const std::wstring& path) {
    std::wstring p = lower(path);
    const std::wstring marker = L"\\services\\";
    size_t at = p.find(marker);
    if (at == std::wstring::npos) return L"";
    std::wstring rest = path.substr(at + marker.size());
    size_t slash = rest.find(L'\\');
    return slash == std::wstring::npos ? rest : rest.substr(0, slash);
}
std::wstring svcKey(const std::wstring& name) {
    return L"HKLM\\SYSTEM\\CurrentControlSet\\Services\\" + name;
}
DWORD startValue(const std::wstring& s, bool& ok) {
    ok = true;
    if (s == L"disabled") return 4;
    if (s == L"manual") return 3;
    if (s == L"auto") return 2;
    if (s == L"system") return 1;
    if (s == L"boot") return 0;
    ok = false;
    return 4;
}
const wchar_t* startNameOf(DWORD v) {
    switch (v) {
    case 0: return L"boot"; case 1: return L"system"; case 2: return L"auto";
    case 3: return L"manual"; case 4: return L"disabled"; default: return L"?";
    }
}
bool readDword(const std::wstring& fullPath, const std::wstring& value, DWORD& out) {
    bool present = false;
    std::wstring s = regReadString(fullPath, value, present);
    if (!present) return false;
    out = (DWORD)wcstoul(s.c_str(), nullptr, 0);
    return true;
}
long long bootEpochSeconds() {
    FILETIME ft; GetSystemTimeAsFileTime(&ft);
    ULARGE_INTEGER u; u.LowPart = ft.dwLowDateTime; u.HighPart = ft.dwHighDateTime;
    long long nowSec = (long long)(u.QuadPart / 10000000ULL) - 11644473600LL;
    return nowSec - (long long)(GetTickCount64() / 1000);
}
std::wstring oneLine(std::wstring s) {
    for (auto& c : s) if (c == L'\n' || c == L'\r' || c == L'\t') c = L' ';
    return s;
}
bool appendState(const DeferredEntry& e) {
    ensureDir(dataDir());
    FILE* f = _wfopen(deferredStatePath().c_str(), L"a, ccs=UTF-8");
    if (!f) return false;
    fwprintf(f, L"%s\t%s\t%s\t%s\t%s\t%s\t%lld\n", oneLine(e.stamp).c_str(),
             oneLine(e.actionId).c_str(), oneLine(e.kind).c_str(),
             oneLine(e.target).c_str(), oneLine(e.detail).c_str(),
             oneLine(e.journalPath).c_str(), e.bootEpoch);
    fflush(f);
    fclose(f);
    return true;
}
void writeState(const std::vector<DeferredEntry>& entries) {
    if (entries.empty()) { DeleteFileW(deferredStatePath().c_str()); return; }
    FILE* f = _wfopen(deferredStatePath().c_str(), L"w, ccs=UTF-8");
    if (!f) return;
    for (const auto& e : entries)
        fwprintf(f, L"%s\t%s\t%s\t%s\t%s\t%s\t%lld\n", oneLine(e.stamp).c_str(),
                 oneLine(e.actionId).c_str(), oneLine(e.kind).c_str(),
                 oneLine(e.target).c_str(), oneLine(e.detail).c_str(),
                 oneLine(e.journalPath).c_str(), e.bootEpoch);
    fflush(f);
    fclose(f);
}
std::wstring cleanupScriptPath() { return dataDir() + L"\\deferred-cleanup.cmd"; }
const wchar_t* kCleanupTask = L"AtlasKit-DeferredCleanup";

// Phase-2 task: post-boot, delayed, SYSTEM. Runs AtlasKit itself
// (--deferred run-now) so not-loaded verification + quarantine + logging
// happen in code, not in a batch script (no key-name escaping surface).
// Recreated on every staging, so a deleted task self-heals.
bool ensurePhase2Task(std::wstring& status) {
    wchar_t exe[MAX_PATH] = {0};
    GetModuleFileNameW(nullptr, exe, MAX_PATH);
    std::wstring cmd = format(
        L"schtasks /create /tn \"%s\" /sc ONSTART /delay 0002:00 /ru SYSTEM "
        L"/rl HIGHEST /tr \"\\\"%s\\\" --deferred run-now\" /f",
        kCleanupTask, exe);
    std::wstring out;
    int rc = runCapture(cmd, out);
    if (rc != 0) {
        // Older schtasks without /delay: plain ONSTART still post-boot.
        cmd = format(L"schtasks /create /tn \"%s\" /sc ONSTART /ru SYSTEM "
                     L"/rl HIGHEST /tr \"\\\"%s\\\" --deferred run-now\" /f",
                     kCleanupTask, exe);
        rc = runCapture(cmd, out);
    }
    if (rc != 0) { status = L"schtasks create failed: " + trim(out); return false; }
    return true;
}
void removeCleanupTask() {
    std::wstring out;
    runCapture(format(L"schtasks /delete /tn \"%s\" /f", kCleanupTask), out);
    DeleteFileW(cleanupScriptPath().c_str());
}
bool queuePendingDelete(const std::wstring& path) {
    return MoveFileExW(path.c_str(), nullptr, MOVEFILE_DELAY_UNTIL_REBOOT) != FALSE;
}
std::wstring driverImagePath(const std::wstring& svcName) {
    bool present = false;
    std::wstring img = regReadString(svcKey(svcName), L"ImagePath", present);
    if (!present || img.empty()) return L"";
    img = expandEnv(img);
    if (ci(img, L"\\systemroot\\")) {
        wchar_t root[MAX_PATH] = {0};
        GetWindowsDirectoryW(root, MAX_PATH);
        size_t at = lower(img).find(L"\\systemroot\\");
        img = std::wstring(root) + img.substr(at + 11);
    }
    if (startsWith(lower(img), L"system32\\")) {
        wchar_t root[MAX_PATH] = {0};
        GetWindowsDirectoryW(root, MAX_PATH);
        img = std::wstring(root) + L"\\" + img;
    }
    size_t sp = img.find(L" -");  // strip arguments
    if (sp != std::wstring::npos) img = img.substr(0, sp);
    return trim(img);
}


// ---- 1.26.0 audit fixes: classify by TARGET, boot-critical denylist ----
const wchar_t* kBootCritical[] = {
    L"disk", L"partmgr", L"volmgr", L"volmgrx", L"volsnap", L"storport",
    L"storahci", L"stornvme", L"pci", L"acpi", L"clfs", L"ksecdd", L"cng",
    L"wdboot", L"elam", L"mountmgr", L"fvevol",
    L"wof", L"wcifs", L"bindflt", L"cldflt", L"luafv", L"storqosflt",
    L"ntfs", L"fastfat", L"exfat", L"refs", L"mup", L"dfsc", L"csc",
    L"tdx", L"tcpip", L"netio", L"fwpkclnt", L"wfplwfs", L"vmbus",
    L"intelppm", L"amdkmpfd", L"processor", L"pdc", L"msisadrv",
};
bool bootCriticalName(const std::wstring& name) {
    std::wstring n = lower(name);
    for (const wchar_t* s : kBootCritical) if (n == s) return true;
    return false;
}
bool serviceKeyExists(const std::wstring& name) {
    HKEY hk = nullptr;
    std::wstring sub = L"SYSTEM\\CurrentControlSet\\Services\\" + name;
    bool ok = RegOpenKeyExW(HKEY_LOCAL_MACHINE, sub.c_str(), 0, KEY_READ, &hk) == ERROR_SUCCESS;
    if (hk) RegCloseKey(hk);
    return ok;
}
// Type 1 = kernel driver, 2 = file-system driver (target-based, not group).
bool isDriverServiceTarget(const std::wstring& name) {
    if (isFilterSvc(name)) return true;
    DWORD t = 0;
    if (readDword(svcKey(name), L"Type", t) && (t == 1 || t == 2)) return true;
    return false;
}
bool exactServiceKeyPath(const std::wstring& path, std::wstring& svc) {
    svc = serviceFromPath(path);
    if (svc.empty()) return false;
    std::wstring p = lower(path);
    std::wstring suffix = L"\\services\\" + lower(svc);
    return p.size() >= suffix.size() &&
           p.compare(p.size() - suffix.size(), suffix.size(), suffix) == 0;
}
bool serviceLoaded(const std::wstring& name) {
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) return false;
    SC_HANDLE svc = OpenServiceW(scm, name.c_str(), SERVICE_QUERY_STATUS);
    bool running = false;
    if (svc) {
        SERVICE_STATUS st{};
        if (QueryServiceStatus(svc, &st))
            running = st.dwCurrentState == SERVICE_RUNNING ||
                      st.dwCurrentState == SERVICE_START_PENDING;
        CloseServiceHandle(svc);
    }
    CloseServiceHandle(scm);
    if (running) return true;
    std::wstring out;
    if (runCapture(L"fltmc.exe filters", out) == 0 && ci(out, name.c_str())) return true;
    return false;
}
std::wstring quarantineDir() { return dataDir() + L"\\quarantine"; }
bool quarantineCopy(const std::wstring& path, std::wstring& kept) {
    if (!fileExists(path)) { kept.clear(); return true; }
    ensureDir(quarantineDir());
    std::wstring base = path;
    size_t slash = base.find_last_of(L"\\/");
    if (slash != std::wstring::npos) base = base.substr(slash + 1);
    kept = quarantineDir() + L"\\" + nowStamp() + L"-" + base;
    return CopyFileW(path.c_str(), kept.c_str(), FALSE) != FALSE;
}
bool deleteTreePath(const std::wstring& path) {
    DWORD attr = GetFileAttributesW(path.c_str());
    if (attr == INVALID_FILE_ATTRIBUTES) return true;
    if (!(attr & FILE_ATTRIBUTE_DIRECTORY)) {
        SetFileAttributesW(path.c_str(), FILE_ATTRIBUTE_NORMAL);
        return DeleteFileW(path.c_str()) != FALSE;
    }
    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileW((path + L"\\*").c_str(), &fd);
    if (h != INVALID_HANDLE_VALUE) {
        do {
            std::wstring n = fd.cFileName;
            if (n == L"." || n == L"..") continue;
            deleteTreePath(path + L"\\" + n);
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }
    return RemoveDirectoryW(path.c_str()) != FALSE;
}
bool deleteServiceKeyTree(const std::wstring& name) {
    std::wstring sub = L"SYSTEM\\CurrentControlSet\\Services\\" + name;
    return RegDeleteTreeW(HKEY_LOCAL_MACHINE, sub.c_str()) == ERROR_SUCCESS ||
           !serviceKeyExists(name);
}
void appendDeferredReport(const std::wstring& line) {
    ensureDir(dataDir());
    FILE* f = _wfopen((dataDir() + L"\\deferred-report.txt").c_str(), L"a, ccs=UTF-8");
    if (!f) return;
    fwprintf(f, L"%s %s\n", nowStamp().c_str(), oneLine(line).c_str());
    fflush(f);
    fclose(f);
}

} // namespace

bool isBootCriticalService(const std::wstring& name) { return bootCriticalName(name); }

std::wstring deferredStatePath() { return dataDir() + L"\\deferred.tsv"; }

DeferClass deferClass(const Action& a, std::wstring* effect) {
    auto set = [&](const std::wstring& s) { if (effect) *effect = s; };
    // Commands that poke live drivers/servicing cannot be staged safely.
    if (a.kind == K_RUN) {
        std::wstring c = lower(a.cmd);
        if (c.find(L"fltmc") != std::wstring::npos ||
            c.find(L"sc.exe config") != std::wstring::npos ||
            c.find(L"sc config") != std::wstring::npos ||
            c.find(L"sc.exe stop") != std::wstring::npos ||
            c.find(L"sc stop") != std::wstring::npos ||
            c.find(L"sc.exe delete") != std::wstring::npos ||
            c.find(L"sc delete") != std::wstring::npos ||
            c.find(L"disable-pnpdevice") != std::wstring::npos ||
            c.find(L"disable-netadapterbinding") != std::wstring::npos ||
            (c.find(L"netsh") != std::wstring::npos && c.find(L"reset") != std::wstring::npos) ||
            c.find(L"netsh wfp") != std::wstring::npos ||
            c.find(L"wevtutil") != std::wstring::npos ||
            c.find(L"vssadmin") != std::wstring::npos ||
            (c.find(L"pnputil") != std::wstring::npos && c.find(L"delete-driver") != std::wstring::npos) ||
            (c.find(L"taskkill") != std::wstring::npos && (c.find(L"msmpeng") != std::wstring::npos || c.find(L"nissrv") != std::wstring::npos || c.find(L"smartscreen") != std::wstring::npos)) ||
            c.find(L"mmagent") != std::wstring::npos ||
            c.find(L"disable-memorycompression") != std::wstring::npos) {
            set(L"cannot defer: live driver/memory command - needs its own explicit confirmation");
            return DEFER_CANNOT;
        }
        if (c.find(L"msisupported") != std::wstring::npos) {
            set(L"storage MSI interrupt mode staged in registry - takes effect at next boot, running driver untouched until then");
            return DEFER_REBOOT;
        }
        if (c.find(L"bcdedit") != std::wstring::npos ||
            c.find(L"dism") != std::wstring::npos) {
            set(L"boot-store/servicing change - takes effect at next boot");
            return DEFER_REBOOT;
        }
        return DEFER_LIVE;
    }
    if (a.kind == K_PROC) {
        std::wstring p = lower(a.procName);
        if (p.find(L"msmpeng") != std::wstring::npos || p.find(L"nissrv") != std::wstring::npos ||
            p.find(L"securityhealth") != std::wstring::npos || p.find(L"smartscreen") != std::wstring::npos ||
            p.find(L"windefend") != std::wstring::npos) {
            set(L"cannot defer: killing a running security process live - needs its own explicit confirmation");
            return DEFER_CANNOT;
        }
        return DEFER_LIVE;
    }
    if (a.kind == K_SVC &&
        (isDriverServiceTarget(a.svcName) || ci(a.group, L"defender") || ci(a.group, L"dr.") ||
         ci(a.group, L"wrp") || ci(a.group, L"wfp") || ci(a.group, L"firewall") ||
         ci(a.group, L"noscan-defender"))) {
        set(format(L"service %s start=%s staged in registry; the running "
                   L"driver/filter is NOT stopped now and keeps running until "
                   L"reboot, then does not load",
                   a.svcName.c_str(),
                   a.svcStart.empty() ? L"disabled" : a.svcStart.c_str()));
        return DEFER_REBOOT;
    }
    if (a.kind == K_REG || a.kind == K_REGKEY) {
        std::wstring svc;
        bool exactKey = exactServiceKeyPath(a.regPath, svc);
        if (!exactKey) svc = serviceFromPath(a.regPath);
        // Classify by TARGET: any exact service-key deletion is two-phase
        // removal regardless of group name (dr.removeservices.* audit fix);
        // Start writes defer for driver/filter targets (Type 1/2 or list).
        if (a.kind == K_REGKEY && exactKey) {
            set(format(L"two-phase removal of %s: phase 1 now sets Start=Disabled only "
                       L"(disabled now, removed after next boot once confirmed not loaded); "
                       L"phase 2 post-boot verifies not loaded, then deletes key + file "
                       L"(quarantined copy kept). Nothing is deleted live or at boot.",
                       svc.c_str()));
            return DEFER_REBOOT;
        }
        if (!svc.empty() && a.kind == K_REG && lower(a.regValue) == L"start" &&
            isDriverServiceTarget(svc)) {
            set(format(L"%s\\Start staged in registry; takes effect at next "
                       L"boot, running driver untouched until then",
                       svc.c_str()));
            return DEFER_REBOOT;
        }
        if (ci(a.regPath, L"hypervisorenforcedcodeintegrity") ||
            ci(a.regValue, L"hypervisorenforcedcodeintegrity") ||
            ci(a.regPath, L"deviceguard") || ci(a.id, L"hvci") ||
            ci(a.id, L"core-isolation") || ci(a.id, L"disablevbs")) {
            set(L"HVCI/core-isolation change - only takes effect at next boot");
            return DEFER_REBOOT;
        }
        if (ci(a.regPath, L"memory management") &&
            (lower(a.regValue) == L"disablepagingexecutive" ||
             ci(a.regValue, L"paging"))) {
            set(L"kernel memory value - only takes effect at next boot");
            return DEFER_REBOOT;
        }
        if (ci(a.regPath, L"wmi\\autologger") || ci(a.regPath, L"winevt\\channels") ||
            ci(a.regPath, L"eventlog")) {
            set(L"ETW/EventLog change staged; fully effective after reboot");
            return DEFER_REBOOT;
        }
        return DEFER_LIVE;
    }
    if ((a.kind == K_FILE || a.kind == K_DIR) &&
        (ci(a.filePath, L".sys") || ci(a.filePath, L"\\drivers\\") ||
         ci(a.filePath, L"windows defender") || ci(a.filePath, L"smartscreen") ||
         ci(a.group, L"defender") || ci(a.group, L"dr.") || ci(a.id, L"ucpd"))) {
        set(format(L"two-phase file removal %s: kept now, removed post-boot by %s "
                   L"only after not-loaded verification (quarantined copy kept); "
                   L"NOT queued in PendingFileRenameOperations",
                   a.filePath.c_str(), kCleanupTask));
        return DEFER_REBOOT;
    }
    if (a.kind == K_FEATURE) {
        set(L"optional-feature servicing - may require reboot to finish");
        return DEFER_REBOOT;
    }
    if (iStartsWith(a.id, L"bcd.") || iStartsWith(a.id, L"bitlocker.")) {
        set(L"boot configuration - takes effect at next boot");
        return DEFER_REBOOT;
    }
    return DEFER_LIVE;
}

int deferredCount(const std::vector<const Action*>& sel) {
    int n = 0;
    for (const Action* a : sel) if (deferClass(*a) == DEFER_REBOOT) ++n;
    return n;
}
int cannotDeferCount(const std::vector<const Action*>& sel) {
    int n = 0;
    for (const Action* a : sel) if (deferClass(*a) == DEFER_CANNOT) ++n;
    return n;
}

std::wstring deferredPlanText(const std::vector<const Action*>& sel) {
    std::wstring out;
    int n = 0;
    for (const Action* a : sel) {
        std::wstring effect;
        if (deferClass(*a, &effect) != DEFER_REBOOT) continue;
        ++n;
        if (n <= 14)
            out += format(L"  - %s: %s\n", a->id.c_str(), effect.c_str());
    }
    if (n == 0) return L"";
    std::wstring head = format(
        L"REBOOT-DEFERRED (%d): filter/driver work is staged, NOT done live. "
        L"Nothing running is stopped or unloaded now; a reboot is required "
        L"to finish these:\n", n);
    if (n > 14) out += format(L"  ...and %d more (full list in the log)\n", n - 14);
    return head + out;
}

bool stageDeferred(const Action& a, Journal& j, const std::wstring& journalPath,
                   std::wstring& status) {
    std::wstring effect;
    deferClass(a, &effect);
    // Write-ahead: the DEFERRED-REBOOT line is flushed before staging writes.
    runLogCheckpoint(L"DEFERRED-REBOOT staging " + a.id + L": " + effect);
    DeferredEntry e;
    e.stamp = nowStamp();
    e.actionId = a.id;
    e.journalPath = journalPath;
    e.bootEpoch = bootEpochSeconds();
    bool ok = true;

    auto stageStart = [&](const std::wstring& svc, DWORD want) -> bool {
        if (bootCriticalName(svc)) {
            status = L"REFUSED: " + svc + L" is boot-critical (denylist) - not staged, not touched";
            runLogNote(L"DEFERRED-REBOOT REFUSED boot-critical " + svc);
            return false;
        }
        if (!serviceKeyExists(svc)) {
            status = L"REFUSED: service " + svc + L" does not exist - no phantom key created";
            return false;
        }
        DWORD old = 0;
        bool had = readDword(svcKey(svc), L"Start", old);
        j.add({L"deferred", svc, had ? std::to_wstring(old) : L"absent",
               std::to_wstring(want), a.id});
        std::wstring st;
        bool wrote = regWrite(svcKey(svc), L"Start", L"dword",
                              std::to_wstring(want), nullptr, st);
        e.kind = L"svc-start";
        e.target = svc;
        e.detail = format(L"Start %s -> %s at next boot (was %s)",
                          svc.c_str(), startNameOf(want),
                          had ? startNameOf(old) : L"absent");
        if (!wrote) status = L"stage Start failed: " + st;
        return wrote;
    };

    if (a.kind == K_SVC) {
        bool parsed = false;
        DWORD want = startValue(a.svcStart.empty() ? L"disabled" : a.svcStart, parsed);
        ok = stageStart(a.svcName, want);
        status = format(L"DEFERRED-REBOOT: %s start=%s staged; running driver "
                        L"left alone until reboot", a.svcName.c_str(),
                        startNameOf(want));
    } else if (a.kind == K_REGKEY && !serviceFromPath(a.regPath).empty()) {
        // Two-phase removal: phase 1 = Start=Disabled only. No pending-delete,
        // no boot-time key deletion. Phase 2 post-boot verifies not loaded.
        std::wstring svc = serviceFromPath(a.regPath);
        ok = stageStart(svc, 4);
        if (ok) {
            std::wstring st;
            if (!ensurePhase2Task(st)) {
                status = L"disabled staged but phase-2 task failed: " + st +
                         L" (run --deferred run-now after reboot)";
                ok = false;
            } else {
                e.kind = L"remove-service";
                e.target = svc;
                e.detail = L"phase1 done: Start=Disabled; phase2 post-boot verifies "
                           L"not loaded, then deletes key + file (quarantine kept)";
                j.add({L"deferred-key", a.regPath, L"", L"", a.id});
            }
        }
        if (ok)
            status = format(L"DEFERRED two-phase: %s disabled now; removed after "
                            L"next boot once confirmed not loaded. Nothing deleted "
                            L"live or at boot.", svc.c_str());
    } else if (a.kind == K_REG) {
        // Registry staging write itself is the deferral (next-boot effect).
        std::wstring st;
        ok = regWrite(a.regPath, a.regValue, a.regType, a.regData, &j, st);
        e.kind = L"reg";
        e.target = a.regPath + L"\\" + a.regValue;
        e.detail = effect;
        status = ok ? L"DEFERRED-REBOOT: " + effect : L"stage failed: " + st;
    } else if (a.kind == K_FILE || a.kind == K_DIR) {
        std::wstring path = expandEnv(a.filePath);
        if (!fileExists(path) && GetFileAttributesW(path.c_str()) == INVALID_FILE_ATTRIBUTES) {
            status = L"absent (n/a) - nothing to defer";
            e.kind = L"remove-file";
            e.target = path;
            e.detail = L"already absent";
            appendState(e);
            return true;
        }
        std::wstring st;
        ok = ensurePhase2Task(st);
        if (!ok) status = L"phase-2 task failed: " + st;
        if (ok) j.add({L"deferred-file", path, L"", L"", a.id});
        e.kind = L"remove-file";
        e.target = path;
        e.detail = L"phase1 done: kept now; phase2 post-boot verifies not loaded, "
                   L"then deletes (quarantine kept)";
        if (ok) status = L"DEFERRED two-phase file: kept now, removed post-boot "
                         L"after not-loaded verification: " + path;
    } else {
        // BCD/HVCI/feature/ETW class: the write itself only takes effect at
        // reboot. Caller executes normally but lists it as deferred; here we
        // only record state. (Apply loops handle this branch themselves.)
        e.kind = L"next-boot";
        e.target = a.id;
        e.detail = effect;
        status = L"DEFERRED-REBOOT: " + effect;
    }
    if (ok) appendState(e);
    runLogNote(L"DEFERRED-REBOOT " + a.id + L" " + status);
    return ok;
}

std::vector<DeferredEntry> deferredEntries() {
    std::vector<DeferredEntry> out;
    FILE* f = _wfopen(deferredStatePath().c_str(), L"r, ccs=UTF-8");
    if (!f) return out;
    wchar_t buf[4096];
    while (fgetws(buf, 4096, f)) {
        std::wstring line = trim(buf);
        if (line.empty()) continue;
        auto parts = split(line, L'\t');
        if (parts.size() < 7) continue;
        DeferredEntry e;
        e.stamp = parts[0]; e.actionId = parts[1]; e.kind = parts[2];
        e.target = parts[3]; e.detail = parts[4]; e.journalPath = parts[5];
        e.bootEpoch = _wtoi64(parts[6].c_str());
        out.push_back(e);
    }
    fclose(f);
    return out;
}

namespace {
// Phase 2: only delete when verified NOT loaded. Returns entries kept.
std::vector<DeferredEntry> phase2(const std::vector<DeferredEntry>& entries,
                                  const LogFn& log, bool force) {
    long long thisBoot = bootEpochSeconds();
    std::vector<DeferredEntry> keep;
    for (auto e : entries) {
        bool afterReboot = thisBoot > e.bootEpoch + 120;
        if (e.kind == L"remove-service" || e.kind == L"remove-file") {
            if (!force && !afterReboot) { keep.push_back(e); continue; }
            std::wstring svc = e.kind == L"remove-service" ? e.target : L"";
            if (svc.empty()) {  // derive from .sys stem
                std::wstring base = e.target;
                size_t sl = base.find_last_of(L"\\/");
                if (sl != std::wstring::npos) base = base.substr(sl + 1);
                size_t dot = base.find_last_of(L'.');
                svc = dot == std::wstring::npos ? base : base.substr(0, dot);
            }
            if (bootCriticalName(svc)) {
                log.err(L"deferred phase2 REFUSED boot-critical: " + svc);
                appendDeferredReport(L"REFUSED boot-critical " + svc);
                continue;  // drop staging, never remove
            }
            if (serviceLoaded(svc)) {
                int attempts = 0;
                size_t ap = e.detail.rfind(L"attempts=");
                if (ap != std::wstring::npos) attempts = _wtoi(e.detail.c_str() + ap + 9);
                ++attempts;
                e.detail = L"phase2 aborted: still loaded, removal NOT done; "
                           L"retry next boot attempts=" + std::to_wstring(attempts);
                log.warn(L"deferred phase2: " + svc + L" STILL LOADED - removal aborted, kept staged (attempt " +
                         std::to_wstring(attempts) + L")");
                appendDeferredReport(L"ABORT still-loaded " + svc);
                if (attempts < 5) keep.push_back(e);
                else log.err(L"deferred phase2: giving up after 5 attempts for " + svc +
                             L" - investigate manually (--deferred list)");
                continue;
            }
            // Verified not loaded: quarantine, then delete key + file.
            bool ok = true;
            std::wstring img = e.kind == L"remove-service" ? driverImagePath(svc) : e.target;
            std::wstring kept;
            if (!img.empty() && fileExists(img)) {
                if (!quarantineCopy(img, kept)) {
                    log.warn(L"deferred phase2: quarantine copy failed for " + img + L" - not deleting");
                    keep.push_back(e); continue;
                }
                // Shared binary: another service still points at it -> keep file.
                bool shared = false;
                if (e.kind == L"remove-service") {
                    HKEY hk = nullptr;
                    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
                        L"SYSTEM\\CurrentControlSet\\Services", 0, KEY_READ, &hk) == ERROR_SUCCESS) {
                        wchar_t name[512]; DWORD idx = 0, nl = 512;
                        while (RegEnumKeyExW(hk, idx++, name, &nl, nullptr, nullptr, nullptr, nullptr) == ERROR_SUCCESS) {
                            nl = 512;
                            if (lower(name) == lower(svc)) continue;
                            if (lower(driverImagePath(name)) == lower(img)) { shared = true; break; }
                        }
                        RegCloseKey(hk);
                    }
                }
                if (shared) log.info(L"deferred phase2: shared binary kept: " + img);
                else if (!deleteTreePath(img)) ok = false;
            }
            if (e.kind == L"remove-service" && !deleteServiceKeyTree(svc)) ok = false;
            if (ok) {
                log.info(L"deferred phase2 removed (verified not loaded): " + e.target +
                         (kept.empty() ? L"" : L" quarantine=" + kept));
                appendDeferredReport(L"REMOVED " + e.target + L" quarantine=" + kept);
            } else {
                log.warn(L"deferred phase2 delete failed, kept staged: " + e.target);
                keep.push_back(e);
            }
            continue;
        }
        // svc-start / reg / next-boot / legacy kinds: verify after reboot.
        if (!afterReboot && !force) { keep.push_back(e); continue; }
        if (e.kind == L"svc-start") {
            DWORD v = 0; bool had = readDword(svcKey(e.target), L"Start", v);
            bool ok = had && (ci(e.detail, L"disabled") ? v == 4 : true);
            log.info(format(L"deferred verified: %s Start=%s %s", e.target.c_str(),
                            had ? startNameOf(v) : L"absent", ok ? L"OK" : L"MISMATCH (kept)"));
            if (!ok) keep.push_back(e);
        } else if (e.kind == L"pending-delete" || e.kind == L"key-delete") {
            // Legacy 1.24.1 entries: report state, clear if done.
            bool gone = e.kind == L"pending-delete" ? !fileExists(e.target)
                        : !serviceKeyExists(serviceFromPath(e.target));
            log.info(L"deferred legacy " + e.kind + L" " + e.target + (gone ? L" done" : L" STILL PRESENT (kept)"));
            if (!gone) keep.push_back(e);
        } else {
            log.info(L"deferred verified: " + e.actionId + L" - " + e.detail);
        }
    }
    writeState(keep);
    bool anyRemove = false;
    for (const auto& e : keep) if (e.kind.rfind(L"remove-", 0) == 0) anyRemove = true;
    if (!anyRemove) removeCleanupTask();
    return keep;
}
} // namespace

int runDeferredCommand(const std::wstring& mode, const LogFn& log) {
    auto entries = deferredEntries();
    long long thisBoot = bootEpochSeconds();
    if (mode == L"list" || mode.empty()) {
        if (entries.empty()) { log.info(L"deferred: nothing staged for reboot"); return 0; }
        log.info(format(L"Reboot pending: %d deferred change(s). Two-phase items: "
                        L"disabled/staged now, removed post-boot only after "
                        L"not-loaded verification.", (int)entries.size()));
        for (const auto& e : entries) {
            bool after = thisBoot > e.bootEpoch + 120;
            std::wstring phase = (e.kind.rfind(L"remove-", 0) == 0)
                ? (after ? L"phase2 due (run-now or next launch)" : L"phase1 done, awaiting reboot")
                : (after ? L"verify due" : L"awaiting reboot");
            log.info(format(L"  [%s] %s (%s, %s) %s", e.stamp.c_str(), e.actionId.c_str(),
                            e.kind.c_str(), phase.c_str(), e.detail.c_str()));
        }
        log.info(L"cancel before reboot: --deferred cancel; phase 2 now: --deferred run-now");
        return 0;
    }
    if (mode == L"run-now") {
        if (entries.empty()) { log.info(L"deferred run-now: nothing staged"); return 0; }
        auto keep = phase2(entries, log, true);
        log.info(format(L"deferred run-now: %d item(s) remain staged", (int)keep.size()));
        return keep.empty() ? 0 : 3;
    }
    if (mode == L"cancel") {
        if (entries.empty()) { log.info(L"deferred cancel: nothing staged"); return 0; }
        int restored = 0, failed = 0;
        std::set<std::wstring> journals;
        for (const auto& e : entries) if (!e.journalPath.empty()) journals.insert(e.journalPath);
        for (const auto& jp : journals) {
            std::vector<JournalEntry> jentries; Journal::load(jp, jentries);
            for (const auto& je : jentries) {
                if (je.kind == L"deferred") {
                    std::wstring st;
                    if (je.b == L"absent") {
                        HKEY hk = nullptr;
                        std::wstring sub = L"SYSTEM\\CurrentControlSet\\Services\\" + je.a;
                        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, sub.c_str(), 0, KEY_SET_VALUE, &hk) == ERROR_SUCCESS) {
                            RegDeleteValueW(hk, L"Start"); RegCloseKey(hk); ++restored;
                        } else ++failed;
                    } else if (regWrite(svcKey(je.a), L"Start", L"dword", je.b, nullptr, st)) {
                        ++restored;
                        log.info(format(L"deferred cancel: %s Start restored to %s", je.a.c_str(), je.b.c_str()));
                    } else ++failed;
                } else if (je.kind == L"delboot") {
                    std::wstring st;
                    if (cancelPendingDelete(je.a, st)) { ++restored; log.info(L"deferred cancel: pending-delete removed: " + je.a); }
                    else ++failed;
                }
            }
        }
        removeCleanupTask(); writeState({});
        log.info(format(L"deferred cancel: %d staging item(s) undone, %d failed; "
                        L"phase-2 task removed; nothing will be removed", restored, failed));
        return failed ? 3 : 0;
    }
    log.err(L"--deferred list|cancel|run-now");
    return 2;
}

int verifyDeferredAfterReboot(const LogFn& log, bool quietIfNone) {
    auto entries = deferredEntries();
    if (entries.empty()) {
        if (!quietIfNone) log.info(L"deferred: nothing staged");
        return 0;
    }
    auto keep = phase2(entries, log, false);
    if (!keep.empty())
        log.info(format(L"Reboot pending: %d deferred change(s) staged - reboot "
                        L"to finish them (--deferred list)", (int)keep.size()));
    return (int)keep.size();
}

// ---- --purge-disabled -------------------------------------------------------
namespace {
std::wstring companyOf(const std::wstring& path) {
    DWORD h = 0; DWORD sz = GetFileVersionInfoSizeW(path.c_str(), &h);
    if (!sz) return L"";
    std::vector<BYTE> buf(sz);
    if (!GetFileVersionInfoW(path.c_str(), 0, sz, buf.data())) return L"";
    struct Lang { WORD lang, cp; } *langs = nullptr; UINT len = 0;
    if (!VerQueryValueW(buf.data(), L"\\VarFileInfo\\Translation", (void**)&langs, &len) || !len) return L"";
    wchar_t sub[128];
    swprintf(sub, 128, L"\\StringFileInfo\\%04x%04x\\CompanyName", langs[0].lang, langs[0].cp);
    wchar_t* val = nullptr;
    if (!VerQueryValueW(buf.data(), sub, (void**)&val, &len) || !val) return L"";
    return val;
}
} // namespace

int runPurgeDisabled(bool dryRun, bool yes, bool driversOnly, bool servicesOnly,
                     bool includeMicrosoft, const LogFn& log) {
    struct Row { std::wstring name, display, image; DWORD type = 0; bool ms = false, shared = false, excluded = false; };
    std::vector<Row> rows;
    std::map<std::wstring, int> imageUse;
    HKEY hk = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services",
                      0, KEY_READ, &hk) != ERROR_SUCCESS) {
        log.err(L"purge-disabled: cannot enumerate services");
        return 3;
    }
    std::vector<std::wstring> names;
    wchar_t nm[512]; DWORD idx = 0, nl = 512;
    while (RegEnumKeyExW(hk, idx++, nm, &nl, nullptr, nullptr, nullptr, nullptr) == ERROR_SUCCESS) {
        names.push_back(nm); nl = 512;
    }
    RegCloseKey(hk);
    for (const auto& n : names) {
        std::wstring img = driverImagePath(n);
        if (!img.empty()) imageUse[lower(img)]++;
    }
    wchar_t winDir[MAX_PATH] = {0}; GetWindowsDirectoryW(winDir, MAX_PATH);
    for (const auto& n : names) {
        DWORD start = 0, type = 0;
        if (!readDword(svcKey(n), L"Start", start) || start != 4) continue;
        readDword(svcKey(n), L"Type", type);
        bool isDriver = (type == 1 || type == 2);
        if (driversOnly && !isDriver) continue;
        if (servicesOnly && isDriver) continue;
        Row r; r.name = n; r.type = type; r.image = driverImagePath(n);
        bool present = false;
        r.display = regReadString(svcKey(n), L"DisplayName", present);
        r.excluded = bootCriticalName(n);
        r.shared = !r.image.empty() && imageUse[lower(r.image)] > 1;
        std::wstring comp = r.image.empty() ? L"" : companyOf(r.image);
        r.ms = ci(comp, L"microsoft") || (!r.image.empty() && ci(r.image, std::wstring(winDir).c_str()));
        rows.push_back(r);
    }
    log.info(format(L"purge-disabled preview: %d disabled service/driver record(s). "
                    L"Removal is two-phase: disabled already, key+file removed "
                    L"post-boot only after not-loaded verification, quarantine kept. "
                    L"Boot-critical excluded; Microsoft not pre-ticked; shared "
                    L"binaries kept.", (int)rows.size()));
    int ticked = 0;
    for (const auto& r : rows) {
        bool tick = !r.excluded && (!r.ms || includeMicrosoft);
        if (tick) ++ticked;
        log.info(format(L"  [%s] %-32s type=%lu %s%s%s image=%s",
                        r.excluded ? L"EXCLUDED boot-critical" : tick ? L"x" : L" ",
                        r.name.c_str(), r.type, r.display.c_str(),
                        r.ms ? L" [Microsoft]" : L"", r.shared ? L" [shared binary: file kept]" : L"",
                        r.image.empty() ? L"(none)" : r.image.c_str()));
    }
    if (dryRun || !yes) {
        log.info(format(L"purge-disabled dry-run: %d item(s) would be staged for "
                        L"two-phase removal. Re-run with --purge-disabled --yes "
                        L"to stage (add --include-microsoft to tick Microsoft items).", ticked));
        return 0;
    }
    std::wstring jdir = dataDir() + L"\\journal"; ensureDir(jdir);
    std::wstring jpath = newJournalPath(jdir);
    Journal j; j.open(jpath);
    int staged = 0, failed = 0;
    for (const auto& r : rows) {
        if (r.excluded || (r.ms && !includeMicrosoft)) continue;
        Action a; a.id = L"purge-disabled." + lower(r.name);
        a.kind = K_REGKEY; a.tier = TIER_RED; a.boot = BOOT_RISKY;
        a.regPath = svcKey(r.name);
        std::wstring status;
        runLogStepStart(a.id, L"Purge disabled " + r.name, r.image);
        ULONGLONG t0 = GetTickCount64();
        bool ok = stageDeferred(a, j, jpath, status);
        runLogStepDone(a.id, ok, GetTickCount64() - t0, status);
        log.info(L"purge-disabled: " + r.name + L" - " + status);
        ok ? ++staged : ++failed;
    }
    j.close();
    log.info(format(L"purge-disabled: %d staged for two-phase removal, %d failed. "
                    L"Reboot to finish; journal %s; undo staging: --deferred cancel",
                    staged, failed, jpath.c_str()));
    return failed ? 3 : 0;
}

bool applyOrStageDeferred(Engine& e, const Action& a, Journal& j,
                          const std::wstring& journalPath, std::wstring& status) {
    if (deferClass(a) == DEFER_REBOOT) {
        if (a.kind == K_SVC || a.kind == K_REG || a.kind == K_REGKEY ||
            a.kind == K_FILE || a.kind == K_DIR)
            return stageDeferred(a, j, journalPath, status);
        bool ok = e.apply(a, j, status);
        if (ok) {
            std::wstring st2;
            stageDeferred(a, j, journalPath, st2);
            status = st2 + (status.empty() ? L"" : L" (" + status + L")");
        }
        return ok;
    }
    return e.apply(a, j, status);
}

} // namespace ak
