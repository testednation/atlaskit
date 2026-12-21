// See deferred.h. Clean-room; no third-party code/text/assets.
#include "deferred.h"
#include "runner.h"
#include <cstdio>
#include <set>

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

// One-shot SYSTEM task at next boot that deletes staged service keys, then
// removes itself + the script. Only created when a key-removal is staged.
bool ensureCleanupTask(const std::wstring& keyToDelete, std::wstring& status) {
    ensureDir(dataDir());
    std::wstring script = cleanupScriptPath();
    bool exists = fileExists(script);
    FILE* f = _wfopen(script.c_str(), exists ? L"a" : L"w");
    if (!f) { status = L"cannot write " + script; return false; }
    if (!exists) fwprintf(f, L"@echo off\r\n");
    // keyToDelete is HKLM\SYSTEM\...; reg.exe wants HKLM\SYSTEM\...
    fwprintf(f, L"reg delete \"%s\" /f >nul 2>&1\r\n", keyToDelete.c_str());
    fclose(f);
    if (!exists) {
        // Append self-removal last; rewritten on each new key so it stays last.
        std::wstring cmd = format(
            L"schtasks /create /tn \"%s\" /sc ONSTART /ru SYSTEM /rl HIGHEST "
            L"/tr \"cmd /c \\\"%s\\\"\" /f", kCleanupTask, script.c_str());
        std::wstring out;
        int rc = runCapture(cmd, out);
        if (rc != 0) {
            status = L"schtasks create failed: " + trim(out);
            return false;
        }
    }
    return true;
}
void finalizeCleanupScript() {
    std::wstring script = cleanupScriptPath();
    if (!fileExists(script)) return;
    // Strip any previous self-removal lines, then append fresh ones at end.
    FILE* f = _wfopen(script.c_str(), L"r");
    std::wstring kept;
    if (f) {
        wchar_t buf[1024];
        while (fgetws(buf, 1024, f)) {
            std::wstring line = buf;
            if (ci(line, L"schtasks /delete") || ci(line, L"del \"%~f0\"")) continue;
            kept += line;
        }
        fclose(f);
    }
    f = _wfopen(script.c_str(), L"w");
    if (!f) return;
    fputws(kept.c_str(), f);
    fwprintf(f, L"schtasks /delete /tn \"%s\" /f >nul 2>&1\r\n", kCleanupTask);
    fwprintf(f, L"del \"%%~f0\" >nul 2>&1\r\n");
    fclose(f);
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

} // namespace

std::wstring deferredStatePath() { return dataDir() + L"\\deferred.tsv"; }

DeferClass deferClass(const Action& a, std::wstring* effect) {
    auto set = [&](const std::wstring& s) { if (effect) *effect = s; };
    // Commands that poke live drivers/servicing cannot be staged safely.
    if (a.kind == K_RUN) {
        std::wstring c = lower(a.cmd);
        if (c.find(L"fltmc") != std::wstring::npos ||
            c.find(L"sc.exe config") != std::wstring::npos ||
            c.find(L"sc config") != std::wstring::npos ||
            c.find(L"mmagent") != std::wstring::npos ||
            c.find(L"disable-memorycompression") != std::wstring::npos) {
            set(L"cannot defer: live driver/memory command - needs its own explicit confirmation");
            return DEFER_CANNOT;
        }
        if (c.find(L"bcdedit") != std::wstring::npos ||
            c.find(L"dism") != std::wstring::npos) {
            set(L"boot-store/servicing change - takes effect at next boot");
            return DEFER_REBOOT;
        }
        return DEFER_LIVE;
    }
    if (a.kind == K_SVC &&
        (isFilterSvc(a.svcName) || ci(a.group, L"defender") ||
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
        std::wstring svc = serviceFromPath(a.regPath);
        if (!svc.empty() && (isFilterSvc(svc) || ci(a.group, L"defender") ||
                             ci(a.id, L"defender"))) {
            if (a.kind == K_REGKEY)
                set(format(L"service key %s: Start=disabled staged now, driver "
                           L"file queued for deletion, key removed by the "
                           L"one-shot %s task at next boot; filter keeps "
                           L"running until then", svc.c_str(), kCleanupTask));
            else
                set(format(L"%s\\%s staged in registry; takes effect at next "
                           L"boot, running driver untouched until then",
                           svc.c_str(), a.regValue.c_str()));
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
         ci(a.group, L"defender") || ci(a.id, L"ucpd"))) {
        set(format(L"driver file %s queued in PendingFileRenameOperations - "
                   L"deleted early in next boot, before it can load; the "
                   L"loaded copy keeps running until then", a.filePath.c_str()));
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
        std::wstring svc = serviceFromPath(a.regPath);
        ok = stageStart(svc, 4);
        // Driver file removal at boot, after the service is disabled.
        std::wstring img = driverImagePath(svc);
        if (ok && !img.empty() && ci(img, L".sys") && fileExists(img)) {
            if (queuePendingDelete(img)) {
                j.add({L"delboot", img, L"", L"", a.id});
                DeferredEntry fe = e;
                fe.kind = L"pending-delete";
                fe.target = img;
                fe.detail = L"driver file deleted at next boot: " + img;
                appendState(fe);
                runLogNote(L"DEFERRED-REBOOT pending-delete " + img);
            }
        }
        if (ok) {
            std::wstring st;
            if (ensureCleanupTask(a.regPath, st)) {
                finalizeCleanupScript();
                DeferredEntry ke = e;
                ke.kind = L"key-delete";
                ke.target = a.regPath;
                ke.detail = format(L"service key removed at next boot by %s: %s",
                                   kCleanupTask, a.regPath.c_str());
                appendState(ke);
                j.add({L"deferred-key", a.regPath, L"", L"", a.id});
            } else {
                status = L"staged Start=disabled but cleanup task failed: " + st;
                ok = false;
            }
        }
        if (ok)
            status = format(L"DEFERRED-REBOOT: %s disabled + driver queued for "
                            L"removal + key removed at next boot; filter keeps "
                            L"running until then", svc.c_str());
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
            e.kind = L"pending-delete";
            e.target = path;
            e.detail = L"already absent";
            appendState(e);
            return true;
        }
        ok = queuePendingDelete(path);
        if (ok) j.add({L"delboot", path, L"", L"", a.id});
        e.kind = L"pending-delete";
        e.target = path;
        e.detail = L"deleted at next boot: " + path;
        status = ok ? L"DEFERRED-REBOOT: queued for deletion at next boot: " + path
                    : L"queue pending-delete failed: " + strerr(GetLastError());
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

int runDeferredCommand(const std::wstring& mode, const LogFn& log) {
    auto entries = deferredEntries();
    if (mode == L"list" || mode.empty()) {
        if (entries.empty()) {
            log.info(L"deferred: nothing staged for reboot");
            return 0;
        }
        log.info(format(L"Reboot pending: %d deferred change(s) staged. They "
                        L"finish at the next reboot; running drivers/filters "
                        L"are untouched until then.", (int)entries.size()));
        for (const auto& e : entries)
            log.info(format(L"  [%s] %s (%s) %s", e.stamp.c_str(),
                            e.actionId.c_str(), e.kind.c_str(), e.detail.c_str()));
        log.info(L"cancel before reboot: --deferred cancel (restores Start "
                 L"values, removes pending-deletes and the cleanup task)");
        return 0;
    }
    if (mode == L"cancel") {
        if (entries.empty()) {
            log.info(L"deferred cancel: nothing staged");
            return 0;
        }
        int restored = 0, failed = 0;
        // Restore Start values from the journals that staged them.
        std::set<std::wstring> journals;
        for (const auto& e : entries)
            if (!e.journalPath.empty()) journals.insert(e.journalPath);
        for (const auto& jp : journals) {
            std::vector<JournalEntry> jentries;
            Journal::load(jp, jentries);
            for (const auto& je : jentries) {
                if (je.kind == L"deferred") {
                    std::wstring st;
                    if (je.b == L"absent") {
                        // No Start value before: remove the staged one.
                        std::wstring key = svcKey(je.a);
                        HKEY hk = nullptr;
                        std::wstring sub = key.substr(5);
                        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, sub.c_str(), 0,
                                          KEY_SET_VALUE, &hk) == ERROR_SUCCESS) {
                            RegDeleteValueW(hk, L"Start");
                            RegCloseKey(hk);
                            ++restored;
                        } else ++failed;
                    } else if (regWrite(svcKey(je.a), L"Start", L"dword", je.b,
                                        nullptr, st)) {
                        ++restored;
                        log.info(format(L"deferred cancel: %s Start restored to %s",
                                        je.a.c_str(), je.b.c_str()));
                    } else ++failed;
                } else if (je.kind == L"delboot") {
                    std::wstring st;
                    if (cancelPendingDelete(je.a, st)) {
                        ++restored;
                        log.info(L"deferred cancel: pending-delete removed: " + je.a);
                    } else ++failed;
                }
            }
        }
        removeCleanupTask();
        writeState({});
        log.info(format(L"deferred cancel: %d staging item(s) undone, %d failed; "
                        L"cleanup task removed; nothing will change at reboot",
                        restored, failed));
        return failed ? 3 : 0;
    }
    log.err(L"--deferred list|cancel");
    return 2;
}

int verifyDeferredAfterReboot(const LogFn& log, bool quietIfNone) {
    auto entries = deferredEntries();
    if (entries.empty()) {
        if (!quietIfNone) log.info(L"deferred: nothing staged");
        return 0;
    }
    long long thisBoot = bootEpochSeconds();
    std::vector<DeferredEntry> keep;
    int verified = 0, failed = 0, pending = 0;
    for (const auto& e : entries) {
        bool afterReboot = thisBoot > e.bootEpoch + 120;
        if (!afterReboot) { keep.push_back(e); ++pending; continue; }
        bool ok = false;
        std::wstring verdict;
        if (e.kind == L"svc-start") {
            DWORD v = 0;
            bool had = readDword(svcKey(e.target), L"Start", v);
            // detail ends with the wanted state name; disabled is the norm.
            ok = had && (ci(e.detail, L"disabled") ? v == 4 : true);
            verdict = format(L"%s Start=%s", e.target.c_str(),
                             had ? startNameOf(v) : L"absent");
        } else if (e.kind == L"pending-delete") {
            ok = !fileExists(e.target);
            verdict = e.target + (ok ? L" gone" : L" STILL PRESENT");
        } else if (e.kind == L"key-delete") {
            bool present = false;
            regReadString(e.target, L"Start", present);
            HKEY hk = nullptr;
            std::wstring sub = startsWith(lower(e.target), L"hklm\\")
                                   ? e.target.substr(5) : e.target;
            bool keyThere = RegOpenKeyExW(HKEY_LOCAL_MACHINE, sub.c_str(), 0,
                                          KEY_READ, &hk) == ERROR_SUCCESS;
            if (hk) RegCloseKey(hk);
            ok = !keyThere;
            verdict = e.target + (ok ? L" removed" : L" STILL PRESENT");
        } else {
            ok = true;  // next-boot registry/BCD class: nothing to probe
            verdict = e.detail;
        }
        if (ok) {
            ++verified;
            log.info(L"deferred verified after reboot: " + e.actionId + L" - " + verdict);
        } else {
            ++failed;
            keep.push_back(e);
            log.warn(L"deferred FAILED after reboot: " + e.actionId + L" - " +
                     verdict + L" (kept in --deferred list)");
        }
    }
    if (verified || failed) writeState(keep);
    if (pending > 0)
        log.info(format(L"Reboot pending: %d deferred change(s) staged - "
                        L"reboot to finish them (--deferred list)", pending));
    return pending + failed;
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
