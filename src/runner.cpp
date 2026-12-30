// See runner.h. Clean-room implementation; no third-party code.
#include "runner.h"
#include "deferred.h"
#include "engine.h"
#include <algorithm>
#include <cwchar>

namespace ak {

std::atomic<bool> g_cancelRun{false};

void lowerThreadPriority() {
    SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_BELOW_NORMAL);
    // Background I/O priority (Win10+): THREAD_INFORMATION_CLASS 21 =
    // ThreadIoPriority, value 0 = IoPriorityVeryLow. Resolved dynamically so older
    // systems simply skip it. Only ever lowers this worker thread, never the UI.
    using SetThreadInfoFn = BOOL(WINAPI*)(HANDLE, int, LPVOID, DWORD);
    static SetThreadInfoFn fn = []() -> SetThreadInfoFn {
        HMODULE k = GetModuleHandleW(L"kernel32.dll");
        return k ? (SetThreadInfoFn)(void*)GetProcAddress(k, "SetThreadInformation") : nullptr;
    }();
    if (fn) {
        int ioPriority = 0; // very low / background
        fn(GetCurrentThread(), 21, &ioPriority, sizeof(ioPriority));
    }
}

void yieldBetweenActions() {
    // Registry writes are microseconds; without a yield a 2,000-action run still
    // monopolises a core and the disk queue. A 1 ms sleep every action caps the
    // worker at a polite rate and lets Explorer/the shell breathe; long actions
    // (AppX, DISM) dominate total time anyway.
    Sleep(1);
}

std::wstring actionTarget(const Action& a) {
    switch (a.kind) {
    case K_REG:
        return a.regValue.empty() ? a.regPath : a.regPath + L" \\ " + a.regValue;
    case K_REGKEY: return L"key " + a.regPath;
    case K_SVC:
        return L"service " + a.svcName +
               (a.svcStart.empty() ? L"" : L" start->" + a.svcStart) +
               (a.svcState.empty() ? L"" : L" state->" + a.svcState);
    case K_TASK: return L"task " + a.taskPath;
    case K_APPX:
    case K_APPX_PROV: {
        std::wstring s = L"package ";
        for (size_t i = 0; i < a.appxMatch.size(); ++i)
            s += (i ? L", " : L"") + a.appxMatch[i];
        return s;
    }
    case K_FILE: return L"file " + a.filePath;
    case K_DIR: return L"folder " + a.filePath;
    case K_POWER: return L"power scheme " + a.powerScheme;
    case K_PROC: return L"process " + a.procName;
    case K_RUN: return L"runs " + a.cmd;
    case K_FEATURE: return L"feature " + a.taskPath;
    case K_RESTORE: return L"System Restore policy (DisableSR/DisableConfig)";
    case K_IFEO: return L"IFEO debugger for " + a.procName;
    case K_HOSTS: {
        std::wstring s = L"hosts ";
        for (size_t i = 0; i < a.hosts.size(); ++i) s += (i ? L", " : L"") + a.hosts[i];
        return s;
    }
    default: return a.id;
    }
}

std::wstring waitingOn(const Action& a) {
    switch (a.kind) {
    case K_APPX:
    case K_APPX_PROV:
        return L"Windows AppX deployment service removing the package (can take minutes)";
    case K_SVC:
        return L"Service Control Manager stopping/starting the service";
    case K_FEATURE:
        return L"DISM servicing the optional feature";
    case K_RUN:
        return L"the external command to finish";
    case K_TASK:
        return L"Task Scheduler";
    case K_FILE:
    case K_DIR:
        return L"the filesystem (locked files can stall a delete)";
    case K_RESTORE:
        return L"System Restore / VSS snapshot";
    default:
        return L"Windows to apply the change";
    }
}


static std::wstring fmtDuration(ULONGLONG ms) {
    if (ms < 1000) return format(L"%llu ms", ms);
    if (ms < 60000) return format(L"%.1f s", ms / 1000.0);
    return format(L"%llu min %02llu s", ms / 60000, (ms / 1000) % 60);
}

static std::wstring clockNow() {
    SYSTEMTIME st; GetLocalTime(&st);
    return format(L"%04u-%02u-%02u %02u:%02u:%02u", st.wYear, st.wMonth, st.wDay,
                  st.wHour, st.wMinute, st.wSecond);
}
static std::wstring oneLine(std::wstring s) {
    for (auto& c : s) if (c == L'\n' || c == L'\r' || c == L'\t') c = L' ';
    return s;
}
static bool containsCI(const std::wstring& hay, const wchar_t* needle) {
    return lower(hay).find(lower(needle)) != std::wstring::npos;
}

// ================= BSOD-risk audit ==========================================
bool bsodRiskyAction(const Action& a, std::wstring* why) {
    auto hit = [&](const wchar_t* cls) { if (why) *why = cls; return true; };
    if (a.boot == BOOT_RISKY) return hit(L"boot=risky");
    if (iStartsWith(a.id, L"bcd.") || iStartsWith(a.id, L"bitlocker."))
        return hit(L"boot store / BitLocker");
    // Driver/filter service start-type or live stop: the 0x7E class.
    // Keep in step with deferred.cpp kFilterSvc: mpsdrv was missing here, so a
    // wfp run was neither ordered risky-last nor forced to keep a crash log.
    static const wchar_t* kFilterSvc[] = {
        L"wdfilter", L"wdboot", L"wdnisdrv", L"wdnis", L"windefend", L"sense",
        L"mssecflt", L"mssecwfp", L"securityhealthservice", L"bfe", L"mpssvc",
        L"mpsdrv", L"eventlog", L"wfp", L"ucpd", L"cldflt", L"bindflt",
        L"wcifs", L"wof", L"fileinfo", L"storqosflt", L"luafv", L"npsvctrig",
        L"trkwks", L"tdx", L"netbt", L"lltdio", L"rspndr", L"gpuenergydrv",
        L"rdyboost", L"usbstor", L"storahci", L"stornvme",
    };
    if (a.kind == K_SVC) {
        std::wstring n = lower(a.svcName);
        for (const wchar_t* s : kFilterSvc)
            if (n == s) return hit(L"driver/filter service start or stop (0x7E class)");
        if (containsCI(a.group, L"defender") || containsCI(a.group, L"wrp") ||
            containsCI(a.group, L"wfp") || containsCI(a.group, L"firewall") ||
            containsCI(a.group, L"noscan-defender"))
            return hit(L"Defender/firewall/filter service change");
    }
    // Registry writes into a service/driver Start value or kernel policy.
    if (a.kind == K_REG || a.kind == K_REGKEY) {
        std::wstring path = lower(a.regPath), val = lower(a.regValue);
        bool isKeyDel = (a.kind == K_REGKEY) &&
            (lower(a.regType) == L"delete" || lower(a.regData) == L"delete");
        // Only treat an exact \Services\<svc> key deletion (not a benign subkey
        // create like \Services\EventLog\Application\Edge) as a service change.
        size_t svcPos = path.find(L"\\services\\");
        bool exactSvcDel = false;
        std::wstring exactSvcName;
        if (isKeyDel && svcPos != std::wstring::npos) {
            std::wstring rest = path.substr(svcPos + 10);
            if (!rest.empty() && rest.find(L'\\') == std::wstring::npos) {
                exactSvcDel = true;
                exactSvcName = rest;
            }
        }
        if (svcPos != std::wstring::npos &&
            ((a.kind == K_REG && val == L"start") || exactSvcDel)) {
            std::wstring rest = path.substr(svcPos + 10);
            size_t sl = rest.find(L'\\');
            std::wstring svcNm = sl == std::wstring::npos ? rest : rest.substr(0, sl);
            for (const wchar_t* s : kFilterSvc)
                if (svcNm == s)
                    return hit(L"driver/filter Start value (0x7E class)");
            if (containsCI(a.group, L"defender") || containsCI(a.id, L"defender"))
                return hit(L"Defender driver/service Start value");
        }
        if (containsCI(path, L"hypervisorenforcedcodeintegrity") ||
            containsCI(val, L"hypervisorenforcedcodeintegrity") ||
            containsCI(path, L"deviceguard") || containsCI(path, L"\\control\\ci") ||
            containsCI(path, L"codeintegrity") || containsCI(a.id, L"hvci") ||
            containsCI(a.id, L"core-isolation") || containsCI(a.id, L"disablevbs"))
            return hit(L"HVCI / core isolation / VBS");
        if (containsCI(path, L"memory management") &&
            (val == L"disablepagingexecutive" || val == L"clearpagefileatshutdown" ||
             val == L"largesystemcache" || val == L"largepagedrivers" ||
             val == L"iopagelocklimit" || containsCI(val, L"paging")))
            return hit(L"kernel memory-management value");
        if (containsCI(path, L"graphicsdrivers") &&
            (val == L"tdrlevel" || val == L"dpimapiommucontiguous"))
            return hit(L"GPU TDR/IOMMU kernel value");
        if (val == L"mitigationoptions" || val == L"dmaremappingcompatible" ||
            val == L"selfhealingenabled" || val == L"svchostsplitthresholdinkb")
            return hit(L"kernel stability/DMA/mitigation value");
        if (containsCI(path, L"wmi\\autologger") || containsCI(path, L"winevt\\channels") ||
            (containsCI(path, L"eventlog") && !(a.kind == K_REGKEY && !isKeyDel)))
            return hit(L"ETW/EventLog teardown");
        if (containsCI(path, L"windows defender") &&
            (containsCI(val, L"disable") || containsCI(path, L"real-time")))
            return hit(L"Defender scanning removal");
        if (containsCI(path, L"session manager") &&
            (containsCI(val, L"bootexecute") || containsCI(path, L"subsystems")))
            return hit(L"Session Manager boot value");
    }
    if (a.kind == K_RUN) {
        std::wstring c = lower(a.cmd);
        if (c.find(L"bcdedit") != std::wstring::npos ||
            c.find(L"mma-gent") != std::wstring::npos ||
            c.find(L"mmagent") != std::wstring::npos ||
            c.find(L"disable-memorycompression") != std::wstring::npos ||
            c.find(L"dism") != std::wstring::npos ||
            c.find(L"msisupported") != std::wstring::npos ||
            c.find(L"fltmc") != std::wstring::npos ||
            c.find(L"disable-pnpdevice") != std::wstring::npos ||
            c.find(L"dmaremappingcompatible") != std::wstring::npos ||
            c.find(L"deletejournal") != std::wstring::npos ||
            c.find(L"set-service") != std::wstring::npos ||
            c.find(L"sc.exe config") != std::wstring::npos ||
            c.find(L"sc config") != std::wstring::npos)
            return hit(L"boot/DISM/filter/PnP command");
    }
    if (a.kind == K_FEATURE) return hit(L"optional-feature servicing (DISM)");
    if (a.kind == K_RESTORE) return hit(L"System Restore policy");
    if (containsCI(a.group, L"defender-remover") || containsCI(a.group, L"noscan-defender"))
        return hit(L"Defender removal/scanning-off");
    if (containsCI(a.id, L"directio") || containsCI(a.group, L"directio") ||
        containsCI(a.id, L"dio-") || containsCI(a.id, L"minifilter"))
        return hit(L"DirectIO / minifilter-adjacent");
    if (containsCI(a.id, L".etw.") || containsCI(a.id, L"-etw-") ||
        containsCI(a.id, L"etw.") || containsCI(a.id, L"eventlog") ||
        containsCI(a.group, L"telemetry-etw"))  // not "network" (contains etw)
        return hit(L"ETW/EventLog teardown");
    return false;
}

int orderRiskyLast(std::vector<const Action*>& sel) {
    // Stage 1: all non-BSOD live actions run first in original order.
    // Stage 2: reboot-deferred staging and remaining BSOD-risky actions follow
    // behind a flushed checkpoint so Stage 1 always completes cleanly first.
    std::vector<const Action*> stage1, stage2Defer, stage2Risky;
    for (const Action* a : sel) {
        if (bsodRiskyAction(*a)) stage2Risky.push_back(a);
        else if (deferClass(*a) != DEFER_LIVE) stage2Defer.push_back(a);
        else stage1.push_back(a);
    }
    sel = stage1;
    sel.insert(sel.end(), stage2Defer.begin(), stage2Defer.end());
    sel.insert(sel.end(), stage2Risky.begin(), stage2Risky.end());
    return (int)stage2Risky.size();
}

// ================= options / paths ==========================================
static RunLogOptions g_opts;
static VerboseRun* g_active = nullptr;
void setRunLogOptions(const RunLogOptions& o) { g_opts = o; }
RunLogOptions runLogOptions() { return g_opts; }
std::wstring runLogDir() { return dataDir() + L"\\journal"; }

bool runLogWanted(bool riskyRun) {
    // Risky/preset runs FORCE the write-ahead log: --no-log / an unticked
    // checkbox must not be able to remove the BSOD trail from exactly the
    // runs that can blue-screen (audit-medium). The override is announced in
    // the log header and on screen by VerboseRun::beginEx.
    if (riskyRun || g_opts.presetRun) return true;
    if (g_opts.logFile == 0) return false;
    if (g_opts.logFile == 1 || !g_opts.explicitPath.empty()) return true;
    // Auto otherwise follows the saved preference, default ON (the user asked
    // for the trail after a BSOD; unticking the checkbox saves logFile=off).
    return lower(settingGet(L"logFile", L"on")) != L"off";
}

std::wstring plannedRunLogPath() {
    if (!g_opts.explicitPath.empty()) return g_opts.explicitPath;
    return runLogDir() + L"\\atlaskit-" + nowStamp() + L".log";
}

static void pruneOldLogs(const std::wstring& dir, const std::wstring& keep) {
    // Keep the newest 30 run logs; never delete the one just opened or an
    // incomplete one (it is evidence until dismissed/superseded by 30 newer).
    struct E { ULARGE_INTEGER when; std::wstring name; };
    std::vector<E> logs;
    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileW((dir + L"\\atlaskit-*.log").c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
        E e; e.when.LowPart = fd.ftLastWriteTime.dwLowDateTime;
        e.when.HighPart = fd.ftLastWriteTime.dwHighDateTime;
        e.name = fd.cFileName;
        logs.push_back(e);
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    std::sort(logs.begin(), logs.end(),
              [](const E& x, const E& y) { return x.when.QuadPart > y.when.QuadPart; });
    for (size_t i = 30; i < logs.size(); ++i) {
        std::wstring full = dir + L"\\" + logs[i].name;
        if (lower(full) == lower(keep)) continue;
        // Keep incomplete logs (no CLEAN EXIT): crash evidence.
        bool incomplete = false;
        FILE* f = _wfopen(full.c_str(), L"rb");
        if (f) {
            fseek(f, 0, SEEK_END); long sz = ftell(f);
            long from = sz > 65536 ? sz - 65536 : 0;
            fseek(f, from, SEEK_SET);
            std::string tail; tail.resize((size_t)(sz - from));
            size_t got = fread(&tail[0], 1, tail.size(), f);
            tail.resize(got); fclose(f);
            incomplete = tail.find("CLEAN EXIT") == std::string::npos;
        }
        if (incomplete) continue;
        DeleteFileW(full.c_str());
    }
}

static std::wstring windowsBuildLine() {
    bool p1 = false, p2 = false, p3 = false;
    const std::wstring cv = L"HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion";
    std::wstring disp = regReadString(cv, L"DisplayVersion", p1);
    std::wstring build = regReadString(cv, L"CurrentBuild", p2);
    std::wstring ubr = regReadString(cv, L"UBR", p3);
    return format(L"Windows %s build %s.%s", disp.empty() ? L"?" : disp.c_str(),
                  build.empty() ? L"?" : build.c_str(), ubr.empty() ? L"?" : ubr.c_str());
}

// ================= VerboseRun ===============================================
void VerboseRun::fileLine(const std::wstring& line) {
    if (tee_ == INVALID_HANDLE_VALUE) return;
    std::wstring stamped = clockNow() + L"  " + oneLine(line) + L"\r\n";
    int n = WideCharToMultiByte(CP_UTF8, 0, stamped.c_str(), (int)stamped.size(),
                                nullptr, 0, nullptr, nullptr);
    std::string s((size_t)n, '\0');
    WideCharToMultiByte(CP_UTF8, 0, stamped.c_str(), (int)stamped.size(), &s[0], n,
                        nullptr, nullptr);
    DWORD wrote = 0;
    WriteFile(tee_, s.data(), (DWORD)s.size(), &wrote, nullptr);
    // The whole point: the START line must survive a BSOD/power loss, so it
    // is forced to the platter before the action it names is allowed to run.
    FlushFileBuffers(tee_);
}

void VerboseRun::emit(const std::wstring& line, bool toScreen) {
    // Write to the log file first, then release mu_ BEFORE calling log_.info():
    // consoleLog() mirrors back through runLogMirror() -> note(), which locks
    // mu_ on the same thread (holding mu_ across log_.info deadlocked CLI runs).
    {
        std::lock_guard<std::mutex> lock(mu_);
        fileLine(line);
    }
    if (toScreen) log_.info(line);
}

DWORD WINAPI verboseHeartbeat(void* p) {
    auto* self = (VerboseRun*)p;
    ULONGLONG lastBeat = 0;
    while (!self->heartbeatStop_.load()) {
        Sleep(500);
        ULONGLONG start = self->curStart_.load();
        if (!start) { lastBeat = 0; continue; }
        ULONGLONG now = GetTickCount64();
        ULONGLONG waited = now - start;
        if (waited >= 5000 && (lastBeat == 0 || now - lastBeat >= 10000)) {
            lastBeat = now;
            std::wstring beat = format(
                L"still running: %s (%s) - waiting on %s; Cancel stops cleanly "
                L"after this action", self->curId_, fmtDuration(waited).c_str(),
                self->curWait_);
            self->emit(L"[v] " + beat, self->verbose_);
            if (!self->verbose_) self->log_.info(beat);
        }
    }
    return 0;
}

void VerboseRun::begin(bool verbose, int total, const LogFn& log,
                       const std::wstring& teeDir, const std::wstring& what) {
    beginEx(verbose, total, log, teeDir, what, L"", {}, false, L"");
}

void VerboseRun::beginEx(bool verbose, int total, const LogFn& log,
                         const std::wstring& teeDir, const std::wstring& what,
                         const std::wstring& journalPath,
                         const std::vector<const Action*>& selection, bool riskyRun,
                         const std::wstring& headerExtra) {
    verbose_ = verbose;
    begun_ = true;
    finished_ = false;
    total_ = total;
    done_ = 0;
    log_ = log;
    journalPath_ = journalPath;
    runStart_ = GetTickCount64();
    slowest_.clear();
    bool wantFile = runLogWanted(riskyRun);
    if (wantFile) {
        std::wstring dir = teeDir.empty() ? runLogDir() : teeDir;
        std::wstring path = g_opts.explicitPath;
        if (!path.empty()) {
            DWORD attr = GetFileAttributesW(path.c_str());
            if ((attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY)) ||
                (!path.empty() && (path.back() == L'\\' || path.back() == L'/'))) {
                dir = path;
                path.clear();
            }
        }
        ensureDir(dir);
        if (path.empty()) {
            path = dir + L"\\atlaskit-" + nowStamp() + L".log";
            for (int n = 2; fileExists(path); ++n)
                path = dir + L"\\atlaskit-" + nowStamp() + format(L"-%d.log", n);
        } else {
            size_t slash = path.find_last_of(L"\\/");
            if (slash != std::wstring::npos) ensureDir(path.substr(0, slash));
        }
        tee_ = CreateFileW(path.c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr,
                           CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (tee_ != INVALID_HANDLE_VALUE) {
            teePath_ = path;
            pruneOldLogs(dir, teePath_);
        } else {
            log_.warn(L"log file: cannot create " + path + L" (" +
                      strerr(GetLastError()) + L") - run continues WITHOUT a "
                      L"crash trail");
        }
    }
    if (tee_ != INVALID_HANDLE_VALUE) {
        std::lock_guard<std::mutex> lock(mu_);
        fileLine(L"AKRUNLOG 1");
        fileLine(format(L"AtlasKit %s (%s) run log - write-ahead: a START line is "
                        L"flushed to disk BEFORE each action runs; no CLEAN EXIT "
                        L"footer = the run did not finish (crash/BSOD/power loss)",
                        AK_VERSION, (int)sizeof(void*) == 8 ? L"x64" : L"x86"));
        fileLine(L"what=" + what + L" total=" + std::to_wstring(total) +
                 (g_opts.context.empty() ? L"" : L" context=" + g_opts.context));
        fileLine(windowsBuildLine() + format(L" admin=%s trustedInstaller=%s",
                 isAdmin() ? L"yes" : L"no",
                 impersonatingTrustedInstaller() ? L"yes" : L"no"));
        fileLine(L"journal=" + (journalPath_.empty() ? L"(none yet)" : journalPath_));
        fileLine(L"log=" + teePath_);
        if (g_opts.logFile == 0 && (riskyRun || g_opts.presetRun))
            fileLine(L"NOTE log forced ON for this risky/preset run: --no-log / "
                     L"unticked log checkbox does not override the BSOD trail");
        if (!headerExtra.empty()) fileLine(headerExtra);
        if (!selection.empty()) {
            std::wstring ids;
            for (const Action* a : selection) {
                if (!ids.empty()) ids += L",";
                ids += a->id;
                if (ids.size() > 6000) { fileLine(L"selection=" + ids); ids.clear(); }
            }
            if (!ids.empty()) fileLine(L"selection=" + ids);
        }
        fileLine(L"guidance: if this log has no CLEAN EXIT, send this file + the "
                 L"BSOD stop code; minidump is %SystemRoot%\\Minidump\\*.dmp, "
                 L"full dump %SystemRoot%\\MEMORY.DMP");
    }
    g_active = this;
    if (g_opts.logFile == 0 && (riskyRun || g_opts.presetRun) &&
        tee_ != INVALID_HANDLE_VALUE)
        log_.warn(L"log file forced ON for this risky/preset run (--no-log does "
                  L"not override the BSOD trail): " + teePath_);
    if (verbose_ || tee_ != INVALID_HANDLE_VALUE)
        log_.info(format(L"%s run started: %d action(s)%s", what.c_str(), total_,
                  teePath_.empty() ? L" (log file OFF)"
                                   : (L" - log file: " + teePath_).c_str()));
    heartbeatStop_.store(false);
    heartbeat_ = CreateThread(nullptr, 0, verboseHeartbeat, this, 0, nullptr);
    if (heartbeat_) SetThreadPriority(heartbeat_, THREAD_PRIORITY_BELOW_NORMAL);
}

void VerboseRun::actionStart(const Action& a, int index) {
    wcsncpy(curId_, a.id.c_str(), 127); curId_[127] = 0;
    wcsncpy(curWait_, waitingOn(a).c_str(), 159); curWait_[159] = 0;
    curStart_.store(GetTickCount64());
    std::wstring why;
    bool risky = bsodRiskyAction(a, &why);
    // Write-ahead FIRST, screen second: the file line must be on disk before
    // the action runs, even if the screen log is slow.
    {
        std::lock_guard<std::mutex> lock(mu_);
        fileLine(format(L"START %d/%d id=%s tier=%s boot=%s%s title=%s target=%s "
                        L"journal=%s",
                        index, total_, a.id.c_str(), tierName(a.tier),
                        bootName(a.boot),
                        risky ? (L" BSOD-RISK(" + why + L")").c_str() : L"",
                        a.title.c_str(), actionTarget(a).c_str(),
                        journalPath_.empty() ? L"-" : journalPath_.c_str()));
    }
    if (verbose_) {
        log_.info(format(L"[v] (%d/%d) start %s - %s", index, total_, a.id.c_str(),
                         a.title.c_str()));
        log_.info(L"[v]       target: " + actionTarget(a));
    }
}

void VerboseRun::actionDone(const Action& a, bool ok, ULONGLONG tookMs,
                            const std::wstring& status) {
    curStart_.store(0);
    ++done_;
    slowest_.push_back({a.id, tookMs});
    std::sort(slowest_.begin(), slowest_.end(),
              [](const Slow& x, const Slow& y) { return x.ms > y.ms; });
    if (slowest_.size() > 5) slowest_.resize(5);
    {
        std::lock_guard<std::mutex> lock(mu_);
        fileLine(format(L"%s %d/%d id=%s elapsed=%llu ms%s", ok ? L"DONE" : L"FAIL",
                        done_, total_, a.id.c_str(), tookMs,
                        status.empty() ? L"" : (L" status=" + status).c_str()));
    }
    if (!verbose_) return;
    ULONGLONG elapsed = GetTickCount64() - runStart_;
    std::wstring eta;
    if (done_ > 0 && total_ > done_) {
        ULONGLONG per = elapsed / (ULONGLONG)done_;
        eta = format(L", ETA %s", fmtDuration(per * (ULONGLONG)(total_ - done_)).c_str());
    }
    log_.info(format(L"[v] (%d/%d, %d%%) %s %s in %s%s%s", done_, total_,
                     total_ ? done_ * 100 / total_ : 100, ok ? L"ok  " : L"FAIL",
                     a.id.c_str(), fmtDuration(tookMs).c_str(), eta.c_str(),
                     status.empty() ? L"" : (L" - " + status).c_str()));
}

void VerboseRun::stepStart(const std::wstring& id, const std::wstring& title,
                           const std::wstring& target) {
    wcsncpy(curId_, id.c_str(), 127); curId_[127] = 0;
    wcsncpy(curWait_, L"the centre operation", 159); curWait_[159] = 0;
    curStart_.store(GetTickCount64());
    std::lock_guard<std::mutex> lock(mu_);
    fileLine(format(L"START step id=%s title=%s target=%s journal=%s", id.c_str(),
                    title.c_str(), target.c_str(),
                    journalPath_.empty() ? L"-" : journalPath_.c_str()));
    if (verbose_) log_.info(L"[v] start " + id + L" - " + title);
}

void VerboseRun::stepDone(const std::wstring& id, bool ok, ULONGLONG tookMs,
                          const std::wstring& status) {
    curStart_.store(0);
    std::lock_guard<std::mutex> lock(mu_);
    fileLine(format(L"%s step id=%s elapsed=%llu ms%s", ok ? L"DONE" : L"FAIL",
                    id.c_str(), tookMs,
                    status.empty() ? L"" : (L" status=" + status).c_str()));
    if (verbose_)
        log_.info(format(L"[v] %s %s in %s", ok ? L"ok" : L"FAIL", id.c_str(),
                         fmtDuration(tookMs).c_str()));
}

void VerboseRun::note(const std::wstring& line) {
    { std::lock_guard<std::mutex> lock(mu_); fileLine(L"NOTE " + line); }
    if (verbose_) log_.info(L"[v] " + line);
}
void VerboseRun::checkpoint(const std::wstring& line) {
    emit(L"CHECKPOINT " + line, true);
}

void VerboseRun::summary(int applied, int failed, int skipped, bool cancelled) {
    if (finished_) return;
    finished_ = true;
    curStart_.store(0);
    heartbeatStop_.store(true);
    if (heartbeat_) {
        WaitForSingleObject(heartbeat_, 2000);
        CloseHandle(heartbeat_);
        heartbeat_ = nullptr;
    }
    {
        std::lock_guard<std::mutex> lock(mu_);
        fileLine(format(L"SUMMARY applied=%d failed=%d skipped=%d cancelled=%s "
                        L"total=%s", applied, failed, skipped,
                        cancelled ? L"yes" : L"no",
                        fmtDuration(GetTickCount64() - runStart_).c_str()));
        if (!slowest_.empty() && slowest_[0].ms >= 1000) {
            std::wstring s = L"slowest:";
            for (const auto& sl : slowest_)
                s += format(L" %s=%s;", sl.id.c_str(), fmtDuration(sl.ms).c_str());
            fileLine(s);
        }
        fileLine(L"CLEAN EXIT");
    }
    if (verbose_) {
        log_.info(format(L"[v] summary: applied=%d failed=%d skipped=%d%s, total %s",
                         applied, failed, skipped,
                         cancelled ? L" (CANCELLED by user)" : L"",
                         fmtDuration(GetTickCount64() - runStart_).c_str()));
        if (!teePath_.empty()) log_.info(L"[v] log file: " + teePath_);
    }
    if (tee_ != INVALID_HANDLE_VALUE) {
        CloseHandle(tee_);
        tee_ = INVALID_HANDLE_VALUE;
    }
    if (g_active == this) g_active = nullptr;
}

VerboseRun::~VerboseRun() {
    heartbeatStop_.store(true);
    if (heartbeat_) {
        WaitForSingleObject(heartbeat_, 2000);
        CloseHandle(heartbeat_);
    }
    if (tee_ != INVALID_HANDLE_VALUE) {
        // Normal process exit without summary(): still a clean finish, not a
        // crash - write the footer so the next launch does not cry wolf. A
        // BSOD never runs destructors, which is exactly the distinction.
        if (begun_ && !finished_) {
            std::lock_guard<std::mutex> lock(mu_);
            fileLine(L"CLEAN EXIT (destructor)");
        }
        CloseHandle(tee_);
    }
    if (g_active == this) g_active = nullptr;
}

void runLogNote(const std::wstring& line) { if (g_active) g_active->note(line); }
void runLogCheckpoint(const std::wstring& line) {
    if (g_active) g_active->checkpoint(line);
}
void runLogStepStart(const std::wstring& id, const std::wstring& title,
                     const std::wstring& target) {
    if (g_active) g_active->stepStart(id, title, target);
}
void runLogStepDone(const std::wstring& id, bool ok, ULONGLONG tookMs,
                    const std::wstring& status) {
    if (g_active) g_active->stepDone(id, ok, tookMs, status);
}
std::wstring activeRunLogPath() { return g_active ? g_active->teePath() : L""; }

void runLogMirror(int level, const std::wstring& msg) {
    if (!g_active || !g_active->logFileOn()) return;
    if (startsWith(msg, L"[v]") || startsWith(msg, L"CHECKPOINT ") ||
        msg.find(L"run started:") != std::wstring::npos)
        return;  // already in the file as START/DONE/CHECKPOINT/header lines
    static thread_local bool inMirror = false;
    if (inMirror) return;
    inMirror = true;
    g_active->note(std::wstring(level == 3 ? L"[err] " : level == 2 ? L"[warn] " : L"") + msg);
    inMirror = false;
}

// ================= incomplete-run inspection ================================
static std::wstring readTextFile(const std::wstring& path) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return L"";
    LARGE_INTEGER sz{}; GetFileSizeEx(h, &sz);
    std::string buf((size_t)sz.QuadPart, '\0');
    DWORD got = 0;
    ReadFile(h, buf.data(), (DWORD)buf.size(), &got, nullptr);
    CloseHandle(h);
    buf.resize(got);
    if (buf.size() >= 2 && (unsigned char)buf[0] == 0xFF && (unsigned char)buf[1] == 0xFE) {
        // Old UTF-16 verbose logs: decode so --last-run can still read them.
        return std::wstring((const wchar_t*)buf.data() + 1,
                            buf.size() / 2 - 1);
    }
    int n = MultiByteToWideChar(CP_UTF8, 0, buf.c_str(), (int)buf.size(), nullptr, 0);
    std::wstring w((size_t)n, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, buf.c_str(), (int)buf.size(), &w[0], n);
    return w;
}

static std::wstring fieldAfter(const std::wstring& line, const wchar_t* key) {
    std::wstring k = key;
    size_t p = line.find(k);
    if (p == std::wstring::npos) return L"";
    p += k.size();
    size_t e = line.find(L' ', p);
    return line.substr(p, e == std::wstring::npos ? std::wstring::npos : e - p);
}

LastRunInfo inspectLastRun(const std::wstring& pathOrDir) {
    LastRunInfo info;
    std::wstring path = pathOrDir;
    DWORD attr = path.empty() ? INVALID_FILE_ATTRIBUTES
                              : GetFileAttributesW(path.c_str());
    if (path.empty() || (attr != INVALID_FILE_ATTRIBUTES &&
                         (attr & FILE_ATTRIBUTE_DIRECTORY))) {
        std::wstring dir = path.empty() ? runLogDir() : path;
        WIN32_FIND_DATAW fd{};
        HANDLE h = FindFirstFileW((dir + L"\\atlaskit-*.log").c_str(), &fd);
        if (h == INVALID_HANDLE_VALUE) return info;
        ULARGE_INTEGER best{}; std::wstring bestName;
        do {
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
            ULARGE_INTEGER when;
            when.LowPart = fd.ftLastWriteTime.dwLowDateTime;
            when.HighPart = fd.ftLastWriteTime.dwHighDateTime;
            if (bestName.empty() || when.QuadPart > best.QuadPart) {
                best = when; bestName = fd.cFileName;
            }
        } while (FindNextFileW(h, &fd));
        FindClose(h);
        if (bestName.empty()) return info;
        path = dir + L"\\" + bestName;
    }
    std::wstring text = readTextFile(path);
    if (text.empty()) { info.logPath = path; return info; }
    info.found = true;
    info.logPath = path;
    std::wstring pendingId;
    for (const auto& raw : split(text, L'\n')) {
        std::wstring line = trim(raw);
        if (line.empty()) continue;
        // Strip the "YYYY-MM-DD HH:MM:SS  " stamp for parsing, keep for report.
        std::wstring stamp = line.size() >= 19 ? line.substr(0, 19) : L"";
        std::wstring body = line.size() > 21 ? line.substr(21) : line;
        if (startsWith(body, L"what=")) {
            info.what = fieldAfter(body, L"what=");
            info.total = _wtoi(fieldAfter(body, L"total=").c_str());
            info.context = fieldAfter(body, L"context=");
            info.startedAt = stamp;
        } else if (startsWith(body, L"journal=")) {
            info.journalPath = trim(body.substr(8));
            if (info.journalPath == L"(none yet)") info.journalPath.clear();
        } else if (startsWith(body, L"selection=")) {
            for (const auto& id : split(trim(body.substr(10)), L','))
                if (!trim(id).empty()) info.selection.push_back(trim(id));
        } else if (startsWith(body, L"START ")) {
            pendingId = fieldAfter(body, L"id=");
            info.lastActionId = pendingId;
            info.lastStartAt = stamp;
            // seq: "START 12/132 ..." or "START step ..."
            std::wstring rest = trim(body.substr(6));
            size_t slash = rest.find(L'/');
            if (slash != std::wstring::npos && slash < 8)
                info.lastSeq = _wtoi(rest.substr(0, slash).c_str());
            size_t tp = body.find(L"title=");
            size_t tg = body.find(L" target=");
            if (tp != std::wstring::npos)
                info.lastTitle = body.substr(tp + 6, tg == std::wstring::npos
                                              ? std::wstring::npos : tg - (tp + 6));
            if (tg != std::wstring::npos) {
                size_t je = body.find(L" journal=", tg);
                info.lastTarget = body.substr(tg + 8, je == std::wstring::npos
                                              ? std::wstring::npos : je - (tg + 8));
            }
            size_t jp = body.find(L" journal=");
            if (jp != std::wstring::npos) {
                std::wstring j = trim(body.substr(jp + 9));
                if (!j.empty() && j != L"-") info.journalPath = j;
            }
        } else if (startsWith(body, L"DONE ") || startsWith(body, L"FAIL ")) {
            if (fieldAfter(body, L"id=") == pendingId) pendingId.clear();
        } else if (startsWith(body, L"CLEAN EXIT")) {
            info.clean = true;
        }
    }
    if (!pendingId.empty()) info.clean = false;
    else if (info.clean) info.lastActionId.clear();
    // A log with STARTs but no footer and no pending action still did not
    // finish (crash between actions / during verify): keep last action named.
    std::wstring dismissed = settingGet(L"lastRunDismissed", L"");
    size_t slash = path.find_last_of(L"\\/");
    std::wstring leaf = slash == std::wstring::npos ? path : path.substr(slash + 1);
    info.dismissed = lower(dismissed) == lower(leaf);
    return info;
}

void dismissLastRun(const LastRunInfo& info) {
    size_t slash = info.logPath.find_last_of(L"\\/");
    settingPut(L"lastRunDismissed",
               slash == std::wstring::npos ? info.logPath
                                           : info.logPath.substr(slash + 1));
}

std::wstring lastRunReport(const LastRunInfo& info) {
    if (!info.found) return L"last-run: no AtlasKit run log found at " +
                            (info.logPath.empty() ? runLogDir() : info.logPath);
    if (info.clean)
        return format(L"last-run: CLEAN EXIT - %s (%s) finished normally. Log: %s",
                      info.what.c_str(), info.startedAt.c_str(), info.logPath.c_str());
    return format(
        L"Last AtlasKit run did NOT finish (crash / BSOD / power loss).\n"
        L"Run: %s%s started %s\n"
        L"Last action started: %s%s%s\n"
        L"  title: %s\n  target: %s\n  started at: %s\n"
        L"It may have caused the crash - especially driver/filter service "
        L"changes (0x7E SYSTEM_THREAD_EXCEPTION_NOT_HANDLED class).\n"
        L"Log file: %s\nJournal (Undo reverts this run): %s\n"
        L"Please send the stop code + the last log lines. Minidump: "
        L"%%SystemRoot%%\\Minidump\\*.dmp - full dump: %%SystemRoot%%\\MEMORY.DMP",
        info.what.c_str(),
        info.context.empty() ? L"" : (L" (" + info.context + L")").c_str(),
        info.startedAt.c_str(), info.lastActionId.c_str(),
        info.lastSeq ? format(L" (%d/%d)", info.lastSeq, info.total).c_str() : L"",
        L"", info.lastTitle.c_str(), info.lastTarget.c_str(),
        info.lastStartAt.c_str(), info.logPath.c_str(),
        info.journalPath.empty() ? L"(none recorded)" : info.journalPath.c_str());
}

} // namespace ak
