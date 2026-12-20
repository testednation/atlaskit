// See runner.h. Clean-room implementation; no third-party code.
#include "runner.h"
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
        return k ? (SetThreadInfoFn)GetProcAddress(k, "SetThreadInformation") : nullptr;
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

void VerboseRun::emit(const std::wstring& line) {
    log_.info(line);
    if (tee_ != INVALID_HANDLE_VALUE) {
        SYSTEMTIME st;
        GetLocalTime(&st);
        std::wstring stamped = format(L"%02u:%02u:%02u  %s\r\n", st.wHour, st.wMinute,
                                      st.wSecond, line.c_str());
        // UTF-16LE with BOM so Notepad and the journal tooling read it as-is.
        DWORD wrote = 0;
        WriteFile(tee_, stamped.data(), (DWORD)(stamped.size() * sizeof(wchar_t)), &wrote,
                  nullptr);
        FlushFileBuffers(tee_);
    }
}

DWORD WINAPI verboseHeartbeat(void* p) {
    auto* self = (VerboseRun*)p;
    ULONGLONG lastBeat = 0;
    while (!self->heartbeatStop_.load()) {
        Sleep(500);
        ULONGLONG start = self->curStart_.load();
        if (!start) { lastBeat = 0; continue; }
        ULONGLONG now = GetTickCount64();
        // First heartbeat after 5 s on one action, then every 10 s: enough to prove
        // it is alive and name what it waits on, never a flood.
        ULONGLONG waited = now - start;
        if (waited >= 5000 && (lastBeat == 0 || now - lastBeat >= 10000)) {
            lastBeat = now;
            // Heartbeats show even with verbose off: a long action must never look hung.
            std::wstring beat = format(L"still running: %s (%s) - waiting on %s; Cancel stops "
                              L"cleanly after this action",
                              self->curId_, fmtDuration(waited).c_str(), self->curWait_);
            if (self->enabled_) self->emit(L"[v] " + beat); else self->log_.info(beat);
        }
    }
    return 0;
}

void VerboseRun::begin(bool enabled, int total, const LogFn& log,
                       const std::wstring& teeDir, const std::wstring& what) {
    enabled_ = enabled;
    total_ = total;
    done_ = 0;
    log_ = log;
    runStart_ = GetTickCount64();
    slowest_.clear();
    if (!enabled_) {
        heartbeatStop_.store(false);
        heartbeat_ = CreateThread(nullptr, 0, verboseHeartbeat, this, 0, nullptr);
        if (heartbeat_) SetThreadPriority(heartbeat_, THREAD_PRIORITY_BELOW_NORMAL);
        return;
    }
    if (!teeDir.empty()) {
        ensureDir(teeDir);
        teePath_ = teeDir + L"\\verbose-" + nowStamp() + L".log";
        // One-second stamp resolution: never overwrite a previous run's log.
        for (int n = 2; fileExists(teePath_); ++n)
            teePath_ = teeDir + L"\\verbose-" + nowStamp() + format(L"-%d.log", n);
        tee_ = CreateFileW(teePath_.c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr,
                           CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (tee_ != INVALID_HANDLE_VALUE) {
            const wchar_t bom = 0xFEFF;
            DWORD wrote = 0;
            WriteFile(tee_, &bom, sizeof(bom), &wrote, nullptr);
        } else {
            teePath_.clear();
        }
    }
    emit(format(L"[v] verbose run started: %s, %d action(s)%s", what.c_str(), total_,
                teePath_.empty() ? L"" : (L" - verbose log file: " + teePath_).c_str()));
    heartbeatStop_.store(false);
    heartbeat_ = CreateThread(nullptr, 0, verboseHeartbeat, this, 0, nullptr);
    if (heartbeat_) SetThreadPriority(heartbeat_, THREAD_PRIORITY_BELOW_NORMAL);
}

void VerboseRun::actionStart(const Action& a, int index) {
    wcsncpy(curId_, a.id.c_str(), 127);
    curId_[127] = 0;
    wcsncpy(curWait_, waitingOn(a).c_str(), 159);
    curWait_[159] = 0;
    curStart_.store(GetTickCount64());
    if (!enabled_) return;
    emit(format(L"[v] (%d/%d) start %s - %s", index, total_, a.id.c_str(), a.title.c_str()));
    emit(L"[v]       target: " + actionTarget(a));
}

void VerboseRun::actionDone(const Action& a, bool ok, ULONGLONG tookMs,
                            const std::wstring& status) {
    curStart_.store(0);
    ++done_;
    slowest_.push_back({a.id, tookMs});
    std::sort(slowest_.begin(), slowest_.end(),
              [](const Slow& x, const Slow& y) { return x.ms > y.ms; });
    if (slowest_.size() > 5) slowest_.resize(5);
    if (!enabled_) return;
    ULONGLONG elapsed = GetTickCount64() - runStart_;
    std::wstring eta = L"";
    if (done_ > 0 && total_ > done_) {
        ULONGLONG per = elapsed / (ULONGLONG)done_;
        eta = format(L", ETA %s", fmtDuration(per * (ULONGLONG)(total_ - done_)).c_str());
    }
    emit(format(L"[v] (%d/%d, %d%%) %s %s in %s%s%s", done_, total_,
                total_ ? done_ * 100 / total_ : 100, ok ? L"ok  " : L"FAIL", a.id.c_str(),
                fmtDuration(tookMs).c_str(), eta.c_str(),
                status.empty() ? L"" : (L" - " + status).c_str()));
}

void VerboseRun::note(const std::wstring& line) {
    if (enabled_) emit(L"[v] " + line);
}

void VerboseRun::summary(int applied, int failed, int skipped, bool cancelled) {
    curStart_.store(0);
    heartbeatStop_.store(true);
    if (heartbeat_) {
        WaitForSingleObject(heartbeat_, 2000);
        CloseHandle(heartbeat_);
        heartbeat_ = nullptr;
    }
    if (enabled_) {
        emit(format(L"[v] summary: applied=%d failed=%d skipped=%d%s, total %s",
                    applied, failed, skipped, cancelled ? L" (CANCELLED by user)" : L"",
                    fmtDuration(GetTickCount64() - runStart_).c_str()));
        if (!slowest_.empty() && slowest_[0].ms >= 1000) {
            std::wstring s = L"[v] slowest:";
            for (const auto& sl : slowest_)
                s += format(L" %s=%s;", sl.id.c_str(), fmtDuration(sl.ms).c_str());
            emit(s);
        }
        if (!teePath_.empty()) emit(L"[v] verbose log file: " + teePath_);
    }
    if (tee_ != INVALID_HANDLE_VALUE) {
        CloseHandle(tee_);
        tee_ = INVALID_HANDLE_VALUE;
    }
}

VerboseRun::~VerboseRun() {
    heartbeatStop_.store(true);
    if (heartbeat_) {
        WaitForSingleObject(heartbeat_, 2000);
        CloseHandle(heartbeat_);
    }
    if (tee_ != INVALID_HANDLE_VALUE) CloseHandle(tee_);
}

} // namespace ak
