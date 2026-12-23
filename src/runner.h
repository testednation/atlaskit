// AtlasKit run machinery: cooperative cancel, below-normal worker priority,
// heartbeat, and (1.24.1) one crash-resilient write-ahead run log.
//
// The log file is the BSOD trail: BEFORE each action runs a START line is
// appended and FlushFileBuffers() forces it to disk; after the action a
// DONE/FAIL line is appended and flushed again. A clean finish writes a
// CLEAN EXIT footer. If the machine blue-screens (user report Dec 21 2026:
// 0x7E SYSTEM_THREAD_EXCEPTION_NOT_HANDLED, the classic driver/filter
// service-start fault), the next launch finds a log with no footer and can
// name the last action that started. Verbose detail goes into the SAME file
// (the old verbose-<stamp>.log tee is merged into atlaskit-<stamp>.log), so
// one file tells the whole story. Verbose off still logs START/DONE lines.
#pragma once
#include "atlas.h"
#include <atomic>
#include <mutex>

namespace ak {

extern std::atomic<bool> g_cancelRun;
inline bool cancelRequested() { return g_cancelRun.load(); }
inline void requestCancel() { g_cancelRun.store(true); }
inline void clearCancel() { g_cancelRun.store(false); }

void lowerThreadPriority();
void yieldBetweenActions();
std::wstring actionTarget(const Action& a);
std::wstring waitingOn(const Action& a);

// ---- BSOD-risk audit (1.24.1, after a reported 0x7E) -----------------------
// True for actions that can plausibly fault a system thread or break the
// next boot when applied live: driver/filter service start-type changes
// (WdFilter/WdBoot/WdNisDrv class), stopping/disabling running filter
// drivers, BCD, HVCI/core-isolation, ETW/EventLog teardown, Defender
// scanning removal, DirectIO driver-adjacent settings, memory-management
// kernel values, boot=risky. `why` (optional) gets the class name.
bool bsodRiskyAction(const Action& a, std::wstring* why = nullptr);
// Stable partition: ordinary actions first (original order), BSOD-risky last,
// so the journal + log cover everything else before the risky batch and a
// checkpoint line is flushed immediately before it. Returns risky count.
int orderRiskyLast(std::vector<const Action*>& sel);

// ---- Run-log options (GUI checkbox / CLI flags, one global) ----------------
// logFile: -1 = auto (setting, default on), 0 = explicitly off (--no-log /
// checkbox unticked), 1 = on. Risky/preset runs force the log ON regardless
// of 0: --no-log cannot override the BSOD trail for those runs.
struct RunLogOptions {
    int logFile = -1;
    std::wstring explicitPath;  // --log-file PATH (file, or folder)
    std::wstring context;       // e.g. "preset noscan", "group anc-ntfs"
    bool presetRun = false;
    std::vector<std::wstring> skipIds;  // --skip-action / resume-skip-last
};
void setRunLogOptions(const RunLogOptions& o);
RunLogOptions runLogOptions();
bool runLogWanted(bool riskyRun);          // resolve auto/setting/flags
std::wstring runLogDir();                  // dataDir()\journal
std::wstring plannedRunLogPath();          // where the next auto log will go (UI)

// ---- Incomplete-run detection ----------------------------------------------
struct LastRunInfo {
    bool found = false;
    bool clean = false;        // CLEAN EXIT footer present
    bool dismissed = false;
    std::wstring logPath, journalPath, what, startedAt, context;
    std::wstring lastActionId, lastTitle, lastTarget, lastStartAt;
    int lastSeq = 0, total = 0;
    std::vector<std::wstring> selection;  // action ids recorded in header
};
// Newest atlaskit-*.log in dir (default runLogDir()); a file path is also
// accepted (tests / --last-run PATH).
LastRunInfo inspectLastRun(const std::wstring& pathOrDir = L"");
void dismissLastRun(const LastRunInfo& info);
// Human guidance shared by CLI --last-run and the GUI dialog.
std::wstring lastRunReport(const LastRunInfo& info);

// Live verbose + write-ahead run log. Screen behaviour is the 1.22 verbose
// mode; the file behaviour above runs whenever the log toggle resolves on,
// verbose or not.
class VerboseRun {
public:
    void begin(bool verbose, int total, const LogFn& log, const std::wstring& teeDir,
               const std::wstring& what);
    void beginEx(bool verbose, int total, const LogFn& log, const std::wstring& teeDir,
                 const std::wstring& what, const std::wstring& journalPath,
                 const std::vector<const Action*>& selection, bool riskyRun,
                 const std::wstring& headerExtra = L"");
    void actionStart(const Action& a, int index);   // write-ahead, flushed
    void actionDone(const Action& a, bool ok, ULONGLONG tookMs,
                    const std::wstring& status);   // flushed
    void stepStart(const std::wstring& id, const std::wstring& title,
                   const std::wstring& target);
    void stepDone(const std::wstring& id, bool ok, ULONGLONG tookMs,
                  const std::wstring& status);
    void note(const std::wstring& line);        // file always, screen if verbose
    void checkpoint(const std::wstring& line);  // file + screen, flushed
    void summary(int applied, int failed, int skipped, bool cancelled);
    bool enabled() const { return verbose_; }
    bool logFileOn() const { return tee_ != INVALID_HANDLE_VALUE; }
    const std::wstring& teePath() const { return teePath_; }
    ~VerboseRun();

private:
    void emit(const std::wstring& line, bool toScreen);
    void fileLine(const std::wstring& line);    // append + FlushFileBuffers
    bool verbose_ = false;
    bool begun_ = false, finished_ = false;
    int total_ = 0;
    int done_ = 0;
    ULONGLONG runStart_ = 0;
    LogFn log_;
    std::wstring teePath_, journalPath_;
    HANDLE tee_ = INVALID_HANDLE_VALUE;
    std::mutex mu_;
    std::atomic<ULONGLONG> curStart_{0};
    std::atomic<bool> heartbeatStop_{false};
    HANDLE heartbeat_ = nullptr;
    wchar_t curId_[128] = {0};
    wchar_t curWait_[160] = {0};
    struct Slow { std::wstring id; ULONGLONG ms = 0; };
    std::vector<Slow> slowest_;
    friend DWORD WINAPI verboseHeartbeat(void* p);
};

// Active-run helpers so centres/offline/multi-user loops can leave the same
// write-ahead trail without threading a VerboseRun through every signature.
void runLogNote(const std::wstring& line);
void runLogCheckpoint(const std::wstring& line);
void runLogStepStart(const std::wstring& id, const std::wstring& title,
                     const std::wstring& target);
void runLogStepDone(const std::wstring& id, bool ok, ULONGLONG tookMs,
                    const std::wstring& status);
std::wstring activeRunLogPath();
// Mirror a screen log line into the active run log (centres trail).
void runLogMirror(int level, const std::wstring& msg);

} // namespace ak
