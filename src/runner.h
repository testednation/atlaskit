// AtlasKit 1.22.0: shared run machinery so a long pass never freezes the machine or
// looks hung - cooperative cancel, below-normal worker priority, a heartbeat that names
// what a long action is waiting on, and a live verbose log (GUI + CLI) teed to a file.
#pragma once
#include "atlas.h"
#include <atomic>

namespace ak {

// Cooperative cancellation for the current run. The GUI Cancel button and Ctrl+C in the
// CLI set it; loops check it between actions, so the journal always stays valid and a
// partial run is reported as partial, never as done.
extern std::atomic<bool> g_cancelRun;
inline bool cancelRequested() { return g_cancelRun.load(); }
inline void requestCancel() { g_cancelRun.store(true); }
inline void clearCancel() { g_cancelRun.store(false); }

// Put the calling (worker) thread below normal priority and, where the OS allows it,
// into background I/O priority, so applying hundreds of tweaks leaves the desktop
// usable. Safe to call on any thread; failures are ignored (priority is a courtesy,
// not a correctness requirement).
void lowerThreadPriority();

// Yield briefly between actions so the shell and other apps get CPU/IO slices even
// when every action is a fast registry write. Cheap: only sleeps when the run has
// been going flat-out for a while.
void yieldBetweenActions();

// One-line description of the concrete target an action touches (log form).
std::wstring actionTarget(const Action& a);
// What a slow action of this kind is typically waiting on, for heartbeat lines.
std::wstring waitingOn(const Action& a);

// Live verbose run log. When enabled: action start (id/title/target) BEFORE it runs,
// finish with result + elapsed, running count/percent/ETA, heartbeat lines while a
// single action runs long, and an end-of-run summary with the slowest actions.
// Every verbose line is also teed to a timestamped file next to the journal.
// When disabled every method is a no-op and behaviour is the old concise log.
class VerboseRun {
public:
    // log: where lines go (GUI log via PostMessage, or CLI stdout). teeDir: directory
    // for the timestamped verbose file (usually the journal directory); empty = no tee.
    void begin(bool enabled, int total, const LogFn& log, const std::wstring& teeDir,
               const std::wstring& what);
    void actionStart(const Action& a, int index);          // 1-based index of total
    void actionDone(const Action& a, bool ok, ULONGLONG tookMs, const std::wstring& status);
    void note(const std::wstring& line);                   // free-form verbose line
    void summary(int applied, int failed, int skipped, bool cancelled);
    bool enabled() const { return enabled_; }
    const std::wstring& teePath() const { return teePath_; }
    // Heartbeat thread plumbing (started by begin(), stopped by summary()/destructor).
    ~VerboseRun();

private:
    void emit(const std::wstring& line);
    bool enabled_ = false;
    int total_ = 0;
    int done_ = 0;
    ULONGLONG runStart_ = 0;
    LogFn log_;
    std::wstring teePath_;
    HANDLE tee_ = INVALID_HANDLE_VALUE;
    // Current action, read by the heartbeat thread.
    std::atomic<ULONGLONG> curStart_{0};
    std::atomic<bool> heartbeatStop_{false};
    HANDLE heartbeat_ = nullptr;
    wchar_t curId_[128] = {0};
    wchar_t curWait_[160] = {0};
    struct Slow { std::wstring id; ULONGLONG ms = 0; };
    std::vector<Slow> slowest_;
    friend DWORD WINAPI verboseHeartbeat(void* p);
};

} // namespace ak
