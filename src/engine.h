// Engine: preview → apply → journal → undo. One place owns mutation policy so the GUI
// and the CLI cannot disagree.
#pragma once
#include "atlas.h"

namespace ak {

// Progress for a pass that can take a while (cleanup walks every disabled service): done/total.
// Optional everywhere - the GUI turns it into the progress bar, the CLI into verbose lines.
using ProgressFn = std::function<void(int, int)>;

struct JournalEntry {
    std::wstring kind;   // reg | svc | file | dir | appx | task | power | proc
    std::wstring a, b, c, d;   // dir entries put "link" in d when the path was a junction/symlink
};

class Journal {
public:
    bool open(const std::wstring& path);
    void add(const JournalEntry& e);
    void flush();
    void close();
    const std::wstring& path() const { return path_; }
    static bool load(const std::wstring& path, std::vector<JournalEntry>& out);
    static std::wstring latestPath();

private:
    HANDLE h_ = INVALID_HANDLE_VALUE;
    std::wstring path_;
};

// A service whose start type is already Disabled — the cleanup candidate set.
struct DisabledService {
    std::wstring name, displayName, imagePath, imageFile;
    bool fileExists = false;
    bool fileBusy = false;   // another service (not being deleted) uses the same binary
    bool systemFile = false; // the binary lives under %WINDIR%
};

// How far the cleanup pass may go with binaries.
enum CleanupFiles {
    CLEANUP_SERVICES_ONLY = 0, // leave every file alone
    CLEANUP_FILES_SAFE,        // delete binaries outside %WINDIR% only
    CLEANUP_FILES_ALL,         // also delete Windows-owned binaries (explicit opt-in)
};

struct CleanupStats {
    int deleted = 0, failed = 0, filesDeleted = 0, filesKept = 0, skipped = 0;
    int filesLocked = 0;    // held open by some process and left alone
    int lockersClosed = 0;  // processes that were asked to close, or killed, to free a file
    int filesDeferred = 0;  // queued for deletion at the next reboot
};

// How far the cleanup pass may go. Files a process still holds open are the normal reason a
// delete fails, so the two switches that deal with them are part of the same decision.
struct CleanupOptions {
    CleanupFiles files = CLEANUP_FILES_SAFE;
    bool closeLockers = false;  // ask programs holding a target file to close
    bool forceClose = false;    // terminate whatever refuses (implies closeLockers)
    bool deferReboot = true;    // a file that stays locked gets deleted at the next boot
};

// Finish what a cleanup can leave behind: a Disabled service whose binary no longer exists can
// never start, and Windows writes some of those records back after the binary was deleted
// (WSearch does it). Removing them is journaled as "svcdel" like any other removal. With dryRun
// nothing is touched and the records are only listed. Returns how many were removed (or would
// be, in a dry run), or -1 when the service list cannot be read.
int repairDeadRecords(Journal& j, CleanupStats& stats, LogFn log, bool dryRun);

// One process holding a file open, as reported by the Restart Manager.
struct Locker {
    DWORD pid = 0;
    std::wstring app;   // display name, e.g. "Notepad"
    std::wstring exe;   // full image path when it can be resolved
    bool critical = false;  // part of the OS: never closed, never killed
    bool service = false;
};

class Engine {
public:
    explicit Engine(const LogFn& log) : log_(log) {}

    // Human-readable "what will happen" for the preview pane.
    std::wstring preview(const Action& a);

    // Execute one action, appending restore data to `j`. Returns false on failure and
    // fills `status` with the reason. Never throws.
    bool apply(const Action& a, Journal& j, std::wstring& status);

    // Post-condition check for verify= fields.
    bool verify(const Action& a, std::wstring& status);

    bool createRestorePoint(const std::wstring& desc);
    bool winReAvailable(std::wstring& detail);

    // Services that are already Disabled, with the binary each one points at.
    void scanDisabledServices(std::vector<DisabledService>& out);

    // Remove every Disabled service (never boot/system start, never a core service).
    // The options decide whether the binary goes with it and what happens to a file that a
    // process still holds open. Returns false only when something that was attempted failed.
    bool deleteDisabledServices(Journal& j, const CleanupOptions& opt, CleanupStats& stats,
                                ProgressFn progress = nullptr);

    // Undo a journal file (reverse order).
    bool undo(const std::wstring& journalPath, int& restored, int& failed, int& irreversible);

private:
    // Stored BY VALUE on purpose. Callers in the GUI build the callback inline
    // (Engine e(LogFn{uiLog})), so a reference member bound to that temporary dangles the
    // moment the statement ends: the first log call - or the by-value LogFn copy into
    // removeDisabledServices - then read freed memory (0xc0000005 in the GUI cleanup).
    LogFn log_;
};

// A process holding a file we are about to delete, or the image name of a PID.
std::wstring exePathOfPid(DWORD pid);

// per-kind executors (act_reg.cpp / act_svc.cpp / act_appx.cpp / act_misc.cpp)
bool execReg(const Action& a, Journal& j, std::wstring& status);
bool execSvc(const Action& a, Journal& j, std::wstring& status);
// Start type (")./manual/disabled/auto/boot/...") and state ("running"/"stopped"/"absent").
bool queryService(const std::wstring& name, std::wstring& startOut, std::wstring& stateOut);
bool execTask(const Action& a, Journal& j, std::wstring& status);
bool execAppx(const Action& a, Journal& j, std::wstring& status);
bool execAppxProv(const Action& a, Journal& j, std::wstring& status);
bool execFileAction(const Action& a, Journal& j, std::wstring& status);
// True when the action names a junction/symlink right now. Read it BEFORE applying: afterwards the
// link is gone and no surface can tell it apart from an ordinary folder.
bool targetIsLink(const Action& a);
bool execPower(const Action& a, Journal& j, std::wstring& status);
bool execProc(const Action& a, Journal& j, std::wstring& status);
bool execRun(const Action& a, Journal& j, std::wstring& status);
bool execFeature(const Action& a, Journal& j, std::wstring& status);
bool execRestore(const Action& a, Journal& j, std::wstring& status);
bool execIfeo(const Action& a, Journal& j, std::wstring& status);
bool execHosts(const Action& a, Journal& j, std::wstring& status);
bool removeHostsEntry(const std::wstring& domain, const std::wstring& ip, std::wstring& status);
bool hostsHasEntry(const std::wstring& domain);
std::wstring hostsFilePath();

// Discovery + removal of already-disabled services (act_cleanup.cpp)
bool listDisabledServices(std::vector<DisabledService>& out, std::wstring& status);
bool removeDisabledServices(Journal& j, const CleanupOptions& opt, CleanupStats& stats, LogFn log,
                            ProgressFn progress = nullptr);

// Who holds a file open, and closing them (act_lock.cpp — Restart Manager).
bool findLockers(const std::vector<std::wstring>& paths, std::vector<Locker>& out,
                 std::wstring& status);
// Ask/kill the holders of `paths`. Returns the number of processes that went away.
int closeFileLockers(const std::vector<std::wstring>& paths, const CleanupOptions& opt,
                     Journal& j, CleanupStats& stats, LogFn log);
// DeleteFile with ACL fallback, locker handling and the reboot queue. `detail` explains the
// outcome in one line for the log.
enum DelOutcome { DEL_DONE = 0, DEL_HELD, DEL_FAILED, DEL_DEFERRED };
DelOutcome deleteFileForced(const std::wstring& path, const CleanupOptions& opt, Journal& j,
                            CleanupStats& stats, LogFn log, std::wstring& detail);
// --locktest: prove the locker path end to end with a child process holding a temp file.
int runLockTest(const LogFn& log, bool force);
// Take one path back out of the pending-rename (delete at boot) queue.
bool cancelPendingDelete(const std::wstring& path, std::wstring& status);
bool recreateService(const std::wstring& name, const std::wstring& start,
                     const std::wstring& imagePath, const std::wstring& display,
                     std::wstring& status);
std::wstring ifeoKeyPath(const std::wstring& image);

// TrustedInstaller impersonation (ti.cpp): lets protected HKLM keys and files be written.
bool acquireTrustedInstaller(std::wstring& detail);
void releaseTrustedInstaller();
bool impersonatingTrustedInstaller();
void suspendTrustedInstaller();   // back to the caller token (HKCU writes)
void resumeTrustedInstaller();

// helpers shared by executors
std::wstring regReadString(const std::wstring& fullPath, const std::wstring& value, bool& present);
bool regWrite(const std::wstring& fullPath, const std::wstring& value, const std::wstring& type,
              const std::wstring& data, Journal* j, std::wstring& status);
bool isAdmin();
std::wstring expandEnv(const std::wstring& in);
bool pathBootCritical(const std::wstring& path);
bool pathAllowedForDelete(const std::wstring& path, std::wstring& why);

// ACL fallback (acl.cpp): take ownership + grant Administrators when a write is denied.
bool grantAdminRegAccess(const std::wstring& rootName, const std::wstring& sub,
                         std::wstring& status);
// Same, for every key in the subtree: RegDeleteTreeW needs DELETE on the children too.
bool grantAdminRegAccessTree(const std::wstring& rootName, const std::wstring& sub,
                             std::wstring& status);
bool grantAdminFileAccess(const std::wstring& path, std::wstring& status);

// Drift check (driftcheck.cpp): a scheduled task that re-runs every verify= and appends the
// result to %ProgramData%\AtlasKit\drift.log. It is the machine-side version of --snapshot.
bool installDriftCheck(bool on, const std::wstring& dailyTime, std::wstring& status);
std::wstring driftCheckTaskName();

// --diagnose (diag.cpp): read-only report of what is actually costing this machine time -
// autostart services whose binary is gone, failed service starts, drivers that will not
// load, DCOM timeouts and the manifest's own drift. Returns the number of findings.
int runDiagnose(const Manifest& m, const LogFn& log);
// GUI entry point (ui_main.cpp). --ui-probe reaches it from the CLI to dump the tooltips.
int runGui(HINSTANCE inst, const Manifest& m, const LogFn* sharedLog);

} // namespace ak


