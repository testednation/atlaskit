// AtlasKit 1.23.0 centres: tile-app restore, startup manager, cleanup centre,
// registry orphan cleaner, services intelligent configurator, context-menu
// manager, settings export/import, RAM watcher + automation switches.
// Clean-room equivalents of public Win 10 Tweaker category descriptions;
// no Win 10 Tweaker code, text or assets were used. Everything destructive is
// report/dry-run-first, journalled where the journal can express it, honours
// the shared cancel flag, and is meant to run on the worker thread / CLI
// below-normal priority so the machine stays usable.
#pragma once
#include "atlas.h"
#include "engine.h"
#include <set>

namespace ak {

// One row in a centre list (GUI) / one line in a CLI report.
struct CentreRow {
    std::wstring id;        // stable selector
    std::wstring c1, c2, c3, c4;  // display columns
    std::wstring detail;    // hover/detail text (command, path, publisher...)
    bool checked = false;   // GUI tick default
    bool actionable = true; // false = report-only row (e.g. files truly gone)
    ULONGLONG bytes = 0;    // cleanup categories: reclaimable size
};

std::wstring fmtBytes(ULONGLONG b);

// ---- 1. Tile-app restore -------------------------------------------------
// Lists tile apps AtlasKit knows about (manifest appx actions) plus whatever
// is staged/provisioned on the machine, with state: installed, staged
// (files present, re-registerable), provisioned-only, or gone (Store only).
std::vector<CentreRow> scanAppRestore(const Manifest& m, const LogFn& log);
// Restore ticked ids (or all restorable when ids empty and all=true).
// dryRun reports only. Returns 0 ok, 3 some failed, 2 usage/admin.
int restoreApps(const Manifest& m, const std::vector<std::wstring>& ids, bool all,
                bool dryRun, Journal* j, const LogFn& log);
// Store / winget recovery path for when package files are truly gone.
int storeRecovery(bool dryRun, const LogFn& log);

// ---- 2. Startup manager --------------------------------------------------
// Run/RunOnce (HKLM/HKCU/WOW6432 + AutorunsDisabled), Startup folders,
// logon scheduled tasks, auto-start services summary.
std::vector<CentreRow> scanStartup(const LogFn& log);
// selector = CentreRow.id. enable=false disables reversibly, true re-enables.
bool setStartupEnabled(const std::wstring& selector, bool enable, bool dryRun,
                       Journal* j, std::wstring& status);
// Add a startup entry: Run key normally, or an elevated logon scheduled task
// (highest privileges) when elevated; delaySecs applies to the task form.
bool addStartupEntry(const std::wstring& name, const std::wstring& command, bool elevated,
                     int delaySecs, bool dryRun, Journal* j, std::wstring& status);
// Open the entry's location (Explorer folder / registry key / Task Scheduler).
bool jumpToStartupLocation(const std::wstring& selector, std::wstring& status);

// ---- 3. Cleanup centre ---------------------------------------------------
// Selectable categories with size preview. Scan measures only; clean deletes
// only the ticked category ids, junction-safe, journalled.
std::vector<CentreRow> scanCleanupCentre(const LogFn& log);
int cleanCleanupCentre(const std::vector<std::wstring>& ids, bool dryRun,
                       Journal* j, const LogFn& log);

// ---- 4. Registry orphan cleaner (report-first, conservative) ------------
// Invalid uninstall entries, stale App Paths, MUI cache for missing binaries,
// dead COM InprocServer32 paths, missing shared-DLL refcounts.
std::vector<CentreRow> scanRegOrphans(const LogFn& log);
// Exports a .reg backup of every ticked item first, then deletes only ticked.
// backupPathOut receives the .reg path (undo = import it / journal entry).
int cleanRegOrphans(const std::vector<std::wstring>& ids, bool dryRun,
                    Journal* j, std::wstring& backupPathOut, const LogFn& log);

// ---- 5. Services intelligent configurator --------------------------------
struct SvcAutoResult {
    std::wstring preset;          // gaming | office | dev | maximum
    std::wstring signals;         // human-readable detected usage signals
    std::vector<const Action*> actions;  // service actions to apply
    std::vector<CentreRow> diff;  // service-by-service diff vs current state
};
SvcAutoResult svcAutoRecommend(const Manifest& m, const LogFn& log);

// ---- 7. Context-menu manager ---------------------------------------------
// Rows for the w10t-context-menu actions with live on/off state read back
// from the registry (verify= where present, target presence otherwise).
std::vector<CentreRow> scanContextMenu(const Manifest& m, const LogFn& log);
// Apply (on=true) or revert (on=false, journal-guided where possible; reg
// actions revert by deleting/restoring via a fresh journal entry) ticked ids.
int setContextMenu(const Manifest& m, const std::vector<std::wstring>& ids, bool on,
                   bool dryRun, Journal* j, const LogFn& log);

// ---- 8. Settings export/import -------------------------------------------
// Portable .aksettings file: selections (checked on/off), applied-state
// (verify-holding actions), preferences, Win10Tweaker-category grouping.
bool exportSettings(const Manifest& m, const std::wstring& path,
                    const std::set<std::wstring>& checkedOn,
                    const std::set<std::wstring>& checkedOff, const LogFn& log);
struct SettingsImport {
    bool ok = false;
    std::vector<std::wstring> tickOn, tickOff;   // ids to load into checklist
    std::vector<CentreRow> diff;                  // preview vs this machine
    std::wstring summary;
};
SettingsImport previewImportSettings(const Manifest& m, const std::wstring& path,
                                     const LogFn& log);
// Apply whitelisted preference lines from a settings file (on/off only).
int applySettingsPreferences(const std::wstring& path, const LogFn& log);

// ---- 6b. RAM watcher + automation ----------------------------------------
// Register/unregister the tray-less RAM watcher (HKCU Run entry running
// --ram-watch-loop with a ceiling; off by default, nothing installed until
// asked). Scheduled auto-cleanup task creator (weekly, silent /clean).
bool setRamWatcher(bool on, ULONGLONG ceilingMB, bool dryRun, Journal* j,
                   std::wstring& status);
bool ramWatcherRegistered(ULONGLONG& ceilingOut);
int ramWatchLoop(ULONGLONG ceilingMB, const LogFn& log);  // until cancelled
bool setAutoCleanupTask(bool on, const std::wstring& weeklyTime, bool dryRun,
                        Journal* j, std::wstring& status);
// Silent automation: /clean = cleanup-centre safe categories, /kill = RAM trim.
int automationClean(bool dryRun, const LogFn& log);
int automationKill(bool dryRun, const LogFn& log);

} // namespace ak
