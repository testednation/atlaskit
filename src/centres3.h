// AtlasKit 1.25.0 centres, round 3: Autoruns (live), driver & filter centre,
// crash centre, registry snapshot centre, exact diff preview, search /
// favourites / recent, custom profile builder. Same rules as centres.h:
// report/dry-run first where destructive, journalled mutations, write-ahead
// log trail, filter/driver changes reboot-deferred never live (1.24.1),
// clean-room documented behaviour only.
#pragma once
#include "atlas.h"
#include "centres.h"
#include "engine.h"
#include <set>

namespace ak {

// ---- 3. Autoruns centre (live) ----------------------------------------------
// Categories: logon (Run/RunOnce/Startup folders/Winlogon/AppInit/Active
// Setup), tasks, services, drivers, ifeo, wmi, browser, all.
// Rows: c1 category, c2 name, c3 state/publisher, c4 command/path.
// id encodes category|location|name for disable/enable/jump.
std::vector<CentreRow> scanAutorunsLive(const std::wstring& category, const LogFn& log);
// enable=false disables reversibly (journalled; driver/filter entries are
// reboot-deferred via 1.24.1 staging, never stopped live).
int setAutorunsLive(const std::vector<std::wstring>& ids, bool enable, bool dryRun,
                    Journal* j, const LogFn& log);
bool jumpToAutorunLocation(const std::wstring& id, std::wstring& status);

// ---- 4. Driver & filter centre ----------------------------------------------
// Kernel drivers + minifilters: name, path, version, signer, start, state,
// altitude where readable. Disable = reboot-deferred staging only.
std::vector<CentreRow> scanDrivers(const LogFn& log);
int setDriversDeferred(const std::vector<std::wstring>& names, bool disable, bool dryRun,
                       Journal* j, const LogFn& log);
bool exportDrivers(const std::vector<CentreRow>& rows, const std::wstring& path,
                   bool html, const LogFn& log);

// ---- 5. Crash centre ----------------------------------------------------------
// Bugcheck history (System event log 1001/41), minidump inventory, last
// AtlasKit log correlation, plain-language stop-code explanations.
std::vector<CentreRow> scanCrashes(const LogFn& log);
std::wstring stopCodeExplanation(const std::wstring& code);
// "Send this" bundle: crash summary + newest AtlasKit logs (+ dumps only when
// includeDumps). Stored-zip, no external dependency.
bool exportCrashBundle(const std::wstring& path, bool includeDumps, const LogFn& log);

// ---- 6. Registry snapshot centre ----------------------------------------------
// ERUNT-style hive backups with manifest + SHA-256. Restore is staged for
// reboot (pending-rename + one-shot verification task); loaded hives are
// never overwritten live.
std::vector<CentreRow> scanRegSnapshots(const LogFn& log);
int regSnapshotCreate(const std::wstring& name, bool dryRun, Journal* j, const LogFn& log);
int regSnapshotRestore(const std::wstring& id, bool dryRun, bool assumeYes,
                       Journal* j, const LogFn& log);
int regSnapshotDelete(const std::vector<std::wstring>& ids, bool dryRun,
                      Journal* j, const LogFn& log);
std::wstring regSnapshotDir();

// ---- 7. Exact diff preview ------------------------------------------------------
// Per-action concrete before -> after (registry old->new, service start
// old->new, task/appx/file/hosts changes, deferred-to-reboot marked).
std::wstring exactDiffText(const Manifest& m, const std::vector<const Action*>& sel,
                           const LogFn& log);
bool exportExactDiff(const Manifest& m, const std::vector<const Action*>& sel,
                     const std::wstring& path, bool html, const LogFn& log);

// ---- 8. Search + favourites + recent ---------------------------------------------
std::vector<CentreRow> searchActions(const Manifest& m, const std::wstring& query,
                                     const std::wstring& chip, const LogFn& log);
std::set<std::wstring> favouriteIds();
bool toggleFavourite(const std::wstring& actionId, bool& nowFavourite);
std::vector<CentreRow> recentApplied(const Manifest& m, const LogFn& log);

// ---- 9. Custom profile builder -----------------------------------------------------
// Save a selection as a named .conf in the profiles drop-in dir (appears in
// the profile list next launch) and/or a single-file .akprofile bundle
// (stored zip: profile .conf + README). Import validates + installs it.
bool saveCustomProfile(const Manifest& m, const std::vector<const Action*>& sel,
                       const std::wstring& name, const std::wstring& bundlePath,
                       const LogFn& log);
int importCustomProfile(const std::wstring& bundleOrConf, bool dryRun, const LogFn& log);
std::wstring customProfileDir();

} // namespace ak
