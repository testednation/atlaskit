// AtlasKit 1.24.0 centres, round 2: offline image mode, multi-user apply,
// self-update checker, restore-point manager, scheduled-tasks centre,
// firewall + hosts centre, disk space analyzer, privacy dashboard + HTML
// report. Same rules as centres.h: report/dry-run first where destructive,
// journalled mutations, shared cancel flag, worker-thread friendly, clean-room.
#pragma once
#include "atlas.h"
#include "centres.h"
#include "engine.h"

namespace ak {

// ---- 1. Offline image mode ------------------------------------------------
// Apply profile actions into a mounted Windows image (LiteOS/StarPE ISO work,
// WinPE rescue): hives loaded under temp keys, HKLM/HKCU targets translated,
// service Start values, task files, hosts block, provisioned-app removal
// written as an offline DISM manifest. Host registry is never touched.
struct OfflineInfo {
    bool ok = false;
    std::wstring root;        // image root, e.g. D:\  (contains Windows\)
    std::wstring winDir;      // root\Windows
    std::wstring product;     // best-effort, from offline SOFTWARE hive when readable
    std::vector<std::wstring> users;  // profile folder names with NTUSER.DAT
    std::wstring why;         // refusal reason when !ok
};
OfflineInfo inspectOfflineImage(const std::wstring& dir);
// dryRun=true (default posture): full report, nothing written, hives not loaded.
// apply: backup hive copies first, load, write, unload; journal records backup dir.
int offlineApply(const Manifest& m, const std::vector<const Action*>& sel,
                 const std::wstring& dir, bool dryRun, bool includeRed,
                 Journal* j, const LogFn& log);
// Restore hive backup copies written by offlineApply (image must not be booted).
int offlineUndo(const std::wstring& backupDir, const LogFn& log);
// WinPE detection + candidate Windows installs on other drives.
bool runningInWinPE();
std::vector<std::wstring> detectOfflineInstalls(const LogFn& log);

// ---- 2. Multi-user apply ---------------------------------------------------
// HKCU reg/regkey actions applied to every user hive (ProfileList + Default),
// loaded under HKU temp keys, journalled per user, reported per user.
struct UserHive { std::wstring name; std::wstring ntuserPath; bool isDefault = false; };
std::vector<UserHive> listUserHives(const LogFn& log);
int applyAllUsers(const Manifest& m, const std::vector<const Action*>& sel, bool dryRun,
                  Journal* j, const LogFn& log);
// Undo an all-users journal: reloads the hives so HKU journal entries resolve.
int undoAllUsers(const std::wstring& journalPath, const LogFn& log);

// ---- 3. Self-update checker -------------------------------------------------
struct UpdateInfo {
    bool reachable = false;
    bool newer = false;
    std::wstring latestTag;     // e.g. v1.24.0
    std::wstring releaseName;
    std::wstring notes;         // release description (changelog summary source)
    std::wstring setupUrl, zipUrl;
    std::wstring setupSha256, zipSha256;  // parsed from notes when present
    std::wstring error;         // clean offline/error message
};
UpdateInfo checkForUpdate(const LogFn& log);
// Download only on explicit request; verifies size + SHA-256 when known.
// Returns downloaded path or empty. Never launches anything.
std::wstring downloadUpdate(const UpdateInfo& info, bool wantSetup,
                            const std::wstring& destDir, const LogFn& log);
int compareVersions(const std::wstring& a, const std::wstring& b); // <0,0,>0

// ---- 4. Restore-point manager ----------------------------------------------
std::vector<CentreRow> scanRestorePoints(const LogFn& log);
int createNamedRestorePoint(const std::wstring& name, bool dryRun, const LogFn& log);
// Delete ticked shadow ids; keepNewest spares the newest point even if ticked.
int deleteRestorePoints(const std::vector<std::wstring>& ids, bool keepNewest,
                        bool dryRun, Journal* j, const LogFn& log);
int restoreStorageReport(const LogFn& log);          // used/max per volume
int setRestoreMaxStorage(const std::wstring& drive, const std::wstring& maxSize,
                         bool dryRun, const LogFn& log);
int setSystemProtection(const std::wstring& drive, bool on, bool dryRun,
                        const LogFn& log);

// ---- 5. Scheduled-tasks centre ---------------------------------------------
// Rows: id = task path, c2 = state, c3 = last/next run, c4 = action summary.
// Telemetry/CEIP tasks are flagged in detail and pre-ticked for one-click disable.
std::vector<CentreRow> scanTasksCentre(const LogFn& log);
// mode: disable | enable | run. XML backup exported before disable/enable.
int setTasksState(const std::vector<std::wstring>& ids, const std::wstring& mode,
                  bool dryRun, Journal* j, const LogFn& log);
bool isTelemetryTask(const std::wstring& taskPath);

// ---- 6. Firewall + hosts centre ---------------------------------------------
// Rows mix AtlasKit block rules (id fw:<name>) and hosts entries (id hosts:<domain>)
// plus summary rows. Primary = remove ticked, secondary = add block (GUI prompts).
std::vector<CentreRow> scanFirewallHosts(const LogFn& log);
int removeFirewallRules(const std::vector<std::wstring>& names, bool dryRun,
                        Journal* j, const LogFn& log);
int addFirewallBlock(const std::wstring& exePath, bool dryRun, Journal* j,
                     const LogFn& log);
int removeHostsDomains(const std::vector<std::wstring>& domains, bool dryRun,
                       Journal* j, const LogFn& log);
// Hosts audit: duplicates/conflicts + telemetry block state. Returns findings.
int auditHostsFile(const LogFn& log);
// Backup copy of hosts before any centre edit; returns backup path or empty.
std::wstring backupHostsFile(const LogFn& log);

// ---- 7. Disk space analyzer --------------------------------------------------
// Scan on worker thread; rows = biggest folders/files (top 100) + extension
// summary rows. Delete ticked only via explicit call (Recycle Bin where possible).
struct DiskScan {
    std::vector<CentreRow> rows;
    ULONGLONG totalBytes = 0;
    int files = 0, folders = 0;
};
DiskScan scanDiskUsage(const std::wstring& dir, const LogFn& log);
int deleteDiskItems(const std::vector<std::wstring>& paths, bool dryRun,
                    Journal* j, const LogFn& log);
bool exportDiskReport(const DiskScan& scan, const std::wstring& dir,
                      const std::wstring& path, const LogFn& log);

// ---- 8. Privacy dashboard + HTML report --------------------------------------
// Rows from runSpyVerify: id = fix group hint, c2 = PASS/LEAK, category in c3.
std::vector<CentreRow> scanPrivacyDashboard(const LogFn& log, int& scorePct);
// Self-contained HTML report: privacy score/categories + manifest applied-state
// summary + recent journal outcomes. No external assets, no scripts.
bool writeHtmlReport(const Manifest& m, const std::wstring& path, const LogFn& log);


// ---- 9. Mark of the Web / no-scanning presets (1.24 user additions) --------
// Beginner toggle "Disable Mark of the Web blocking (Winaero-style)": the
// shell-policy openfile+motw actions plus elevate.conf's Zones\3 1806.
// Existing targets are referenced, never duplicated in profiles.
bool isMotwToggleAction(const Action& a);
// Master preset "Remove all scanning & logging (Windows + browsers)":
// every noscan-* action plus the curated existing equivalents that were
// diffed out of noscan.conf as duplicates (Defender/SmartScreen/telemetry/
// Edge equivalents already living in other profiles).
bool isNoscanPresetAction(const Action& a);
// Preset "Relax Code Signing Policies": codesign-driver + codesign-user plus
// curated PowerShell/signature-prompt/BCD signing actions (referenced, not duplicated).
bool isCodesignPresetAction(const Action& a);
// Remove Zone.Identifier ADS (Mark of the Web) from a file, or a folder
// (recursive optional). Dry-run reports first. NOT undoable: the stream
// contents are gone; journal records what was stripped for audit only.
int stripMotw(const std::wstring& path, bool recursive, bool dryRun,
              Journal* j, const LogFn& log);

} // namespace ak
