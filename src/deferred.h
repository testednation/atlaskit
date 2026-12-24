// AtlasKit 1.24.1: reboot-deferred filter/driver work.
// User follow-up Dec 21 2026 (after a 0x7E BSOD): "possible to have all the
// filter stuff done and the driver removed on reboot with clear info shown?"
// Two-phase removal (1.26.0, user Dec 22: "disable the driver/filter and
// only remove it once booted"): phase 1 sets Start=Disabled only
// (journalled); nothing is queued in PendingFileRenameOperations and no
// key is deleted at boot. Phase 2 runs post-boot via the labelled
// AtlasKit-DeferredCleanup SYSTEM task (delayed), verifies the driver/
// filter is NOT loaded, and only then deletes key + file (quarantined
// copy kept). Still loaded = abort, keep staged, retry next boot
// (bounded). Plan shown before apply; banner until verified.
#pragma once
#include "atlas.h"
#include "engine.h"

namespace ak {

enum DeferClass { DEFER_LIVE = 0, DEFER_REBOOT = 1, DEFER_CANNOT = 2 };
// Classification + one-line "what happens at reboot" explanation.
DeferClass deferClass(const Action& a, std::wstring* rebootEffect = nullptr);
// Stage one DEFER_REBOOT action instead of executing it live. Journals the
// old value, appends to deferred.tsv, logs DEFERRED-REBOOT (write-ahead).
bool stageDeferred(const Action& a, Journal& j, const std::wstring& journalPath,
                   std::wstring& status);

struct DeferredEntry {
    std::wstring stamp, actionId, kind, target, detail, journalPath;
    long long bootEpoch = 0;  // boot time when staged (verify after reboot)
};
std::vector<DeferredEntry> deferredEntries();
std::wstring deferredStatePath();
// Human plan lines for confirm dialogs / dry-run (empty when none deferred).
std::wstring deferredPlanText(const std::vector<const Action*>& sel);
int deferredCount(const std::vector<const Action*>& sel);
int cannotDeferCount(const std::vector<const Action*>& sel);
// --deferred list|cancel|run-now. List shows phase per item; cancel
// restores Start values and clears staging; run-now attempts phase 2
// with the same not-loaded verification (refuses if loaded).
int runDeferredCommand(const std::wstring& mode, const LogFn& log);
// On launch: if entries were staged before this boot, verify each and
// report; verified entries are cleared, failures stay listed. Returns the
// number still pending (for the GUI banner / CLI note).
int verifyDeferredAfterReboot(const LogFn& log, bool quietIfNone = true);

// Register the loaded manifest so post-boot Stage 2 (--deferred run-now /
// verifyDeferredAfterReboot) can execute queued stage2-action items by id.
void setDeferredManifest(const Manifest* m);
// Queue an action for Stage 2 post-reboot completion (stage2-action kind).
bool stageActionForReboot(const Action& a, Journal& j,
                          const std::wstring& journalPath,
                          const std::wstring& reason,
                          std::wstring& status);
// Apply-loop entry: stages DEFER_REBOOT filter/driver actions, executes
// everything else live (next-boot-effect writes execute + record state).
bool applyOrStageDeferred(Engine& e, const Action& a, Journal& j,
                          const std::wstring& journalPath, std::wstring& status);

} // namespace ak

namespace ak {
// --purge-disabled: scan Start=Disabled services/drivers, preview, stage
// two-phase removal for ticked/--yes non-excluded items.
int runPurgeDisabled(bool dryRun, bool yes, bool driversOnly, bool servicesOnly,
                     bool includeMicrosoft, const LogFn& log);
bool isBootCriticalService(const std::wstring& name);
// True when the named service is a kernel/FS driver (Type 1/2) or a known
// filter/security service: undo must not live re-enable/start these.
bool isDriverOrFilterService(const std::wstring& name);
// Two-phase symmetric undo: stage Start=<startName> (boot|system|auto|
// manual|disabled|absent) in the registry now WITHOUT starting anything
// live; when startAfterReboot, the phase-2 task starts it post-boot after
// verifying the restored Start value. Cancel via --deferred cancel.
bool stageServiceReenableForReboot(const std::wstring& name,
                                   const std::wstring& startName,
                                   bool startAfterReboot,
                                   const std::wstring& journalPath,
                                   std::wstring& status);
} // namespace ak
