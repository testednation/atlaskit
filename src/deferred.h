// AtlasKit 1.24.1: reboot-deferred filter/driver work.
// User follow-up Dec 21 2026 (after a 0x7E BSOD): "possible to have all the
// filter stuff done and the driver removed on reboot with clear info shown?"
// Yes: filter/kernel-driver actions are never stopped/unloaded/disabled
// live. Their Start type is staged in the registry (journalled), driver
// files are queued in PendingFileRenameOperations, and service-key removal
// is a labelled one-shot SYSTEM task at next boot. The running driver keeps
// running until the reboot; the plan is shown before apply and a
// "Reboot pending" state persists until verified after the reboot.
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
// --deferred list|cancel. Cancel restores Start values, removes
// pending-delete entries and the one-shot task, clears state.
int runDeferredCommand(const std::wstring& mode, const LogFn& log);
// On launch: if entries were staged before this boot, verify each and
// report; verified entries are cleared, failures stay listed. Returns the
// number still pending (for the GUI banner / CLI note).
int verifyDeferredAfterReboot(const LogFn& log, bool quietIfNone = true);

// Apply-loop entry: stages DEFER_REBOOT filter/driver actions, executes
// everything else live (next-boot-effect writes execute + record state).
bool applyOrStageDeferred(Engine& e, const Action& a, Journal& j,
                          const std::wstring& journalPath, std::wstring& status);

} // namespace ak
