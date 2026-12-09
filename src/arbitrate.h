// One writer per target, shared by --apply-all and by the GUI's bulk buttons.
//
// The manifest is a curated set plus two large import sets (elev.* from Elevate, dr.* from
// Defender Remover). Several imports write the same target as a curated action with a
// different value, so a pass that runs both lets manifest order decide the winner. That is
// how --apply-all once replaced curated values (Win32PrioritySeparation 38 -> 36, HwSchMode
// 2 -> 1, MitigationOptions, WaitToKillServiceTimeout 4000 -> 2000, EventLog auto -> manual)
// and how a whole-key import deletion took DisableAntiSpyware with it. None of those imports
// carries a verify= line, so --snapshot could not report the damage.
//
// This file is the rule itself, so the CLI and the GUI cannot implement it twice.
#pragma once
#include "atlas.h"
#include <string>
#include <vector>

namespace ak {

// What a given pass will do with a given action. A writer the pass skips must never take a
// target from one that runs: on a default install an amber verified action once lost its
// target to a red twin with the same value, and the red twin was then skipped, so neither
// wrote anything.
struct RunGates {
    bool redAllowed = false;  // tier=red may run (the opt-in)
    bool assumeYes = false;   // the BitLocker/BCD second decision is already a yes
    bool winreOk = true;      // boot=risky may run (Windows RE present)
};

// The second decision for the two unrecoverable classes: BitLocker volumes and the boot store.
bool needsYesGate(const Action& a);

// True when this pass will really attempt the action. --snapshot's verify= checks are not a
// gate: an action can be selected and fail, which is the run's business, not the rule's.
bool willRun(const Action& a, const RunGates& gates);

// Lower wins. A curated boot=never action is a policy refusal: it never runs, but it must keep
// every other writer away from its target (deleting a boot-chain driver key is exactly what the
// refusal forbids). A gate that can still be opened - red opt-in, --yes - only makes that action
// lose to a writer that will run; it does not protect the target. Then verify= is the manifest's
// own statement of the intended end state, then default=on, then every curated action. An import
// must never win a tie, or file order would decide it again (elevate.conf sorts before perf-*.conf).
int writerRank(const Action& a, const RunGates& gates);

// The gates a GUI click runs under, assembled in one place. The button and --ui-plan both call
// this: hand-building the same three booleans twice is how a diagnostic drifts from the thing
// it claims to describe.
RunGates guiRunGates(bool includeRed, bool winreOk);

// One target the pass will not write twice: `action` is the writer that lost, `winner` the one
// that keeps it.
struct HeldBack {
    const Action* action = nullptr;
    const Action* winner = nullptr;
};

// Drop every action that loses a shared target. `held` pairs each loser with its final winner,
// so the caller can name the rule it applied instead of guessing at it.
std::vector<const Action*> arbitrateByTarget(const std::vector<const Action*>& in,
                                             std::vector<HeldBack>& held, const RunGates& gates);

// The same three strings on both surfaces, so the CLI and the GUI describe one rule one way.
std::wstring describeTarget(const Action& a);
std::wstring conflictLine(const HeldBack& h);
std::wstring conflictSummary(int count);

// True when a curated action lost its target to an elev.*/dr.* import - the one direction this
// rule exists to make impossible. Tested instead of assumed.
bool importBeatCurated(const HeldBack& h);

// Exactly what the GUI's "Run everything" button applies: every usable action, tier=red only
// with the opt-in, then the same rule as --apply-all. --ui-plan prints this without touching
// anything, which is how the suite proves the button cannot overwrite a curated value.
struct RunAllPlan {
    std::vector<const Action*> actions;  // what the button will apply, conflicts removed
    std::vector<HeldBack> held;          // conflicts, each naming the writer that keeps the target
    int total = 0;                       // usable actions in the manifest
    int redHeld = 0;                     // red actions left out because the opt-in is off
    int neverHeld = 0;                   // boot=never, selected so they protect their target
    int heldByImport = 0;                // curated actions that lost a target to an import
};
RunAllPlan planRunEverything(const Manifest& m, const RunGates& gates);

} // namespace ak
