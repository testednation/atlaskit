// AtlasKit 1.27.0 centres, round 5: purge-disabled tick-list + deferred
// queue manager (GUI data), install.wim offline servicing, driver store,
// component store, user accounts, language/keyboard, event log viewer,
// unattended answer file, weekly maintenance scheduler.
// Same rules: dry-run/report first, journalled, write-ahead log steps,
// driver/filter removal two-phase post-boot only, clean-room.
#pragma once
#include "atlas.h"
#include "centres.h"
#include "engine.h"

namespace ak {

// GUI tick-list data for --purge-disabled: checked = would stage by default
// (non-Microsoft, non-boot-critical); boot-critical rows actionable=false.
std::vector<CentreRow> scanPurgeDisabled(bool includeMicrosoft, const LogFn& log);
int stagePurgeDisabledIds(const std::vector<std::wstring>& names, Journal* j,
                          const LogFn& log);
// Deferred queue rows (phase per item) for the GUI manager dialog.
std::vector<CentreRow> scanDeferredQueue(const LogFn& log);

// install.wim servicing via DISM. mode: list|mount|apply|unmount|export
// args: list WIM; mount WIM INDEX DIR; apply DIR [group ids...] (offline
// engine, dryRun honoured); unmount DIR commit|discard; export WIM INDEX OUT
int wimCentreAction(const Manifest& m, const std::wstring& mode,
                    const std::vector<std::wstring>& args, bool dryRun,
                    bool assumeYes, Journal* j, const LogFn& log);
std::vector<CentreRow> scanWimCentre(const std::wstring& wimPath, const LogFn& log);

// Driver store: pnputil inventory grouped by original name/version.
std::vector<CentreRow> scanDriverStore(const LogFn& log);
// mode: export DIR | delete-old (ticked oemXX.inf ids, gated, no /force)
int driverStoreAction(const std::wstring& mode, const std::vector<std::wstring>& args,
                      bool dryRun, bool assumeYes, Journal* j, const LogFn& log);

// Component store: WinSxS size + DISM analyze/cleanup/resetbase (red).
std::vector<CentreRow> scanComponentStore(const LogFn& log);
int componentStoreAction(const std::wstring& mode, bool dryRun, bool assumeYes,
                         Journal* j, const LogFn& log);

// User accounts: local users/groups, admin enable/disable, UAC level,
// autologon status (passwords are never read or stored).
std::vector<CentreRow> scanAccounts(const LogFn& log);
// mode: enable|disable NAME | uac 0-4 | autologon-off
int accountsAction(const std::wstring& mode, const std::wstring& arg, bool dryRun,
                   bool assumeYes, Journal* j, const LogFn& log);

// Language/keyboard: layouts, locale, Scancode Map remap builder.
std::vector<CentreRow> scanLanguage(const LogFn& log);
// mode: add-layout KLID | remove-layout KLID | locale NAME |
//       remap FROMHEX TOHEX | remap-clear   (scancodes, e.g. 3A 01 caps->esc)
int languageAction(const std::wstring& mode, const std::vector<std::wstring>& args,
                   bool dryRun, Journal* j, const LogFn& log);

// Event log viewer: channels + recent error/warning rows.
std::vector<CentreRow> scanEventLog(const std::wstring& channel, const LogFn& log);
// mode: export CHANNEL FILE | clear CHANNEL (gated)
int eventLogAction(const std::wstring& mode, const std::vector<std::wstring>& args,
                   bool dryRun, bool assumeYes, Journal* j, const LogFn& log);

// Unattended answer file (.akunattend, key=value): selection ids, options,
// log + reboot policy. Generate from a selection; run headless.
bool writeUnattended(const std::wstring& path,
                     const std::vector<const Action*>& sel,
                     bool includeRed, bool restorePoint,
                     const std::wstring& rebootPolicy, const LogFn& log);
int runUnattended(const Manifest& m, const std::wstring& path, bool dryRun,
                  bool assumeYes, const LogFn& log);

// Weekly maintenance task (opt-in): cleanup scan + drift + update check +
// deferred verify, logged. mode: on [HH:MM] | off | status | run-now
std::vector<CentreRow> scanMaintenance(const LogFn& log);
int maintenanceAction(const std::wstring& mode, const std::wstring& arg,
                      bool dryRun, Journal* j, const LogFn& log);
int maintenanceRunNow(const LogFn& log);

// Latency centre: configuration-state scan (no fake DPC measurement),
// ranked suggestions with gain/risk/exact change, apply selected via
// manifest actions (journalled/logged, driver/MSI two-phase, BCD
// next-boot labelled), export report.
std::vector<CentreRow> scanLatency(const Manifest& m, const LogFn& log);
// mode: scan|suggest|apply [suggestion-id...]|export FILE
int latencyAction(const Manifest& m, const std::wstring& mode,
                  const std::vector<std::wstring>& args, bool dryRun,
                  bool assumeYes, Journal* j, const LogFn& log);

} // namespace ak
