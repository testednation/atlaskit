// AtlasKit 1.26.0 centres, round 4: Windows Update, power, network, health,
// app bundles (winget), context-menu verb builder, offline autoruns, plus
// closing the 1.25 report-only Autoruns gaps (WMI permanent event consumers
// and browser helpers, both reversible with backup-first disable).
// Same rules as centres.h: report/dry-run first where destructive,
// journalled mutations, write-ahead log trail, filter/driver changes
// reboot-deferred never live, clean-room documented behaviour only.
#pragma once
#include "atlas.h"
#include "centres.h"
#include "engine.h"

namespace ak {

// Generic centre action result: 0 ok, 2 usage, 3 some failed/refused.
std::vector<CentreRow> scanWuCentre(const LogFn& log);
// mode: pause (arg=weeks 1-5) | resume | defer-feature (arg=days) |
//       pin (arg=version like 23H2, empty clears) | drivers (arg=exclude|include) |
//       metered (arg=adapter GUID/name or "all", on/off in arg2) | cleanup
int wuCentreAction(const std::wstring& mode, const std::wstring& arg,
                   const std::wstring& arg2, bool dryRun, bool assumeYes,
                   Journal* j, const LogFn& log);

std::vector<CentreRow> scanPowerCentre(const LogFn& log);
// mode: activate|duplicate|delete (arg=GUID) | ultimate | hibernate (arg=on|off) |
//       hibernate-size (arg=percent) | fast-startup (arg=on|off) |
//       sleep-ac|sleep-dc|display-ac|display-dc (arg=minutes) |
//       usb-suspend (arg=on|off) | pcie-aspm (arg=off|moderate|max) |
//       cpu-min|cpu-max (arg=percent)
int powerCentreAction(const std::wstring& mode, const std::wstring& arg,
                      bool dryRun, bool assumeYes, Journal* j, const LogFn& log);

std::vector<CentreRow> scanNetworkCentre(const LogFn& log);
// mode: dns (arg=preset, arg2=adapter name/GUID or empty=all) | flush |
//       winsock-reset | tcpip-reset | ping (arg=host) | trace (arg=host)
int networkCentreAction(const std::wstring& mode, const std::wstring& arg,
                        const std::wstring& arg2, bool dryRun, bool assumeYes,
                        Journal* j, const LogFn& log);

std::vector<CentreRow> scanHealthCentre(const LogFn& log);
// mode: sfc | dism-check | dism-scan | dism-restore | component-cleanup |
//       chkdsk (arg=drive, schedules /f at reboot when needed) |
//       memdiag (schedule Windows Memory Diagnostic at next reboot)
int healthCentreAction(const std::wstring& mode, const std::wstring& arg,
                       bool dryRun, bool assumeYes, Journal* j, const LogFn& log);
bool exportHealthReport(const std::wstring& path, const LogFn& log);

std::vector<CentreRow> scanBundlesCentre(const LogFn& log);
// mode: install|uninstall (arg=bundle id or winget id); dryRun lists only.
int bundlesCentreAction(const std::wstring& mode, const std::wstring& arg,
                        bool dryRun, bool assumeYes, Journal* j, const LogFn& log);
bool wingetAvailable(std::wstring& pathOut);

std::vector<CentreRow> scanVerbsCentre(const LogFn& log);
// mode: add (args: name, command, scope files|folders|background|drives,
//       icon, admin on|off) | delete (arg=verb id) | preview (same as add, dry)
int verbCentreAction(const std::wstring& mode,
                     const std::vector<std::wstring>& args, bool dryRun,
                     Journal* j, const LogFn& log);

// Offline autoruns on a mounted image: Run keys (SOFTWARE hive), service /
// driver start types (SYSTEM hive, staged in the hive = next-boot effect),
// scheduled-task files. disableId empty = report only. Hive files are
// backed up before any write; dryRun never writes.
std::vector<CentreRow> scanOfflineAutoruns(const std::wstring& imageDir,
                                           const LogFn& log);
int setOfflineAutorun(const std::wstring& imageDir, const std::wstring& id,
                      bool enable, bool dryRun, Journal* j, const LogFn& log);

// ---- Autoruns gaps closed (called from centres3 scan/set) -------------------
// WMI permanent event consumers (ROOT\subscription): rows per
// __FilterToConsumerBinding. Disable exports a restorable .mof backup first,
// then deletes only the binding; enable re-compiles the backup (mofcomp).
std::vector<CentreRow> scanWmiAutoruns(const LogFn& log);
int setWmiAutorun(const std::wstring& id, bool enable, bool dryRun,
                  Journal* j, const LogFn& log);
// Browser helpers (BHO / IE extensions): disable renames the CLSID key under
// AtlasKitDisabled after a .reg backup export; enable renames it back.
std::vector<CentreRow> scanBrowserAutoruns(const LogFn& log);
int setBrowserAutorun(const std::wstring& id, bool enable, bool dryRun,
                      Journal* j, const LogFn& log);

} // namespace ak
