// AtlasKit 1.22.0 native Optimization suite: clean-room equivalents of the public
// Win 10 Tweaker "Optimization" category descriptions (win10tweaker.ru) plus driver
// export/import and Group Policy on Home editions. No Win 10 Tweaker code, text or
// assets were used. Everything destructive is dry-run/report-first and needs an
// explicit apply flag; scans honour the shared cancel flag and run below-normal.
#pragma once
#include "atlas.h"
#include "engine.h"

namespace ak {

// CompactOS / system-file compression: status query, or toggle on/off.
// mode: L"status" | L"on" | L"off". dryRun only reports what would run.
int compactOs(const std::wstring& mode, bool dryRun, const LogFn& log);

// Windows Update storage cleanup: measure SoftwareDistribution\Download +
// Delivery Optimization cache; apply deletes cache contents (never the folders,
// never pending-install payloads outside the download cache).
int wuStorageCleanup(bool dryRun, const LogFn& log);

// Duplicate-driver inventory via pnputil: groups published oem*.inf packages by
// original INF name, reports superseded versions. Apply (with assumeYes) deletes
// only superseded duplicates, never the newest, never boot-critical classes.
int duplicateDrivers(bool dryRun, bool assumeYes, const LogFn& log);

// Driver export/import (pnputil). Export is read-only w.r.t. the system; import
// is dry-run unless apply is explicit.
int driverExport(const std::wstring& dir, const LogFn& log);
int driverImport(const std::wstring& dir, bool dryRun, const LogFn& log);

// Duplicate-file finder: size -> head/tail sample -> full SHA-256. Report by
// default; replaceWithHardlinks (explicit opt-in) keeps the first copy and
// hardlinks the rest, same-volume only, system-protected paths refused.
int duplicateFiles(const std::wstring& root, bool replaceWithHardlinks, bool assumeYes,
                   const LogFn& log);

// RAM / standby-list trim with a user ceiling: trims only when standby exceeds
// ceilingMB (0 = always). watchSecs > 0 keeps checking every 5 s for that long
// (0 = one shot). Off unless invoked; nothing is installed or scheduled.
int ramTrim(ULONGLONG ceilingMB, int watchSecs, bool dryRun, const LogFn& log);
ULONGLONG standbyListMB();

// Services configurator presets by usage character, built from the manifest's
// existing service actions (no duplicate targets): gaming | office | maximum.
// Returns the selected actions; empty + empty desc = unknown preset.
std::vector<const Action*> servicePreset(const Manifest& m, const std::wstring& name,
                                         std::wstring& desc);

// Group Policy (gpedit.msc) enablement on Home editions from the inbox servicing
// packages Microsoft-Windows-GroupPolicy-ClientTools/Extensions. Dry-run lists
// the packages that would be added; apply runs DISM /Add-Package on them.
int gpeditHome(bool dryRun, const LogFn& log);

} // namespace ak
