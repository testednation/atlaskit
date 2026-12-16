// AtlasKit 1.18.0 native advanced suites (pure Win32/C++17, -fno-exceptions -fno-rtti):
//   1. Latency, Timer Resolution & DPC/ISR Driver Audit (--latency-audit)
//   2. Startup / Autoruns & Shell Extension Auditor (--autoruns / --autoruns-disable / --autoruns-restore)
//   3. Live Diff Export, Portable Profile Export & Re-apply Drifted (--export-diff / --export-profile / --reapply-drifted)
//   6. CPU Hybrid Topology & Deep Power Plan Tuner (--power-audit / --power-tune)
//   7. Storage, Shader & System Cache Cleaner (--clean-caches)
//   8. Network Stack, DoH DNS, TCP Congestion & Ping Jitter Suite (--net-audit / --net-dns / --net-tcp / --net-bench)
//   9. GPU & Display Low-Latency Live Audit (--gpu-audit)
//  10. Safe Profile Import Validator & Pre-Risky Safety Backup (--import-profile / --backup-safety)
#pragma once
#include "atlas.h"
#include "engine.h"
#include "arbitrate.h"

namespace ak {

// ---- 1. Latency & Timer Resolution Audit ----
struct LatencyAuditResult {
    ULONG minRes100ns = 0;
    ULONG maxRes100ns = 0;
    ULONG curRes100ns = 0;
    bool timerApiOk = false;
    bool globalTimerReqSet = false;
    DWORD globalTimerReqVal = 0;
    std::wstring bcdClockSummary;
    int loadedDrivers = 0;
    std::vector<std::wstring> notableDrivers;
};
LatencyAuditResult runLatencyAudit(const LogFn& log);

// ---- 2. Startup / Autoruns & Shell Extension Auditor ----
struct AutorunEntry {
    std::wstring id;          // stable selector e.g. "HKCU\\Run:OneDrive"
    std::wstring category;    // Run | RunOnce | StartupFolder | ShellExt | Disabled
    std::wstring location;    // full registry key path or folder path
    std::wstring name;        // value name or file name
    std::wstring command;     // value data or target
    bool disabled = false;
};
std::vector<AutorunEntry> scanAutoruns(const std::wstring& extraRegKey = L"");
void printAutoruns(const std::vector<AutorunEntry>& items, const LogFn& log);
bool disableAutorun(const std::wstring& selector, bool dryRun, const std::wstring& extraRegKey,
                    Journal* j, std::wstring& status);
bool restoreAutorun(const std::wstring& selector, bool dryRun, const std::wstring& extraRegKey,
                    std::wstring& status);

// ---- 3. Diff Export, Portable Profile Export & Re-apply Drifted ----
struct DiffExportStats {
    int holding = 0;
    int mismatched = 0;
    int unchecked = 0;
};
bool exportDiffJson(const Manifest& m, const std::wstring& outPath, DiffExportStats& stats,
                    const LogFn& log);
bool exportCurrentProfile(const Manifest& m, const std::wstring& outPath, int& exportedCount,
                          const LogFn& log);
int reapplyDrifted(const Manifest& m, const std::vector<std::wstring>& groups, bool dryRun,
                   bool includeRed, bool wantRestorePoint, const LogFn& log);

// ---- 6. CPU Hybrid Topology & Deep Power Plan Tuner ----
struct CpuTopology {
    DWORD physicalCores = 0;
    DWORD logicalThreads = 0;
    DWORD pCores = 0;
    DWORD eCores = 0;
    bool isHybrid = false;
    std::wstring activeSchemeGuid;
    std::wstring activeSchemeName;
    DWORD coreParkMinAc = 0;
    DWORD boostModeAc = 0;
    DWORD heteroPolicyAc = 0;
    DWORD idlePromoteAc = 0;
    DWORD idleDemoteAc = 0;
    bool powerApiOk = false;
};
struct PowerTuneOptions {
    std::wstring boostMode;   // "" | "aggressive" | "efficient" | "off" | "default"
    std::wstring parkMode;    // "" | "off" | "default"
    std::wstring heteroMode;  // "" | "perf" | "default"
    bool restoreDefaults = false;
    bool dryRun = false;
};
CpuTopology scanPowerTopology(const LogFn& log);
bool tunePowerPlan(const PowerTuneOptions& opt, const LogFn& log);

// ---- 7. Storage, Shader & System Cache Cleaner ----
struct CacheBucket {
    std::wstring name;
    std::wstring path;
    int files = 0;
    ULONGLONG bytes = 0;
    int deletedFiles = 0;
    ULONGLONG freedBytes = 0;
    int skippedLocked = 0;
};
struct CacheCleanResult {
    std::vector<CacheBucket> buckets;
    int totalFiles = 0;
    ULONGLONG totalBytes = 0;
    int totalDeleted = 0;
    ULONGLONG totalFreed = 0;
    bool dismRan = false;
    bool dismOk = false;
};
CacheCleanResult cleanSystemCaches(bool dryRun, bool includeDism, const std::wstring& extraSafeDir,
                                   const LogFn& log);

// ---- 8. Network Stack, DoH DNS, TCP Congestion & Ping Jitter Suite ----
struct NetAdapterInfo {
    std::wstring name;
    std::wstring description;
    std::wstring guid;
    std::wstring ipv4;
    std::vector<std::wstring> dns;
    bool up = false;
    bool ethernet = false;
    DWORD netbiosOpt = 0;
};
struct NetAuditResult {
    std::vector<NetAdapterInfo> adapters;
    std::wstring tcpCongestion;
    std::wstring teredoState;
    DWORD autoDoh = 0;
};
struct NetBenchResult {
    std::wstring target;
    int port = 443;
    int sent = 0;
    int received = 0;
    double minMs = 0.0;
    double avgMs = 0.0;
    double maxMs = 0.0;
    double jitterMs = 0.0;
    bool ok = false;
};
NetAuditResult runNetworkAudit(const LogFn& log);
bool configureNetworkDns(const std::wstring& preset, const std::wstring& adapterFilter,
                         bool dryRun, const LogFn& log);
bool configureTcpCongestion(const std::wstring& provider, bool dryRun, const LogFn& log);
NetBenchResult runNetworkBenchmark(const std::wstring& host, int port, int samples, const LogFn& log);

// ---- 9. GPU & Display Live Inspector ----
struct GpuDisplayAudit {
    std::vector<std::wstring> adapters;
    bool mpoDisabled = false;
    DWORD overlayTestMode = 0;
    bool overlayTestModePresent = false;
    bool hagsEnabled = false;
    DWORD fseBehaviorMode = 0;
    bool fsePresent = false;
    std::wstring directXGlobal;
    std::wstring nvTelemetryState;
    bool amdUlpsFound = false;
    DWORD amdUlpsVal = 1;
};
GpuDisplayAudit runGpuDisplayAudit(const LogFn& log);

// ---- 10. Safe Profile Import Validator & Pre-Risky Safety Backup ----
struct ImportAuditReport {
    bool parsedOk = false;
    std::wstring parseError;
    int totalActions = 0;
    int safeActions = 0;
    int refusedBootCritical = 0;
    int refusedAllowList = 0;
    int refusedBootNever = 0;
    int conflictsWithShipped = 0;
    std::vector<std::wstring> findings;
    Manifest imported;
};
ImportAuditReport validateImportProfile(const std::wstring& confPath, const Manifest& shipped,
                                        const LogFn& log);
struct SafetyBackupResult {
    std::wstring backupDir;
    bool bcdExported = false;
    int regExportsOk = 0;
    int regExportsFailed = 0;
    bool ok = false;
};
SafetyBackupResult createSafetyBackup(const std::wstring& customDir, bool dryRun, const LogFn& log);

} // namespace ak
