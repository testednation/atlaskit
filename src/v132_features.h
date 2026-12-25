// AtlasKit 1.32.0 native features:
//   1. Instant shell refresh (WM_SETTINGCHANGE + SHChangeNotify) & Explorer restart
//   2. Native microsoft-edge: protocol redirector (opens in user's real default browser)
//   3. Zero-bloat Windows 11 autounattend.xml generator & USB $OEM$ stager
//   4. Post-Windows-Update self-healing Drift Guard (build/UBR change monitor)
//   5. Persistent Process Priority & I/O Priority Centre (IFEO PerfOptions)
//   6. Portable Machine Migration Bundle (.akbackup export/import)
#pragma once
#include "atlas.h"
#include <string>
#include <vector>

namespace ak {

// ---- 1. Shell refresh & Explorer restart -----------------------------------
void broadcastShellRefresh(bool includeEnv, const LogFn* log = nullptr);
bool restartExplorerShell(const LogFn& log);

// ---- 2. microsoft-edge: protocol redirector --------------------------------
bool isEdgeRedirectInstalled();
int installEdgeRedirect(bool dryRun, const LogFn& log);
int removeEdgeRedirect(bool dryRun, const LogFn& log);
int handleEdgeRedirectUrl(const std::wstring& rawArg, const LogFn& log);
// Exposed for unit/self-test verification of URL decoding and scheme safety.
std::wstring extractEdgeRedirectTarget(const std::wstring& rawArg);

// ---- 3. Zero-bloat Windows 11 autounattend.xml & USB stager ----------------
struct AutoUnattendOptions {
    std::wstring outPath;            // e.g. C:\autounattend.xml
    std::wstring preset = L"win11-annoyances";
    std::wstring localUser;          // optional local admin username
    std::wstring stageUsbDrive;      // optional e.g. "E:" (copies autounattend + AtlasKit into $OEM$)
    bool skipTpm = true;
    bool bypassMsa = true;
    bool skipPrivacy = true;
};

std::wstring generateAutoUnattendXml(const AutoUnattendOptions& opt);
int writeAutoUnattendAndStage(const AutoUnattendOptions& opt, bool dryRun, const LogFn& log);

// ---- 4. Post-Windows-Update self-healing Drift Guard -----------------------
std::wstring currentWindowsBuildStamp();
int runUpdateGuard(const Manifest& m, const std::wstring& subcmd,
                   bool autoHeal, bool dryRun, const LogFn& log);

// ---- 5. Persistent Process Priority (IFEO PerfOptions) ---------------------
struct PerfOptionEntry {
    std::wstring exeName;
    int cpuPriority = 0;   // 0=unset, 1=Idle, 2=Normal, 3=High, 5=BelowNormal, 6=AboveNormal
    int ioPriority = -1;   // -1=unset, 0=VeryLow, 1=Low, 2=Normal, 3=High
    int pagePriority = 0;  // 0=unset, 1..5
};

std::vector<PerfOptionEntry> listPerfOptions();
int setPerfOptions(const std::wstring& exeName, int cpuPrio, int ioPrio, int pagePrio,
                   bool dryRun, const LogFn& log);
int removePerfOptions(const std::wstring& exeName, bool dryRun, const LogFn& log);
const wchar_t* cpuPriorityLabel(int v);
const wchar_t* ioPriorityLabel(int v);

// ---- 6. Portable Machine Migration Bundle (.akbackup) ----------------------
int exportMigrationBundle(const Manifest& m, const std::wstring& outDir,
                          bool dryRun, const LogFn& log);
int importMigrationBundle(const Manifest& m, const std::wstring& inDir,
                          bool applyNow, bool includeRed, const LogFn& log);

} // namespace ak
