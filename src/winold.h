// Windows.old inspection, ACL repair, standalone extraction, and in-place restoration.
// Pure Win32/C++17 (no exceptions, no RTTI, no third-party deps).
#pragma once
#include "atlas.h"
#include "engine.h"

namespace ak {

enum WinOldConflict {
    WO_SKIP = 0,      // keep live file/value untouched (default)
    WO_BACKUP,        // rename existing live file to *.atlaskit-bak-<stamp> before restoring
    WO_OVERWRITE,     // overwrite existing live file/value
};

struct WinOldOptions {
    std::wstring sourceRoot = L"C:\\Windows.old";
    std::wstring userName;       // empty = current Windows user
    std::wstring targetRoot;     // empty = live system drive (e.g. C:)
    std::wstring regTestRoot;    // non-empty = sandbox all live registry writes under this HKCU key
    bool wantApps = true;
    bool wantAppData = true;
    bool wantReg = true;
    bool wantShortcuts = true;
    bool wantEnv = true;
    bool wantDrivers = true;     // ticked by default
    bool wantServices = true;    // ticked by default
    bool soldierMode = false;    // one-click: fix ACLs + restore all categories with backup protection
    WinOldConflict conflict = WO_SKIP;
    std::vector<std::wstring> appFilter;  // empty = all discovered apps
    bool dryRun = false;
    bool verbose = false;
};

struct WinOldApp {
    std::wstring name;           // display / folder name
    std::wstring publisher;
    std::wstring version;
    std::wstring sourceArea;     // "Program Files" | "Program Files (x86)" | "ProgramData" | "AppData\\Local" | "AppData\\Roaming"
    std::wstring sourcePath;     // full path inside Windows.old
    std::wstring livePath;       // corresponding live path
    std::wstring uninstallKey;   // relative subkey under offline SOFTWARE or NTUSER.DAT (optional)
    bool uninstallPerUser = false;
    bool uninstallWow64 = false;
    bool existsLive = false;
    bool aclBlocked = false;
    ULONGLONG bytes = 0;
    int files = 0;
};

struct WinOldDriver {
    std::wstring folderName;     // e.g. nv_dispi.inf_amd64_...
    std::wstring infPath;        // full path to .inf inside Windows.old DriverStore
    std::wstring provider;
    std::wstring driverClass;
    bool alreadyLive = false;
};

struct WinOldEnvDiff {
    bool isMachine = true;       // true = HKLM Environment, false = HKCU Environment
    std::wstring name;
    std::wstring value;          // missing PATH segment or full variable value
    bool isPathSegment = false;
};

struct WinOldService {
    std::wstring name;
    std::wstring displayName;
    std::wstring imagePath;
    DWORD startType = SERVICE_DEMAND_START;
    DWORD serviceType = SERVICE_WIN32_OWN_PROCESS;
    bool existsLive = false;
};

struct WinOldShortcut {
    std::wstring area;           // "StartMenuAll" | "StartMenuUser" | "DesktopUser" | "DesktopPublic"
    std::wstring sourcePath;
    std::wstring livePath;
    std::wstring fileName;
    bool existsLive = false;
};

struct WinOldScan {
    std::wstring sourceRoot;
    std::wstring userName;
    std::wstring oldOsName;
    std::wstring oldOsBuild;
    bool hasSoftwareHive = false;
    bool hasSystemHive = false;
    bool hasUserHive = false;
    int aclBlockedDirs = 0;
    std::vector<WinOldApp> apps;
    std::vector<WinOldDriver> drivers;
    std::vector<WinOldEnvDiff> envDiffs;
    std::vector<WinOldService> services;
    std::vector<WinOldShortcut> shortcuts;
};

struct WinOldStats {
    int appsProcessed = 0;
    int filesCopied = 0;
    int filesSkipped = 0;
    int filesBackedUp = 0;
    int filesFailed = 0;
    int regKeysExported = 0;
    int regValuesRestored = 0;
    int shortcutsRestored = 0;
    int envMerged = 0;
    int driversProcessed = 0;
    int servicesRestored = 0;
    int aclsFixed = 0;
    int failed = 0;
};

// Read-only scan of Windows.old (hives loaded temporarily with RAII unload).
bool scanWinOld(const WinOldOptions& opt, WinOldScan& out, const LogFn& log);

// Recursively take ownership and grant Administrators full access inside Windows.old
// (skipping reparse points/junctions so links never escape the tree).
bool fixWinOldAcls(const std::wstring& root, bool dryRun, int& fixedDirs, int& fixedFiles,
                   int& failed, const LogFn& log, ProgressFn progress = nullptr);

// Extract selected apps, AppData, shortcuts, OEM drivers, and exported .reg files to `destDir`
// without modifying the live Windows installation.
bool extractWinOld(const WinOldOptions& opt, const std::wstring& destDir, WinOldStats& stats,
                   const LogFn& log, ProgressFn progress = nullptr);

// Restore / migrate selected items from Windows.old into the live Windows installation.
// Every live change is journalled; Soldier Mode runs ACL repair + all categories with backup.
bool restoreWinOld(const WinOldOptions& opt, Journal& j, WinOldStats& stats, const LogFn& log,
                   ProgressFn progress = nullptr);

// Undo helper for winold_svc journal entries.
bool removeMigratedService(const std::wstring& name, std::wstring& status);

} // namespace ak
