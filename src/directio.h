// AtlasKit — Native Direct I/O Optimizer module (integrated from DirectIOOptimizer).
// Zero external dependencies, no exceptions/RTTI, full x64 & x86 (Sysnative-aware) parity.
#pragma once
#include "atlas.h"

namespace ak {

enum class DirectIoState {
    Unknown = 0,
    Optimized,
    Default,
    Partial
};

struct DirectIoOptions {
    // 1. NTFS & Storage Stack
    bool ntfsLastAccess = false;
    bool ntfs8Dot3 = false;
    bool ntfsCompression = false;
    bool trimEnable = false;

    // 2. Background Caching & Indexing Services
    bool disableSysMain = false;
    bool disableWSearch = false;

    // 3. Minifilters & Snapshot Overhead
    bool disableVssService = false;
    bool disableDefenderRealtime = false;
    std::vector<std::wstring> scratchDrives; // e.g. L"D:", L"E:"

    // 4. Kernel Memory, Large Pages & GPU Direct Scheduling
    bool enableHags = false;
    bool disablePagingExecutive = false;
    bool grantLockMemoryPrivilege = false;

    // 5. Direct Network I/O
    bool optimizeSmb = false;
    bool enableRss = false;

    // 6. Audit
    bool auditFilters = false;

    // Execution modifier
    bool dryRun = false;

    static DirectIoOptions Recommended();
    static DirectIoOptions Maximum();
    static DirectIoOptions None();
    bool hasAnyAction() const;
};

struct DirectIoDrive {
    std::wstring letter;      // e.g. L"C:"
    std::wstring label;       // e.g. L"Windows"
    std::wstring fileSystem;  // e.g. L"NTFS"
    double totalGB = 0.0;
    double freeGB = 0.0;
    bool isSystemDrive = false;
};

struct DirectIoItemStatus {
    std::wstring key;
    std::wstring label;
    DirectIoState state = DirectIoState::Unknown;
    std::wstring detail;
};

struct DirectIoStatus {
    bool isAdmin = false;
    std::wstring currentUser;
    std::vector<DirectIoItemStatus> items;
    std::vector<DirectIoDrive> fixedDrives;
};

struct DirectIoSummary {
    int succeeded = 0;
    int warnings = 0;
    int errors = 0;
    bool rebootRecommended = false;
};

const wchar_t* directIoStateName(DirectIoState s);
std::wstring normalizeDriveSpec(const std::wstring& input);
std::vector<DirectIoDrive> enumerateFixedDrives();
bool applyDirectIoSkip(DirectIoOptions& opts, const std::wstring& name);

// Read-only live OS status inspection (includeSlowNetworkQueries runs PowerShell for NIC RSS).
DirectIoStatus queryDirectIoStatus(bool includeSlowNetworkQueries = false);
void printDirectIoStatus(const DirectIoStatus& st, const LogFn& log);
std::wstring formatDirectIoStatusJson(const DirectIoStatus& st);

// Execute Direct I/O optimizations or restore Windows defaults (honors opts.dryRun).
DirectIoSummary applyDirectIo(const DirectIoOptions& opts, const LogFn& log);
DirectIoSummary restoreDirectIo(const DirectIoOptions& opts, const LogFn& log);

// Standalone active minifilter audit (fltmc filters).
int runDirectIoFilterAudit(const LogFn& log);

} // namespace ak
