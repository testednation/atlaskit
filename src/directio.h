// AtlasKit — Native Direct I/O Optimizer module (30 live-inspected settings, BypassIO & PCI MSI-X
// audits, manual ReTrim, and Win32 FILE_FLAG_NO_BUFFERING micro-benchmark).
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
    // 1. NTFS, ReFS & File System Stack (6)
    bool ntfsLastAccess = false;
    bool ntfs8Dot3 = false;
    bool ntfsCompression = false;
    bool ntfsEncryption = false;
    bool ntfsMemMft = false;
    bool trimEnable = false;

    // 2. NVMe, AHCI, PCIe & Disk Storage Stack (6)
    bool nvmeIdleOff = false;
    bool ahciLpmOff = false;
    bool pcieAspmOff = false;
    bool diskPerfOff = false;
    bool writeCacheOn = false;
    bool noFlushBarrier = false;       // Explicit opt-in (UPS / battery only)

    // 3. Background Caching, Indexing & Minifilters (6 + scratch drives)
    bool disableSysMain = false;
    bool disableWSearch = false;
    bool disableScheduledDefrag = false;
    bool disableVssService = false;
    bool disableDefenderRealtime = false;
    bool disableCloudFilters = false;  // cldflt + bindflt (non-boot Start=2)
    bool deleteUsnJournal = false;     // Non-OS scratchDrives ONLY (never OS drive)
    std::vector<std::wstring> scratchDrives; // e.g. L"D:", L"E:"

    // 4. Kernel Memory, Large Pages & GPU Direct Scheduling (5)
    bool enableHags = false;
    bool disablePagingExecutive = false;
    bool grantLockMemoryPrivilege = false;
    bool grantManageVolumePrivilege = false; // Instant File Initialization
    bool disableMemCompression = false;      // MMAgent MemoryCompression + PageCombining

    // 5. Direct Network I/O (4)
    bool optimizeSmb = false;
    bool enableRss = false;
    bool disableRsc = false;                 // NIC RSC off + TCP Fast Open
    bool nicLowLatency = false;              // InterruptModeration / EEE / FlowControl off

    // 6. Interrupts, MSI-X & USB/HID I/O (3)
    bool enableMsiMode = false;              // MSISupported=1 for NVMe/GPU/NIC/xHCI
    bool steerIrqOffCore0 = false;           // Affinity Policy off CPU 0 (>=4 cores)
    bool usbPowerOff = false;                // USB Selective Suspend & LPM off

    // 7. Audit
    bool auditFilters = false;               // fltmc filters + BypassIO state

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

struct PciIoDevice {
    std::wstring category;    // NVMe/Storage | GPU | NIC | USB
    std::wstring desc;
    std::wstring service;
    std::wstring regPath;     // subkey under HKLM\SYSTEM\CurrentControlSet\Enum\PCI\...
    bool msiSupported = false;
    bool hasMsiKey = false;
    DWORD affinityPolicy = 0; // 0 = default, 4 = IrqPolicySpecifiedProcessors
    unsigned long long affinityMask = 0;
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
    ULONGLONG ramTotalMB = 0;
    DWORD logicalCpus = 0;
    std::vector<DirectIoItemStatus> items;
    std::vector<DirectIoDrive> fixedDrives;
    std::vector<PciIoDevice> pciDevices;
};

struct DirectIoSummary {
    int succeeded = 0;
    int warnings = 0;
    int errors = 0;
    bool rebootRecommended = false;
};

struct DirectIoBenchResult {
    bool ok = false;
    std::wstring targetDir;
    std::wstring error;
    double seqWriteMBs = 0.0;
    double seqReadMBs = 0.0;
    double rand4kReadQ1Iops = 0.0;
    double rand4kReadQ1AvgUs = 0.0;
    double rand4kReadQ1P99Us = 0.0;
    double rand4kWriteQ1Iops = 0.0;
    double rand4kWriteQ1AvgUs = 0.0;
    double rand4kReadQ32Iops = 0.0;
    double rand4kReadQ32MBs = 0.0;
};

const wchar_t* directIoStateName(DirectIoState s);
std::wstring normalizeDriveSpec(const std::wstring& input);
std::vector<DirectIoDrive> enumerateFixedDrives();
std::vector<PciIoDevice> enumeratePciIoDevices();
bool applyDirectIoSkip(DirectIoOptions& opts, const std::wstring& name);

// Read-only live OS status inspection (includeSlowQueries runs PowerShell for RSS/RSC/MMAgent).
DirectIoStatus queryDirectIoStatus(bool includeSlowQueries = false);
void printDirectIoStatus(const DirectIoStatus& st, const LogFn& log);
std::wstring formatDirectIoStatusJson(const DirectIoStatus& st);

// Execute Direct I/O optimizations or restore Windows defaults (honors opts.dryRun).
DirectIoSummary applyDirectIo(const DirectIoOptions& opts, const LogFn& log);
DirectIoSummary restoreDirectIo(const DirectIoOptions& opts, const LogFn& log);

// Standalone audits, manual ReTrim, and native unbuffered/overlapped Direct I/O benchmark.
int runDirectIoFilterAudit(const LogFn& log);
int runDirectIoBypassAudit(const LogFn& log);
int runDirectIoPciAudit(const LogFn& log);
int runDirectIoTrimNow(const std::vector<std::wstring>& drives, bool dryRun, const LogFn& log);
DirectIoBenchResult runDirectIoBenchmark(const std::wstring& driveOrDir, int sizeMB, const LogFn& log);

} // namespace ak
