// Native ElevateTweaks features ported into AtlasKit (pure Win32/C++17, zero external deps):
//   - Hardware Scan & System Snapshot (--hwscan)
//   - Optimization Score Calculator (--score)
//   - Hardware-Aware Recommendations (--recommend)
//   - Built-in One-Click Presets (--preset starter|gaming|privacy|debloat)
//   - Native Standby Memory Cleaner (--clear-standby via NtSetSystemInformation)
//   - Change History Viewer (--history)
//   - Embedded Profile Extractor (--extract-profiles DIR)
#pragma once
#include "atlas.h"
#include "engine.h"

namespace ak {

struct GpuInfo {
    std::wstring name;
    std::wstring provider;   // NVIDIA | Advanced Micro Devices, Inc. | Intel ...
    ULONGLONG vramMB = 0;
};

struct HardwareInfo {
    std::wstring cpuName;
    DWORD logicalCores = 0;
    ULONGLONG ramTotalMB = 0;
    ULONGLONG ramFreeMB = 0;
    DWORD ramLoadPct = 0;
    bool systemDriveIsSsd = false;
    bool hasBattery = false;   // laptop vs desktop heuristic
    std::wstring osName;
    std::wstring osDisplayVer;
    std::wstring osBuild;
    std::vector<GpuInfo> gpus;
    bool hasNvidia = false;
    bool hasAmd = false;
    bool hasIntel = false;
    bool hagsEnabled = false;
    bool gameModeEnabled = false;
    bool vbsEnabled = false;
    bool hvciEnabled = false;
    bool ucpdActive = false;
};

struct OptScore {
    int total = 0;         // 0..100
    int performance = 0;   // 0..100
    int gaming = 0;        // 0..100
    int network = 0;       // 0..100
    int privacy = 0;       // 0..100
    int system = 0;        // 0..100
    int checksHold = 0;
    int checksTotal = 0;
};

struct Recommendation {
    std::wstring target;   // group id or action id
    std::wstring category;
    std::wstring reason;
    Tier tier = TIER_GREEN;
};

struct HistoryItem {
    std::wstring fileName;
    std::wstring fullPath;
    bool undone = false;
    int entries = 0;
    ULONGLONG writeTime = 0;
};

HardwareInfo scanHardware();
void printHardwareScan(const HardwareInfo& hw, const LogFn& log);

OptScore computeOptScore(const Manifest& m, Engine& e);
void printOptScore(const OptScore& sc, const LogFn& log);

std::vector<Recommendation> buildRecommendations(const HardwareInfo& hw, const Manifest& m, Engine& e);

// Preset names: "starter", "gaming", "privacy", "debloat"
// winreOk: pass Engine::winReAvailable() - boot=risky actions only win
// arbitration when Windows RE is proven, else a safe writer wins instead.
std::vector<const Action*> selectPreset(const Manifest& m, const std::wstring& presetName,
                                        const HardwareInfo& hw, bool includeRed,
                                        std::wstring& descOut, bool winreOk);

// Native NtSetSystemInformation(SystemMemoryListInformation, MemoryPurgeStandbyList)
bool clearStandbyMemory(ULONGLONG& freedMB, std::wstring& status);

// Lists all journals (active and retired undo-*) newest first.
std::vector<HistoryItem> listChangeHistory();

// Extracts every embedded profile file (# ==== foo.conf ====) into `outDir`.
bool extractEmbeddedProfiles(const std::wstring& outDir, int& fileCount, std::wstring& status);

} // namespace ak
