// Native ElevateTweaks features ported into AtlasKit.
#include "elevate_feat.h"
#include "arbitrate.h"
#include <winioctl.h>
#include <algorithm>
#include <set>

namespace ak {
namespace {

std::wstring readRegSz(HKEY root, const wchar_t* sub, const wchar_t* val) {
    HKEY k = nullptr;
    if (RegOpenKeyExW(root, sub, 0, KEY_READ | KEY_WOW64_64KEY, &k) != ERROR_SUCCESS) return L"";
    wchar_t buf[512] = {0};
    DWORD sz = sizeof(buf), ty = 0;
    std::wstring out;
    if (RegQueryValueExW(k, val, nullptr, &ty, (BYTE*)buf, &sz) == ERROR_SUCCESS &&
        (ty == REG_SZ || ty == REG_EXPAND_SZ))
        out = trim(buf);
    RegCloseKey(k);
    return out;
}

DWORD readRegDw(HKEY root, const wchar_t* sub, const wchar_t* val, DWORD defVal) {
    HKEY k = nullptr;
    if (RegOpenKeyExW(root, sub, 0, KEY_READ | KEY_WOW64_64KEY, &k) != ERROR_SUCCESS) return defVal;
    DWORD v = defVal, sz = sizeof(v), ty = 0;
    if (RegQueryValueExW(k, val, nullptr, &ty, (BYTE*)&v, &sz) != ERROR_SUCCESS || ty != REG_DWORD)
        v = defVal;
    RegCloseKey(k);
    return v;
}

ULONGLONG readRegVramMB(HKEY k) {
    ULONGLONG q = 0;
    DWORD sz = sizeof(q), ty = 0;
    if (RegQueryValueExW(k, L"HardwareInformation.qwMemorySize", nullptr, &ty, (BYTE*)&q, &sz) ==
            ERROR_SUCCESS &&
        (ty == REG_QWORD || ty == REG_BINARY) && q > 0)
        return q / (1024ULL * 1024ULL);
    DWORD d = 0;
    sz = sizeof(d);
    if (RegQueryValueExW(k, L"HardwareInformation.MemorySize", nullptr, &ty, (BYTE*)&d, &sz) ==
            ERROR_SUCCESS &&
        (ty == REG_DWORD || ty == REG_BINARY) && d > 0)
        return (ULONGLONG)d / (1024ULL * 1024ULL);
    return 0;
}

// Query StorageDeviceSeekPenaltyProperty on C: (NoSeekPenalty == true => SSD/NVMe).
bool detectSystemDriveSsd() {
    HANDLE h = CreateFileW(L"\\\\.\\C:", 0, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                           OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE)
        h = CreateFileW(L"\\\\.\\PhysicalDrive0", 0, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                        OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;

    STORAGE_PROPERTY_QUERY q{};
    q.PropertyId = StorageDeviceSeekPenaltyProperty;
    q.QueryType = PropertyStandardQuery;
    DEVICE_SEEK_PENALTY_DESCRIPTOR desc{};
    DWORD got = 0;
    BOOL ok = DeviceIoControl(h, IOCTL_STORAGE_QUERY_PROPERTY, &q, sizeof(q), &desc, sizeof(desc),
                              &got, nullptr);
    CloseHandle(h);
    return ok && got >= sizeof(desc) && !desc.IncursSeekPenalty;
}

typedef LONG(NTAPI* PFN_NtSetSystemInformation)(ULONG, PVOID, ULONG);

bool enableSingleProcessPriv() {
    HANDLE tok = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tok))
        return false;
    LUID luid{};
    bool ok = false;
    if (LookupPrivilegeValueW(nullptr, SE_PROF_SINGLE_PROCESS_NAME, &luid)) {
        TOKEN_PRIVILEGES tp{};
        tp.PrivilegeCount = 1;
        tp.Privileges[0].Luid = luid;
        tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        SetLastError(0);
        AdjustTokenPrivileges(tok, FALSE, &tp, sizeof(tp), nullptr, nullptr);
        ok = GetLastError() == ERROR_SUCCESS;
    }
    CloseHandle(tok);
    return ok;
}

} // namespace

HardwareInfo scanHardware() {
    HardwareInfo hw;
    hw.cpuName = readRegSz(HKEY_LOCAL_MACHINE,
                           L"HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0",
                           L"ProcessorNameString");
    SYSTEM_INFO si{};
    GetNativeSystemInfo(&si);
    hw.logicalCores = si.dwNumberOfProcessors;

    MEMORYSTATUSEX ms{};
    ms.dwLength = sizeof(ms);
    if (GlobalMemoryStatusEx(&ms)) {
        hw.ramTotalMB = ms.ullTotalPhys / (1024ULL * 1024ULL);
        hw.ramFreeMB = ms.ullAvailPhys / (1024ULL * 1024ULL);
        hw.ramLoadPct = ms.dwMemoryLoad;
    }

    hw.systemDriveIsSsd = detectSystemDriveSsd();

    SYSTEM_POWER_STATUS sps{};
    if (GetSystemPowerStatus(&sps))
        hw.hasBattery = (sps.BatteryFlag != 128 && sps.BatteryFlag != 255);

    hw.osName = readRegSz(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion",
                          L"ProductName");
    hw.osDisplayVer = readRegSz(HKEY_LOCAL_MACHINE,
                                L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion",
                                L"DisplayVersion");
    hw.osBuild = readRegSz(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion",
                           L"CurrentBuild");

    // Enumerate display adapters in class {4d36e968-e325-11ce-bfc1-08002be10318}
    const wchar_t* cls = L"SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e968-e325-11ce-bfc1-08002be10318}";
    for (int i = 0; i < 10; ++i) {
        std::wstring sub = format(L"%s\\000%d", cls, i);
        HKEY k = nullptr;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, sub.c_str(), 0, KEY_READ | KEY_WOW64_64KEY, &k) !=
            ERROR_SUCCESS)
            continue;
        GpuInfo g;
        g.name = readRegSz(HKEY_LOCAL_MACHINE, sub.c_str(), L"DriverDesc");
        g.provider = readRegSz(HKEY_LOCAL_MACHINE, sub.c_str(), L"ProviderName");
        g.vramMB = readRegVramMB(k);
        RegCloseKey(k);
        if (g.name.empty()) continue;
        std::wstring lp = lower(g.provider + L" " + g.name);
        if (lp.find(L"nvidia") != std::wstring::npos) hw.hasNvidia = true;
        if (lp.find(L"amd") != std::wstring::npos || lp.find(L"advanced micro devices") != std::wstring::npos ||
            lp.find(L"radeon") != std::wstring::npos)
            hw.hasAmd = true;
        if (lp.find(L"intel") != std::wstring::npos) hw.hasIntel = true;
        hw.gpus.push_back(g);
    }

    hw.hagsEnabled = readRegDw(HKEY_LOCAL_MACHINE,
                               L"SYSTEM\\CurrentControlSet\\Control\\GraphicsDrivers",
                               L"HwSchMode", 1) == 2;
    hw.gameModeEnabled = readRegDw(HKEY_CURRENT_USER, L"SOFTWARE\\Microsoft\\GameBar",
                                   L"AutoGameModeEnabled", 1) == 1;
    hw.vbsEnabled = readRegDw(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\DeviceGuard",
                              L"EnableVirtualizationBasedSecurity", 0) != 0;
    hw.hvciEnabled = readRegDw(
                         HKEY_LOCAL_MACHINE,
                         L"SYSTEM\\CurrentControlSet\\Control\\DeviceGuard\\Scenarios\\HypervisorEnforcedCodeIntegrity",
                         L"Enabled", 0) != 0;
    std::wstring uStart, uState;
    if (queryService(L"UCPD", uStart, uState)) hw.ucpdActive = (uStart != L"disabled");

    return hw;
}

void printHardwareScan(const HardwareInfo& hw, const LogFn& log) {
    log.info(format(L"hwscan: CPU   %s (%lu logical cores)", hw.cpuName.c_str(),
                    (unsigned long)hw.logicalCores));
    log.info(format(L"hwscan: RAM   %llu MB total, %llu MB free (%lu%% used)",
                    (unsigned long long)hw.ramTotalMB, (unsigned long long)hw.ramFreeMB,
                    (unsigned long)hw.ramLoadPct));
    for (const auto& g : hw.gpus) {
        log.info(format(L"hwscan: GPU   %s [%s]%s", g.name.c_str(), g.provider.c_str(),
                        g.vramMB ? format(L" (%llu MB VRAM)", (unsigned long long)g.vramMB).c_str()
                                 : L""));
    }
    log.info(format(L"hwscan: Disk  C: %s | Chassis: %s",
                    hw.systemDriveIsSsd ? L"SSD/NVMe" : L"HDD/Unknown",
                    hw.hasBattery ? L"Laptop (battery detected)" : L"Desktop"));
    log.info(format(L"hwscan: OS    %s %s (build %s)", hw.osName.c_str(), hw.osDisplayVer.c_str(),
                    hw.osBuild.c_str()));
    log.info(format(L"hwscan: Flags HAGS=%s  GameMode=%s  VBS=%s  HVCI=%s  UCPD=%s",
                    hw.hagsEnabled ? L"on" : L"off", hw.gameModeEnabled ? L"on" : L"off",
                    hw.vbsEnabled ? L"on" : L"off", hw.hvciEnabled ? L"on" : L"off",
                    hw.ucpdActive ? L"ACTIVE" : L"disabled"));
}

OptScore computeOptScore(const Manifest& m, Engine& e) {
    OptScore sc;
    struct Bucket { int hold = 0, total = 0; };
    Bucket perf, game, net, priv, sys;

    for (const auto& a : m.actions) {
        if (!a.usable() || a.verify.empty()) continue;
        // Skip security-lowering red actions from the baseline score so a secure box isn't penalized
        if (a.tier == TIER_RED) continue;
        std::wstring st;
        bool ok = e.verify(a, st);
        ++sc.checksTotal;
        if (ok) ++sc.checksHold;

        std::wstring g = lower(a.group);
        Bucket* b = &sys;
        if (iStartsWith(g, L"ai-") || iStartsWith(g, L"telemetry-")) b = &priv;
        else if (g == L"anc-network") b = &net;
        else if (g == L"anc-input" || g == L"anc-gpu-nv" || g == L"anc-latency") b = &game;
        else if (g == L"anc-kernel" || g == L"perf-host" || g == L"perf-shell") b = &perf;
        ++b->total;
        if (ok) ++b->hold;
    }

    auto pct = [](const Bucket& b) { return b.total ? (b.hold * 100 / b.total) : 100; };
    sc.performance = pct(perf);
    sc.gaming = pct(game);
    sc.network = pct(net);
    sc.privacy = pct(priv);
    sc.system = pct(sys);
    sc.total = sc.checksTotal ? (sc.checksHold * 100 / sc.checksTotal) : 100;
    return sc;
}

void printOptScore(const OptScore& sc, const LogFn& log) {
    log.info(format(L"score: %d/100 overall (%d/%d non-red manifest checks hold)",
                    sc.total, sc.checksHold, sc.checksTotal));
    log.info(format(L"score: Performance=%d%%  Gaming=%d%%  Network=%d%%  Privacy/AI=%d%%  System=%d%%",
                    sc.performance, sc.gaming, sc.network, sc.privacy, sc.system));
}

std::vector<Recommendation> buildRecommendations(const HardwareInfo& hw, const Manifest& m,
                                                 Engine& e) {
    std::vector<Recommendation> out;
    auto checkGroup = [&](const wchar_t* group, const wchar_t* cat, const wchar_t* why, Tier t) {
        int miss = 0;
        for (const auto& a : m.actions) {
            if (!a.usable() || lower(a.group) != lower(group) || a.verify.empty()) continue;
            std::wstring st;
            if (!e.verify(a, st)) ++miss;
        }
        if (miss > 0)
            out.push_back({group, cat, format(L"%s (%d check(s) not applied)", why, miss), t});
    };

    checkGroup(L"ai-copilot", L"Privacy/AI", L"Disable Windows Copilot policies and shell hooks", TIER_GREEN);
    checkGroup(L"telemetry-policy", L"Privacy/AI", L"Minimize Windows diagnostic telemetry", TIER_GREEN);
    checkGroup(L"anc-kernel", L"Performance", L"Apply scheduler priority, HAGS, and kernel latency tweaks", TIER_GREEN);
    checkGroup(L"anc-latency", L"Gaming", L"Disable GameDVR and lower multimedia/DWM latency", TIER_GREEN);
    checkGroup(L"anc-network", L"Network", L"Remove network throttling and tune TCP/IP latency", TIER_AMBER);

    if (hw.ucpdActive)
        out.push_back({L"ucpd", L"System", L"UCPD.sys minifilter is active and blocks default-app changes", TIER_AMBER});
    if (!hw.hagsEnabled)
        out.push_back({L"elev.core.performance.hags", L"Gaming", L"Hardware-accelerated GPU scheduling (HAGS) is currently off", TIER_AMBER});
    if (hw.hasNvidia)
        out.push_back({L"elev.gpu.nvidia-driver", L"GPU (NVIDIA)", L"NVIDIA GPU detected: apply NVIDIA driver latency & clock-gating tweaks", TIER_AMBER});
    if (hw.hasAmd)
        out.push_back({L"elev.gpu.amd-driver", L"GPU (AMD)", L"AMD GPU detected: apply AMD ULPS & clock-gating tweaks", TIER_AMBER});
    if (hw.systemDriveIsSsd)
        out.push_back({L"elev.core.memory", L"Storage/RAM (SSD)", L"SSD detected: Prefetch/SuperFetch can be disabled to cut background I/O", TIER_AMBER});
    if (hw.ramFreeMB < 4096 && hw.ramTotalMB >= 8192)
        out.push_back({L"--clear-standby", L"Memory", format(L"Only %llu MB RAM free - run --clear-standby to reclaim cached standby pages", (unsigned long long)hw.ramFreeMB), TIER_GREEN});
    if (hw.vbsEnabled || hw.hvciEnabled)
        out.push_back({L"elev.disablevbs", L"Gaming (Red)", L"VBS/HVCI is active (lowers CPU-bound FPS; disabling lowers kernel isolation)", TIER_RED});

    return out;
}

std::vector<const Action*> selectPreset(const Manifest& m, const std::wstring& presetName,
                                        const HardwareInfo& hw, bool includeRed,
                                        std::wstring& descOut, bool winreOk) {
    std::wstring p = lower(trim(presetName));
    std::set<std::wstring> groups;

    if (p == L"starter" || p == L"balanced") {
        descOut = L"Safe Starter preset (Elevate Core safe picks + AtlasKit green performance/privacy)";
        groups = {L"ai-copilot", L"ai-search", L"telemetry-policy", L"anc-kernel", L"anc-input",
                  L"elev.core.visual", L"elev.core.boot", L"elev.core.gaming"};
    } else if (p == L"gaming" || p == L"max-fps") {
        descOut = L"Gaming / Max FPS preset (Performance, Latency, Input, Network, Power, + detected GPU)";
        groups = {L"anc-kernel", L"anc-latency", L"anc-input", L"anc-network", L"anc-gpu-nv",
                  L"perf-host", L"perf-shell", L"elev.core.performance", L"elev.core.gaming",
                  L"elev.core.network", L"elev.core.boot"};
        if (hw.hasNvidia) groups.insert(L"elev.gpu.nvidia-driver");
        if (hw.hasAmd) groups.insert(L"elev.gpu.amd-driver");
        if (hw.systemDriveIsSsd) groups.insert(L"elev.core.memory");
    } else if (p == L"privacy") {
        descOut = L"Privacy & AI Removal preset (Copilot, Recall, Telemetry, Hosts, UCPD)";
        groups = {L"ai-copilot", L"ai-recall", L"ai-apps", L"ai-search", L"ai-ifeo",
                  L"telemetry-policy", L"telemetry-services", L"telemetry-tasks",
                  L"telemetry-etw", L"telemetry-hosts", L"telemetry-log",
                  L"anc-privacy", L"ucpd", L"elev.core.privacy"};
    } else if (p == L"debloat") {
        descOut = L"Debloat & Cleanup preset (Preinstalled bloatware AppX, Office/Browser/GPU vendor bloat + temp/update cache)";
        groups = {L"ai-apps", L"system", L"elev.core.debloat", L"office-debloat",
                  L"browser-chrome-debloat", L"browser-brave-debloat", L"browser-firefox-debloat",
                  L"gpu-vendor-bloat"};
    } else if (p == L"nothrottle" || p == L"no-throttle") {
        descOut = L"Disable all throttling (CPU/EPP/cooling/states, EcoQoS, BAM, QoS, MMCSS net, SMB, NVMe, USB/PCIe, mouse, DO/BITS, Edge/Chrome)";
        groups = {L"nothrottle-cpu", L"nothrottle-io", L"nothrottle-apps",
                  L"gaming-power", L"anc-latency", L"anc-network", L"io-smb"};
    } else if (p == L"win11-annoyances" || p == L"annoyances" || p == L"win11") {
        descOut = L"Disable all Windows 11 annoyances (ads/SCOOBE/Spotlight, Start/Taskbar/Explorer clutter, Edge/Paint AI, popups/hotkeys/audio ducking, + Open File Warning & Office Protected View when red tier enabled)";
        groups = {L"win11-ads-nags", L"win11-explorer-ui", L"win11-apps-edge-ai",
                  L"win11-popups-input", L"win11-openfile-warning", L"office-openfile",
                  L"win11-ai-shell", L"ai-copilot", L"ai-recall", L"ai-search"};
    } else if (p == L"browsers" || p == L"browser-debloat") {
        descOut = L"Browser Policy Debloat (Chrome AI/Privacy Sandbox, Brave Rewards/Wallet/Leo/P3A, Firefox AI/Sponsored/Nags + Edge ads/bloat)";
        groups = {L"browser-chrome-debloat", L"browser-brave-debloat", L"browser-firefox-debloat",
                  L"win11-apps-edge-ai", L"win11-ai-shell"};
    } else if (p == L"office" || p == L"office-debloat") {
        descOut = L"Microsoft 365 / Office Debloat (Copilot, Connected Experiences, Telemetry, Start Screen/First-Run nags, + Protected View off with --include-red)";
        groups = {L"office-debloat", L"office-openfile"};
    } else if (p == L"gpu-clean" || p == L"gpu-vendor") {
        descOut = L"GPU Vendor Telemetry & Overlay Cleanup (NVIDIA FTS/Driver/Tray/ShadowPlay, AMD Adrenalin/ReLive, Intel SUR/DSA)";
        groups = {L"gpu-vendor-bloat", L"gpu-display"};
    } else {
        descOut = L"";
        return {};
    }

    bool wantWin11Extras = (p == L"win11-annoyances" || p == L"annoyances" || p == L"win11");
    std::vector<const Action*> raw;
    for (const auto& a : m.actions) {
        if (!a.usable()) continue;
        bool match = groups.count(lower(a.group)) != 0;
        if (!match && wantWin11Extras) {
            if (iStartsWith(a.id, L"shellpolicy.openfile.") ||
                iStartsWith(a.id, L"shellpolicy.motw.") ||
                lower(a.id) == L"anc.privacy.softlanding" ||
                lower(a.id) == L"atlasos.privacy.disable.privacy.experience.1")
                match = true;
        }
        if (!match) continue;
        if (a.tier == TIER_RED && !includeRed) continue;
        raw.push_back(&a);
    }

    RunGates gates;
    gates.redAllowed = includeRed;
    gates.assumeYes = false;
    gates.winreOk = winreOk;
    std::vector<HeldBack> held;
    return arbitrateByTarget(raw, held, gates);
}

bool clearStandbyMemory(ULONGLONG& freedMB, std::wstring& status) {
    freedMB = 0;
    MEMORYSTATUSEX before{};
    before.dwLength = sizeof(before);
    GlobalMemoryStatusEx(&before);

    if (!enableSingleProcessPriv()) {
        status = L"could not acquire SeProfileSingleProcessPrivilege (run as administrator)";
        return false;
    }
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    auto fn = ntdll ? (PFN_NtSetSystemInformation)(void*)GetProcAddress(ntdll, "NtSetSystemInformation")
                    : nullptr;
    if (!fn) {
        status = L"NtSetSystemInformation unavailable";
        return false;
    }
    int cmd = 4; // MemoryPurgeStandbyList
    LONG st = fn(80 /*SystemMemoryListInformation*/, &cmd, sizeof(cmd));
    if (st < 0) {
        status = format(L"NtSetSystemInformation failed (NTSTATUS 0x%08lX)", (unsigned long)st);
        return false;
    }

    MEMORYSTATUSEX after{};
    after.dwLength = sizeof(after);
    GlobalMemoryStatusEx(&after);
    if (after.ullAvailPhys > before.ullAvailPhys)
        freedMB = (after.ullAvailPhys - before.ullAvailPhys) / (1024ULL * 1024ULL);
    status = format(L"standby memory purged (%llu MB reclaimed, %llu MB free now)",
                    (unsigned long long)freedMB,
                    (unsigned long long)(after.ullAvailPhys / (1024ULL * 1024ULL)));
    return true;
}

std::vector<HistoryItem> listChangeHistory() {
    std::vector<HistoryItem> items;
    std::wstring dir = dataDir() + L"\\journal";
    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileW((dir + L"\\*.tsv").c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return items;
    do {
        HistoryItem it;
        it.fileName = fd.cFileName;
        it.fullPath = dir + L"\\" + it.fileName;
        it.undone = iStartsWith(it.fileName, L"undo-");
        ULARGE_INTEGER wt{};
        wt.LowPart = fd.ftLastWriteTime.dwLowDateTime;
        wt.HighPart = fd.ftLastWriteTime.dwHighDateTime;
        it.writeTime = wt.QuadPart;
        std::vector<JournalEntry> ents;
        if (Journal::load(it.fullPath, ents)) it.entries = (int)ents.size();
        items.push_back(it);
    } while (FindNextFileW(h, &fd));
    FindClose(h);

    std::sort(items.begin(), items.end(), [](const HistoryItem& a, const HistoryItem& b) {
        return a.writeTime != b.writeTime ? a.writeTime > b.writeTime : a.fileName > b.fileName;
    });
    return items;
}

bool extractEmbeddedProfiles(const std::wstring& outDir, int& fileCount, std::wstring& status) {
    fileCount = 0;
    HRSRC res = FindResourceW(nullptr, L"PROFILEMANIFEST", MAKEINTRESOURCEW(10));
    if (!res) { status = L"embedded manifest resource missing"; return false; }
    HGLOBAL g = LoadResource(nullptr, res);
    DWORD size = SizeofResource(nullptr, res);
    if (!g || !size) { status = L"embedded manifest empty"; return false; }
    const char* raw = (const char*)LockResource(g);
    std::string text(raw, size);

    if (!ensureDir(outDir)) {
        status = L"cannot create output directory: " + outDir;
        return false;
    }

    auto flushFile = [&](const std::string& name, const std::string& body) -> bool {
        if (name.empty()) return true;
        std::wstring wname(name.begin(), name.end());
        std::wstring full = outDir + L"\\" + wname;
        HANDLE h = CreateFileW(full.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                               FILE_ATTRIBUTE_NORMAL, nullptr);
        if (h == INVALID_HANDLE_VALUE) return false;
        DWORD w = 0;
        BOOL ok = WriteFile(h, body.data(), (DWORD)body.size(), &w, nullptr);
        CloseHandle(h);
        if (ok) ++fileCount;
        return ok != FALSE;
    };

    std::string curName, curBody;
    size_t pos = 0;
    while (pos < text.size()) {
        size_t nl = text.find('\n', pos);
        if (nl == std::string::npos) nl = text.size();
        std::string line = text.substr(pos, nl - pos);
        if (!line.empty() && line.back() == '\r') line.pop_back();
        pos = nl + 1;

        if (line.rfind("# ==== ", 0) == 0 && line.size() > 12 &&
            line.substr(line.size() - 5) == " ====") {
            if (!flushFile(curName, curBody)) {
                status = L"failed writing extracted profile";
                return false;
            }
            curName = line.substr(7, line.size() - 12);
            curBody.clear();
        } else {
            curBody += line + "\n";
        }
    }
    if (!flushFile(curName, curBody)) {
        status = L"failed writing last extracted profile";
        return false;
    }
    status = format(L"extracted %d profile file(s) to %s", fileCount, outDir.c_str());
    return fileCount > 0;
}

} // namespace ak
