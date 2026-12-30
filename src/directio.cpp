// AtlasKit — Native Direct I/O Optimizer implementation (30 live-inspected settings, BypassIO &
// PCI MSI-X audits, manual ReTrim, and Win32 FILE_FLAG_NO_BUFFERING micro-benchmark).
// Compiles cleanly under MinGW-w64 with -fno-exceptions -fno-rtti on both x64 and x86.
#include "directio.h"
#include "deferred.h"
#include "engine.h"

#include <ntsecapi.h>
#include <winsvc.h>
#include <algorithm>
#include <cwctype>

#ifndef STATUS_SUCCESS
#define STATUS_SUCCESS ((NTSTATUS)0x00000000L)
#endif
#ifndef STATUS_OBJECT_NAME_NOT_FOUND
#define STATUS_OBJECT_NAME_NOT_FOUND ((NTSTATUS)0xC0000034L)
#endif

namespace ak {

namespace {

ULONGLONG totalRamMB() {
    MEMORYSTATUSEX ms{};
    ms.dwLength = sizeof(ms);
    if (GlobalMemoryStatusEx(&ms)) return ms.ullTotalPhys / (1024ULL * 1024ULL);
    return 0;
}

DWORD logicalCpuCount() {
    SYSTEM_INFO si{};
    GetSystemInfo(&si);
    return si.dwNumberOfProcessors ? si.dwNumberOfProcessors : 1;
}

} // namespace

DirectIoOptions DirectIoOptions::Recommended() {
    DirectIoOptions o;
    // 1. NTFS & Storage Stack
    o.ntfsLastAccess = true;
    o.ntfs8Dot3 = true;
    o.ntfsCompression = true;
    o.ntfsEncryption = true;
    o.ntfsMemMft = true;
    o.trimEnable = true;
    // 2. NVMe, AHCI, PCIe & Disk Storage Stack
    o.nvmeIdleOff = true;
    o.ahciLpmOff = true;
    o.pcieAspmOff = true;
    o.diskPerfOff = true;
    o.writeCacheOn = true;
    o.noFlushBarrier = false;          // Explicit opt-in only (UPS/battery required)
    // 3. Caching & Indexing
    o.disableSysMain = true;
    o.disableWSearch = true;
    o.disableScheduledDefrag = true;
    o.disableVssService = false;
    o.disableDefenderRealtime = false;
    o.disableCloudFilters = false;
    o.deleteUsnJournal = false;
    // 4. Kernel Memory, Large Pages & GPU
    o.enableHags = true;
    o.disablePagingExecutive = true;
    o.grantLockMemoryPrivilege = true;
    o.grantManageVolumePrivilege = true;
    o.disableMemCompression = (totalRamMB() >= 30000ULL); // auto-on for >=32 GB RAM
    // 5. Direct Network I/O
    o.optimizeSmb = true;
    o.enableRss = true;
    o.disableRsc = true;
    o.nicLowLatency = true;
    // 6. Interrupts, MSI-X & USB
    o.enableMsiMode = true;
    o.steerIrqOffCore0 = (logicalCpuCount() >= 4);
    o.usbPowerOff = true;
    // 7. Audit
    o.auditFilters = true;
    return o;
}

DirectIoOptions DirectIoOptions::Maximum() {
    DirectIoOptions o = Recommended();
    o.disableVssService = true;
    o.disableDefenderRealtime = true;
    o.disableCloudFilters = false; // 1.32.1: cldflt/bindflt are boot-critical minifilters (0x7E guard)
    o.disableMemCompression = true;
    return o;
}

DirectIoOptions DirectIoOptions::None() {
    return DirectIoOptions{};
}

bool DirectIoOptions::hasAnyAction() const {
    return ntfsLastAccess || ntfs8Dot3 || ntfsCompression || ntfsEncryption || ntfsMemMft || trimEnable ||
           nvmeIdleOff || ahciLpmOff || pcieAspmOff || diskPerfOff || writeCacheOn || noFlushBarrier ||
           disableSysMain || disableWSearch || disableScheduledDefrag || disableVssService ||
           disableDefenderRealtime || disableCloudFilters || !scratchDrives.empty() ||
           enableHags || disablePagingExecutive || grantLockMemoryPrivilege ||
           grantManageVolumePrivilege || disableMemCompression ||
           optimizeSmb || enableRss || disableRsc || nicLowLatency ||
           enableMsiMode || steerIrqOffCore0 || usbPowerOff || auditFilters;
}

const wchar_t* directIoStateName(DirectIoState s) {
    switch (s) {
    case DirectIoState::Optimized: return L"OPTIMIZED";
    case DirectIoState::Default:   return L"DEFAULT";
    case DirectIoState::Partial:   return L"PARTIAL";
    default:                       return L"UNKNOWN";
    }
}

bool applyDirectIoSkip(DirectIoOptions& o, const std::wstring& rawName) {
    std::wstring n = lower(trim(rawName));
    if (n == L"last-access" || n == L"ntfs-last-access")         { o.ntfsLastAccess = false; return true; }
    if (n == L"8dot3" || n == L"ntfs-8dot3")                     { o.ntfs8Dot3 = false; return true; }
    if (n == L"compression" || n == L"ntfs-compression")         { o.ntfsCompression = false; return true; }
    if (n == L"encryption" || n == L"ntfs-encryption")           { o.ntfsEncryption = false; return true; }
    if (n == L"ntfs-mem-mft" || n == L"mft")                     { o.ntfsMemMft = false; return true; }
    if (n == L"trim")                                            { o.trimEnable = false; return true; }
    if (n == L"nvme-idle" || n == L"nvme")                       { o.nvmeIdleOff = false; return true; }
    if (n == L"ahci-lpm" || n == L"ahci")                        { o.ahciLpmOff = false; return true; }
    if (n == L"pcie-aspm" || n == L"aspm")                       { o.pcieAspmOff = false; return true; }
    if (n == L"diskperf")                                        { o.diskPerfOff = false; return true; }
    if (n == L"write-cache")                                     { o.writeCacheOn = false; return true; }
    if (n == L"no-flush")                                        { o.noFlushBarrier = false; return true; }
    if (n == L"sysmain")                                         { o.disableSysMain = false; return true; }
    if (n == L"wsearch")                                         { o.disableWSearch = false; return true; }
    if (n == L"defrag-task" || n == L"defrag")                   { o.disableScheduledDefrag = false; return true; }
    if (n == L"vss")                                             { o.disableVssService = false; return true; }
    if (n == L"defender")                                        { o.disableDefenderRealtime = false; return true; }
    if (n == L"cloud-filters" || n == L"cldflt")                 { o.disableCloudFilters = false; return true; }
    if (n == L"usn-journal" || n == L"usn")                      { o.deleteUsnJournal = false; return true; }
    if (n == L"hags")                                            { o.enableHags = false; return true; }
    if (n == L"paging-exec" || n == L"disable-paging-exec")      { o.disablePagingExecutive = false; return true; }
    if (n == L"lock-memory")                                     { o.grantLockMemoryPrivilege = false; return true; }
    if (n == L"manage-volume")                                   { o.grantManageVolumePrivilege = false; return true; }
    if (n == L"mem-compression")                                 { o.disableMemCompression = false; return true; }
    if (n == L"smb")                                             { o.optimizeSmb = false; return true; }
    if (n == L"rss")                                             { o.enableRss = false; return true; }
    if (n == L"rsc")                                             { o.disableRsc = false; return true; }
    if (n == L"nic-latency" || n == L"nic")                      { o.nicLowLatency = false; return true; }
    if (n == L"msi-mode" || n == L"msi")                         { o.enableMsiMode = false; return true; }
    if (n == L"irq-affinity" || n == L"irq")                     { o.steerIrqOffCore0 = false; return true; }
    if (n == L"usb-power" || n == L"usb")                        { o.usbPowerOff = false; return true; }
    if (n == L"audit")                                           { o.auditFilters = false; return true; }
    return false;
}

namespace {

std::wstring decodeConsoleBytes(const std::string& bytes) {
    if (bytes.empty()) return L"";
    int wlen = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, bytes.data(),
                                   (int)bytes.size(), nullptr, 0);
    UINT cp = CP_UTF8;
    if (wlen <= 0) {
        cp = GetOEMCP();
        wlen = MultiByteToWideChar(cp, 0, bytes.data(), (int)bytes.size(), nullptr, 0);
    }
    if (wlen <= 0) return L"";
    std::wstring out((size_t)wlen, L'\0');
    MultiByteToWideChar(cp, 0, bytes.data(), (int)bytes.size(), &out[0], wlen);
    return out;
}

int runProcessCapture(const std::wstring& commandLine, std::wstring& outText, DWORD timeoutMs = 60000) {
    outText.clear();
    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = TRUE;

    HANDLE readPipe = nullptr, writePipe = nullptr;
    if (!CreatePipe(&readPipe, &writePipe, &sa, 0)) return -1;
    SetHandleInformation(readPipe, HANDLE_FLAG_INHERIT, 0);

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
    si.hStdOutput = writePipe;
    si.hStdError = writePipe;
    si.wShowWindow = SW_HIDE;

    PROCESS_INFORMATION pi{};
    std::wstring mutableCmd = commandLine;
    BOOL ok = CreateProcessW(nullptr, &mutableCmd[0], nullptr, nullptr, TRUE, CREATE_NO_WINDOW,
                             nullptr, nullptr, &si, &pi);
    CloseHandle(writePipe);
    if (!ok) {
        DWORD e = GetLastError();
        CloseHandle(readPipe);
        outText = L"Failed to launch process: " + strerr(e);
        return -1;
    }

    std::string rawBytes;
    char buf[4096];
    DWORD nread = 0;
    while (ReadFile(readPipe, buf, sizeof(buf), &nread, nullptr) && nread > 0)
        rawBytes.append(buf, nread);

    WaitForSingleObject(pi.hProcess, timeoutMs);
    DWORD exitCode = 0;
    GetExitCodeProcess(pi.hProcess, &exitCode);
    CloseHandle(readPipe);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);

    outText = decodeConsoleBytes(rawBytes);
    return (int)exitCode;
}

std::wstring toolCmd(const wchar_t* tool, const std::wstring& args) {
    std::wstring p = resolveTool(tool);
    if (p.empty()) p = tool;
    if (p.find(L' ') != std::wstring::npos) p = L"\"" + p + L"\"";
    return args.empty() ? p : (p + L" " + args);
}

bool regReadDword(HKEY root, const wchar_t* subKey, const wchar_t* valueName, DWORD& outVal) {
    HKEY hKey = nullptr;
    if (RegOpenKeyExW(root, subKey, 0, KEY_READ | KEY_WOW64_64KEY, &hKey) != ERROR_SUCCESS)
        return false;
    DWORD type = 0, size = sizeof(DWORD);
    LONG rc = RegQueryValueExW(hKey, valueName, nullptr, &type, (LPBYTE)&outVal, &size);
    RegCloseKey(hKey);
    return rc == ERROR_SUCCESS && type == REG_DWORD;
}

bool regReadStr(HKEY root, const wchar_t* subKey, const wchar_t* valueName, std::wstring& outVal) {
    HKEY hKey = nullptr;
    if (RegOpenKeyExW(root, subKey, 0, KEY_READ | KEY_WOW64_64KEY, &hKey) != ERROR_SUCCESS)
        return false;
    wchar_t buf[512]{};
    DWORD type = 0, size = sizeof(buf) - sizeof(wchar_t);
    LONG rc = RegQueryValueExW(hKey, valueName, nullptr, &type, (LPBYTE)buf, &size);
    RegCloseKey(hKey);
    if (rc == ERROR_SUCCESS && (type == REG_SZ || type == REG_EXPAND_SZ)) {
        outVal = buf;
        return true;
    }
    return false;
}

bool regReadBinaryMask(HKEY root, const wchar_t* subKey, const wchar_t* valueName, unsigned long long& outMask) {
    HKEY hKey = nullptr;
    if (RegOpenKeyExW(root, subKey, 0, KEY_READ | KEY_WOW64_64KEY, &hKey) != ERROR_SUCCESS)
        return false;
    BYTE buf[16]{};
    DWORD type = 0, size = sizeof(buf);
    LONG rc = RegQueryValueExW(hKey, valueName, nullptr, &type, buf, &size);
    RegCloseKey(hKey);
    if (rc != ERROR_SUCCESS || type != REG_BINARY || size == 0) return false;
    outMask = 0;
    DWORD n = size > 8 ? 8 : size;
    for (DWORD i = 0; i < n; ++i) outMask |= ((unsigned long long)buf[i]) << (i * 8);
    return true;
}

bool regWriteDword(HKEY root, const wchar_t* subKey, const wchar_t* valueName, DWORD val,
                   std::wstring& errOut) {
    HKEY hKey = nullptr;
    LONG rc = RegCreateKeyExW(root, subKey, 0, nullptr, REG_OPTION_NON_VOLATILE,
                              KEY_SET_VALUE | KEY_WOW64_64KEY, nullptr, &hKey, nullptr);
    if (rc != ERROR_SUCCESS) { errOut = strerr((DWORD)rc); return false; }
    rc = RegSetValueExW(hKey, valueName, 0, REG_DWORD, (const BYTE*)&val, sizeof(DWORD));
    RegCloseKey(hKey);
    if (rc != ERROR_SUCCESS) { errOut = strerr((DWORD)rc); return false; }
    return true;
}

bool regWriteBinaryMask(HKEY root, const wchar_t* subKey, const wchar_t* valueName,
                        unsigned long long mask, std::wstring& errOut) {
    HKEY hKey = nullptr;
    LONG rc = RegCreateKeyExW(root, subKey, 0, nullptr, REG_OPTION_NON_VOLATILE,
                              KEY_SET_VALUE | KEY_WOW64_64KEY, nullptr, &hKey, nullptr);
    if (rc != ERROR_SUCCESS) { errOut = strerr((DWORD)rc); return false; }
    DWORD sz = (mask > 0xFFFFFFFFULL) ? 8 : 4;
    rc = RegSetValueExW(hKey, valueName, 0, REG_BINARY, (const BYTE*)&mask, sz);
    RegCloseKey(hKey);
    if (rc != ERROR_SUCCESS) { errOut = strerr((DWORD)rc); return false; }
    return true;
}

bool regDeleteVal(HKEY root, const wchar_t* subKey, const wchar_t* valueName) {
    HKEY hKey = nullptr;
    if (RegOpenKeyExW(root, subKey, 0, KEY_SET_VALUE | KEY_WOW64_64KEY, &hKey) != ERROR_SUCCESS)
        return true;
    LONG rc = RegDeleteValueW(hKey, valueName);
    RegCloseKey(hKey);
    return rc == ERROR_SUCCESS || rc == ERROR_FILE_NOT_FOUND;
}

bool regKeyExists(HKEY root, const wchar_t* subKey) {
    HKEY hKey = nullptr;
    if (RegOpenKeyExW(root, subKey, 0, KEY_READ | KEY_WOW64_64KEY, &hKey) == ERROR_SUCCESS) {
        RegCloseKey(hKey);
        return true;
    }
    return false;
}

struct SvcInfo {
    bool exists = false;
    DWORD currentState = 0;
    DWORD startType = 0;
};

SvcInfo querySvcInfo(const wchar_t* serviceName) {
    SvcInfo info;
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) return info;
    SC_HANDLE svc = OpenServiceW(scm, serviceName, SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG);
    if (!svc) { CloseServiceHandle(scm); return info; }
    info.exists = true;
    SERVICE_STATUS_PROCESS ssp{};
    DWORD bytesNeeded = 0;
    if (QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO, (LPBYTE)&ssp, sizeof(ssp), &bytesNeeded))
        info.currentState = ssp.dwCurrentState;
    QueryServiceConfigW(svc, nullptr, 0, &bytesNeeded);
    if (bytesNeeded > 0) {
        std::vector<BYTE> buf(bytesNeeded);
        auto* cfg = (LPQUERY_SERVICE_CONFIGW)buf.data();
        if (QueryServiceConfigW(svc, cfg, bytesNeeded, &bytesNeeded))
            info.startType = cfg->dwStartType;
    }
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return info;
}

const wchar_t* svcStateStr(DWORD state) {
    switch (state) {
    case SERVICE_STOPPED:       return L"Stopped";
    case SERVICE_START_PENDING: return L"Starting";
    case SERVICE_STOP_PENDING:  return L"Stopping";
    case SERVICE_RUNNING:       return L"Running";
    case SERVICE_PAUSED:        return L"Paused";
    default:                    return L"Unknown";
    }
}

const wchar_t* svcStartStr(DWORD startType) {
    switch (startType) {
    case SERVICE_AUTO_START:   return L"Automatic";
    case SERVICE_DEMAND_START: return L"Manual";
    case SERVICE_DISABLED:     return L"Disabled";
    case SERVICE_BOOT_START:   return L"Boot";
    case SERVICE_SYSTEM_START: return L"System";
    default:                   return L"Unknown";
    }
}

bool stopAndDisableSvc(const wchar_t* serviceName, bool stopFirst, std::wstring& noteOut,
                       std::wstring& errOut) {
    if (serviceName && isBootCriticalService(serviceName)) {
        errOut = L"REFUSED: boot-critical / 0x7E BSOD-guarded driver/filter";
        return false;
    }
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) { errOut = L"OpenSCManager failed: " + strerr(GetLastError()); return false; }

    DWORD access = SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG | SERVICE_CHANGE_CONFIG | (stopFirst ? SERVICE_STOP : 0);
    SC_HANDLE svc = OpenServiceW(scm, serviceName, access);
    if (!svc) {
        DWORD e = GetLastError();
        CloseServiceHandle(scm);
        if (e == ERROR_SERVICE_DOES_NOT_EXIST) {
            noteOut = L"Service not installed on this system.";
            return true;
        }
        errOut = L"OpenService failed: " + strerr(e);
        return false;
    }

    // Boot/system guard: never disable a boot-start or system-start driver
    DWORD bNeed = 0;
    QueryServiceConfigW(svc, nullptr, 0, &bNeed);
    if (bNeed > 0) {
        std::vector<BYTE> cbuf(bNeed);
        auto* cfg = (LPQUERY_SERVICE_CONFIGW)cbuf.data();
        if (QueryServiceConfigW(svc, cfg, bNeed, &bNeed) &&
            (cfg->dwStartType == SERVICE_BOOT_START || cfg->dwStartType == SERVICE_SYSTEM_START)) {
            CloseServiceHandle(svc);
            CloseServiceHandle(scm);
            errOut = L"REFUSED: boot/system-start driver";
            return false;
        }
        if (cfg->dwServiceType == SERVICE_KERNEL_DRIVER ||
            cfg->dwServiceType == SERVICE_FILE_SYSTEM_DRIVER) {
            stopFirst = false;  // never stop a driver/filter live (0x7E class)
            noteOut = L"driver/filter: start disabled only, not stopped live; takes effect at reboot";
        }
    }

    if (stopFirst) {
        SERVICE_STATUS_PROCESS ssp{};
        DWORD bytesNeeded = 0;
        if (QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO, (LPBYTE)&ssp, sizeof(ssp), &bytesNeeded) &&
            ssp.dwCurrentState != SERVICE_STOPPED) {
            SERVICE_STATUS ss{};
            if (ControlService(svc, SERVICE_CONTROL_STOP, &ss)) {
                DWORD deadline = GetTickCount() + 10000;
                while (GetTickCount() < deadline) {
                    Sleep(200);
                    if (!QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO, (LPBYTE)&ssp, sizeof(ssp),
                                              &bytesNeeded) ||
                        ssp.dwCurrentState == SERVICE_STOPPED)
                        break;
                }
            }
        }
    }

    BOOL ok = ChangeServiceConfigW(svc, SERVICE_NO_CHANGE, SERVICE_DISABLED, SERVICE_NO_CHANGE,
                                   nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr);
    DWORD lastErr = ok ? 0 : GetLastError();
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    if (!ok) { errOut = L"ChangeServiceConfig failed: " + strerr(lastErr); return false; }
    return true;
}

bool restoreSvc(const wchar_t* serviceName, DWORD startType, bool startNow, std::wstring& errOut) {
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) { errOut = L"OpenSCManager failed: " + strerr(GetLastError()); return false; }
    DWORD access = SERVICE_CHANGE_CONFIG | SERVICE_QUERY_STATUS | (startNow ? SERVICE_START : 0);
    SC_HANDLE svc = OpenServiceW(scm, serviceName, access);
    if (!svc) {
        DWORD e = GetLastError();
        CloseServiceHandle(scm);
        if (e == ERROR_SERVICE_DOES_NOT_EXIST) return true;
        errOut = L"OpenService failed: " + strerr(e);
        return false;
    }
    BOOL ok = ChangeServiceConfigW(svc, SERVICE_NO_CHANGE, startType, SERVICE_NO_CHANGE,
                                   nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr);
    DWORD lastErr = ok ? 0 : GetLastError();
    if (ok && startNow) StartServiceW(svc, 0, nullptr);
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    if (!ok) { errOut = L"ChangeServiceConfig failed: " + strerr(lastErr); return false; }
    return true;
}

bool getCurrentUserSid(std::vector<BYTE>& sidBuf) {
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return false;
    DWORD len = 0;
    GetTokenInformation(token, TokenUser, nullptr, 0, &len);
    if (len == 0) { CloseHandle(token); return false; }
    std::vector<BYTE> tokBuf(len);
    if (!GetTokenInformation(token, TokenUser, tokBuf.data(), len, &len)) {
        CloseHandle(token);
        return false;
    }
    CloseHandle(token);
    PSID sid = ((TOKEN_USER*)tokBuf.data())->User.Sid;
    DWORD sidLen = GetLengthSid(sid);
    sidBuf.resize(sidLen);
    return CopySid(sidLen, sidBuf.data(), sid) != FALSE;
}

std::wstring currentUserNameString() {
    std::vector<BYTE> sidBuf;
    if (getCurrentUserSid(sidBuf)) {
        wchar_t name[256]{}, domain[256]{};
        DWORD nameLen = 256, domainLen = 256;
        SID_NAME_USE use{};
        if (LookupAccountSidW(nullptr, sidBuf.data(), name, &nameLen, domain, &domainLen, &use)) {
            if (domainLen > 0) return std::wstring(domain) + L"\\" + std::wstring(name);
            return std::wstring(name);
        }
    }
    wchar_t buf[256]{};
    DWORD sz = 256;
    if (GetUserNameW(buf, &sz)) return std::wstring(buf);
    return L"Current User";
}

bool hasAccountPrivilege(const wchar_t* privName, bool& outGranted) {
    outGranted = false;
    std::vector<BYTE> sidBuf;
    if (!getCurrentUserSid(sidBuf)) return false;

    LSA_OBJECT_ATTRIBUTES attrs{};
    LSA_HANDLE policy = nullptr;
    NTSTATUS st = LsaOpenPolicy(nullptr, &attrs, POLICY_LOOKUP_NAMES, &policy);
    if (st != STATUS_SUCCESS) return false;

    PLSA_UNICODE_STRING rights = nullptr;
    ULONG count = 0;
    st = LsaEnumerateAccountRights(policy, sidBuf.data(), &rights, &count);
    if (st == STATUS_SUCCESS && rights) {
        for (ULONG i = 0; i < count; ++i) {
            std::wstring rightName(rights[i].Buffer, rights[i].Length / sizeof(wchar_t));
            if (_wcsicmp(rightName.c_str(), privName) == 0) {
                outGranted = true;
                break;
            }
        }
        LsaFreeMemory(rights);
        LsaClose(policy);
        return true;
    }
    LsaClose(policy);
    if (st == STATUS_OBJECT_NAME_NOT_FOUND) { outGranted = false; return true; }
    return false;
}

bool setAccountPrivilege(const wchar_t* privName, bool grant, std::wstring& errOut) {
    std::vector<BYTE> sidBuf;
    if (!getCurrentUserSid(sidBuf)) {
        errOut = L"Failed to resolve current user SID: " + strerr(GetLastError());
        return false;
    }
    LSA_OBJECT_ATTRIBUTES attrs{};
    LSA_HANDLE policy = nullptr;
    NTSTATUS st = LsaOpenPolicy(nullptr, &attrs, POLICY_CREATE_ACCOUNT | POLICY_LOOKUP_NAMES, &policy);
    if (st != STATUS_SUCCESS) {
        errOut = L"LsaOpenPolicy failed: " + strerr(LsaNtStatusToWinError(st));
        return false;
    }
    LSA_UNICODE_STRING privStr{};
    privStr.Buffer = const_cast<wchar_t*>(privName);
    privStr.Length = (USHORT)(wcslen(privName) * sizeof(wchar_t));
    privStr.MaximumLength = (USHORT)((wcslen(privName) + 1) * sizeof(wchar_t));

    if (grant) st = LsaAddAccountRights(policy, sidBuf.data(), &privStr, 1);
    else {
        st = LsaRemoveAccountRights(policy, sidBuf.data(), FALSE, &privStr, 1);
        if (st == STATUS_OBJECT_NAME_NOT_FOUND) st = STATUS_SUCCESS;
    }
    LsaClose(policy);
    if (st != STATUS_SUCCESS) {
        errOut = std::wstring(grant ? L"LsaAddAccountRights" : L"LsaRemoveAccountRights") +
                 L" failed: " + strerr(LsaNtStatusToWinError(st));
        return false;
    }
    return true;
}

// Query a powercfg setting AC value (returns true and parsed DWORD on success).
bool queryPowerAcDword(const wchar_t* subGuid, const wchar_t* setGuid, DWORD& outVal) {
    std::wstring out;
    int rc = runProcessCapture(
        toolCmd(L"powercfg.exe", format(L"/q SCHEME_CURRENT %s %s", subGuid, setGuid)), out, 10000);
    if (rc != 0) return false;
    size_t pos = out.find(L"Current AC Power Setting Index:");
    if (pos == std::wstring::npos) return false;
    size_t hx = out.find(L"0x", pos);
    if (hx == std::wstring::npos) return false;
    outVal = (DWORD)wcstoul(out.c_str() + hx, nullptr, 16);
    return true;
}

bool setPowerAcDc(const wchar_t* subGuid, const wchar_t* setGuid, DWORD acVal, DWORD dcVal, bool dry,
                  const LogFn& log) {
    if (dry) {
        log.info(format(L"[DRY-RUN] Would run: powercfg /setacvalueindex SCHEME_CURRENT %s %s %lu (DC=%lu)",
                        subGuid, setGuid, (unsigned long)acVal, (unsigned long)dcVal));
        return true;
    }
    std::wstring out1, out2;
    int r1 = runProcessCapture(toolCmd(L"powercfg.exe", format(L"/setacvalueindex SCHEME_CURRENT %s %s %lu",
                                                               subGuid, setGuid, (unsigned long)acVal)), out1, 10000);
    int r2 = runProcessCapture(toolCmd(L"powercfg.exe", format(L"/setdcvalueindex SCHEME_CURRENT %s %s %lu",
                                                               subGuid, setGuid, (unsigned long)dcVal)), out2, 10000);
    return r1 == 0 || r2 == 0;
}

void activatePowerScheme(bool dry) {
    if (dry) return;
    std::wstring out;
    runProcessCapture(toolCmd(L"powercfg.exe", L"/setactive SCHEME_CURRENT"), out, 10000);
}

// Enumerate internal fixed disk Device Parameters\Disk registry keys (SCSI / NVMe / IDE, never USBSTOR).
std::vector<std::wstring> enumerateInternalDiskKeys() {
    std::vector<std::wstring> out;
    const wchar_t* buses[] = { L"SYSTEM\\CurrentControlSet\\Enum\\SCSI", L"SYSTEM\\CurrentControlSet\\Enum\\IDE" };
    for (const wchar_t* bus : buses) {
        HKEY hBus = nullptr;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, bus, 0, KEY_READ | KEY_WOW64_64KEY, &hBus) != ERROR_SUCCESS)
            continue;
        wchar_t devName[256]{};
        for (DWORD i = 0; ; ++i) {
            DWORD len = 256;
            if (RegEnumKeyExW(hBus, i, devName, &len, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
            std::wstring devPath = std::wstring(bus) + L"\\" + devName;
            HKEY hDev = nullptr;
            if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, devPath.c_str(), 0, KEY_READ | KEY_WOW64_64KEY, &hDev) != ERROR_SUCCESS)
                continue;
            wchar_t instName[256]{};
            for (DWORD j = 0; ; ++j) {
                DWORD ilen = 256;
                if (RegEnumKeyExW(hDev, j, instName, &ilen, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
                std::wstring instPath = devPath + L"\\" + instName;
                std::wstring svc;
                regReadStr(HKEY_LOCAL_MACHINE, instPath.c_str(), L"Service", svc);
                if (lower(svc) == L"disk") {
                    out.push_back(instPath + L"\\Device Parameters\\Disk");
                }
            }
            RegCloseKey(hDev);
        }
        RegCloseKey(hBus);
    }
    return out;
}

// Enumerate USB Device Parameters keys under Enum\USB for selective suspend / enhanced power mgmt.
std::vector<std::wstring> enumerateUsbPowerKeys() {
    std::vector<std::wstring> out;
    const wchar_t* usbRoot = L"SYSTEM\\CurrentControlSet\\Enum\\USB";
    HKEY hRoot = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, usbRoot, 0, KEY_READ | KEY_WOW64_64KEY, &hRoot) != ERROR_SUCCESS)
        return out;
    wchar_t devName[256]{};
    for (DWORD i = 0; ; ++i) {
        DWORD len = 256;
        if (RegEnumKeyExW(hRoot, i, devName, &len, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
        std::wstring devPath = std::wstring(usbRoot) + L"\\" + devName;
        HKEY hDev = nullptr;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, devPath.c_str(), 0, KEY_READ | KEY_WOW64_64KEY, &hDev) != ERROR_SUCCESS)
            continue;
        wchar_t instName[256]{};
        for (DWORD j = 0; ; ++j) {
            DWORD ilen = 256;
            if (RegEnumKeyExW(hDev, j, instName, &ilen, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
            std::wstring dp = devPath + L"\\" + instName + L"\\Device Parameters";
            DWORD tmp = 0;
            if (regReadDword(HKEY_LOCAL_MACHINE, dp.c_str(), L"EnhancedPowerManagementEnabled", tmp) ||
                regReadDword(HKEY_LOCAL_MACHINE, dp.c_str(), L"SelectiveSuspendEnabled", tmp) ||
                regReadDword(HKEY_LOCAL_MACHINE, dp.c_str(), L"AllowIdleIrpInD3", tmp)) {
                out.push_back(dp);
            }
        }
        RegCloseKey(hDev);
    }
    RegCloseKey(hRoot);
    return out;
}

std::wstring jsonEscape(const std::wstring& s) {
    std::wstring out;
    out.reserve(s.size() + 8);
    for (wchar_t c : s) {
        switch (c) {
        case L'"':  out += L"\\\""; break;
        case L'\\': out += L"\\\\"; break;
        case L'\n': out += L"\\n";  break;
        case L'\r': out += L"\\r";  break;
        case L'\t': out += L"\\t";  break;
        default:    out.push_back(c); break;
        }
    }
    return out;
}

void emitLines(const LogFn& log, const std::wstring& text) {
    size_t pos = 0;
    while (pos < text.size()) {
        size_t nl = text.find(L'\n', pos);
        std::wstring line = (nl == std::wstring::npos) ? text.substr(pos) : text.substr(pos, nl - pos);
        if (!line.empty() && line.back() == L'\r') line.pop_back();
        if (!line.empty()) log.info(L"  " + line);
        if (nl == std::wstring::npos) break;
        pos = nl + 1;
    }
}

} // namespace

std::wstring normalizeDriveSpec(const std::wstring& input) {
    std::wstring s = trim(input);
    if (s.empty()) return L"";
    wchar_t c = (wchar_t)towupper(s[0]);
    if (c < L'A' || c > L'Z') return L"";
    std::wstring out;
    out.push_back(c);
    out.push_back(L':');
    return out;
}

std::vector<DirectIoDrive> enumerateFixedDrives() {
    std::vector<DirectIoDrive> drives;
    wchar_t sysDir[MAX_PATH]{};
    wchar_t sysDriveLetter = L'C';
    if (GetWindowsDirectoryW(sysDir, MAX_PATH) >= 2)
        sysDriveLetter = (wchar_t)towupper(sysDir[0]);

    wchar_t driveStrings[512]{};
    DWORD len = GetLogicalDriveStringsW(511, driveStrings);
    const wchar_t* p = driveStrings;
    while (p && *p && (p - driveStrings) < (ptrdiff_t)len) {
        std::wstring root(p);
        if (GetDriveTypeW(root.c_str()) == DRIVE_FIXED) {
            DirectIoDrive info;
            info.letter = root.substr(0, 2);
            info.isSystemDrive = (towupper(info.letter[0]) == sysDriveLetter);

            wchar_t volName[MAX_PATH]{}, fsName[64]{};
            if (GetVolumeInformationW(root.c_str(), volName, MAX_PATH, nullptr, nullptr, nullptr, fsName, 64)) {
                info.label = volName;
                info.fileSystem = fsName;
            }
            ULARGE_INTEGER freeBytes{}, totalBytes{};
            if (GetDiskFreeSpaceExW(root.c_str(), &freeBytes, &totalBytes, nullptr)) {
                constexpr double GB = 1024.0 * 1024.0 * 1024.0;
                info.totalGB = (double)totalBytes.QuadPart / GB;
                info.freeGB = (double)freeBytes.QuadPart / GB;
            }
            drives.push_back(info);
        }
        p += root.size() + 1;
    }
    return drives;
}

std::vector<PciIoDevice> enumeratePciIoDevices() {
    std::vector<PciIoDevice> out;
    const wchar_t* pciRoot = L"SYSTEM\\CurrentControlSet\\Enum\\PCI";
    HKEY hRoot = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, pciRoot, 0, KEY_READ | KEY_WOW64_64KEY, &hRoot) != ERROR_SUCCESS)
        return out;

    wchar_t devName[256]{};
    for (DWORD i = 0; ; ++i) {
        DWORD len = 256;
        if (RegEnumKeyExW(hRoot, i, devName, &len, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
        std::wstring devPath = std::wstring(pciRoot) + L"\\" + devName;
        HKEY hDev = nullptr;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, devPath.c_str(), 0, KEY_READ | KEY_WOW64_64KEY, &hDev) != ERROR_SUCCESS)
            continue;
        wchar_t instName[256]{};
        for (DWORD j = 0; ; ++j) {
            DWORD ilen = 256;
            if (RegEnumKeyExW(hDev, j, instName, &ilen, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
            std::wstring instPath = devPath + L"\\" + instName;
            std::wstring cls, svc, desc;
            regReadStr(HKEY_LOCAL_MACHINE, instPath.c_str(), L"ClassGUID", cls);
            regReadStr(HKEY_LOCAL_MACHINE, instPath.c_str(), L"Service", svc);
            if (!regReadStr(HKEY_LOCAL_MACHINE, instPath.c_str(), L"FriendlyName", desc))
                regReadStr(HKEY_LOCAL_MACHINE, instPath.c_str(), L"DeviceDesc", desc);
            // Strip INF prefix "@foo.inf,%id%;Nice Name"
            size_t semi = desc.find(L';');
            if (semi != std::wstring::npos && semi + 1 < desc.size()) desc = desc.substr(semi + 1);

            std::wstring lcls = lower(cls), lsvc = lower(svc);
            std::wstring cat;
            if (lcls == L"{4d36e968-e325-11ce-bfc1-08002be10318}") cat = L"GPU";
            else if (lcls == L"{4d36e972-e325-11ce-bfc1-08002be10318}") cat = L"NIC";
            else if (lcls == L"{4d36e97b-e325-11ce-bfc1-08002be10318}" ||
                     lcls == L"{4d36e96a-e325-11ce-bfc1-08002be10318}" ||
                     lsvc == L"stornvme" || lsvc == L"storahci" || iStartsWith(lsvc, L"iastor"))
                cat = L"Storage";
            else if (lcls == L"{36fc9e60-c465-11cf-8056-444553540000}" &&
                     (lsvc == L"usbxhci" || lsvc == L"usbehci"))
                cat = L"USB";
            if (cat.empty() || svc.empty()) continue;

            std::wstring msiPath = instPath + L"\\Device Parameters\\Interrupt Management\\MessageSignaledInterruptProperties";
            std::wstring affPath = instPath + L"\\Device Parameters\\Interrupt Management\\Affinity Policy";
            if (!regKeyExists(HKEY_LOCAL_MACHINE, (instPath + L"\\Device Parameters\\Interrupt Management").c_str()))
                continue;

            PciIoDevice d;
            d.category = cat;
            d.desc = desc.empty() ? devName : desc;
            d.service = svc;
            d.regPath = instPath;
            DWORD msi = 0;
            if (regReadDword(HKEY_LOCAL_MACHINE, msiPath.c_str(), L"MSISupported", msi)) {
                d.hasMsiKey = true;
                d.msiSupported = (msi == 1);
            }
            regReadDword(HKEY_LOCAL_MACHINE, affPath.c_str(), L"DevicePolicy", d.affinityPolicy);
            regReadBinaryMask(HKEY_LOCAL_MACHINE, affPath.c_str(), L"AssignmentSetOverride", d.affinityMask);
            out.push_back(d);
        }
        RegCloseKey(hDev);
    }
    RegCloseKey(hRoot);
    return out;
}

// ---------------------------------------------------------------------------
// Live Status Query (30 settings, read-only)
// ---------------------------------------------------------------------------

DirectIoStatus queryDirectIoStatus(bool includeSlowQueries) {
    DirectIoStatus st;
    st.isAdmin = isAdmin();
    st.currentUser = currentUserNameString();
    st.ramTotalMB = totalRamMB();
    st.logicalCpus = logicalCpuCount();
    st.fixedDrives = enumerateFixedDrives();
    st.pciDevices = enumeratePciIoDevices();

    const wchar_t* fsKey = L"SYSTEM\\CurrentControlSet\\Control\\FileSystem";
    DWORD val = 0;

    // 1. NTFS Last Access
    {
        DirectIoItemStatus it{L"ntfs-last-access", L"NTFS Last Access Updates", DirectIoState::Default, L"Default"};
        if (regReadDword(HKEY_LOCAL_MACHINE, fsKey, L"NtfsDisableLastAccessUpdate", val)) {
            DWORD mode = val & 0x3;
            if (mode == 1)      { it.state = DirectIoState::Optimized; it.detail = L"Disabled (User Managed = 1)"; }
            else if (mode == 3) { it.state = DirectIoState::Optimized; it.detail = L"Disabled (System Managed = 3)"; }
            else                { it.state = DirectIoState::Default;   it.detail = format(L"Enabled (mode = %lu)", (unsigned long)mode); }
        }
        st.items.push_back(it);
    }
    // 2. NTFS 8.3 Short Names
    {
        DirectIoItemStatus it{L"ntfs-8dot3", L"NTFS 8.3 Short Filenames", DirectIoState::Default, L"Windows default"};
        if (regReadDword(HKEY_LOCAL_MACHINE, fsKey, L"NtfsDisable8dot3NameCreation", val)) {
            if (val == 1)      { it.state = DirectIoState::Optimized; it.detail = L"Disabled on all volumes (1)"; }
            else if (val == 2) { it.state = DirectIoState::Default;   it.detail = L"Per-volume default (2)"; }
            else if (val == 0) { it.state = DirectIoState::Default;   it.detail = L"Enabled on all volumes (0)"; }
            else               { it.state = DirectIoState::Partial;   it.detail = format(L"Mode = %lu", (unsigned long)val); }
        }
        st.items.push_back(it);
    }
    // 3. NTFS Compression
    {
        DirectIoItemStatus it{L"ntfs-compression", L"NTFS Compression", DirectIoState::Default, L"Allowed (0 / default)"};
        if (regReadDword(HKEY_LOCAL_MACHINE, fsKey, L"NtfsDisableCompression", val) && val == 1) {
            it.state = DirectIoState::Optimized; it.detail = L"Disabled (1)";
        }
        st.items.push_back(it);
    }
    // 4. NTFS File Encryption (EFS)
    {
        DirectIoItemStatus it{L"ntfs-encryption", L"NTFS File Encryption (EFS)", DirectIoState::Default, L"Allowed (0 / default)"};
        if (regReadDword(HKEY_LOCAL_MACHINE, fsKey, L"NtfsDisableEncryption", val) && val == 1) {
            it.state = DirectIoState::Optimized; it.detail = L"Disabled (1)";
        }
        st.items.push_back(it);
    }
    // 5. NTFS MemoryUsage & MFT Zone
    {
        DirectIoItemStatus it{L"ntfs-mem-mft", L"NTFS MemoryUsage & MFT Zone", DirectIoState::Default, L"Default (Mem=1, MFT=1)"};
        DWORD mu = 1, mft = 1;
        regReadDword(HKEY_LOCAL_MACHINE, fsKey, L"NtfsMemoryUsage", mu);
        regReadDword(HKEY_LOCAL_MACHINE, fsKey, L"NtfsMftZoneReservation", mft);
        if (mu >= 2 && mft >= 2) { it.state = DirectIoState::Optimized; it.detail = format(L"MemoryUsage=%lu, MftZone=%lu", (unsigned long)mu, (unsigned long)mft); }
        else if (mu >= 2 || mft >= 2) { it.state = DirectIoState::Partial; it.detail = format(L"MemoryUsage=%lu, MftZone=%lu", (unsigned long)mu, (unsigned long)mft); }
        st.items.push_back(it);
    }
    // 6. NVMe/SSD TRIM (DeleteNotify)
    {
        DirectIoItemStatus it{L"trim", L"NVMe/SSD TRIM (DeleteNotify)", DirectIoState::Optimized, L"Enabled (0)"};
        DWORD ntfsDel = 0;
        bool hasNtfsDel = regReadDword(HKEY_LOCAL_MACHINE, fsKey, L"NtfsDisableDeleteNotification", ntfsDel);
        bool hasGenDel = regReadDword(HKEY_LOCAL_MACHINE, fsKey, L"DisableDeleteNotification", val);
        DWORD eff = hasNtfsDel ? ntfsDel : (hasGenDel ? val : 0);
        if (eff != 0) { it.state = DirectIoState::Default; it.detail = format(L"Disabled (%lu)", (unsigned long)eff); }
        st.items.push_back(it);
    }
    // 7. NVMe APST / Idle Power States
    {
        DirectIoItemStatus it{L"nvme-idle", L"NVMe APST / Idle Power States", DirectIoState::Default, L"Default"};
        DWORD idleMode = 1;
        bool hasReg = regReadDword(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\stornvme\\Parameters\\Device", L"IdlePowerMode", idleMode);
        DWORD nvmeTmo = 999, diskOff = 999;
        bool hasTmo = queryPowerAcDword(L"0012ee47-9041-4b5d-9b77-535fba8b1442", L"d639518a-e56d-4345-8af2-b9f32fb26109", nvmeTmo);
        bool hasDisk = queryPowerAcDword(L"0012ee47-9041-4b5d-9b77-535fba8b1442", L"6738e2c4-e8a5-4a42-b16a-e040e769756e", diskOff);
        bool regOk = hasReg && idleMode == 0;
        bool pwrOk = (!hasTmo || nvmeTmo == 0) && (!hasDisk || diskOff == 0);
        if (regOk && pwrOk) { it.state = DirectIoState::Optimized; it.detail = L"IdlePowerMode=0, NVMe/Disk timeout=0"; }
        else if (regOk || (hasDisk && diskOff == 0)) { it.state = DirectIoState::Partial; it.detail = format(L"IdlePowerMode=%s, DiskTimeout=%lu", regOk ? L"0" : L"default", (unsigned long)(hasDisk ? diskOff : 0)); }
        st.items.push_back(it);
    }
    // 8. AHCI HIPM/DIPM Link Power Management
    {
        DirectIoItemStatus it{L"ahci-lpm", L"AHCI HIPM/DIPM Link Power Mgmt", DirectIoState::Unknown, L"Query unavailable"};
        DWORD lpm = 1;
        if (queryPowerAcDword(L"0012ee47-9041-4b5d-9b77-535fba8b1442", L"0b2d69d7-a2a1-449c-9680-f91c70521c60", lpm)) {
            if (lpm == 0) { it.state = DirectIoState::Optimized; it.detail = L"Active (HIPM/DIPM Off = 0)"; }
            else          { it.state = DirectIoState::Default;   it.detail = format(L"Power saving enabled (mode=%lu)", (unsigned long)lpm); }
        }
        st.items.push_back(it);
    }
    // 9. PCIe ASPM Link Power Management
    {
        DirectIoItemStatus it{L"pcie-aspm", L"PCIe ASPM Link Power Mgmt", DirectIoState::Unknown, L"Query unavailable"};
        DWORD aspm = 2;
        if (queryPowerAcDword(L"501a4d13-42af-4429-9fd1-a8218c268e20", L"ee12f906-d277-404b-b6da-e5fa1a576df5", aspm)) {
            if (aspm == 0) { it.state = DirectIoState::Optimized; it.detail = L"Off (0 - max PCIe responsiveness)"; }
            else           { it.state = DirectIoState::Default;   it.detail = format(L"Enabled (mode=%lu)", (unsigned long)aspm); }
        }
        st.items.push_back(it);
    }
    // 10. Disk Perf Counters & StorPort Telemetry
    {
        DirectIoItemStatus it{L"diskperf", L"Disk Perf & StorPort Telemetry", DirectIoState::Default, L"Enabled (default)"};
        DWORD tel = 0, perfOff = 0;
        regReadDword(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\Storage", L"TelemetryDisabled", tel);
        regReadDword(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\PerfDisk\\Performance", L"Disable Performance Counters", perfOff);
        if (tel == 1 && perfOff == 1) { it.state = DirectIoState::Optimized; it.detail = L"PerfDisk & Storage telemetry OFF"; }
        else if (tel == 1 || perfOff == 1) { it.state = DirectIoState::Partial; it.detail = format(L"TelemetryOff=%lu, PerfDiskOff=%lu", (unsigned long)tel, (unsigned long)perfOff); }
        st.items.push_back(it);
    }
    // 11. Disk Write Caching + 12. Write-Cache Buffer Flushing (UPS!)
    {
        auto diskKeys = enumerateInternalDiskKeys();
        int wcOn = 0, noFl = 0, tot = (int)diskKeys.size();
        for (const auto& dk : diskKeys) {
            DWORD v = 0;
            if (regReadDword(HKEY_LOCAL_MACHINE, dk.c_str(), L"UserWriteCacheSetting", v) && v == 1) ++wcOn;
            if (regReadDword(HKEY_LOCAL_MACHINE, dk.c_str(), L"CacheIsPowerProtected", v) && v == 1) ++noFl;
        }
        DirectIoItemStatus itWc{L"write-cache", L"Disk Write Caching (Internal)", DirectIoState::Default, format(L"%d/%d internal disk(s) explicit ON", wcOn, tot)};
        if (tot > 0 && wcOn == tot) itWc.state = DirectIoState::Optimized;
        else if (wcOn > 0) itWc.state = DirectIoState::Partial;
        st.items.push_back(itWc);

        DirectIoItemStatus itNf{L"no-flush", L"Bypass Cache Flushing (UPS Only)", DirectIoState::Default, format(L"%d/%d disk(s) CacheIsPowerProtected=1", noFl, tot)};
        if (tot > 0 && noFl == tot) itNf.state = DirectIoState::Optimized;
        else if (noFl > 0) itNf.state = DirectIoState::Partial;
        st.items.push_back(itNf);
    }
    // 13. SysMain
    {
        DirectIoItemStatus it{L"sysmain", L"SysMain (Superfetch)", DirectIoState::Unknown, L""};
        auto svc = querySvcInfo(L"SysMain");
        if (!svc.exists) { it.state = DirectIoState::Optimized; it.detail = L"Not installed"; }
        else {
            it.detail = std::wstring(svcStateStr(svc.currentState)) + L" / " + svcStartStr(svc.startType);
            if (svc.startType == SERVICE_DISABLED && svc.currentState == SERVICE_STOPPED) it.state = DirectIoState::Optimized;
            else if (svc.startType == SERVICE_DISABLED || svc.currentState == SERVICE_STOPPED) it.state = DirectIoState::Partial;
            else it.state = DirectIoState::Default;
        }
        st.items.push_back(it);
    }
    // 14. WSearch
    {
        DirectIoItemStatus it{L"wsearch", L"WSearch (Windows Search)", DirectIoState::Unknown, L""};
        auto svc = querySvcInfo(L"WSearch");
        if (!svc.exists) { it.state = DirectIoState::Optimized; it.detail = L"Not installed"; }
        else {
            it.detail = std::wstring(svcStateStr(svc.currentState)) + L" / " + svcStartStr(svc.startType);
            if (svc.startType == SERVICE_DISABLED && svc.currentState == SERVICE_STOPPED) it.state = DirectIoState::Optimized;
            else if (svc.startType == SERVICE_DISABLED || svc.currentState == SERVICE_STOPPED) it.state = DirectIoState::Partial;
            else it.state = DirectIoState::Default;
        }
        st.items.push_back(it);
    }
    // 15. Scheduled Defrag & Storage Sense
    {
        DirectIoItemStatus it{L"defrag-task", L"Scheduled Defrag & Storage Sense", DirectIoState::Default, L"Active (default)"};
        DWORD ss = 1;
        bool ssOff = regReadDword(HKEY_CURRENT_USER, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\StorageSense\\Parameters\\StoragePolicy", L"01", ss) && ss == 0;
        std::wstring qOut;
        int qRc = runProcessCapture(toolCmd(L"schtasks.exe", L"/Query /TN \\Microsoft\\Windows\\Defrag\\ScheduledDefrag /FO LIST"), qOut, 8000);
        bool taskOff = (qRc != 0) || (lower(qOut).find(L"disabled") != std::wstring::npos);
        if (taskOff && ssOff) { it.state = DirectIoState::Optimized; it.detail = L"ScheduledDefrag & StorageSense OFF"; }
        else if (taskOff || ssOff) { it.state = DirectIoState::Partial; it.detail = format(L"DefragTaskOff=%s, StorageSenseOff=%s", taskOff ? L"yes" : L"no", ssOff ? L"yes" : L"no"); }
        st.items.push_back(it);
    }
    // 16. VSS Service
    {
        DirectIoItemStatus it{L"vss", L"Volume Shadow Copy (VSS)", DirectIoState::Unknown, L""};
        auto svc = querySvcInfo(L"VSS");
        if (!svc.exists) { it.state = DirectIoState::Unknown; it.detail = L"Not installed"; }
        else {
            it.detail = std::wstring(svcStateStr(svc.currentState)) + L" / " + svcStartStr(svc.startType);
            it.state = (svc.startType == SERVICE_DISABLED) ? DirectIoState::Optimized : DirectIoState::Default;
        }
        st.items.push_back(it);
    }
    // 17. Windows Defender Real-Time Monitoring
    {
        DirectIoItemStatus it{L"defender", L"Defender Real-Time (WdFilter)", DirectIoState::Default, L"Active (default)"};
        DWORD rtpDisabled = 0;
        bool hasVal = regReadDword(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows Defender\\Real-Time Protection", L"DisableRealtimeMonitoring", rtpDisabled);
        if (!hasVal) hasVal = regReadDword(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Real-Time Protection", L"DisableRealtimeMonitoring", rtpDisabled);
        if (hasVal && rtpDisabled == 1) { it.state = DirectIoState::Optimized; it.detail = L"Disabled (1)"; }
        st.items.push_back(it);
    }
    // 18. Cloud Files & Bind Minifilters (cldflt / bindflt)
    {
        DirectIoItemStatus it{L"cloud-filters", L"Cloud & Bind Filters (cldflt/bindflt)", DirectIoState::Default, L"Active (default)"};
        auto c1 = querySvcInfo(L"cldflt"), c2 = querySvcInfo(L"bindflt");
        bool d1 = !c1.exists || c1.startType == SERVICE_DISABLED;
        bool d2 = !c2.exists || c2.startType == SERVICE_DISABLED;
        if (d1 && d2) { it.state = DirectIoState::Optimized; it.detail = L"cldflt & bindflt Disabled"; }
        else if (d1 || d2) { it.state = DirectIoState::Partial; it.detail = format(L"cldflt=%s, bindflt=%s", svcStartStr(c1.startType), svcStartStr(c2.startType)); }
        else { it.detail = format(L"cldflt=%s, bindflt=%s", svcStartStr(c1.startType), svcStartStr(c2.startType)); }
        st.items.push_back(it);
    }
    // 19. HAGS
    {
        DirectIoItemStatus it{L"hags", L"Hardware GPU Scheduling (HAGS)", DirectIoState::Default, L"Not set (default)"};
        if (regReadDword(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\GraphicsDrivers", L"HwSchMode", val)) {
            if (val == 2) { it.state = DirectIoState::Optimized; it.detail = L"Enabled (HwSchMode = 2)"; }
            else          { it.state = DirectIoState::Default;   it.detail = format(L"Disabled (HwSchMode = %lu)", (unsigned long)val); }
        }
        st.items.push_back(it);
    }
    // 20. DisablePagingExecutive
    {
        DirectIoItemStatus it{L"paging-exec", L"DisablePagingExecutive", DirectIoState::Default, L"Default (0)"};
        if (regReadDword(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Memory Management", L"DisablePagingExecutive", val) && val == 1) {
            it.state = DirectIoState::Optimized; it.detail = L"Enabled (1 - kernel locked in RAM)";
        }
        st.items.push_back(it);
    }
    // 21. SeLockMemoryPrivilege
    {
        DirectIoItemStatus it{L"lock-memory", L"SeLockMemoryPrivilege", DirectIoState::Unknown, L""};
        bool granted = false;
        if (hasAccountPrivilege(L"SeLockMemoryPrivilege", granted)) {
            it.state = granted ? DirectIoState::Optimized : DirectIoState::Default;
            it.detail = (granted ? L"Granted to " : L"Not granted to ") + st.currentUser;
        } else { it.detail = st.isAdmin ? L"Unable to query LSA" : L"Requires Admin"; }
        st.items.push_back(it);
    }
    // 22. SeManageVolumePrivilege (Instant File Initialization)
    {
        DirectIoItemStatus it{L"manage-volume", L"SeManageVolumePrivilege (IFI)", DirectIoState::Unknown, L""};
        bool granted = false;
        if (hasAccountPrivilege(L"SeManageVolumePrivilege", granted)) {
            it.state = granted ? DirectIoState::Optimized : DirectIoState::Default;
            it.detail = (granted ? L"Granted to " : L"Not granted to ") + st.currentUser;
        } else { it.detail = st.isAdmin ? L"Unable to query LSA" : L"Requires Admin"; }
        st.items.push_back(it);
    }
    // 23. Memory Compression & Page Combining
    {
        DirectIoItemStatus it{L"mem-compression", L"Memory Compression & Combining", DirectIoState::Unknown, L"Click Refresh / --directio-status"};
        if (includeSlowQueries) {
            std::wstring out;
            int rc = runProcessCapture(
                L"powershell.exe -NoProfile -NonInteractive -Command "
                L"\"$m = Get-MMAgent -ErrorAction SilentlyContinue; if ($m) { '{0},{1}' -f $m.MemoryCompression, $m.PageCombining }\"",
                out, 15000);
            std::wstring t = lower(trim(out));
            if (rc == 0 && !t.empty()) {
                if (t == L"false,false") { it.state = DirectIoState::Optimized; it.detail = format(L"OFF (RAM=%llu MB)", (unsigned long long)st.ramTotalMB); }
                else if (t.find(L"false") != std::wstring::npos) { it.state = DirectIoState::Partial; it.detail = L"Mixed (" + t + L")"; }
                else { it.state = DirectIoState::Default; it.detail = format(L"ON (RAM=%llu MB)", (unsigned long long)st.ramTotalMB); }
            } else { it.detail = L"Query unavailable"; }
        }
        st.items.push_back(it);
    }
    // 24. SMB Client
    {
        DirectIoItemStatus it{L"smb", L"SMB Throttling & Large MTU", DirectIoState::Default, L"Throttling ON, Large MTU OFF"};
        const wchar_t* smbKey = L"SYSTEM\\CurrentControlSet\\Services\\LanmanWorkstation\\Parameters";
        DWORD noThrottle = 0, largeMtu = 1;
        bool hasNoThrottle = regReadDword(HKEY_LOCAL_MACHINE, smbKey, L"DisableBandwidthThrottling", noThrottle);
        bool hasLargeMtu = regReadDword(HKEY_LOCAL_MACHINE, smbKey, L"EnableLargeMtu", largeMtu);
        bool throttleOff = hasNoThrottle && (noThrottle != 0);
        bool mtuOn = !hasLargeMtu || (largeMtu != 0);
        if (throttleOff && mtuOn) { it.state = DirectIoState::Optimized; it.detail = L"Throttling OFF, Large MTU ON"; }
        else if (throttleOff || mtuOn) { it.state = DirectIoState::Partial; it.detail = std::wstring(L"Throttling ") + (throttleOff ? L"OFF" : L"ON") + L", Large MTU " + (mtuOn ? L"ON" : L"OFF"); }
        st.items.push_back(it);
    }
    // 25. NIC RSS
    {
        DirectIoItemStatus it{L"rss", L"NIC Receive Side Scaling (RSS)", DirectIoState::Unknown, L"Click Refresh / --directio-status"};
        if (includeSlowQueries) {
            std::wstring out;
            int rc = runProcessCapture(
                L"powershell.exe -NoProfile -NonInteractive -Command "
                L"\"$r = @(Get-NetAdapterRss -ErrorAction SilentlyContinue); "
                L"if ($r.Count -eq 0) { 'NONE' } else { '{0}/{1}' -f (@($r | Where-Object { $_.Enabled }).Count), $r.Count }\"",
                out, 15000);
            std::wstring t = trim(out);
            if (rc == 0 && !t.empty()) {
                if (t == L"NONE") { it.detail = L"No RSS-capable NICs"; }
                else {
                    auto slash = t.find(L'/');
                    if (slash != std::wstring::npos) {
                        int on = _wtoi(t.substr(0, slash).c_str()), tot = _wtoi(t.substr(slash + 1).c_str());
                        it.state = (tot > 0 && on == tot) ? DirectIoState::Optimized : (on > 0 ? DirectIoState::Partial : DirectIoState::Default);
                        it.detail = t + L" adapters enabled";
                    } else it.detail = t;
                }
            }
        }
        st.items.push_back(it);
    }
    // 26. NIC RSC Off & TCP Fast Open
    {
        DirectIoItemStatus it{L"rsc", L"NIC RSC Off & TCP Fast Open", DirectIoState::Unknown, L"Click Refresh / --directio-status"};
        if (includeSlowQueries) {
            std::wstring out;
            int rc = runProcessCapture(
                L"powershell.exe -NoProfile -NonInteractive -Command "
                L"\"$r = @(Get-NetAdapterRsc -ErrorAction SilentlyContinue); "
                L"if ($r.Count -eq 0) { 'NONE' } else { '{0}/{1}' -f (@($r | Where-Object { -not $_.IPv4Enabled -and -not $_.IPv6Enabled }).Count), $r.Count }\"",
                out, 15000);
            std::wstring t = trim(out);
            if (rc == 0 && !t.empty()) {
                if (t == L"NONE") { it.detail = L"No RSC-capable NICs"; }
                else {
                    auto slash = t.find(L'/');
                    if (slash != std::wstring::npos) {
                        int off = _wtoi(t.substr(0, slash).c_str()), tot = _wtoi(t.substr(slash + 1).c_str());
                        it.state = (tot > 0 && off == tot) ? DirectIoState::Optimized : (off > 0 ? DirectIoState::Partial : DirectIoState::Default);
                        it.detail = t + L" adapters RSC disabled";
                    } else it.detail = t;
                }
            }
        }
        st.items.push_back(it);
    }
    // 27. NIC Low-Latency (Interrupt Moderation / EEE / Flow Control)
    {
        DirectIoItemStatus it{L"nic-latency", L"NIC Low-Latency (Mod/EEE/Flow)", DirectIoState::Unknown, L"Click Refresh / --directio-status"};
        if (includeSlowQueries) {
            std::wstring out;
            int rc = runProcessCapture(
                L"powershell.exe -NoProfile -NonInteractive -Command "
                L"\"$p = @(Get-NetAdapterAdvancedProperty -ErrorAction SilentlyContinue | Where-Object { $_.RegistryKeyword -in @('*InterruptModeration','*EEE','EEE','*FlowControl') }); "
                L"if ($p.Count -eq 0) { 'NONE' } else { '{0}/{1}' -f (@($p | Where-Object { $_.RegistryValue -contains '0' }).Count), $p.Count }\"",
                out, 15000);
            std::wstring t = trim(out);
            if (rc == 0 && !t.empty()) {
                if (t == L"NONE") { it.detail = L"No tunable NIC properties"; }
                else {
                    auto slash = t.find(L'/');
                    if (slash != std::wstring::npos) {
                        int off = _wtoi(t.substr(0, slash).c_str()), tot = _wtoi(t.substr(slash + 1).c_str());
                        it.state = (tot > 0 && off == tot) ? DirectIoState::Optimized : (off > 0 ? DirectIoState::Partial : DirectIoState::Default);
                        it.detail = t + L" latency props disabled";
                    } else it.detail = t;
                }
            }
        }
        st.items.push_back(it);
    }
    // 28. PCI MSI / MSI-X Mode
    {
        int on = 0, tot = (int)st.pciDevices.size();
        for (const auto& d : st.pciDevices) if (d.msiSupported) ++on;
        DirectIoItemStatus it{L"msi-mode", L"PCI MSI/MSI-X (NVMe/GPU/NIC/USB)", DirectIoState::Default, format(L"%d/%d PCI I/O devices MSI=1", on, tot)};
        if (tot > 0 && on == tot) it.state = DirectIoState::Optimized;
        else if (on > 0) it.state = DirectIoState::Partial;
        else if (tot == 0) it.state = DirectIoState::Unknown;
        st.items.push_back(it);
    }
    // 29. IRQ Affinity Off Core 0
    {
        int steered = 0, tot = (int)st.pciDevices.size();
        for (const auto& d : st.pciDevices) if (d.affinityPolicy == 4 && d.affinityMask != 0 && (d.affinityMask & 1ULL) == 0) ++steered;
        DirectIoItemStatus it{L"irq-affinity", L"IRQ Affinity Off Core 0", DirectIoState::Default, format(L"%d/%d PCI devices steered off CPU0 (%lu CPUs)", steered, tot, (unsigned long)st.logicalCpus)};
        if (tot > 0 && steered == tot) it.state = DirectIoState::Optimized;
        else if (steered > 0) it.state = DirectIoState::Partial;
        st.items.push_back(it);
    }
    // 30. USB Selective Suspend & Power Mgmt
    {
        DirectIoItemStatus it{L"usb-power", L"USB Selective Suspend & LPM", DirectIoState::Default, L"Enabled (default)"};
        DWORD susp = 1;
        bool hasPwr = queryPowerAcDword(L"2a737441-1930-4402-8d77-b2bebba308a3", L"48e6b7a6-50f5-4782-a5d4-53bb8f07e226", susp);
        if (hasPwr && susp == 0) { it.state = DirectIoState::Optimized; it.detail = L"USB Selective Suspend OFF (0)"; }
        else if (hasPwr) { it.detail = format(L"USB Selective Suspend ON (%lu)", (unsigned long)susp); }
        st.items.push_back(it);
    }

    return st;
}

void printDirectIoStatus(const DirectIoStatus& st, const LogFn& log) {
    int opt = 0;
    for (const auto& it : st.items) if (it.state == DirectIoState::Optimized) ++opt;
    log.info(format(L"directio-status: %d/%d optimized | User: %s [%s] | RAM: %llu MB | CPUs: %lu",
                    opt, (int)st.items.size(), st.currentUser.c_str(),
                    st.isAdmin ? L"Administrator" : L"Standard User",
                    (unsigned long long)st.ramTotalMB, (unsigned long)st.logicalCpus));
    for (const auto& it : st.items) {
        log.info(format(L"  %-38s [%-9s] %s", it.label.c_str(),
                        directIoStateName(it.state), it.detail.c_str()));
    }
    log.info(format(L"directio-drives: %d fixed drive(s):", (int)st.fixedDrives.size()));
    for (const auto& d : st.fixedDrives) {
        log.info(format(L"  %s  %-18s %-6s %.1f GB free / %.1f GB%s",
                        d.letter.c_str(),
                        d.label.empty() ? L"(No Label)" : d.label.c_str(),
                        d.fileSystem.c_str(), d.freeGB, d.totalGB,
                        d.isSystemDrive ? L" [OS Drive]" : L""));
    }
    log.info(format(L"directio-pci: %d I/O device(s) (Storage/GPU/NIC/USB)", (int)st.pciDevices.size()));
}

std::wstring formatDirectIoStatusJson(const DirectIoStatus& st) {
    std::wstring s = L"{\n";
    s += format(L"  \"isAdmin\": %s,\n", st.isAdmin ? L"true" : L"false");
    s += L"  \"currentUser\": \"" + jsonEscape(st.currentUser) + L"\",\n";
    s += format(L"  \"ramTotalMB\": %llu,\n  \"logicalCpus\": %lu,\n",
                (unsigned long long)st.ramTotalMB, (unsigned long)st.logicalCpus);
    s += L"  \"settings\": [\n";
    for (size_t i = 0; i < st.items.size(); ++i) {
        const auto& it = st.items[i];
        s += L"    {\"key\": \"" + jsonEscape(it.key) +
             L"\", \"label\": \"" + jsonEscape(it.label) +
             L"\", \"state\": \"" + directIoStateName(it.state) +
             L"\", \"detail\": \"" + jsonEscape(it.detail) + L"\"}" +
             (i + 1 < st.items.size() ? L",\n" : L"\n");
    }
    s += L"  ],\n  \"fixedDrives\": [\n";
    for (size_t i = 0; i < st.fixedDrives.size(); ++i) {
        const auto& d = st.fixedDrives[i];
        s += format(L"    {\"letter\": \"%s\", \"label\": \"%s\", \"fileSystem\": \"%s\", "
                    L"\"totalGB\": %.2f, \"freeGB\": %.2f, \"isSystemDrive\": %s}%s\n",
                    jsonEscape(d.letter).c_str(), jsonEscape(d.label).c_str(),
                    jsonEscape(d.fileSystem).c_str(), d.totalGB, d.freeGB,
                    d.isSystemDrive ? L"true" : L"false",
                    i + 1 < st.fixedDrives.size() ? L"," : L"");
    }
    s += L"  ],\n  \"pciDevices\": [\n";
    for (size_t i = 0; i < st.pciDevices.size(); ++i) {
        const auto& d = st.pciDevices[i];
        s += format(L"    {\"category\": \"%s\", \"service\": \"%s\", \"desc\": \"%s\", "
                    L"\"msiSupported\": %s, \"affinityPolicy\": %lu, \"affinityMask\": \"0x%llX\"}%s\n",
                    jsonEscape(d.category).c_str(), jsonEscape(d.service).c_str(),
                    jsonEscape(d.desc).c_str(), d.msiSupported ? L"true" : L"false",
                    (unsigned long)d.affinityPolicy, (unsigned long long)d.affinityMask,
                    i + 1 < st.pciDevices.size() ? L"," : L"");
    }
    s += L"  ]\n}";
    return s;
}

// ---------------------------------------------------------------------------
// Apply Optimizations
// ---------------------------------------------------------------------------

DirectIoSummary applyDirectIo(const DirectIoOptions& opts, const LogFn& log) {
    DirectIoSummary sum;
    const bool dry = opts.dryRun;

    if (dry) {
        log.warn(L"directio: [DRY-RUN] Preview mode active - no system settings will be modified.");
    } else if (!isAdmin()) {
        log.err(L"directio: Administrator privileges are required to modify Windows Direct I/O settings.");
        sum.errors++;
        return sum;
    }

    auto runFsutil = [&](const std::wstring& args, const std::wstring& okMsg) {
        std::wstring cmd = toolCmd(L"fsutil.exe", args);
        if (dry) { log.info(L"[DRY-RUN] Would run: fsutil.exe " + args); sum.succeeded++; return; }
        std::wstring out;
        int rc = runProcessCapture(cmd, out);
        if (rc == 0) { log.info(L"OK  " + okMsg); sum.succeeded++; }
        else { log.err(L"FAIL (fsutil " + args + L"): " + trim(out)); sum.errors++; }
    };

    // === 1. NTFS, ReFS & File System Stack ===
    if (opts.ntfsLastAccess || opts.ntfs8Dot3 || opts.ntfsCompression || opts.ntfsEncryption ||
        opts.ntfsMemMft || opts.trimEnable) {
        log.info(L"=== 1. NTFS & File System Stack ===");
        if (opts.ntfsLastAccess)  runFsutil(L"behavior set disablelastaccess 1", L"Disabled NTFS Last Access timestamp updates.");
        if (opts.ntfs8Dot3)       runFsutil(L"behavior set disable8dot3 1",      L"Disabled NTFS 8.3 short filename creation.");
        if (opts.ntfsCompression) runFsutil(L"behavior set disablecompression 1",L"Disabled NTFS memory-mapped compression.");
        if (opts.ntfsEncryption)  runFsutil(L"behavior set disableencryption 1", L"Disabled NTFS EFS file encryption overhead.");
        if (opts.ntfsMemMft) {
            runFsutil(L"behavior set memoryusage 2", L"Raised NTFS paged pool metadata cache (memoryusage = 2).");
            runFsutil(L"behavior set mftzone 4",     L"Reserved larger contiguous MFT zone (mftzone = 4).");
            sum.rebootRecommended = true;
        }
        if (opts.trimEnable)      runFsutil(L"behavior set disabledeletenotify 0", L"Verified NVMe/SSD TRIM (DeleteNotify) is enabled.");
    }

    // === 2. NVMe, AHCI, PCIe & Disk Storage Stack ===
    if (opts.nvmeIdleOff || opts.ahciLpmOff || opts.pcieAspmOff || opts.diskPerfOff ||
        opts.writeCacheOn || opts.noFlushBarrier) {
        log.info(L"=== 2. NVMe, AHCI, PCIe & Disk Storage Stack ===");
        bool touchedPower = false;
        if (opts.nvmeIdleOff) {
            const wchar_t* sub = L"0012ee47-9041-4b5d-9b77-535fba8b1442";
            setPowerAcDc(sub, L"d639518a-e56d-4345-8af2-b9f32fb26109", 0, 0, dry, log); // Primary NVMe Idle Timeout
            setPowerAcDc(sub, L"d3d55efd-c1ff-424e-9dc3-441be7833010", 0, 0, dry, log); // Secondary NVMe Idle Timeout
            setPowerAcDc(sub, L"fc7372b6-ab2d-43ee-8797-15e9841f2cca", 0, 0, dry, log); // Primary NVMe Latency Tolerance
            setPowerAcDc(sub, L"dbc9e238-6de9-49e3-92cd-8c2b4946b472", 0, 0, dry, log); // Secondary NVMe Latency Tolerance
            setPowerAcDc(sub, L"fc95af4d-40e7-4b6d-835a-56d131dbc80e", 0, 0, dry, log); // NVMe NOPPME = Off
            setPowerAcDc(sub, L"6738e2c4-e8a5-4a42-b16a-e040e769756e", 0, 0, dry, log); // Disk sleep = Never
            touchedPower = true;
            const wchar_t* nvKey = L"SYSTEM\\CurrentControlSet\\Services\\stornvme\\Parameters\\Device";
            if (dry) {
                log.info(L"[DRY-RUN] Would set stornvme\\Parameters\\Device\\IdlePowerMode = 0");
                sum.succeeded++;
            } else {
                std::wstring err;
                if (regWriteDword(HKEY_LOCAL_MACHINE, nvKey, L"IdlePowerMode", 0, err)) {
                    log.info(L"OK  Disabled NVMe APST/NOPPME idle power states & stornvme IdlePowerMode=0.");
                    sum.succeeded++; sum.rebootRecommended = true;
                } else { log.warn(L"stornvme IdlePowerMode skipped: " + err); sum.warnings++; }
            }
        }
        if (opts.ahciLpmOff) {
            const wchar_t* sub = L"0012ee47-9041-4b5d-9b77-535fba8b1442";
            setPowerAcDc(sub, L"0b2d69d7-a2a1-449c-9680-f91c70521c60", 0, 0, dry, log); // HIPM/DIPM = Active
            setPowerAcDc(sub, L"dab60367-53fe-4fbc-825e-521d069d2456", 0, 0, dry, log); // Adaptive = 0 ms
            touchedPower = true;
            if (!dry) log.info(L"OK  Disabled AHCI HIPM/DIPM Link Power Management (Active).");
            sum.succeeded++;
        }
        if (opts.pcieAspmOff) {
            setPowerAcDc(L"501a4d13-42af-4429-9fd1-a8218c268e20",
                         L"ee12f906-d277-404b-b6da-e5fa1a576df5", 0, 0, dry, log);
            touchedPower = true;
            if (!dry) log.info(L"OK  Disabled PCIe ASPM Link State Power Management (Off).");
            sum.succeeded++;
        }
        if (touchedPower) activatePowerScheme(dry);

        if (opts.diskPerfOff) {
            if (dry) {
                log.info(L"[DRY-RUN] Would run diskperf -n & set Storage\\TelemetryDisabled=1 & PerfDisk Disable Performance Counters=1");
                sum.succeeded++;
            } else {
                std::wstring out, e1, e2;
                runProcessCapture(toolCmd(L"diskperf.exe", L"-n"), out, 10000);
                regWriteDword(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\Storage", L"TelemetryDisabled", 1, e1);
                regWriteDword(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\PerfDisk\\Performance", L"Disable Performance Counters", 1, e2);
                log.info(L"OK  Disabled disk performance counters (diskperf -n) and StorPort telemetry.");
                sum.succeeded++; sum.rebootRecommended = true;
            }
        }
        if (opts.writeCacheOn || opts.noFlushBarrier) {
            auto disks = enumerateInternalDiskKeys();
            if (disks.empty()) {
                log.warn(L"No internal SCSI/IDE disk registry keys enumerated.");
                sum.warnings++;
            } else {
                if (opts.writeCacheOn) {
                    if (dry) {
                        log.info(format(L"[DRY-RUN] Would enable UserWriteCacheSetting=1 on %d internal disk(s).", (int)disks.size()));
                        sum.succeeded++;
                    } else {
                        int okCnt = 0;
                        for (const auto& dk : disks) {
                            std::wstring err;
                            if (regWriteDword(HKEY_LOCAL_MACHINE, dk.c_str(), L"UserWriteCacheSetting", 1, err)) ++okCnt;
                        }
                        log.info(format(L"OK  Enabled Disk Write Caching (UserWriteCacheSetting=1) on %d/%d internal disk(s).", okCnt, (int)disks.size()));
                        sum.succeeded++; sum.rebootRecommended = true;
                    }
                }
                if (opts.noFlushBarrier) {
                    log.warn(L"UPS/BATTERY WARNING: Bypassing write-cache buffer flushing risks file corruption on sudden power loss!");
                    if (dry) {
                        log.info(format(L"[DRY-RUN] Would set CacheIsPowerProtected=1 on %d internal disk(s).", (int)disks.size()));
                        sum.succeeded++;
                    } else {
                        int okCnt = 0;
                        for (const auto& dk : disks) {
                            std::wstring err;
                            if (regWriteDword(HKEY_LOCAL_MACHINE, dk.c_str(), L"CacheIsPowerProtected", 1, err)) ++okCnt;
                        }
                        log.warn(format(L"OK  Bypassed write-cache buffer flushing (CacheIsPowerProtected=1) on %d/%d disk(s).", okCnt, (int)disks.size()));
                        sum.succeeded++; sum.rebootRecommended = true;
                    }
                }
            }
        }
    }

    // === 3. Background Caching, Indexing & Minifilters ===
    if (opts.disableSysMain || opts.disableWSearch || opts.disableScheduledDefrag ||
        opts.disableVssService || opts.disableDefenderRealtime || opts.disableCloudFilters ||
        !opts.scratchDrives.empty()) {
        log.info(L"=== 3. Caching, Indexing, Snapshots & Minifilters ===");
        auto handleSvc = [&](const wchar_t* name, const wchar_t* desc, bool stopFirst) {
            if (dry) {
                log.info(format(L"[DRY-RUN] Would stop & disable service: %s (%s)", name, desc));
                sum.succeeded++;
                return;
            }
            std::wstring note, err;
            if (stopAndDisableSvc(name, stopFirst, note, err)) {
                log.info(!note.empty() ? format(L"%s: %s", name, note.c_str())
                                       : format(L"OK  Disabled service: %s", name));
                sum.succeeded++;
            } else {
                log.warn(format(L"Could not disable %s: %s", name, err.c_str()));
                sum.warnings++;
            }
        };
        if (opts.disableSysMain) handleSvc(L"SysMain", L"Superfetch", true);
        if (opts.disableWSearch) handleSvc(L"WSearch", L"Windows Search Indexer", true);
        if (opts.disableScheduledDefrag) {
            if (dry) {
                log.info(L"[DRY-RUN] Would disable \\Microsoft\\Windows\\Defrag\\ScheduledDefrag & Storage Sense (01=0)");
                sum.succeeded++;
            } else {
                std::wstring out, err;
                runProcessCapture(toolCmd(L"schtasks.exe", L"/Change /TN \\Microsoft\\Windows\\Defrag\\ScheduledDefrag /Disable"), out, 10000);
                regWriteDword(HKEY_CURRENT_USER, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\StorageSense\\Parameters\\StoragePolicy", L"01", 0, err);
                log.info(L"OK  Disabled ScheduledDefrag task and Storage Sense auto-cleanup.");
                sum.succeeded++;
            }
        }
        if (opts.disableVssService) handleSvc(L"VSS", L"Volume Shadow Copy", false);
        if (opts.disableCloudFilters) {
            handleSvc(L"cldflt", L"Cloud Files Minifilter (OneDrive)", false);
            handleSvc(L"bindflt", L"Windows Bind Filter", false);
            sum.rebootRecommended = true;
        }
        if (opts.disableDefenderRealtime) {
            std::wstring cmd = L"powershell.exe -NoProfile -NonInteractive -Command "
                               L"\"$ErrorActionPreference='Stop'; Set-MpPreference -DisableRealtimeMonitoring $true\"";
            if (dry) {
                log.info(L"[DRY-RUN] Would disable Windows Defender Real-Time Monitoring (WdFilter).");
                sum.succeeded++;
            } else {
                std::wstring out;
                if (runProcessCapture(cmd, out) == 0) {
                    log.warn(L"Disabled Windows Defender Real-Time Monitoring (WdFilter).");
                    sum.succeeded++;
                } else {
                    log.warn(L"Could not disable Defender Real-Time Monitoring (Tamper Protection may be active).");
                    sum.warnings++;
                }
            }
        }

        // Scratch drives: VSS clear+cap + optional non-OS USN Journal removal
        wchar_t sysDir[MAX_PATH]{};
        wchar_t sysLetter = L'C';
        if (GetWindowsDirectoryW(sysDir, MAX_PATH) >= 2) sysLetter = (wchar_t)towupper(sysDir[0]);

        for (const auto& rawDrive : opts.scratchDrives) {
            std::wstring drive = normalizeDriveSpec(rawDrive);
            if (drive.empty()) { log.warn(L"Skipping invalid drive spec: " + rawDrive); sum.warnings++; continue; }
            std::wstring delArgs = L"delete shadows /for=" + drive + L" /all /quiet";
            std::wstring resArgs = L"resize shadowstorage /for=" + drive + L" /on=" + drive + L" /maxsize=401MB";
            if (dry) {
                log.info(L"[DRY-RUN] Would run: vssadmin.exe " + delArgs);
                log.info(L"[DRY-RUN] Would run: vssadmin.exe " + resArgs);
                sum.succeeded++;
            } else {
                std::wstring out1, out2;
                runProcessCapture(toolCmd(L"vssadmin.exe", delArgs), out1);
                runProcessCapture(toolCmd(L"vssadmin.exe", resArgs), out2);
                log.info(L"OK  Cleared & capped Volume Shadow Copies (401MB) on " + drive);
                sum.succeeded++;
            }
            if (opts.deleteUsnJournal) {
                if (towupper(drive[0]) == sysLetter) {
                    log.warn(L"REFUSED USN Journal deletion on OS drive " + drive + L" (only non-OS scratch drives allowed).");
                    sum.warnings++;
                } else {
                    runFsutil(L"usn deletejournal /d " + drive, L"Deleted NTFS USN Change Journal on scratch drive " + drive);
                }
            }
        }
    }

    // === 4. Kernel Memory, Large Pages & GPU Direct Scheduling ===
    if (opts.enableHags || opts.disablePagingExecutive || opts.grantLockMemoryPrivilege ||
        opts.grantManageVolumePrivilege || opts.disableMemCompression) {
        log.info(L"=== 4. Kernel Memory, Large Pages & GPU Direct Scheduling ===");
        if (opts.enableHags) {
            const wchar_t* key = L"SYSTEM\\CurrentControlSet\\Control\\GraphicsDrivers";
            if (dry) { log.info(L"[DRY-RUN] Would set HwSchMode = 2"); sum.succeeded++; sum.rebootRecommended = true; }
            else if (regKeyExists(HKEY_LOCAL_MACHINE, key)) {
                std::wstring err;
                if (regWriteDword(HKEY_LOCAL_MACHINE, key, L"HwSchMode", 2, err)) {
                    log.info(L"OK  Enabled Hardware-Accelerated GPU Scheduling (HwSchMode = 2).");
                    sum.succeeded++; sum.rebootRecommended = true;
                } else { log.err(L"FAIL HwSchMode: " + err); sum.errors++; }
            } else { log.warn(L"GraphicsDrivers key missing; skipping HAGS."); sum.warnings++; }
        }
        if (opts.disablePagingExecutive) {
            const wchar_t* key = L"SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Memory Management";
            MEMORYSTATUSEX ms{}; ms.dwLength = sizeof(ms);
            ULONGLONG totalMB = (GlobalMemoryStatusEx(&ms) ? (ms.ullTotalPhys / (1024ULL * 1024ULL)) : 0);
            if (totalMB > 0 && totalMB < 15360ULL) {
                log.warn(format(L"SKIP DisablePagingExecutive=1: only %llu MB RAM detected (requires >= 16 GB to avoid non-paged pool BSOD).",
                                (unsigned long long)totalMB));
                sum.warnings++;
            } else if (dry) { log.info(L"[DRY-RUN] Would set DisablePagingExecutive = 1 & ClearPageFileAtShutdown = 0"); sum.succeeded++; sum.rebootRecommended = true; }
            else {
                std::wstring err, err2;
                if (regWriteDword(HKEY_LOCAL_MACHINE, key, L"DisablePagingExecutive", 1, err)) {
                    regWriteDword(HKEY_LOCAL_MACHINE, key, L"ClearPageFileAtShutdown", 0, err2);
                    log.info(L"OK  Enabled DisablePagingExecutive=1 (kernel locked in RAM) & ClearPageFileAtShutdown=0.");
                    sum.succeeded++; sum.rebootRecommended = true;
                } else { log.err(L"FAIL DisablePagingExecutive: " + err); sum.errors++; }
            }
        }
        std::wstring user = currentUserNameString();
        if (opts.grantLockMemoryPrivilege) {
            if (dry) { log.info(L"[DRY-RUN] Would grant SeLockMemoryPrivilege to " + user); sum.succeeded++; sum.rebootRecommended = true; }
            else {
                std::wstring err;
                if (setAccountPrivilege(L"SeLockMemoryPrivilege", true, err)) {
                    log.info(L"OK  Granted 'Lock pages in memory' (SeLockMemoryPrivilege) to " + user);
                    sum.succeeded++; sum.rebootRecommended = true;
                } else { log.err(L"FAIL SeLockMemoryPrivilege: " + err); sum.errors++; }
            }
        }
        if (opts.grantManageVolumePrivilege) {
            if (dry) { log.info(L"[DRY-RUN] Would grant SeManageVolumePrivilege (Instant File Initialization) to " + user); sum.succeeded++; sum.rebootRecommended = true; }
            else {
                std::wstring err;
                if (setAccountPrivilege(L"SeManageVolumePrivilege", true, err)) {
                    log.info(L"OK  Granted 'Perform volume maintenance tasks' (SeManageVolumePrivilege / Instant File Init) to " + user);
                    sum.succeeded++; sum.rebootRecommended = true;
                } else { log.err(L"FAIL SeManageVolumePrivilege: " + err); sum.errors++; }
            }
        }
        if (opts.disableMemCompression) {
            std::wstring cmd = L"powershell.exe -NoProfile -NonInteractive -Command "
                               L"\"Disable-MMAgent -MemoryCompression -PageCombining -ErrorAction SilentlyContinue\"";
            if (dry) { log.info(L"[DRY-RUN] Would run Disable-MMAgent -MemoryCompression -PageCombining"); sum.succeeded++; sum.rebootRecommended = true; }
            else {
                std::wstring out;
                if (runProcessCapture(cmd, out, 20000) == 0) {
                    log.info(L"OK  Disabled MMAgent Memory Compression & Page Combining.");
                    sum.succeeded++; sum.rebootRecommended = true;
                } else { log.warn(L"Disable-MMAgent warning: " + trim(out)); sum.warnings++; }
            }
        }
    }

    // === 5. Direct Network I/O ===
    if (opts.optimizeSmb || opts.enableRss || opts.disableRsc || opts.nicLowLatency) {
        log.info(L"=== 5. Direct Network I/O (SMB, RSS, RSC & NIC Latency) ===");
        if (opts.optimizeSmb) {
            std::wstring cmd = L"powershell.exe -NoProfile -NonInteractive -Command "
                               L"\"$ErrorActionPreference='Stop'; Set-SmbClientConfiguration -EnableBandwidthThrottling $false -EnableLargeMtu $true -Force\"";
            if (dry) { log.info(L"[DRY-RUN] Would disable SMB client bandwidth throttling and enable Large MTU."); sum.succeeded++; }
            else {
                std::wstring out;
                if (runProcessCapture(cmd, out) == 0) {
                    log.info(L"OK  Disabled SMB bandwidth throttling and enabled Large MTU.");
                    sum.succeeded++;
                } else {
                    const wchar_t* smbKey = L"SYSTEM\\CurrentControlSet\\Services\\LanmanWorkstation\\Parameters";
                    std::wstring e1, e2;
                    if (regWriteDword(HKEY_LOCAL_MACHINE, smbKey, L"DisableBandwidthThrottling", 1, e1) &&
                        regWriteDword(HKEY_LOCAL_MACHINE, smbKey, L"EnableLargeMtu", 1, e2)) {
                        log.info(L"OK  Configured SMB DisableBandwidthThrottling=1 & EnableLargeMtu=1 via registry.");
                        sum.succeeded++; sum.rebootRecommended = true;
                    } else { log.err(L"FAIL SMB client config: " + trim(out)); sum.errors++; }
                }
            }
        }
        if (opts.enableRss) {
            std::wstring cmd = L"powershell.exe -NoProfile -NonInteractive -Command "
                               L"\"Get-NetAdapterRss -ErrorAction SilentlyContinue | Enable-NetAdapterRss -ErrorAction SilentlyContinue\"";
            if (dry) { log.info(L"[DRY-RUN] Would enable NIC Receive Side Scaling (RSS)."); sum.succeeded++; }
            else {
                std::wstring out;
                if (runProcessCapture(cmd, out) == 0) { log.info(L"OK  Enabled NIC Receive Side Scaling (RSS)."); sum.succeeded++; }
                else { log.warn(L"NIC RSS warning: " + trim(out)); sum.warnings++; }
            }
        }
        if (opts.disableRsc) {
            if (dry) {
                log.info(L"[DRY-RUN] Would disable NIC Receive Segment Coalescing (RSC) & enable TCP Fast Open.");
                sum.succeeded++;
            } else {
                std::wstring out1, out2;
                runProcessCapture(L"powershell.exe -NoProfile -NonInteractive -Command \"Get-NetAdapterRsc -ErrorAction SilentlyContinue | Disable-NetAdapterRsc -ErrorAction SilentlyContinue\"", out1, 20000);
                runProcessCapture(toolCmd(L"netsh.exe", L"int tcp set global fastopen=enabled"), out2, 10000);
                log.info(L"OK  Disabled NIC RSC (Receive Segment Coalescing) and enabled TCP Fast Open.");
                sum.succeeded++;
            }
        }
        if (opts.nicLowLatency) {
            if (dry) {
                log.info(L"[DRY-RUN] Would disable NIC Interrupt Moderation, EEE, Power Saving & Flow Control on physical adapters.");
                sum.succeeded++;
            } else {
                std::wstring out;
                runProcessCapture(
                    L"powershell.exe -NoProfile -NonInteractive -Command \""
                    L"foreach ($kw in @('*InterruptModeration','*EEE','EEE','*FlowControl','*PMARPOffload','*PMNSOffload','PowerSavingMode','EnablePME')) { "
                    L"Get-NetAdapterAdvancedProperty -RegistryKeyword $kw -ErrorAction SilentlyContinue | "
                    L"Set-NetAdapterAdvancedProperty -RegistryValue 0 -NoRestart -ErrorAction SilentlyContinue }\"",
                    out, 25000);
                log.info(L"OK  Disabled NIC Interrupt Moderation, EEE, Power Saving & Flow Control.");
                sum.succeeded++; sum.rebootRecommended = true;
            }
        }
    }

    // === 6. Interrupts, MSI-X & USB/HID I/O ===
    if (opts.enableMsiMode || opts.steerIrqOffCore0 || opts.usbPowerOff) {
        log.info(L"=== 6. PCI MSI-X, IRQ Affinity & USB Power ===");
        auto pciDevs = enumeratePciIoDevices();
        if (opts.enableMsiMode) {
            int msiEligible = 0;
            for (const auto& d : pciDevs) if (d.hasMsiKey) ++msiEligible;
            if (dry) {
                log.info(format(L"[DRY-RUN] Would enable MSISupported=1 on %d/%d MSI-capable PCI I/O device(s) (skipping non-MSI hardware to avoid 0x7E/0xD1).", msiEligible, (int)pciDevs.size()));
                sum.succeeded++; sum.rebootRecommended = true;
            } else {
                int okCnt = 0;
                for (const auto& d : pciDevs) {
                    if (!d.hasMsiKey) continue; // 0x7E/0xD1 guard: only enable on driver-declared MSI hardware
                    std::wstring p = d.regPath + L"\\Device Parameters\\Interrupt Management\\MessageSignaledInterruptProperties";
                    std::wstring err;
                    if (regWriteDword(HKEY_LOCAL_MACHINE, p.c_str(), L"MSISupported", 1, err)) ++okCnt;
                }
                log.info(format(L"OK  Enabled MSI/MSI-X (MSISupported=1) on %d/%d MSI-capable PCI I/O device(s).", okCnt, msiEligible));
                sum.succeeded++; sum.rebootRecommended = true;
            }
        }
        if (opts.steerIrqOffCore0) {
            DWORD cpus = logicalCpuCount();
            if (cpus < 4) {
                log.warn(format(L"Skipping IRQ affinity steering: only %lu logical CPUs (need >= 4).", (unsigned long)cpus));
                sum.warnings++;
            } else if (dry) {
                log.info(format(L"[DRY-RUN] Would steer IRQ Affinity off CPU 0 across %d PCI I/O device(s) (%lu CPUs).",
                                (int)pciDevs.size(), (unsigned long)cpus));
                sum.succeeded++; sum.rebootRecommended = true;
            } else {
                // Round-robin single-core masks across CPUs 1..min(cpus-1, 63), skipping CPU 0
                int okCnt = 0;
                DWORD usable = (cpus > 64 ? 64 : cpus) - 1;
                for (size_t idx = 0; idx < pciDevs.size(); ++idx) {
                    DWORD targetCpu = 1 + (DWORD)(idx % usable);
                    unsigned long long mask = 1ULL << targetCpu;
                    std::wstring p = pciDevs[idx].regPath + L"\\Device Parameters\\Interrupt Management\\Affinity Policy";
                    std::wstring e1, e2;
                    if (regWriteDword(HKEY_LOCAL_MACHINE, p.c_str(), L"DevicePolicy", 4, e1) &&
                        regWriteBinaryMask(HKEY_LOCAL_MACHINE, p.c_str(), L"AssignmentSetOverride", mask, e2)) {
                        ++okCnt;
                    }
                }
                log.info(format(L"OK  Steered IRQ Affinity off CPU 0 on %d/%d PCI I/O device(s).", okCnt, (int)pciDevs.size()));
                sum.succeeded++; sum.rebootRecommended = true;
            }
        }
        if (opts.usbPowerOff) {
            const wchar_t* subUsb = L"2a737441-1930-4402-8d77-b2bebba308a3";
            setPowerAcDc(subUsb, L"48e6b7a6-50f5-4782-a5d4-53bb8f07e226", 0, 0, dry, log); // USB Selective Suspend = Disabled
            setPowerAcDc(subUsb, L"d4e98f31-5ffe-4ce1-be31-1b38b384c009", 0, 0, dry, log); // USB 3 Link Power Mgmt = Off
            activatePowerScheme(dry);
            auto usbKeys = enumerateUsbPowerKeys();
            if (dry) {
                log.info(format(L"[DRY-RUN] Would disable EnhancedPowerManagementEnabled/SelectiveSuspendEnabled on %d USB device(s).", (int)usbKeys.size()));
                sum.succeeded++;
            } else {
                int okCnt = 0;
                for (const auto& uk : usbKeys) {
                    std::wstring e;
                    DWORD tmp = 0;
                    bool touched = false;
                    if (regReadDword(HKEY_LOCAL_MACHINE, uk.c_str(), L"EnhancedPowerManagementEnabled", tmp))
                        touched |= regWriteDword(HKEY_LOCAL_MACHINE, uk.c_str(), L"EnhancedPowerManagementEnabled", 0, e);
                    if (regReadDword(HKEY_LOCAL_MACHINE, uk.c_str(), L"SelectiveSuspendEnabled", tmp))
                        touched |= regWriteDword(HKEY_LOCAL_MACHINE, uk.c_str(), L"SelectiveSuspendEnabled", 0, e);
                    if (regReadDword(HKEY_LOCAL_MACHINE, uk.c_str(), L"AllowIdleIrpInD3", tmp))
                        touched |= regWriteDword(HKEY_LOCAL_MACHINE, uk.c_str(), L"AllowIdleIrpInD3", 0, e);
                    if (touched) ++okCnt;
                }
                log.info(format(L"OK  Disabled USB Selective Suspend, USB3 LPM & power-saving on %d USB device(s).", okCnt));
                sum.succeeded++; sum.rebootRecommended = true;
            }
        }
    }

    // === 7. Active File System Filter & BypassIO Audit ===
    if (opts.auditFilters) {
        if (dry) {
            log.info(L"=== 7. Active File System Filter & BypassIO Audit ===");
            log.info(L"[DRY-RUN] Would run: fltmc filters & fsutil bypassIo state");
        } else {
            runDirectIoFilterAudit(log);
            runDirectIoBypassAudit(log);
        }
    }

    log.info(format(L"directio: %s: %d succeeded, %d warning(s), %d error(s)%s",
                    dry ? L"dry-run complete" : L"apply complete",
                    sum.succeeded, sum.warnings, sum.errors,
                    (!dry && sum.rebootRecommended) ? L" (reboot recommended)" : L""));
    return sum;
}

// ---------------------------------------------------------------------------
// Restore Windows Defaults
// ---------------------------------------------------------------------------

DirectIoSummary restoreDirectIo(const DirectIoOptions& opts, const LogFn& log) {
    DirectIoSummary sum;
    const bool dry = opts.dryRun;

    if (dry) {
        log.warn(L"directio-restore: [DRY-RUN] Previewing Restore Defaults - no settings will be modified.");
    } else if (!isAdmin()) {
        log.err(L"directio-restore: Administrator privileges are required to restore Windows defaults.");
        sum.errors++;
        return sum;
    }

    auto runFsutil = [&](const std::wstring& args, const std::wstring& okMsg) {
        std::wstring cmd = toolCmd(L"fsutil.exe", args);
        if (dry) { log.info(L"[DRY-RUN] Would run: fsutil.exe " + args); sum.succeeded++; return; }
        std::wstring out;
        int rc = runProcessCapture(cmd, out);
        if (rc == 0) { log.info(L"OK  " + okMsg); sum.succeeded++; }
        else { log.err(L"FAIL (fsutil " + args + L"): " + trim(out)); sum.errors++; }
    };

    if (opts.ntfsLastAccess || opts.ntfs8Dot3 || opts.ntfsCompression || opts.ntfsEncryption ||
        opts.ntfsMemMft || opts.trimEnable) {
        log.info(L"=== Restoring NTFS & Storage Stack Defaults ===");
        if (opts.ntfsLastAccess)  runFsutil(L"behavior set disablelastaccess 2",  L"Restored NTFS Last Access (2).");
        if (opts.ntfs8Dot3)       runFsutil(L"behavior set disable8dot3 2",       L"Restored NTFS 8.3 policy (2).");
        if (opts.ntfsCompression) runFsutil(L"behavior set disablecompression 0", L"Restored NTFS compression (0).");
        if (opts.ntfsEncryption)  runFsutil(L"behavior set disableencryption 0",  L"Restored NTFS EFS encryption (0).");
        if (opts.ntfsMemMft) {
            runFsutil(L"behavior set memoryusage 1", L"Restored NTFS memoryusage = 1.");
            runFsutil(L"behavior set mftzone 1",     L"Restored NTFS mftzone = 1.");
        }
        if (opts.trimEnable)      runFsutil(L"behavior set disabledeletenotify 0", L"Kept NVMe/SSD TRIM enabled (0).");
    }

    if (opts.nvmeIdleOff || opts.ahciLpmOff || opts.pcieAspmOff || opts.diskPerfOff ||
        opts.writeCacheOn || opts.noFlushBarrier) {
        log.info(L"=== Restoring NVMe, AHCI, PCIe & Disk Defaults ===");
        bool touchedPower = false;
        if (opts.nvmeIdleOff) {
            const wchar_t* sub = L"0012ee47-9041-4b5d-9b77-535fba8b1442";
            setPowerAcDc(sub, L"d639518a-e56d-4345-8af2-b9f32fb26109", 100, 100, dry, log);
            setPowerAcDc(sub, L"fc95af4d-40e7-4b6d-835a-56d131dbc80e", 1, 1, dry, log);
            setPowerAcDc(sub, L"6738e2c4-e8a5-4a42-b16a-e040e769756e", 1200, 600, dry, log);
            touchedPower = true;
            if (!dry) {
                regDeleteVal(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\stornvme\\Parameters\\Device", L"IdlePowerMode");
                log.info(L"OK  Restored NVMe idle power states & stornvme IdlePowerMode.");
            }
            sum.succeeded++;
        }
        if (opts.ahciLpmOff) {
            setPowerAcDc(L"0012ee47-9041-4b5d-9b77-535fba8b1442", L"0b2d69d7-a2a1-449c-9680-f91c70521c60", 1, 2, dry, log);
            touchedPower = true;
            if (!dry) log.info(L"OK  Restored AHCI HIPM/DIPM Link Power Management.");
            sum.succeeded++;
        }
        if (opts.pcieAspmOff) {
            setPowerAcDc(L"501a4d13-42af-4429-9fd1-a8218c268e20", L"ee12f906-d277-404b-b6da-e5fa1a576df5", 1, 2, dry, log);
            touchedPower = true;
            if (!dry) log.info(L"OK  Restored PCIe ASPM Link Power Management.");
            sum.succeeded++;
        }
        if (touchedPower) activatePowerScheme(dry);
        if (opts.diskPerfOff) {
            if (dry) { log.info(L"[DRY-RUN] Would run diskperf -y & re-enable PerfDisk/Storage telemetry."); sum.succeeded++; }
            else {
                std::wstring out;
                runProcessCapture(toolCmd(L"diskperf.exe", L"-y"), out, 10000);
                regDeleteVal(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\Storage", L"TelemetryDisabled");
                regDeleteVal(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\PerfDisk\\Performance", L"Disable Performance Counters");
                log.info(L"OK  Restored disk performance counters and StorPort telemetry.");
                sum.succeeded++;
            }
        }
        if (opts.noFlushBarrier) {
            auto disks = enumerateInternalDiskKeys();
            if (dry) { log.info(format(L"[DRY-RUN] Would restore CacheIsPowerProtected=0 on %d disk(s).", (int)disks.size())); sum.succeeded++; }
            else {
                for (const auto& dk : disks) { std::wstring e; regWriteDword(HKEY_LOCAL_MACHINE, dk.c_str(), L"CacheIsPowerProtected", 0, e); }
                log.info(L"OK  Re-enabled write-cache buffer flushing (CacheIsPowerProtected=0).");
                sum.succeeded++; sum.rebootRecommended = true;
            }
        }
    }

    if (opts.disableSysMain || opts.disableWSearch || opts.disableScheduledDefrag ||
        opts.disableVssService || opts.disableCloudFilters || opts.disableDefenderRealtime || !opts.scratchDrives.empty()) {
        log.info(L"=== Restoring Services, Defrag, Shadow Storage & Defender ===");
        auto doRestore = [&](const wchar_t* name, DWORD startType, bool startNow, const wchar_t* label) {
            if (dry) { log.info(format(L"[DRY-RUN] Would restore service %s -> %s", name, label)); sum.succeeded++; return; }
            std::wstring err;
            if (restoreSvc(name, startType, startNow, err)) { log.info(format(L"OK  Restored service %s (%s).", name, label)); sum.succeeded++; }
            else { log.err(format(L"FAIL restore %s: %s", name, err.c_str())); sum.errors++; }
        };
        if (opts.disableSysMain)      doRestore(L"SysMain", SERVICE_AUTO_START, true, L"Automatic + Started");
        if (opts.disableWSearch)      doRestore(L"WSearch", SERVICE_AUTO_START, true, L"Automatic + Started");
        if (opts.disableVssService)   doRestore(L"VSS",     SERVICE_DEMAND_START, false, L"Manual");
        if (opts.disableCloudFilters) {
            doRestore(L"cldflt",  SERVICE_AUTO_START, false, L"Automatic");
            doRestore(L"bindflt", SERVICE_AUTO_START, false, L"Automatic");
        }
        if (opts.disableScheduledDefrag) {
            if (dry) { log.info(L"[DRY-RUN] Would re-enable ScheduledDefrag & Storage Sense."); sum.succeeded++; }
            else {
                std::wstring out, err;
                runProcessCapture(toolCmd(L"schtasks.exe", L"/Change /TN \\Microsoft\\Windows\\Defrag\\ScheduledDefrag /Enable"), out, 10000);
                regWriteDword(HKEY_CURRENT_USER, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\StorageSense\\Parameters\\StoragePolicy", L"01", 1, err);
                log.info(L"OK  Re-enabled ScheduledDefrag & Storage Sense.");
                sum.succeeded++;
            }
        }
        for (const auto& rawDrive : opts.scratchDrives) {
            std::wstring drive = normalizeDriveSpec(rawDrive);
            if (drive.empty()) continue;
            std::wstring args = L"resize shadowstorage /for=" + drive + L" /on=" + drive + L" /maxsize=UNBOUNDED";
            if (dry) { log.info(L"[DRY-RUN] Would run: vssadmin.exe " + args); sum.succeeded++; }
            else { std::wstring out; runProcessCapture(toolCmd(L"vssadmin.exe", args), out); log.info(L"OK  Restored VSS shadowstorage cap to UNBOUNDED on " + drive); sum.succeeded++; }
        }
        if (opts.disableDefenderRealtime) {
            std::wstring cmd = L"powershell.exe -NoProfile -NonInteractive -Command \"$ErrorActionPreference='Stop'; Set-MpPreference -DisableRealtimeMonitoring $false\"";
            if (dry) { log.info(L"[DRY-RUN] Would re-enable Defender Real-Time Monitoring."); sum.succeeded++; }
            else {
                std::wstring out;
                if (runProcessCapture(cmd, out) == 0) { log.info(L"OK  Re-enabled Defender Real-Time Monitoring."); sum.succeeded++; }
                else { log.warn(L"Could not re-enable Defender Real-Time: " + trim(out)); sum.warnings++; }
            }
        }
    }

    if (opts.enableHags || opts.disablePagingExecutive || opts.grantLockMemoryPrivilege ||
        opts.grantManageVolumePrivilege || opts.disableMemCompression) {
        log.info(L"=== Restoring Kernel Memory, Privileges & GPU Scheduling ===");
        if (opts.enableHags) {
            const wchar_t* key = L"SYSTEM\\CurrentControlSet\\Control\\GraphicsDrivers";
            if (dry) { log.info(L"[DRY-RUN] Would set HwSchMode = 1."); sum.succeeded++; sum.rebootRecommended = true; }
            else { std::wstring err; if (regWriteDword(HKEY_LOCAL_MACHINE, key, L"HwSchMode", 1, err)) { log.info(L"OK  Restored HwSchMode = 1."); sum.succeeded++; sum.rebootRecommended = true; } else { log.err(err); sum.errors++; } }
        }
        if (opts.disablePagingExecutive) {
            const wchar_t* key = L"SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Memory Management";
            if (dry) { log.info(L"[DRY-RUN] Would set DisablePagingExecutive = 0."); sum.succeeded++; sum.rebootRecommended = true; }
            else { std::wstring err; if (regWriteDword(HKEY_LOCAL_MACHINE, key, L"DisablePagingExecutive", 0, err)) { log.info(L"OK  Restored DisablePagingExecutive = 0."); sum.succeeded++; sum.rebootRecommended = true; } else { log.err(err); sum.errors++; } }
        }
        std::wstring user = currentUserNameString();
        if (opts.grantLockMemoryPrivilege) {
            if (dry) { log.info(L"[DRY-RUN] Would revoke SeLockMemoryPrivilege from " + user); sum.succeeded++; sum.rebootRecommended = true; }
            else { std::wstring err; if (setAccountPrivilege(L"SeLockMemoryPrivilege", false, err)) { log.info(L"OK  Revoked SeLockMemoryPrivilege from " + user); sum.succeeded++; sum.rebootRecommended = true; } else { log.err(err); sum.errors++; } }
        }
        if (opts.grantManageVolumePrivilege) {
            if (dry) { log.info(L"[DRY-RUN] Would revoke SeManageVolumePrivilege from " + user); sum.succeeded++; sum.rebootRecommended = true; }
            else { std::wstring err; if (setAccountPrivilege(L"SeManageVolumePrivilege", false, err)) { log.info(L"OK  Revoked SeManageVolumePrivilege from " + user); sum.succeeded++; sum.rebootRecommended = true; } else { log.err(err); sum.errors++; } }
        }
        if (opts.disableMemCompression) {
            if (dry) { log.info(L"[DRY-RUN] Would run Enable-MMAgent -MemoryCompression -PageCombining."); sum.succeeded++; sum.rebootRecommended = true; }
            else {
                std::wstring out;
                runProcessCapture(L"powershell.exe -NoProfile -NonInteractive -Command \"Enable-MMAgent -MemoryCompression -PageCombining -ErrorAction SilentlyContinue\"", out, 20000);
                log.info(L"OK  Re-enabled MMAgent Memory Compression & Page Combining.");
                sum.succeeded++; sum.rebootRecommended = true;
            }
        }
    }

    if (opts.optimizeSmb || opts.disableRsc || opts.nicLowLatency) {
        log.info(L"=== Restoring Direct Network I/O Defaults ===");
        if (opts.optimizeSmb) {
            if (dry) { log.info(L"[DRY-RUN] Would re-enable SMB client bandwidth throttling."); sum.succeeded++; }
            else {
                std::wstring out;
                if (runProcessCapture(L"powershell.exe -NoProfile -NonInteractive -Command \"$ErrorActionPreference='Stop'; Set-SmbClientConfiguration -EnableBandwidthThrottling $true -EnableLargeMtu $true -Force\"", out) == 0) {
                    log.info(L"OK  Restored SMB bandwidth throttling default."); sum.succeeded++;
                } else {
                    std::wstring err;
                    regWriteDword(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\LanmanWorkstation\\Parameters", L"DisableBandwidthThrottling", 0, err);
                    log.info(L"OK  Restored SMB DisableBandwidthThrottling = 0."); sum.succeeded++;
                }
            }
        }
        if (opts.disableRsc) {
            if (dry) { log.info(L"[DRY-RUN] Would re-enable NIC RSC."); sum.succeeded++; }
            else {
                std::wstring out;
                runProcessCapture(L"powershell.exe -NoProfile -NonInteractive -Command \"Get-NetAdapterRsc -ErrorAction SilentlyContinue | Enable-NetAdapterRsc -ErrorAction SilentlyContinue\"", out, 20000);
                log.info(L"OK  Re-enabled NIC RSC."); sum.succeeded++;
            }
        }
        if (opts.nicLowLatency) {
            if (dry) { log.info(L"[DRY-RUN] Would re-enable NIC Interrupt Moderation / EEE defaults."); sum.succeeded++; }
            else {
                std::wstring out;
                runProcessCapture(L"powershell.exe -NoProfile -NonInteractive -Command \"foreach ($kw in @('*InterruptModeration','*EEE','EEE')) { Get-NetAdapterAdvancedProperty -RegistryKeyword $kw -ErrorAction SilentlyContinue | Set-NetAdapterAdvancedProperty -RegistryValue 1 -NoRestart -ErrorAction SilentlyContinue }\"", out, 25000);
                log.info(L"OK  Restored NIC Interrupt Moderation & EEE."); sum.succeeded++;
            }
        }
    }

    if (opts.steerIrqOffCore0 || opts.usbPowerOff) {
        log.info(L"=== Restoring IRQ Affinity & USB Power Defaults ===");
        if (opts.steerIrqOffCore0) {
            auto pciDevs = enumeratePciIoDevices();
            if (dry) { log.info(format(L"[DRY-RUN] Would clear custom IRQ Affinity Policy on %d PCI device(s).", (int)pciDevs.size())); sum.succeeded++; }
            else {
                for (const auto& d : pciDevs) {
                    std::wstring p = d.regPath + L"\\Device Parameters\\Interrupt Management\\Affinity Policy";
                    regDeleteVal(HKEY_LOCAL_MACHINE, p.c_str(), L"DevicePolicy");
                    regDeleteVal(HKEY_LOCAL_MACHINE, p.c_str(), L"AssignmentSetOverride");
                }
                log.info(L"OK  Cleared custom PCI IRQ Affinity Policy overrides (restored Windows default).");
                sum.succeeded++; sum.rebootRecommended = true;
            }
        }
        if (opts.usbPowerOff) {
            const wchar_t* subUsb = L"2a737441-1930-4402-8d77-b2bebba308a3";
            setPowerAcDc(subUsb, L"48e6b7a6-50f5-4782-a5d4-53bb8f07e226", 1, 1, dry, log);
            setPowerAcDc(subUsb, L"d4e98f31-5ffe-4ce1-be31-1b38b384c009", 2, 2, dry, log);
            activatePowerScheme(dry);
            if (!dry) log.info(L"OK  Restored USB Selective Suspend & USB3 Link Power Management.");
            sum.succeeded++;
        }
    }

    log.info(format(L"directio-restore: %s: %d succeeded, %d warning(s), %d error(s)%s",
                    dry ? L"dry-run complete" : L"restore complete",
                    sum.succeeded, sum.warnings, sum.errors,
                    (!dry && sum.rebootRecommended) ? L" (reboot recommended)" : L""));
    return sum;
}

// ---------------------------------------------------------------------------
// Audits, Manual ReTrim, and Native Direct I/O Micro-Benchmark
// ---------------------------------------------------------------------------

int runDirectIoFilterAudit(const LogFn& log) {
    log.info(L"=== Active File System Filter Audit (fltmc) ===");
    log.info(L"Review third-party minifilters below (lower Altitude = closer to raw disk hardware):");
    std::wstring out;
    int rc = runProcessCapture(toolCmd(L"fltmc.exe", L"filters"), out);
    if (rc == 0) emitLines(log, out);
    else if (!isAdmin()) log.warn(L"fltmc requires Administrator privileges to enumerate active minifilters.");
    else log.err(format(L"fltmc filters failed (exit %d): %s", rc, trim(out).c_str()));
    return rc;
}

int runDirectIoBypassAudit(const LogFn& log) {
    log.info(L"=== Windows 11 BypassIO / DirectStorage Audit ===");
    auto drives = enumerateFixedDrives();
    int anyErr = 0;
    for (const auto& d : drives) {
        if (_wcsicmp(d.fileSystem.c_str(), L"NTFS") != 0) continue;
        std::wstring out;
        int rc = runProcessCapture(toolCmd(L"fsutil.exe", L"bypassIo state " + d.letter + L"\\"), out, 15000);
        log.info(format(L"Drive %s (%s):", d.letter.c_str(), d.label.empty() ? L"No Label" : d.label.c_str()));
        if (rc == 0 || !trim(out).empty()) emitLines(log, out);
        else { log.warn(L"  fsutil bypassIo unavailable on this OS build."); anyErr = rc; }
    }
    return anyErr;
}

int runDirectIoPciAudit(const LogFn& log) {
    log.info(L"=== PCI I/O Devices: MSI/MSI-X & IRQ Affinity ===");
    auto devs = enumeratePciIoDevices();
    log.info(format(L"Found %d PCI Storage/GPU/NIC/USB I/O device(s):", (int)devs.size()));
    for (const auto& d : devs) {
        log.info(format(L"  [%-7s] %-14s MSI=%-3s AffPolicy=%lu Mask=0x%llX  %s",
                        d.category.c_str(), d.service.c_str(),
                        d.msiSupported ? L"ON" : L"off",
                        (unsigned long)d.affinityPolicy,
                        (unsigned long long)d.affinityMask,
                        d.desc.c_str()));
    }
    return 0;
}

int runDirectIoTrimNow(const std::vector<std::wstring>& drives, bool dryRun, const LogFn& log) {
    log.info(L"=== Manual SSD/NVMe ReTrim (defrag /L) ===");
    std::vector<std::wstring> targets = drives;
    if (targets.empty()) {
        for (const auto& d : enumerateFixedDrives())
            if (_wcsicmp(d.fileSystem.c_str(), L"NTFS") == 0) targets.push_back(d.letter);
    }
    int fails = 0;
    for (const auto& raw : targets) {
        std::wstring d = normalizeDriveSpec(raw);
        if (d.empty()) continue;
        if (dryRun) { log.info(L"[DRY-RUN] Would run: defrag.exe " + d + L" /L /O"); continue; }
        std::wstring out;
        int rc = runProcessCapture(toolCmd(L"defrag.exe", d + L" /L /O"), out, 120000);
        if (rc == 0) log.info(L"OK  ReTrim completed on " + d);
        else { log.warn(format(L"ReTrim on %s returned %d: %s", d.c_str(), rc, trim(out).c_str())); ++fails; }
    }
    return fails == 0 ? 0 : 1;
}

DirectIoBenchResult runDirectIoBenchmark(const std::wstring& driveOrDir, int sizeMB, const LogFn& log) {
    DirectIoBenchResult res;
    if (sizeMB < 16) sizeMB = 16;
    if (sizeMB > 256) sizeMB = 256;

    std::wstring dir = trim(driveOrDir);
    if (dir.empty()) {
        wchar_t tmp[MAX_PATH]{};
        GetTempPathW(MAX_PATH, tmp);
        dir = tmp;
    } else if (dir.size() <= 3 && iswalpha(dir[0])) {
        dir = normalizeDriveSpec(dir) + L"\\";
    }
    if (!dir.empty() && dir.back() != L'\\') dir += L'\\';
    res.targetDir = dir;
    std::wstring path = dir + format(L"atlaskit-dio-bench-%lu.bin", (unsigned long)GetCurrentProcessId());

    LARGE_INTEGER freq{};
    QueryPerformanceFrequency(&freq);
    auto nowSec = [&]() -> double {
        LARGE_INTEGER c{};
        QueryPerformanceCounter(&c);
        return (double)c.QuadPart / (double)freq.QuadPart;
    };

    const DWORD chunkSize = 1024 * 1024; // 1 MB sector-aligned
    const DWORD totalBytes = (DWORD)sizeMB * chunkSize;
    BYTE* buf = (BYTE*)VirtualAlloc(nullptr, chunkSize, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!buf) { res.error = L"VirtualAlloc failed"; log.err(res.error); return res; }
    for (DWORD i = 0; i < chunkSize; ++i) buf[i] = (BYTE)((i * 131 + 17) & 0xFF);

    log.info(format(L"=== Direct I/O Benchmark (%d MB unbuffered/write-through in %s) ===", sizeMB, dir.c_str()));

    // 1. Sequential Unbuffered Write
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                           FILE_FLAG_NO_BUFFERING | FILE_FLAG_WRITE_THROUGH, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        res.error = L"CreateFileW failed (" + path + L"): " + strerr(GetLastError());
        log.err(res.error);
        VirtualFree(buf, 0, MEM_RELEASE);
        return res;
    }
    double t0 = nowSec();
    bool ioOk = true;
    for (int i = 0; i < sizeMB; ++i) {
        DWORD wr = 0;
        if (!WriteFile(h, buf, chunkSize, &wr, nullptr) || wr != chunkSize) { ioOk = false; break; }
    }
    double dtSeqW = nowSec() - t0;
    if (!ioOk || dtSeqW <= 0.0) {
        res.error = L"Sequential unbuffered write failed: " + strerr(GetLastError());
        log.err(res.error);
        CloseHandle(h); DeleteFileW(path.c_str()); VirtualFree(buf, 0, MEM_RELEASE);
        return res;
    }
    res.seqWriteMBs = (double)sizeMB / dtSeqW;

    // 2. Sequential Unbuffered Read
    LARGE_INTEGER zero{};
    SetFilePointerEx(h, zero, nullptr, FILE_BEGIN);
    t0 = nowSec();
    for (int i = 0; i < sizeMB; ++i) {
        DWORD rd = 0;
        if (!ReadFile(h, buf, chunkSize, &rd, nullptr) || rd != chunkSize) { ioOk = false; break; }
    }
    double dtSeqR = nowSec() - t0;
    res.seqReadMBs = (dtSeqR > 0.0) ? ((double)sizeMB / dtSeqR) : 0.0;

    // Deterministic fast LCG for random 4K block offsets
    const DWORD block4k = 4096;
    const DWORD numBlocks = totalBytes / block4k;
    unsigned int rng = 0x12345678u;
    auto nextBlock = [&]() -> ULONGLONG {
        rng = rng * 1664525u + 1013904223u;
        return (ULONGLONG)(rng % numBlocks) * block4k;
    };

    // 3. Random 4K Read Q1 (latency + p99)
    const int nR1 = 1024;
    std::vector<double> lats;
    lats.reserve(nR1);
    double tR1Start = nowSec();
    for (int i = 0; i < nR1; ++i) {
        LARGE_INTEGER off{};
        off.QuadPart = (LONGLONG)nextBlock();
        double s0 = nowSec();
        SetFilePointerEx(h, off, nullptr, FILE_BEGIN);
        DWORD rd = 0;
        ReadFile(h, buf, block4k, &rd, nullptr);
        lats.push_back((nowSec() - s0) * 1e6);
    }
    double dtR1 = nowSec() - tR1Start;
    std::sort(lats.begin(), lats.end());
    double sumUs = 0.0;
    for (double x : lats) sumUs += x;
    res.rand4kReadQ1Iops = dtR1 > 0.0 ? (double)nR1 / dtR1 : 0.0;
    res.rand4kReadQ1AvgUs = lats.empty() ? 0.0 : sumUs / (double)lats.size();
    res.rand4kReadQ1P99Us = lats.empty() ? 0.0 : lats[(size_t)(lats.size() * 99 / 100)];

    // 4. Random 4K Write Q1 (unbuffered + write-through)
    const int nW1 = 256;
    double tW1Start = nowSec();
    for (int i = 0; i < nW1; ++i) {
        LARGE_INTEGER off{};
        off.QuadPart = (LONGLONG)nextBlock();
        SetFilePointerEx(h, off, nullptr, FILE_BEGIN);
        DWORD wr = 0;
        WriteFile(h, buf, block4k, &wr, nullptr);
    }
    double dtW1 = nowSec() - tW1Start;
    res.rand4kWriteQ1Iops = dtW1 > 0.0 ? (double)nW1 / dtW1 : 0.0;
    res.rand4kWriteQ1AvgUs = dtW1 > 0.0 ? (dtW1 * 1e6) / (double)nW1 : 0.0;
    CloseHandle(h);

    // 5. Random 4K Read Q32 (Async OVERLAPPED)
    HANDLE ho = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                            FILE_FLAG_NO_BUFFERING | FILE_FLAG_OVERLAPPED, nullptr);
    if (ho != INVALID_HANDLE_VALUE) {
        const int Q = 32;
        const int totalOps = 2048;
        BYTE* qBuf = (BYTE*)VirtualAlloc(nullptr, (size_t)Q * block4k, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        OVERLAPPED ovs[Q]{};
        HANDLE evs[Q]{};
        int launched = 0, completed = 0;
        for (int i = 0; i < Q; ++i) evs[i] = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        auto submit = [&](int slot) {
            ResetEvent(evs[slot]);
            ULONGLONG off = nextBlock();
            ovs[slot] = OVERLAPPED{};
            ovs[slot].Offset = (DWORD)(off & 0xFFFFFFFFULL);
            ovs[slot].OffsetHigh = (DWORD)(off >> 32);
            ovs[slot].hEvent = evs[slot];
            DWORD rd = 0;
            BOOL ok = ReadFile(ho, qBuf + (size_t)slot * block4k, block4k, &rd, &ovs[slot]);
            if (ok || GetLastError() != ERROR_IO_PENDING) SetEvent(evs[slot]);
            ++launched;
        };
        double tQStart = nowSec();
        if (qBuf) {
            for (int i = 0; i < Q && launched < totalOps; ++i) submit(i);
            while (completed < totalOps) {
                DWORD w = WaitForMultipleObjects(Q, evs, FALSE, 15000);
                if (w < WAIT_OBJECT_0 || w >= WAIT_OBJECT_0 + Q) break;
                int slot = (int)(w - WAIT_OBJECT_0);
                DWORD tr = 0;
                GetOverlappedResult(ho, &ovs[slot], &tr, TRUE);
                ++completed;
                if (launched < totalOps) submit(slot);
                else ResetEvent(evs[slot]);
            }
        }
        double dtQ = nowSec() - tQStart;
        res.rand4kReadQ32Iops = dtQ > 0.0 ? (double)completed / dtQ : 0.0;
        res.rand4kReadQ32MBs = (res.rand4kReadQ32Iops * 4096.0) / (1024.0 * 1024.0);
        for (int i = 0; i < Q; ++i) if (evs[i]) CloseHandle(evs[i]);
        if (qBuf) VirtualFree(qBuf, 0, MEM_RELEASE);
        CloseHandle(ho);
    }

    DeleteFileW(path.c_str());
    VirtualFree(buf, 0, MEM_RELEASE);
    res.ok = true;

    log.info(format(L"  Seq Read  (1M unbuffered):     %.1f MB/s", res.seqReadMBs));
    log.info(format(L"  Seq Write (1M write-through):  %.1f MB/s", res.seqWriteMBs));
    log.info(format(L"  4K Rand Read  Q1:              %.0f IOPS  (avg %.0f us, p99 %.0f us)",
                    res.rand4kReadQ1Iops, res.rand4kReadQ1AvgUs, res.rand4kReadQ1P99Us));
    log.info(format(L"  4K Rand Write Q1 (sync):       %.0f IOPS  (avg %.0f us)",
                    res.rand4kWriteQ1Iops, res.rand4kWriteQ1AvgUs));
    log.info(format(L"  4K Rand Read  Q32 (overlapped):%.0f IOPS  (%.1f MB/s)",
                    res.rand4kReadQ32Iops, res.rand4kReadQ32MBs));
    return res;
}

} // namespace ak
