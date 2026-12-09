// AtlasKit — Native Direct I/O Optimizer implementation (integrated from DirectIOOptimizer).
// Compiles cleanly under MinGW-w64 with -fno-exceptions -fno-rtti on both x64 and x86.
#include "directio.h"
#include "engine.h"

#include <ntsecapi.h>
#include <winsvc.h>
#include <cwctype>

#ifndef STATUS_SUCCESS
#define STATUS_SUCCESS ((NTSTATUS)0x00000000L)
#endif
#ifndef STATUS_OBJECT_NAME_NOT_FOUND
#define STATUS_OBJECT_NAME_NOT_FOUND ((NTSTATUS)0xC0000034L)
#endif

namespace ak {

DirectIoOptions DirectIoOptions::Recommended() {
    DirectIoOptions o;
    o.ntfsLastAccess = true;
    o.ntfs8Dot3 = true;
    o.ntfsCompression = true;
    o.trimEnable = true;
    o.disableSysMain = true;
    o.disableWSearch = true;
    o.disableVssService = false;
    o.disableDefenderRealtime = false;
    o.enableHags = true;
    o.disablePagingExecutive = true;
    o.grantLockMemoryPrivilege = true;
    o.optimizeSmb = true;
    o.enableRss = true;
    o.auditFilters = true;
    return o;
}

DirectIoOptions DirectIoOptions::Maximum() {
    DirectIoOptions o = Recommended();
    o.disableVssService = true;
    o.disableDefenderRealtime = true;
    return o;
}

DirectIoOptions DirectIoOptions::None() {
    return DirectIoOptions{};
}

bool DirectIoOptions::hasAnyAction() const {
    return ntfsLastAccess || ntfs8Dot3 || ntfsCompression || trimEnable ||
           disableSysMain || disableWSearch || disableVssService ||
           disableDefenderRealtime || !scratchDrives.empty() ||
           enableHags || disablePagingExecutive || grantLockMemoryPrivilege ||
           optimizeSmb || enableRss || auditFilters;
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
    if (n == L"trim")                                            { o.trimEnable = false; return true; }
    if (n == L"sysmain")                                         { o.disableSysMain = false; return true; }
    if (n == L"wsearch")                                         { o.disableWSearch = false; return true; }
    if (n == L"vss")                                             { o.disableVssService = false; return true; }
    if (n == L"defender")                                        { o.disableDefenderRealtime = false; return true; }
    if (n == L"hags")                                            { o.enableHags = false; return true; }
    if (n == L"paging-exec" || n == L"disable-paging-exec")      { o.disablePagingExecutive = false; return true; }
    if (n == L"lock-memory")                                     { o.grantLockMemoryPrivilege = false; return true; }
    if (n == L"smb")                                             { o.optimizeSmb = false; return true; }
    if (n == L"rss")                                             { o.enableRss = false; return true; }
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

int runProcessCapture(const std::wstring& commandLine, std::wstring& outText) {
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

    WaitForSingleObject(pi.hProcess, 60000);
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
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) { errOut = L"OpenSCManager failed: " + strerr(GetLastError()); return false; }

    DWORD access = SERVICE_QUERY_STATUS | SERVICE_CHANGE_CONFIG | (stopFirst ? SERVICE_STOP : 0);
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

bool hasLockMemoryPrivilege(bool& outGranted) {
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
            if (_wcsicmp(rightName.c_str(), L"SeLockMemoryPrivilege") == 0) {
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

bool setLockMemoryPrivilege(bool grant, std::wstring& errOut) {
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
    const wchar_t* priv = L"SeLockMemoryPrivilege";
    LSA_UNICODE_STRING privStr{};
    privStr.Buffer = const_cast<wchar_t*>(priv);
    privStr.Length = (USHORT)(wcslen(priv) * sizeof(wchar_t));
    privStr.MaximumLength = (USHORT)((wcslen(priv) + 1) * sizeof(wchar_t));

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

DirectIoStatus queryDirectIoStatus(bool includeSlowNetworkQueries) {
    DirectIoStatus st;
    st.isAdmin = isAdmin();
    st.currentUser = currentUserNameString();
    st.fixedDrives = enumerateFixedDrives();

    const wchar_t* fsKey = L"SYSTEM\\CurrentControlSet\\Control\\FileSystem";
    DWORD val = 0;

    // 1. NTFS Last Access
    {
        DirectIoItemStatus it{L"ntfs-last-access", L"NTFS Last Access Updates", DirectIoState::Unknown, L""};
        if (regReadDword(HKEY_LOCAL_MACHINE, fsKey, L"NtfsDisableLastAccessUpdate", val)) {
            DWORD mode = val & 0x3;
            if (mode == 1)      { it.state = DirectIoState::Optimized; it.detail = L"Disabled (User Managed = 1)"; }
            else if (mode == 3) { it.state = DirectIoState::Optimized; it.detail = L"Disabled (System Managed = 3)"; }
            else                { it.state = DirectIoState::Default;   it.detail = format(L"Enabled (mode = %lu)", (unsigned long)mode); }
        } else {
            it.state = DirectIoState::Default;
            it.detail = L"Default (not explicitly disabled)";
        }
        st.items.push_back(it);
    }

    // 2. NTFS 8.3 Short Names
    {
        DirectIoItemStatus it{L"ntfs-8dot3", L"NTFS 8.3 Short Filenames", DirectIoState::Unknown, L""};
        if (regReadDword(HKEY_LOCAL_MACHINE, fsKey, L"NtfsDisable8dot3NameCreation", val)) {
            if (val == 1)      { it.state = DirectIoState::Optimized; it.detail = L"Disabled on all volumes (1)"; }
            else if (val == 2) { it.state = DirectIoState::Default;   it.detail = L"Per-volume default (2)"; }
            else if (val == 0) { it.state = DirectIoState::Default;   it.detail = L"Enabled on all volumes (0)"; }
            else               { it.state = DirectIoState::Partial;   it.detail = format(L"Mode = %lu", (unsigned long)val); }
        } else {
            it.state = DirectIoState::Default;
            it.detail = L"Windows default (per-volume)";
        }
        st.items.push_back(it);
    }

    // 3. NTFS Compression
    {
        DirectIoItemStatus it{L"ntfs-compression", L"NTFS Compression", DirectIoState::Unknown, L""};
        if (regReadDword(HKEY_LOCAL_MACHINE, fsKey, L"NtfsDisableCompression", val) && val == 1) {
            it.state = DirectIoState::Optimized;
            it.detail = L"Disabled (1)";
        } else {
            it.state = DirectIoState::Default;
            it.detail = L"Allowed (0 / default)";
        }
        st.items.push_back(it);
    }

    // 4. NVMe/SSD TRIM (DeleteNotify)
    {
        DirectIoItemStatus it{L"trim", L"NVMe/SSD TRIM (DeleteNotify)", DirectIoState::Unknown, L""};
        DWORD ntfsDel = 0;
        bool hasNtfsDel = regReadDword(HKEY_LOCAL_MACHINE, fsKey, L"NtfsDisableDeleteNotification", ntfsDel);
        bool hasGenDel = regReadDword(HKEY_LOCAL_MACHINE, fsKey, L"DisableDeleteNotification", val);
        DWORD effective = hasNtfsDel ? ntfsDel : (hasGenDel ? val : 0);
        if (effective == 0) {
            it.state = DirectIoState::Optimized;
            it.detail = L"Enabled (DisableDeleteNotify = 0)";
        } else {
            it.state = DirectIoState::Default;
            it.detail = format(L"Disabled (DisableDeleteNotify = %lu)", (unsigned long)effective);
        }
        st.items.push_back(it);
    }

    // 5. SysMain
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

    // 6. WSearch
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

    // 7. VSS Service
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

    // 8. Windows Defender Real-Time Monitoring
    {
        DirectIoItemStatus it{L"defender", L"Defender Real-Time (WdFilter)", DirectIoState::Unknown, L""};
        DWORD rtpDisabled = 0;
        bool hasVal = regReadDword(HKEY_LOCAL_MACHINE,
                                   L"SOFTWARE\\Microsoft\\Windows Defender\\Real-Time Protection",
                                   L"DisableRealtimeMonitoring", rtpDisabled);
        if (!hasVal) {
            hasVal = regReadDword(HKEY_LOCAL_MACHINE,
                                  L"SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Real-Time Protection",
                                  L"DisableRealtimeMonitoring", rtpDisabled);
        }
        if (hasVal && rtpDisabled == 1) {
            it.state = DirectIoState::Optimized;
            it.detail = L"Disabled (DisableRealtimeMonitoring = 1)";
        } else {
            it.state = DirectIoState::Default;
            it.detail = L"Active (default)";
        }
        st.items.push_back(it);
    }

    // 9. HAGS
    {
        DirectIoItemStatus it{L"hags", L"Hardware GPU Scheduling (HAGS)", DirectIoState::Unknown, L""};
        if (regReadDword(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\GraphicsDrivers",
                         L"HwSchMode", val)) {
            if (val == 2) { it.state = DirectIoState::Optimized; it.detail = L"Enabled (HwSchMode = 2)"; }
            else          { it.state = DirectIoState::Default;   it.detail = format(L"Disabled (HwSchMode = %lu)", (unsigned long)val); }
        } else {
            it.state = DirectIoState::Default;
            it.detail = L"Not set (default)";
        }
        st.items.push_back(it);
    }

    // 10. DisablePagingExecutive
    {
        DirectIoItemStatus it{L"paging-exec", L"DisablePagingExecutive", DirectIoState::Unknown, L""};
        if (regReadDword(HKEY_LOCAL_MACHINE,
                         L"SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Memory Management",
                         L"DisablePagingExecutive", val) && val == 1) {
            it.state = DirectIoState::Optimized;
            it.detail = L"Enabled (1 - kernel locked in RAM)";
        } else {
            it.state = DirectIoState::Default;
            it.detail = L"Default (0)";
        }
        st.items.push_back(it);
    }

    // 11. SeLockMemoryPrivilege
    {
        DirectIoItemStatus it{L"lock-memory", L"SeLockMemoryPrivilege", DirectIoState::Unknown, L""};
        bool granted = false;
        if (hasLockMemoryPrivilege(granted)) {
            if (granted) { it.state = DirectIoState::Optimized; it.detail = L"Granted to " + st.currentUser; }
            else         { it.state = DirectIoState::Default;   it.detail = L"Not granted to " + st.currentUser; }
        } else {
            it.state = DirectIoState::Unknown;
            it.detail = st.isAdmin ? L"Unable to query LSA policy" : L"Requires Administrator to query";
        }
        st.items.push_back(it);
    }

    // 12. SMB Client (Bandwidth Throttling + Large MTU)
    {
        DirectIoItemStatus it{L"smb", L"SMB Throttling & Large MTU", DirectIoState::Unknown, L""};
        const wchar_t* smbKey = L"SYSTEM\\CurrentControlSet\\Services\\LanmanWorkstation\\Parameters";
        DWORD noThrottle = 0, largeMtu = 1;
        bool hasNoThrottle = regReadDword(HKEY_LOCAL_MACHINE, smbKey, L"DisableBandwidthThrottling", noThrottle);
        bool hasLargeMtu = regReadDword(HKEY_LOCAL_MACHINE, smbKey, L"EnableLargeMtu", largeMtu);
        bool throttleOff = hasNoThrottle && (noThrottle != 0);
        bool mtuOn = !hasLargeMtu || (largeMtu != 0);
        if (throttleOff && mtuOn) {
            it.state = DirectIoState::Optimized;
            it.detail = L"Throttling OFF, Large MTU ON";
        } else if (throttleOff || mtuOn) {
            it.state = DirectIoState::Partial;
            it.detail = std::wstring(L"Throttling ") + (throttleOff ? L"OFF" : L"ON") +
                        L", Large MTU " + (mtuOn ? L"ON" : L"OFF");
        } else {
            it.state = DirectIoState::Default;
            it.detail = L"Throttling ON, Large MTU OFF";
        }
        st.items.push_back(it);
    }

    // 13. NIC RSS
    {
        DirectIoItemStatus it{L"rss", L"NIC Receive Side Scaling (RSS)", DirectIoState::Unknown, L""};
        if (includeSlowNetworkQueries) {
            std::wstring out;
            int rc = runProcessCapture(
                L"powershell.exe -NoProfile -NonInteractive -Command "
                L"\"$r = @(Get-NetAdapterRss -ErrorAction SilentlyContinue); "
                L"if ($r.Count -eq 0) { 'NONE' } else { "
                L"$on = @($r | Where-Object { $_.Enabled }).Count; "
                L"'{0}/{1}' -f $on, $r.Count }\"",
                out);
            std::wstring t = trim(out);
            if (rc == 0 && !t.empty()) {
                if (t == L"NONE") {
                    it.state = DirectIoState::Unknown;
                    it.detail = L"No RSS-capable NICs reported";
                } else {
                    auto slash = t.find(L'/');
                    if (slash != std::wstring::npos) {
                        int on = _wtoi(t.substr(0, slash).c_str());
                        int tot = _wtoi(t.substr(slash + 1).c_str());
                        if (tot > 0 && on == tot) it.state = DirectIoState::Optimized;
                        else if (on > 0)          it.state = DirectIoState::Partial;
                        else                      it.state = DirectIoState::Default;
                        it.detail = t + L" adapters enabled";
                    } else {
                        it.detail = t;
                    }
                }
            } else {
                it.detail = L"Query unavailable";
            }
        } else {
            it.state = DirectIoState::Unknown;
            it.detail = L"Click Refresh / run --directio-status to inspect NICs";
        }
        st.items.push_back(it);
    }

    return st;
}

void printDirectIoStatus(const DirectIoStatus& st, const LogFn& log) {
    int opt = 0;
    for (const auto& it : st.items) if (it.state == DirectIoState::Optimized) ++opt;
    log.info(format(L"directio-status: %d/%d optimized | User: %s [%s]",
                    opt, (int)st.items.size(), st.currentUser.c_str(),
                    st.isAdmin ? L"Administrator" : L"Standard User"));
    for (const auto& it : st.items) {
        log.info(format(L"  %-32s [%-9s] %s", it.label.c_str(),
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
}

std::wstring formatDirectIoStatusJson(const DirectIoStatus& st) {
    std::wstring s = L"{\n";
    s += format(L"  \"isAdmin\": %s,\n", st.isAdmin ? L"true" : L"false");
    s += L"  \"currentUser\": \"" + jsonEscape(st.currentUser) + L"\",\n";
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
    s += L"  ]\n}";
    return s;
}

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

    // 1. NTFS & Storage Stack
    if (opts.ntfsLastAccess || opts.ntfs8Dot3 || opts.ntfsCompression || opts.trimEnable) {
        log.info(L"=== 1. NTFS & Storage Stack Optimization ===");
        if (opts.ntfsLastAccess)  runFsutil(L"behavior set disablelastaccess 1", L"Disabled NTFS Last Access timestamp updates.");
        if (opts.ntfs8Dot3)       runFsutil(L"behavior set disable8dot3 1",      L"Disabled NTFS 8.3 short filename creation.");
        if (opts.ntfsCompression) runFsutil(L"behavior set disablecompression 1",L"Disabled NTFS memory-mapped compression.");
        if (opts.trimEnable)      runFsutil(L"behavior set disabledeletenotify 0",L"Verified NVMe/SSD TRIM (DeleteNotify) is enabled.");
    }

    // 2. Background Caching & Indexing Services
    if (opts.disableSysMain || opts.disableWSearch) {
        log.info(L"=== 2. Stripping Background Caching & Indexing Services ===");
        auto handleSvc = [&](const wchar_t* name, const wchar_t* desc) {
            if (dry) {
                log.info(format(L"[DRY-RUN] Would stop & disable service: %s (%s)", name, desc));
                sum.succeeded++;
                return;
            }
            std::wstring note, err;
            if (stopAndDisableSvc(name, true, note, err)) {
                log.info(!note.empty() ? format(L"%s: %s", name, note.c_str())
                                       : format(L"OK  Stopped and disabled service: %s", name));
                sum.succeeded++;
            } else {
                log.err(format(L"FAIL disable %s: %s", name, err.c_str()));
                sum.errors++;
            }
        };
        if (opts.disableSysMain) handleSvc(L"SysMain", L"Superfetch");
        if (opts.disableWSearch) handleSvc(L"WSearch", L"Windows Search Indexer");
    }

    // 3. File System Minifilters & Snapshot Overhead
    if (!opts.scratchDrives.empty() || opts.disableVssService || opts.disableDefenderRealtime) {
        log.info(L"=== 3. File System Minifilters & Snapshot Overhead ===");
        for (const auto& rawDrive : opts.scratchDrives) {
            std::wstring drive = normalizeDriveSpec(rawDrive);
            if (drive.empty()) {
                log.warn(L"Skipping invalid drive spec: " + rawDrive);
                sum.warnings++;
                continue;
            }
            std::wstring delArgs = L"delete shadows /for=" + drive + L" /all /quiet";
            std::wstring resArgs = L"resize shadowstorage /for=" + drive + L" /on=" + drive + L" /maxsize=401MB";
            if (dry) {
                log.info(L"[DRY-RUN] Would run: vssadmin.exe " + delArgs);
                log.info(L"[DRY-RUN] Would run: vssadmin.exe " + resArgs);
                sum.succeeded++;
                continue;
            }
            std::wstring out1, out2;
            runProcessCapture(toolCmd(L"vssadmin.exe", delArgs), out1);
            runProcessCapture(toolCmd(L"vssadmin.exe", resArgs), out2);
            log.info(L"OK  Cleared & capped Volume Shadow Copies (401MB) on " + drive);
            sum.succeeded++;
        }

        if (opts.disableVssService) {
            if (dry) {
                log.info(L"[DRY-RUN] Would disable Volume Shadow Copy (VSS) service.");
                sum.succeeded++;
            } else {
                std::wstring note, err;
                if (stopAndDisableSvc(L"VSS", false, note, err)) {
                    log.info(L"OK  Disabled Volume Shadow Copy (VSS) service.");
                    sum.succeeded++;
                } else {
                    log.warn(L"Could not disable VSS service: " + err);
                    sum.warnings++;
                }
            }
        }

        if (opts.disableDefenderRealtime) {
            std::wstring cmd = L"powershell.exe -NoProfile -NonInteractive -Command "
                               L"\"$ErrorActionPreference='Stop'; Set-MpPreference -DisableRealtimeMonitoring $true\"";
            if (dry) {
                log.info(L"[DRY-RUN] Would disable Windows Defender Real-Time Monitoring (WdFilter).");
                sum.succeeded++;
            } else {
                std::wstring out;
                int rc = runProcessCapture(cmd, out);
                if (rc == 0) {
                    log.warn(L"Disabled Windows Defender Real-Time Monitoring (WdFilter).");
                    sum.succeeded++;
                } else {
                    log.warn(L"Could not disable Defender Real-Time Monitoring (Tamper Protection may be active).");
                    if (!trim(out).empty()) log.info(L"Detail: " + trim(out));
                    sum.warnings++;
                }
            }
        }
    }

    // 4. Kernel Memory, Large Pages & GPU Direct Scheduling
    if (opts.enableHags || opts.disablePagingExecutive || opts.grantLockMemoryPrivilege) {
        log.info(L"=== 4. Kernel Memory, Large Pages & GPU Direct Scheduling ===");
        if (opts.enableHags) {
            const wchar_t* key = L"SYSTEM\\CurrentControlSet\\Control\\GraphicsDrivers";
            if (dry) {
                log.info(L"[DRY-RUN] Would set HKLM\\" + std::wstring(key) + L"\\HwSchMode = 2");
                sum.succeeded++;
                sum.rebootRecommended = true;
            } else if (regKeyExists(HKEY_LOCAL_MACHINE, key)) {
                std::wstring err;
                if (regWriteDword(HKEY_LOCAL_MACHINE, key, L"HwSchMode", 2, err)) {
                    log.info(L"OK  Enabled Hardware-Accelerated GPU Scheduling (HwSchMode = 2).");
                    sum.succeeded++;
                    sum.rebootRecommended = true;
                } else { log.err(L"FAIL HwSchMode: " + err); sum.errors++; }
            } else {
                log.warn(L"GraphicsDrivers registry key not found; skipping HAGS.");
                sum.warnings++;
            }
        }
        if (opts.disablePagingExecutive) {
            const wchar_t* key = L"SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Memory Management";
            if (dry) {
                log.info(L"[DRY-RUN] Would set HKLM\\" + std::wstring(key) + L"\\DisablePagingExecutive = 1");
                sum.succeeded++;
                sum.rebootRecommended = true;
            } else {
                std::wstring err;
                if (regWriteDword(HKEY_LOCAL_MACHINE, key, L"DisablePagingExecutive", 1, err)) {
                    log.info(L"OK  Enabled DisablePagingExecutive (locks kernel drivers in physical RAM).");
                    sum.succeeded++;
                    sum.rebootRecommended = true;
                } else { log.err(L"FAIL DisablePagingExecutive: " + err); sum.errors++; }
            }
        }
        if (opts.grantLockMemoryPrivilege) {
            std::wstring user = currentUserNameString();
            if (dry) {
                log.info(L"[DRY-RUN] Would grant SeLockMemoryPrivilege to " + user + L" via LSA API.");
                sum.succeeded++;
                sum.rebootRecommended = true;
            } else {
                std::wstring err;
                if (setLockMemoryPrivilege(true, err)) {
                    log.info(L"OK  Granted 'Lock pages in memory' (SeLockMemoryPrivilege) to " + user + L".");
                    sum.succeeded++;
                    sum.rebootRecommended = true;
                } else { log.err(L"FAIL SeLockMemoryPrivilege: " + err); sum.errors++; }
            }
        }
    }

    // 5. Direct Network I/O (SMB & TCP Stack)
    if (opts.optimizeSmb || opts.enableRss) {
        log.info(L"=== 5. Direct Network I/O (SMB & TCP Stack) ===");
        if (opts.optimizeSmb) {
            std::wstring cmd = L"powershell.exe -NoProfile -NonInteractive -Command "
                               L"\"$ErrorActionPreference='Stop'; Set-SmbClientConfiguration -EnableBandwidthThrottling $false -EnableLargeMtu $true -Force\"";
            if (dry) {
                log.info(L"[DRY-RUN] Would disable SMB client bandwidth throttling and enable Large MTU.");
                sum.succeeded++;
            } else {
                std::wstring out;
                int rc = runProcessCapture(cmd, out);
                if (rc == 0) {
                    log.info(L"OK  Disabled SMB bandwidth throttling and enabled Large MTU.");
                    sum.succeeded++;
                } else {
                    const wchar_t* smbKey = L"SYSTEM\\CurrentControlSet\\Services\\LanmanWorkstation\\Parameters";
                    std::wstring e1, e2;
                    if (regWriteDword(HKEY_LOCAL_MACHINE, smbKey, L"DisableBandwidthThrottling", 1, e1) &&
                        regWriteDword(HKEY_LOCAL_MACHINE, smbKey, L"EnableLargeMtu", 1, e2)) {
                        log.info(L"OK  Configured SMB DisableBandwidthThrottling=1 & EnableLargeMtu=1 via registry.");
                        sum.succeeded++;
                        sum.rebootRecommended = true;
                    } else {
                        log.err(L"FAIL SMB client config: " + trim(out));
                        sum.errors++;
                    }
                }
            }
        }
        if (opts.enableRss) {
            std::wstring cmd = L"powershell.exe -NoProfile -NonInteractive -Command "
                               L"\"Get-NetAdapterRss -ErrorAction SilentlyContinue | Enable-NetAdapterRss -ErrorAction SilentlyContinue\"";
            if (dry) {
                log.info(L"[DRY-RUN] Would enable NIC Receive Side Scaling (RSS) across adapters.");
                sum.succeeded++;
            } else {
                std::wstring out;
                int rc = runProcessCapture(cmd, out);
                if (rc == 0) {
                    log.info(L"OK  Enabled NIC Receive Side Scaling (RSS).");
                    sum.succeeded++;
                } else {
                    log.warn(format(L"NIC RSS returned code %d: %s", rc, trim(out).c_str()));
                    sum.warnings++;
                }
            }
        }
    }

    // 6. Active File System Filter Audit (fltmc)
    if (opts.auditFilters) {
        if (dry) {
            log.info(L"=== 6. Active File System Filter Audit (fltmc) ===");
            log.info(L"[DRY-RUN] Would run: fltmc filters");
        } else {
            runDirectIoFilterAudit(log);
        }
    }

    log.info(format(L"directio: %s: %d succeeded, %d warning(s), %d error(s)%s",
                    dry ? L"dry-run complete" : L"apply complete",
                    sum.succeeded, sum.warnings, sum.errors,
                    (!dry && sum.rebootRecommended) ? L" (reboot recommended)" : L""));
    return sum;
}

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

    if (opts.ntfsLastAccess || opts.ntfs8Dot3 || opts.ntfsCompression || opts.trimEnable) {
        log.info(L"=== Restoring NTFS & Storage Stack Defaults ===");
        if (opts.ntfsLastAccess)  runFsutil(L"behavior set disablelastaccess 2",  L"Restored NTFS Last Access to System-Managed default (2).");
        if (opts.ntfs8Dot3)       runFsutil(L"behavior set disable8dot3 2",       L"Restored NTFS 8.3 short name policy to default (2).");
        if (opts.ntfsCompression) runFsutil(L"behavior set disablecompression 0", L"Restored NTFS compression support (0).");
        if (opts.trimEnable)      runFsutil(L"behavior set disabledeletenotify 0",L"Kept NVMe/SSD TRIM enabled (0).");
    }

    if (opts.disableSysMain || opts.disableWSearch || opts.disableVssService) {
        log.info(L"=== Restoring Windows Services ===");
        auto doRestore = [&](const wchar_t* name, DWORD startType, bool startNow, const wchar_t* label) {
            if (dry) {
                log.info(format(L"[DRY-RUN] Would restore service %s -> %s", name, label));
                sum.succeeded++;
                return;
            }
            std::wstring err;
            if (restoreSvc(name, startType, startNow, err)) {
                log.info(format(L"OK  Restored service %s (%s).", name, label));
                sum.succeeded++;
            } else {
                log.err(format(L"FAIL restore %s: %s", name, err.c_str()));
                sum.errors++;
            }
        };
        if (opts.disableSysMain)    doRestore(L"SysMain", SERVICE_AUTO_START, true,  L"Automatic + Started");
        if (opts.disableWSearch)    doRestore(L"WSearch", SERVICE_AUTO_START, true,  L"Automatic + Started");
        if (opts.disableVssService) doRestore(L"VSS",     SERVICE_DEMAND_START, false, L"Manual");
    }

    if (!opts.scratchDrives.empty() || opts.disableDefenderRealtime) {
        log.info(L"=== Restoring Shadow Storage & Defender ===");
        for (const auto& rawDrive : opts.scratchDrives) {
            std::wstring drive = normalizeDriveSpec(rawDrive);
            if (drive.empty()) continue;
            std::wstring args = L"resize shadowstorage /for=" + drive + L" /on=" + drive + L" /maxsize=UNBOUNDED";
            if (dry) { log.info(L"[DRY-RUN] Would run: vssadmin.exe " + args); sum.succeeded++; }
            else {
                std::wstring out;
                runProcessCapture(toolCmd(L"vssadmin.exe", args), out);
                log.info(L"OK  Restored VSS shadowstorage cap to UNBOUNDED on " + drive);
                sum.succeeded++;
            }
        }
        if (opts.disableDefenderRealtime) {
            std::wstring cmd = L"powershell.exe -NoProfile -NonInteractive -Command "
                               L"\"$ErrorActionPreference='Stop'; Set-MpPreference -DisableRealtimeMonitoring $false\"";
            if (dry) { log.info(L"[DRY-RUN] Would re-enable Windows Defender Real-Time Monitoring."); sum.succeeded++; }
            else {
                std::wstring out;
                if (runProcessCapture(cmd, out) == 0) {
                    log.info(L"OK  Re-enabled Windows Defender Real-Time Monitoring.");
                    sum.succeeded++;
                } else {
                    log.warn(L"Could not re-enable Defender Real-Time Monitoring: " + trim(out));
                    sum.warnings++;
                }
            }
        }
    }

    if (opts.enableHags || opts.disablePagingExecutive || opts.grantLockMemoryPrivilege) {
        log.info(L"=== Restoring Kernel Memory, Large Pages & GPU Scheduling ===");
        if (opts.enableHags) {
            const wchar_t* key = L"SYSTEM\\CurrentControlSet\\Control\\GraphicsDrivers";
            if (dry) { log.info(L"[DRY-RUN] Would set HwSchMode = 1."); sum.succeeded++; sum.rebootRecommended = true; }
            else {
                std::wstring err;
                if (regWriteDword(HKEY_LOCAL_MACHINE, key, L"HwSchMode", 1, err)) {
                    log.info(L"OK  Restored Hardware GPU Scheduling (HwSchMode = 1).");
                    sum.succeeded++; sum.rebootRecommended = true;
                } else { log.err(L"FAIL HwSchMode: " + err); sum.errors++; }
            }
        }
        if (opts.disablePagingExecutive) {
            const wchar_t* key = L"SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Memory Management";
            if (dry) { log.info(L"[DRY-RUN] Would set DisablePagingExecutive = 0."); sum.succeeded++; sum.rebootRecommended = true; }
            else {
                std::wstring err;
                if (regWriteDword(HKEY_LOCAL_MACHINE, key, L"DisablePagingExecutive", 0, err)) {
                    log.info(L"OK  Restored DisablePagingExecutive = 0.");
                    sum.succeeded++; sum.rebootRecommended = true;
                } else { log.err(L"FAIL DisablePagingExecutive: " + err); sum.errors++; }
            }
        }
        if (opts.grantLockMemoryPrivilege) {
            std::wstring user = currentUserNameString();
            if (dry) { log.info(L"[DRY-RUN] Would revoke SeLockMemoryPrivilege from " + user + L"."); sum.succeeded++; sum.rebootRecommended = true; }
            else {
                std::wstring err;
                if (setLockMemoryPrivilege(false, err)) {
                    log.info(L"OK  Revoked SeLockMemoryPrivilege from " + user + L".");
                    sum.succeeded++; sum.rebootRecommended = true;
                } else { log.err(L"FAIL SeLockMemoryPrivilege: " + err); sum.errors++; }
            }
        }
    }

    if (opts.optimizeSmb) {
        log.info(L"=== Restoring SMB Client Defaults ===");
        std::wstring cmd = L"powershell.exe -NoProfile -NonInteractive -Command "
                           L"\"$ErrorActionPreference='Stop'; Set-SmbClientConfiguration -EnableBandwidthThrottling $true -EnableLargeMtu $true -Force\"";
        if (dry) { log.info(L"[DRY-RUN] Would re-enable SMB client bandwidth throttling."); sum.succeeded++; }
        else {
            std::wstring out;
            if (runProcessCapture(cmd, out) == 0) {
                log.info(L"OK  Restored SMB client bandwidth throttling default.");
                sum.succeeded++;
            } else {
                const wchar_t* smbKey = L"SYSTEM\\CurrentControlSet\\Services\\LanmanWorkstation\\Parameters";
                std::wstring err;
                if (regWriteDword(HKEY_LOCAL_MACHINE, smbKey, L"DisableBandwidthThrottling", 0, err)) {
                    log.info(L"OK  Restored SMB DisableBandwidthThrottling = 0 via registry.");
                    sum.succeeded++;
                } else { log.err(L"FAIL restore SMB: " + trim(out)); sum.errors++; }
            }
        }
    }

    log.info(format(L"directio-restore: %s: %d succeeded, %d warning(s), %d error(s)%s",
                    dry ? L"dry-run complete" : L"restore complete",
                    sum.succeeded, sum.warnings, sum.errors,
                    (!dry && sum.rebootRecommended) ? L" (reboot recommended)" : L""));
    return sum;
}

int runDirectIoFilterAudit(const LogFn& log) {
    log.info(L"=== Active File System Filter Audit (fltmc) ===");
    log.info(L"Review third-party minifilters below (lower Altitude = closer to raw disk hardware):");
    std::wstring out;
    int rc = runProcessCapture(toolCmd(L"fltmc.exe", L"filters"), out);
    if (rc == 0) {
        emitLines(log, out);
    } else if (!isAdmin()) {
        log.warn(L"fltmc requires Administrator privileges to enumerate active minifilters.");
    } else {
        log.err(format(L"fltmc filters failed (exit %d): %s", rc, trim(out).c_str()));
    }
    return rc;
}

} // namespace ak
