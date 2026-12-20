// AtlasKit 1.18.0 native advanced suites (pure Win32/C++17, -fno-exceptions -fno-rtti).
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <powrprof.h>
#include <psapi.h>
#include <shlobj.h>

#include "adv_features.h"

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <cwctype>
#include <set>
#include <sstream>

namespace ak {
namespace {

// Run a hidden child process and capture UTF-8/OEM stdout+stderr.
bool runHiddenCapture(const std::wstring& cmdLine, std::wstring& outText, DWORD& exitCode,
                      DWORD timeoutMs = 30000) {
    outText.clear();
    exitCode = (DWORD)-1;

    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = TRUE;

    HANDLE rd = nullptr, wr = nullptr;
    if (!CreatePipe(&rd, &wr, &sa, 0)) return false;
    SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    si.hStdOutput = wr;
    si.hStdError = wr;
    si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);

    PROCESS_INFORMATION pi{};
    std::wstring mut = cmdLine;
    BOOL ok = CreateProcessW(nullptr, &mut[0], nullptr, nullptr, TRUE, CREATE_NO_WINDOW,
                             nullptr, nullptr, &si, &pi);
    CloseHandle(wr);
    if (!ok) {
        CloseHandle(rd);
        return false;
    }

    std::string raw;
    char buf[4096];
    DWORD got = 0;
    ULONGLONG startTick = GetTickCount64();
    while (true) {
        DWORD avail = 0;
        if (PeekNamedPipe(rd, nullptr, 0, nullptr, &avail, nullptr) && avail > 0) {
            DWORD toRead = avail < sizeof(buf) ? avail : (DWORD)sizeof(buf);
            if (ReadFile(rd, buf, toRead, &got, nullptr) && got > 0) raw.append(buf, got);
            continue;
        }
        DWORD wait = WaitForSingleObject(pi.hProcess, 40);
        if (wait == WAIT_OBJECT_0) {
            while (ReadFile(rd, buf, sizeof(buf), &got, nullptr) && got > 0) raw.append(buf, got);
            break;
        }
        if (GetTickCount64() - startTick > timeoutMs) {
            TerminateProcess(pi.hProcess, 1);
            break;
        }
    }
    GetExitCodeProcess(pi.hProcess, &exitCode);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    CloseHandle(rd);

    if (!raw.empty()) {
        int n = MultiByteToWideChar(CP_UTF8, 0, raw.c_str(), (int)raw.size(), nullptr, 0);
        UINT cp = CP_UTF8;
        if (n <= 0) {
            cp = CP_ACP;
            n = MultiByteToWideChar(CP_ACP, 0, raw.c_str(), (int)raw.size(), nullptr, 0);
        }
        if (n > 0) {
            outText.resize((size_t)n);
            MultiByteToWideChar(cp, 0, raw.c_str(), (int)raw.size(), &outText[0], n);
        }
    }
    return true;
}

std::string wideToUtf8(const std::wstring& w) {
    if (w.empty()) return std::string();
    int n = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), nullptr, 0, nullptr, nullptr);
    if (n <= 0) return std::string();
    std::string s((size_t)n, '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), &s[0], n, nullptr, nullptr);
    return s;
}

bool writeUtf8File(const std::wstring& path, const std::wstring& content) {
    size_t slash = path.find_last_of(L"\\/");
    if (slash != std::wstring::npos) ensureDir(path.substr(0, slash));
    std::string u8 = wideToUtf8(content);
    HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    DWORD written = 0;
    BOOL ok = u8.empty() ? TRUE : WriteFile(h, u8.data(), (DWORD)u8.size(), &written, nullptr);
    CloseHandle(h);
    return ok && written == (DWORD)u8.size();
}

std::wstring jsonEscape(const std::wstring& s) {
    std::wstring out;
    out.reserve(s.size() + 8);
    for (wchar_t c : s) {
        switch (c) {
        case L'"': out += L"\\\""; break;
        case L'\\': out += L"\\\\"; break;
        case L'\b': out += L"\\b"; break;
        case L'\f': out += L"\\f"; break;
        case L'\n': out += L"\\n"; break;
        case L'\r': out += L"\\r"; break;
        case L'\t': out += L"\\t"; break;
        default:
            if (c < 0x20) out += format(L"\\u%04x", (unsigned)c);
            else out += c;
            break;
        }
    }
    return out;
}

bool readDwordReg(HKEY root, const wchar_t* sub, const wchar_t* val, DWORD& out) {
    HKEY k = nullptr;
    if (RegOpenKeyExW(root, sub, 0, KEY_QUERY_VALUE | KEY_WOW64_64KEY, &k) != ERROR_SUCCESS)
        return false;
    DWORD type = 0, data = 0, sz = sizeof(data);
    LONG rc = RegQueryValueExW(k, val, nullptr, &type, (LPBYTE)&data, &sz);
    RegCloseKey(k);
    if (rc != ERROR_SUCCESS || type != REG_DWORD) return false;
    out = data;
    return true;
}

bool readStringReg(HKEY root, const wchar_t* sub, const wchar_t* val, std::wstring& out) {
    HKEY k = nullptr;
    if (RegOpenKeyExW(root, sub, 0, KEY_QUERY_VALUE | KEY_WOW64_64KEY, &k) != ERROR_SUCCESS)
        return false;
    DWORD type = 0, sz = 0;
    LONG rc = RegQueryValueExW(k, val, nullptr, &type, nullptr, &sz);
    if (rc != ERROR_SUCCESS || (type != REG_SZ && type != REG_EXPAND_SZ) || sz == 0) {
        RegCloseKey(k);
        return false;
    }
    std::wstring buf(sz / sizeof(wchar_t) + 1, L'\0');
    rc = RegQueryValueExW(k, val, nullptr, &type, (LPBYTE)&buf[0], &sz);
    RegCloseKey(k);
    if (rc != ERROR_SUCCESS) return false;
    size_t nul = buf.find(L'\0');
    if (nul != std::wstring::npos) buf.resize(nul);
    out = buf;
    return true;
}

bool splitRegRoot(const std::wstring& full, HKEY& root, std::wstring& rootName, std::wstring& sub) {
    size_t pos = full.find(L'\\');
    if (pos == std::wstring::npos) return false;
    std::wstring r = lower(full.substr(0, pos));
    sub = full.substr(pos + 1);
    if (r == L"hklm" || r == L"hkey_local_machine") { root = HKEY_LOCAL_MACHINE; rootName = L"HKLM"; return true; }
    if (r == L"hkcu" || r == L"hkey_current_user") { root = HKEY_CURRENT_USER; rootName = L"HKCU"; return true; }
    if (r == L"hkcr" || r == L"hkey_classes_root") { root = HKEY_CLASSES_ROOT; rootName = L"HKCR"; return true; }
    return false;
}

std::wstring guidToString(const GUID& g) {
    return format(L"%08lx-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x",
                  (unsigned long)g.Data1, (unsigned)g.Data2, (unsigned)g.Data3,
                  (unsigned)g.Data4[0], (unsigned)g.Data4[1], (unsigned)g.Data4[2],
                  (unsigned)g.Data4[3], (unsigned)g.Data4[4], (unsigned)g.Data4[5],
                  (unsigned)g.Data4[6], (unsigned)g.Data4[7]);
}

bool isBootOrSystemService(const std::wstring& svcName) {
    if (svcName.empty()) return false;
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) return false;
    SC_HANDLE svc = OpenServiceW(scm, svcName.c_str(), SERVICE_QUERY_CONFIG);
    if (!svc) { CloseServiceHandle(scm); return false; }
    DWORD need = 0;
    QueryServiceConfigW(svc, nullptr, 0, &need);
    bool critical = false;
    if (need > 0) {
        std::vector<BYTE> buf(need);
        auto* cfg = (QUERY_SERVICE_CONFIGW*)buf.data();
        if (QueryServiceConfigW(svc, cfg, need, &need)) {
            if (cfg->dwStartType == SERVICE_BOOT_START || cfg->dwStartType == SERVICE_SYSTEM_START)
                critical = true;
        }
    }
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return critical;
}

} // namespace

// ============================================================================
// 1. Latency, Timer Resolution & DPC/ISR Driver Audit
// ============================================================================
LatencyAuditResult runLatencyAudit(const LogFn& log) {
    LatencyAuditResult r;
    typedef LONG(WINAPI * PFN_NtQueryTimerResolution)(PULONG, PULONG, PULONG);
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    void* proc = ntdll ? (void*)GetProcAddress(ntdll, "NtQueryTimerResolution") : nullptr;
    if (proc) {
        auto fn = reinterpret_cast<PFN_NtQueryTimerResolution>(proc);
        if (fn(&r.minRes100ns, &r.maxRes100ns, &r.curRes100ns) == 0) r.timerApiOk = true;
    }

    r.globalTimerReqSet = readDwordReg(
        HKEY_LOCAL_MACHINE,
        L"SYSTEM\\CurrentControlSet\\Control\\Session Manager\\kernel",
        L"GlobalTimerResolutionRequests", r.globalTimerReqVal);

    // Inspect BCD clock settings (read-only)
    std::wstring bcdOut;
    DWORD ec = 0;
    std::wstring bcdexe = nativeSystemDir() + L"\\bcdedit.exe";
    if (runHiddenCapture(L"\"" + bcdexe + L"\" /enum {current}", bcdOut, ec, 10000) && ec == 0) {
        std::vector<std::wstring> flags;
        std::wistringstream ss(bcdOut);
        std::wstring line;
        while (std::getline(ss, line)) {
            std::wstring lo = lower(trim(line));
            if (lo.find(L"useplatformclock") != std::wstring::npos ||
                lo.find(L"disabledynamictick") != std::wstring::npos ||
                lo.find(L"tscsyncpolicy") != std::wstring::npos ||
                lo.find(L"useplatformtick") != std::wstring::npos) {
                flags.push_back(trim(line));
            }
        }
        if (flags.empty()) {
            r.bcdClockSummary = L"default (no custom clock overrides)";
        } else {
            for (size_t i = 0; i < flags.size(); ++i) {
                if (i) r.bcdClockSummary += L"; ";
                r.bcdClockSummary += flags[i];
            }
        }
    } else {
        r.bcdClockSummary = L"(requires admin to query bcdedit)";
    }

    // Enumerate loaded kernel drivers and highlight latency-relevant ones (GPU/audio/NIC/storage/filter)
    DWORD cbNeeded = 0;
    std::vector<LPVOID> addrs(1024);
    if (EnumDeviceDrivers(addrs.data(), (DWORD)(addrs.size() * sizeof(LPVOID)), &cbNeeded)) {
        size_t count = cbNeeded / sizeof(LPVOID);
        if (count > addrs.size()) {
            addrs.resize(count);
            if (!EnumDeviceDrivers(addrs.data(), cbNeeded, &cbNeeded)) count = 0;
        }
        r.loadedDrivers = (int)count;
        static const wchar_t* kWatch[] = {
            L"nvlddmkm.sys", L"amdkmdag.sys", L"igdkmd", L"dxgkrnl.sys", L"stornvme.sys",
            L"ndis.sys", L"tcpip.sys", L"wdf01000.sys", L"hdaudbus.sys", L"usbhub3.sys",
            L"usbxhci.sys", L"wdfilter.sys", L"ucpd.sys", L"acpi.sys", L"rt640x64.sys",
            L"e1r", L"e2f", L"netwtw"
        };
        for (size_t i = 0; i < count; ++i) {
            wchar_t name[256] = {0};
            if (GetDeviceDriverBaseNameW(addrs[i], name, 256) == 0) continue;
            std::wstring ln = lower(name);
            for (const wchar_t* w : kWatch) {
                if (ln.find(w) != std::wstring::npos) {
                    r.notableDrivers.push_back(name);
                    break;
                }
            }
        }
    }

    log.info(L"=== AtlasKit Latency, Timer Resolution & DPC Driver Audit ===");
    if (r.timerApiOk) {
        log.info(format(L"  Timer Resolution : current=%.4f ms  min(coarsest)=%.4f ms  max(finest)=%.4f ms",
                        r.curRes100ns / 10000.0, r.minRes100ns / 10000.0, r.maxRes100ns / 10000.0));
    } else {
        log.warn(L"  Timer Resolution : NtQueryTimerResolution unavailable");
    }
    log.info(format(L"  GlobalTimerReq   : %s",
                    r.globalTimerReqSet ? format(L"%lu", (unsigned long)r.globalTimerReqVal).c_str()
                                        : L"not set (Win11 default per-process)"));
    log.info(L"  BCD Clock Flags  : " + r.bcdClockSummary);
    log.info(format(L"  Loaded Drivers   : %d kernel module(s) (%d latency-relevant tracked)",
                    r.loadedDrivers, (int)r.notableDrivers.size()));
    if (!r.notableDrivers.empty()) {
        std::wstring joined;
        for (size_t i = 0; i < r.notableDrivers.size(); ++i) {
            if (i) joined += L", ";
            joined += r.notableDrivers[i];
        }
        log.info(L"  Tracked Drivers  : " + joined);
    }
    return r;
}

// ============================================================================
// 2. Startup / Autoruns & Shell Extension Auditor
// ============================================================================
static void scanRegRunKey(HKEY root, const std::wstring& rootName, const std::wstring& subPath,
                          const std::wstring& tag, const std::wstring& category, bool disabled,
                          std::vector<AutorunEntry>& out) {
    HKEY k = nullptr;
    if (RegOpenKeyExW(root, subPath.c_str(), 0, KEY_READ | KEY_WOW64_64KEY, &k) != ERROR_SUCCESS)
        return;
    DWORD idx = 0;
    while (true) {
        wchar_t name[512] = {0};
        DWORD nameLen = 512;
        DWORD type = 0;
        BYTE data[2048] = {0};
        DWORD dataLen = sizeof(data);
        LONG rc = RegEnumValueW(k, idx++, name, &nameLen, nullptr, &type, data, &dataLen);
        if (rc == ERROR_NO_MORE_ITEMS) break;
        if (rc != ERROR_SUCCESS) continue;
        std::wstring cmd;
        if (type == REG_SZ || type == REG_EXPAND_SZ) {
            size_t chars = dataLen / sizeof(wchar_t);
            cmd.assign((const wchar_t*)data, chars);
            size_t nul = cmd.find(L'\0');
            if (nul != std::wstring::npos) cmd.resize(nul);
        } else {
            cmd = format(L"(reg type %lu, %lu bytes)", (unsigned long)type, (unsigned long)dataLen);
        }
        AutorunEntry e;
        e.id = tag + L":" + name;
        e.category = category;
        e.location = rootName + L"\\" + subPath;
        e.name = name;
        e.command = cmd;
        e.disabled = disabled;
        out.push_back(e);
    }
    RegCloseKey(k);
}

static void scanShellExtKey(HKEY root, const std::wstring& rootName, const std::wstring& subPath,
                            const std::wstring& tag, std::vector<AutorunEntry>& out) {
    HKEY k = nullptr;
    if (RegOpenKeyExW(root, subPath.c_str(), 0, KEY_READ | KEY_WOW64_64KEY, &k) != ERROR_SUCCESS)
        return;
    DWORD idx = 0;
    while (true) {
        wchar_t name[256] = {0};
        DWORD nameLen = 256;
        LONG rc = RegEnumKeyExW(k, idx++, name, &nameLen, nullptr, nullptr, nullptr, nullptr);
        if (rc == ERROR_NO_MORE_ITEMS) break;
        if (rc != ERROR_SUCCESS) continue;
        std::wstring defVal;
        readStringReg(k, name, L"", defVal);
        AutorunEntry e;
        e.id = tag + L":" + name;
        e.category = L"ShellExt";
        e.location = rootName + L"\\" + subPath + L"\\" + name;
        e.name = name;
        e.command = defVal.empty() ? L"(CLSID subkey)" : defVal;
        out.push_back(e);
    }
    RegCloseKey(k);
}

static void scanStartupDir(const std::wstring& dir, const std::wstring& tag,
                           std::vector<AutorunEntry>& out) {
    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileW((dir + L"\\*").c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
        if (_wcsicmp(fd.cFileName, L"desktop.ini") == 0) continue;
        AutorunEntry e;
        e.id = tag + L":" + fd.cFileName;
        e.category = L"StartupFolder";
        e.location = dir;
        e.name = fd.cFileName;
        e.command = dir + L"\\" + fd.cFileName;
        out.push_back(e);
    } while (FindNextFileW(h, &fd));
    FindClose(h);
}

std::vector<AutorunEntry> scanAutoruns(const std::wstring& extraRegKey) {
    std::vector<AutorunEntry> out;
    if (!extraRegKey.empty()) {
        HKEY r = nullptr;
        std::wstring rn, sub;
        if (splitRegRoot(extraRegKey, r, rn, sub)) {
            scanRegRunKey(r, rn, sub, L"TEST\\Run", L"Run", false, out);
            scanRegRunKey(r, rn, sub + L"\\AutorunsDisabled", L"TEST\\Disabled", L"Disabled", true, out);
        }
        return out;
    }

    scanRegRunKey(HKEY_CURRENT_USER, L"HKCU", L"Software\\Microsoft\\Windows\\CurrentVersion\\Run",
                  L"HKCU\\Run", L"Run", false, out);
    scanRegRunKey(HKEY_CURRENT_USER, L"HKCU", L"Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
                  L"HKCU\\RunOnce", L"RunOnce", false, out);
    scanRegRunKey(HKEY_CURRENT_USER, L"HKCU", L"Software\\Microsoft\\Windows\\CurrentVersion\\Run\\AutorunsDisabled",
                  L"HKCU\\RunDisabled", L"Disabled", true, out);
    scanRegRunKey(HKEY_LOCAL_MACHINE, L"HKLM", L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
                  L"HKLM\\Run", L"Run", false, out);
    scanRegRunKey(HKEY_LOCAL_MACHINE, L"HKLM", L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
                  L"HKLM\\RunOnce", L"RunOnce", false, out);
    scanRegRunKey(HKEY_LOCAL_MACHINE, L"HKLM", L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\\AutorunsDisabled",
                  L"HKLM\\RunDisabled", L"Disabled", true, out);
    scanRegRunKey(HKEY_LOCAL_MACHINE, L"HKLM", L"SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run",
                  L"HKLM32\\Run", L"Run", false, out);

    scanStartupDir(expandEnv(L"%APPDATA%\\Microsoft\\Windows\\Start Menu\\Programs\\Startup"),
                   L"UserStartup", out);
    scanStartupDir(expandEnv(L"%PROGRAMDATA%\\Microsoft\\Windows\\Start Menu\\Programs\\Startup"),
                   L"CommonStartup", out);

    scanShellExtKey(HKEY_LOCAL_MACHINE, L"HKLM",
                    L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\ShellIconOverlayIdentifiers",
                    L"ShellOverlay", out);
    scanShellExtKey(HKEY_CLASSES_ROOT, L"HKCR", L"*\\shellex\\ContextMenuHandlers",
                    L"CtxMenu", out);
    return out;
}

void printAutoruns(const std::vector<AutorunEntry>& items, const LogFn& log) {
    int active = 0, dis = 0, shell = 0;
    for (const auto& e : items) {
        if (e.disabled) ++dis;
        else if (e.category == L"ShellExt") ++shell;
        else ++active;
    }
    log.info(format(L"=== AtlasKit Autoruns & Shell Extensions (%d total: %d startup, %d shell ext, %d disabled) ===",
                    (int)items.size(), active, shell, dis));
    for (const auto& e : items) {
        log.info(format(L"  [%-13s] %-34s -> %s", e.category.c_str(), e.id.c_str(), e.command.c_str()));
    }
}

static bool moveRegAutorunValue(const std::wstring& srcKeyPath, const std::wstring& dstKeyPath,
                                const std::wstring& valName, bool dryRun, Journal* j,
                                std::wstring& status) {
    HKEY r1 = nullptr, r2 = nullptr;
    std::wstring rn1, sub1, rn2, sub2;
    if (!splitRegRoot(srcKeyPath, r1, rn1, sub1) || !splitRegRoot(dstKeyPath, r2, rn2, sub2)) {
        status = L"invalid registry path";
        return false;
    }
    HKEY ks = nullptr;
    LONG rc = RegOpenKeyExW(r1, sub1.c_str(), 0, KEY_READ | KEY_SET_VALUE | KEY_WOW64_64KEY, &ks);
    if (rc != ERROR_SUCCESS) {
        status = L"cannot open source key: " + strerr((DWORD)rc);
        return false;
    }
    DWORD type = 0, sz = 0;
    rc = RegQueryValueExW(ks, valName.c_str(), nullptr, &type, nullptr, &sz);
    if (rc != ERROR_SUCCESS) {
        RegCloseKey(ks);
        status = L"value not found: " + valName;
        return false;
    }
    std::vector<BYTE> data(sz > 0 ? sz : 2, 0);
    rc = RegQueryValueExW(ks, valName.c_str(), nullptr, &type, data.data(), &sz);
    if (rc != ERROR_SUCCESS) {
        RegCloseKey(ks);
        status = L"read failed: " + strerr((DWORD)rc);
        return false;
    }
    if (dryRun) {
        RegCloseKey(ks);
        status = format(L"dry-run: would move '%s' from %s to %s", valName.c_str(),
                        srcKeyPath.c_str(), dstKeyPath.c_str());
        return true;
    }
    HKEY kd = nullptr;
    rc = RegCreateKeyExW(r2, sub2.c_str(), 0, nullptr, 0, KEY_SET_VALUE | KEY_WOW64_64KEY,
                         nullptr, &kd, nullptr);
    if (rc != ERROR_SUCCESS) {
        RegCloseKey(ks);
        status = L"cannot create destination key: " + strerr((DWORD)rc);
        return false;
    }
    rc = RegSetValueExW(kd, valName.c_str(), 0, type, data.data(), sz);
    RegCloseKey(kd);
    if (rc != ERROR_SUCCESS) {
        RegCloseKey(ks);
        status = L"write destination failed: " + strerr((DWORD)rc);
        return false;
    }
    rc = RegDeleteValueW(ks, valName.c_str());
    RegCloseKey(ks);
    if (rc != ERROR_SUCCESS) {
        status = L"copied but failed to delete source value: " + strerr((DWORD)rc);
        return false;
    }
    if (j && (type == REG_SZ || type == REG_EXPAND_SZ)) {
        std::wstring sdata((const wchar_t*)data.data(), sz / sizeof(wchar_t));
        size_t nul = sdata.find(L'\0');
        if (nul != std::wstring::npos) sdata.resize(nul);
        j->add({L"reg", srcKeyPath, valName,
                std::wstring(type == REG_EXPAND_SZ ? L"expand_sz" : L"sz") + L"|" + sdata, L""});
    }
    status = format(L"moved '%s' -> %s (reversible)", valName.c_str(), dstKeyPath.c_str());
    return true;
}

bool disableAutorun(const std::wstring& selector, bool dryRun, const std::wstring& extraRegKey,
                    Journal* j, std::wstring& status) {
    auto items = scanAutoruns(extraRegKey);
    std::wstring want = lower(trim(selector));
    for (const auto& e : items) {
        if (e.disabled) continue;
        if (lower(e.id) == want || lower(e.name) == want) {
            if (e.category != L"Run" && e.category != L"RunOnce") {
                status = L"only Run/RunOnce registry entries support reversible disable (" + e.category + L")";
                return false;
            }
            return moveRegAutorunValue(e.location, e.location + L"\\AutorunsDisabled", e.name,
                                       dryRun, j, status);
        }
    }
    status = L"autorun entry not found: " + selector;
    return false;
}

bool restoreAutorun(const std::wstring& selector, bool dryRun, const std::wstring& extraRegKey,
                    std::wstring& status) {
    auto items = scanAutoruns(extraRegKey);
    std::wstring want = lower(trim(selector));
    for (const auto& e : items) {
        if (!e.disabled) continue;
        if (lower(e.id) == want || lower(e.name) == want) {
            const std::wstring suf = L"\\AutorunsDisabled";
            if (!iEndsWith(e.location, suf)) {
                status = L"unexpected disabled location: " + e.location;
                return false;
            }
            std::wstring parent = e.location.substr(0, e.location.size() - suf.size());
            return moveRegAutorunValue(e.location, parent, e.name, dryRun, nullptr, status);
        }
    }
    status = L"disabled autorun entry not found: " + selector;
    return false;
}

// ============================================================================
// 3. Diff Export, Portable Profile Export & Re-apply Drifted
// ============================================================================
bool exportDiffJson(const Manifest& m, const std::wstring& outPath, DiffExportStats& stats,
                    const LogFn& log) {
    stats = DiffExportStats{};
    Engine e(log);
    std::wostringstream js;
    js << L"{\n";
    js << L"  \"version\": \"" << jsonEscape(AK_VERSION) << L"\",\n";
    js << L"  \"timestamp\": \"" << jsonEscape(nowStamp()) << L"\",\n";
    std::wostringstream mm;
    bool first = true;
    for (const auto& a : m.actions) {
        if (!a.usable()) continue;
        if (a.verify.empty()) { ++stats.unchecked; continue; }
        std::wstring vst;
        if (e.verify(a, vst)) {
            ++stats.holding;
        } else {
            ++stats.mismatched;
            if (!first) mm << L",\n";
            first = false;
            mm << L"    {\"id\":\"" << jsonEscape(a.id)
               << L"\",\"group\":\"" << jsonEscape(a.group)
               << L"\",\"tier\":\"" << jsonEscape(tierName(a.tier))
               << L"\",\"want\":\"" << jsonEscape(a.verify)
               << L"\",\"got\":\"" << jsonEscape(vst) << L"\"}";
        }
    }
    js << L"  \"holding\": " << stats.holding << L",\n";
    js << L"  \"mismatched\": " << stats.mismatched << L",\n";
    js << L"  \"unchecked\": " << stats.unchecked << L",\n";
    js << L"  \"drifted\": [\n" << mm.str() << L"\n  ]\n}\n";
    bool ok = writeUtf8File(outPath, js.str());
    if (ok) {
        log.info(format(L"export-diff: wrote %s (holding=%d mismatched=%d unchecked=%d)",
                        outPath.c_str(), stats.holding, stats.mismatched, stats.unchecked));
    } else {
        log.err(L"export-diff: cannot write " + outPath);
    }
    return ok;
}

static const wchar_t* kindToStr(Kind k) {
    switch (k) {
    case K_REG: return L"reg";
    case K_REGKEY: return L"regkey";
    case K_SVC: return L"svc";
    case K_TASK: return L"task";
    case K_APPX: return L"appx";
    case K_APPX_PROV: return L"appxprov";
    case K_FILE: return L"file";
    case K_DIR: return L"dir";
    case K_POWER: return L"power";
    case K_PROC: return L"proc";
    case K_RUN: return L"run";
    case K_FEATURE: return L"feature";
    case K_RESTORE: return L"restore";
    case K_IFEO: return L"ifeo";
    case K_HOSTS: return L"hosts";
    default: return L"unknown";
    }
}

bool exportCurrentProfile(const Manifest& m, const std::wstring& outPath, int& exportedCount,
                          const LogFn& log) {
    exportedCount = 0;
    Engine e(log);
    std::wostringstream conf;
    conf << L"# AtlasKit exported live profile (" << nowStamp() << L", v" << AK_VERSION << L")\n";
    conf << L"[group exported-live]\n";
    conf << L"title=Exported Machine State\n";
    conf << L"desc=Curated verified actions currently holding on the source machine.\n\n";

    for (const auto& a : m.actions) {
        if (!a.usable() || a.verify.empty()) continue;
        // Skip elev.*/dr.* imports so exported profile stays concise and curated
        if (iStartsWith(a.id, L"elev.") || iStartsWith(a.id, L"dr.")) continue;
        std::wstring vst;
        if (!e.verify(a, vst)) continue;
        conf << L"[action exp." << a.id << L"]\n";
        conf << L"kind=" << kindToStr(a.kind) << L"\n";
        conf << L"group=exported-live\n";
        conf << L"title=" << a.title << L"\n";
        if (a.kind == K_REG) {
            conf << L"path=" << a.regPath << L"\n";
            conf << L"value=" << (a.regValue.empty() ? L"(default)" : a.regValue) << L"\n";
            conf << L"type=" << a.regType << L"\n";
            conf << L"data=" << a.regData << L"\n";
        } else if (a.kind == K_SVC) {
            conf << L"svc=" << a.svcName << L"\n";
            if (!a.svcStart.empty()) conf << L"start=" << a.svcStart << L"\n";
            if (!a.svcState.empty()) conf << L"state=" << a.svcState << L"\n";
        } else if (a.kind == K_IFEO) {
            conf << L"image=" << a.procName << L"\n";
            conf << L"debugger=" << a.regData << L"\n";
        } else if (a.kind == K_HOSTS) {
            if (!a.hostIp.empty()) conf << L"ip=" << a.hostIp << L"\n";
            for (const auto& d : a.hosts) conf << L"domain=" << d << L"\n";
        }
        conf << L"tier=" << tierName(a.tier) << L"\n";
        conf << L"boot=" << bootName(a.boot) << L"\n";
        conf << L"default=on\n";
        conf << L"verify=" << a.verify << L"\n\n";
        ++exportedCount;
    }

    bool ok = writeUtf8File(outPath, conf.str());
    if (ok) {
        log.info(format(L"export-profile: wrote %d holding action(s) to %s", exportedCount, outPath.c_str()));
    } else {
        log.err(L"export-profile: cannot write " + outPath);
    }
    return ok;
}

int reapplyDrifted(const Manifest& m, const std::vector<std::wstring>& groups, bool dryRun,
                   bool includeRed, bool wantRestorePoint, const LogFn& log) {
    Engine e(log);
    std::vector<const Action*> drifted;
    for (const auto& a : m.actions) {
        if (!a.usable() || a.verify.empty()) continue;
        if (!groups.empty()) {
            bool hit = false;
            for (const auto& g : groups)
                if (lower(a.group) == lower(g) || lower(a.id) == lower(g)) { hit = true; break; }
            if (!hit) continue;
        } else {
            if (!a.defaultOn) continue;
        }
        if (a.boot == BOOT_NEVER) continue;
        if (a.tier == TIER_RED && !includeRed) continue;
        std::wstring vst;
        if (!e.verify(a, vst)) drifted.push_back(&a);
    }

    log.info(format(L"reapply-drifted: %d drifted action(s) found%s",
                    (int)drifted.size(), dryRun ? L" (dry-run)" : L""));
    if (drifted.empty()) return 0;

    if (dryRun) {
        for (const Action* a : drifted) {
            log.info(format(L"  DRIFT %-30s [%s] %s", a->id.c_str(), tierName(a->tier), a->title.c_str()));
        }
        return 0;
    }
    if (!isAdmin()) {
        log.err(L"reapply-drifted requires administrator rights");
        return 2;
    }

    std::wstring jdir = dataDir() + L"\\journal";
    ensureDir(jdir);
    std::wstring jpath = newJournalPath(jdir);
    Journal j;
    if (!j.open(jpath)) {
        log.err(L"cannot create journal: " + jpath);
        return 2;
    }
    if (wantRestorePoint) e.createRestorePoint(L"AtlasKit: reapply drifted tweaks");
    int okCnt = 0, failCnt = 0;
    for (const Action* a : drifted) {
        std::wstring st;
        if (e.apply(*a, j, st)) {
            ++okCnt;
            log.info(format(L"  REAPPLIED %-28s %s", a->id.c_str(), st.c_str()));
        } else {
            ++failCnt;
            log.warn(format(L"  FAILED    %-28s %s", a->id.c_str(), st.c_str()));
        }
    }
    j.close();
    dropEmptyJournal(jpath);
    log.info(format(L"reapply-drifted: ok=%d failed=%d", okCnt, failCnt));
    return failCnt == 0 ? 0 : 3;
}

// ============================================================================
// 6. CPU Hybrid Topology & Deep Power Plan Tuner
// ============================================================================
static const GUID kSubProcessor = {0x54533251, 0x82be, 0x4824, {0x96, 0xc1, 0x47, 0xb6, 0x0b, 0x74, 0x0d, 0x00}};
static const GUID kSetCoreParkMin = {0x0cc5b647, 0xc1df, 0x4637, {0x89, 0x1a, 0xde, 0xc3, 0x5c, 0x31, 0x85, 0x83}};
static const GUID kSetBoostMode = {0xbe337238, 0x0d82, 0x4146, {0xa9, 0x60, 0x4f, 0x37, 0x49, 0xd4, 0x70, 0xc7}};
static const GUID kSetHeteroPolicy = {0x93b8b6dc, 0x0698, 0x4d1c, {0x9e, 0xe4, 0x06, 0x44, 0xe9, 0x00, 0xc8, 0x5d}};
static const GUID kSetIdlePromote = {0x7b224883, 0xb3cc, 0x4d79, {0x81, 0x9f, 0x83, 0x74, 0x15, 0x2c, 0xbe, 0x7c}};
static const GUID kSetIdleDemote = {0x4b92d758, 0x5a24, 0x4851, {0xa4, 0x70, 0x81, 0x5d, 0x78, 0xae, 0xe1, 0x19}};

CpuTopology scanPowerTopology(const LogFn& log) {
    CpuTopology t;
    SYSTEM_INFO si{};
    GetNativeSystemInfo(&si);
    t.logicalThreads = si.dwNumberOfProcessors;

    DWORD len = 0;
    GetLogicalProcessorInformationEx(RelationProcessorCore, nullptr, &len);
    if (len > 0) {
        std::vector<BYTE> buf(len);
        if (GetLogicalProcessorInformationEx(RelationProcessorCore,
                                             (PSYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX)buf.data(), &len)) {
            std::set<BYTE> effClasses;
            BYTE maxEff = 0;
            size_t off = 0;
            while (off < len) {
                auto* info = (PSYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX)(buf.data() + off);
                if (info->Relationship == RelationProcessorCore) {
                    ++t.physicalCores;
                    effClasses.insert(((const BYTE*)&info->Processor)[1] /* EfficiencyClass: named in new headers, Reserved[0] in old MinGW */);
                    if (((const BYTE*)&info->Processor)[1] /* EfficiencyClass: named in new headers, Reserved[0] in old MinGW */ > maxEff) maxEff = ((const BYTE*)&info->Processor)[1] /* EfficiencyClass: named in new headers, Reserved[0] in old MinGW */;
                }
                if (info->Size == 0) break;
                off += info->Size;
            }
            if (effClasses.size() > 1) {
                t.isHybrid = true;
                off = 0;
                while (off < len) {
                    auto* info = (PSYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX)(buf.data() + off);
                    if (info->Relationship == RelationProcessorCore) {
                        if (((const BYTE*)&info->Processor)[1] /* EfficiencyClass: named in new headers, Reserved[0] in old MinGW */ == maxEff) ++t.pCores;
                        else ++t.eCores;
                    }
                    if (info->Size == 0) break;
                    off += info->Size;
                }
            } else {
                t.pCores = t.physicalCores;
            }
        }
    }

    GUID* active = nullptr;
    if (PowerGetActiveScheme(nullptr, &active) == ERROR_SUCCESS && active) {
        t.powerApiOk = true;
        t.activeSchemeGuid = guidToString(*active);
        DWORD nameBytes = 0;
        if (PowerReadFriendlyName(nullptr, active, nullptr, nullptr, nullptr, &nameBytes) == ERROR_SUCCESS &&
            nameBytes > 0) {
            std::wstring nm(nameBytes / sizeof(wchar_t) + 1, L'\0');
            if (PowerReadFriendlyName(nullptr, active, nullptr, nullptr, (PUCHAR)&nm[0], &nameBytes) ==
                ERROR_SUCCESS) {
                size_t nul = nm.find(L'\0');
                if (nul != std::wstring::npos) nm.resize(nul);
                t.activeSchemeName = nm;
            }
        }
        PowerReadACValueIndex(nullptr, active, &kSubProcessor, &kSetCoreParkMin, &t.coreParkMinAc);
        PowerReadACValueIndex(nullptr, active, &kSubProcessor, &kSetBoostMode, &t.boostModeAc);
        PowerReadACValueIndex(nullptr, active, &kSubProcessor, &kSetHeteroPolicy, &t.heteroPolicyAc);
        PowerReadACValueIndex(nullptr, active, &kSubProcessor, &kSetIdlePromote, &t.idlePromoteAc);
        PowerReadACValueIndex(nullptr, active, &kSubProcessor, &kSetIdleDemote, &t.idleDemoteAc);
        LocalFree(active);
    }

    log.info(L"=== AtlasKit CPU Topology & Deep Power Plan Audit ===");
    log.info(format(L"  CPU Topology   : %lu physical core(s) / %lu logical thread(s)%s",
                    (unsigned long)t.physicalCores, (unsigned long)t.logicalThreads,
                    t.isHybrid ? format(L"  [HYBRID: %lu P-cores + %lu E-cores]",
                                        (unsigned long)t.pCores, (unsigned long)t.eCores).c_str()
                               : L"  [homogeneous]"));
    if (t.powerApiOk) {
        log.info(format(L"  Active Scheme  : %s (%s)",
                        t.activeSchemeName.empty() ? L"(unnamed)" : t.activeSchemeName.c_str(),
                        t.activeSchemeGuid.c_str()));
        log.info(format(L"  Core Park Min  : %lu%% (100%% = unparked)", (unsigned long)t.coreParkMinAc));
        log.info(format(L"  Boost Mode AC  : %lu (0=Off 1=Enabled 2=Aggressive 3=EffEnabled 4=EffAggressive)",
                        (unsigned long)t.boostModeAc));
        log.info(format(L"  Hetero Policy  : %lu (0=All 1=Perf 2=PrefPerf 3=Eff 4=PrefEff 5=Auto)",
                        (unsigned long)t.heteroPolicyAc));
        log.info(format(L"  Idle Promote/Demote: %lu%% / %lu%%",
                        (unsigned long)t.idlePromoteAc, (unsigned long)t.idleDemoteAc));
    } else {
        log.warn(L"  Power API      : PowerGetActiveScheme failed");
    }
    return t;
}

bool tunePowerPlan(const PowerTuneOptions& opt, const LogFn& log) {
    GUID* active = nullptr;
    if (PowerGetActiveScheme(nullptr, &active) != ERROR_SUCCESS || !active) {
        log.err(L"power-tune: cannot query active power scheme");
        return false;
    }

    auto setVal = [&](const wchar_t* label, const GUID& setting, DWORD val) -> bool {
        if (opt.dryRun) {
            log.info(format(L"  dry-run: would set %s = %lu on active scheme", label, (unsigned long)val));
            return true;
        }
        DWORD rc = PowerWriteACValueIndex(nullptr, active, &kSubProcessor, &setting, val);
        if (rc != ERROR_SUCCESS) {
            log.err(format(L"  failed to set %s: %s", label, strerr(rc).c_str()));
            return false;
        }
        log.info(format(L"  set %s = %lu", label, (unsigned long)val));
        return true;
    };

    bool ok = true;
    int changes = 0;
    if (opt.restoreDefaults) {
        ok &= setVal(L"Core Parking Min Cores", kSetCoreParkMin, 10);
        ok &= setVal(L"Processor Boost Mode", kSetBoostMode, 2);
        ok &= setVal(L"Heterogeneous Thread Policy", kSetHeteroPolicy, 5);
        ok &= setVal(L"Idle Promote Threshold", kSetIdlePromote, 60);
        ok &= setVal(L"Idle Demote Threshold", kSetIdleDemote, 40);
        changes = 5;
    } else {
        if (!opt.parkMode.empty()) {
            std::wstring m = lower(opt.parkMode);
            if (m == L"off") { ok &= setVal(L"Core Parking Min Cores", kSetCoreParkMin, 100); ++changes; }
            else if (m == L"default") { ok &= setVal(L"Core Parking Min Cores", kSetCoreParkMin, 10); ++changes; }
            else { log.err(L"unknown --park mode: " + opt.parkMode); LocalFree(active); return false; }
        }
        if (!opt.boostMode.empty()) {
            std::wstring m = lower(opt.boostMode);
            DWORD v = 2;
            if (m == L"off") v = 0;
            else if (m == L"enabled") v = 1;
            else if (m == L"aggressive" || m == L"default") v = 2;
            else if (m == L"efficient") v = 4;
            else { log.err(L"unknown --boost mode: " + opt.boostMode); LocalFree(active); return false; }
            ok &= setVal(L"Processor Boost Mode", kSetBoostMode, v);
            ++changes;
        }
        if (!opt.heteroMode.empty()) {
            std::wstring m = lower(opt.heteroMode);
            DWORD v = 5;
            if (m == L"perf") v = 2;      // Prefer performant processors
            else if (m == L"default") v = 5; // Automatic
            else { log.err(L"unknown --hetero mode: " + opt.heteroMode); LocalFree(active); return false; }
            ok &= setVal(L"Heterogeneous Thread Policy", kSetHeteroPolicy, v);
            ++changes;
        }
    }

    if (changes == 0) {
        log.warn(L"power-tune: no tuning flags specified (use --park off|default --boost aggressive|efficient|off --hetero perf|default or --restore)");
        LocalFree(active);
        return false;
    }
    if (!opt.dryRun && ok) {
        PowerSetActiveScheme(nullptr, active);
        log.info(L"power-tune: active power scheme refreshed");
    }
    LocalFree(active);
    return ok;
}

// ============================================================================
// 7. Storage, Shader & System Cache Cleaner
// ============================================================================
static void walkCacheDir(const std::wstring& dir, bool deleteFiles, CacheBucket& b) {
    DWORD attr = GetFileAttributesW(dir.c_str());
    if (attr == INVALID_FILE_ATTRIBUTES || (attr & FILE_ATTRIBUTE_REPARSE_POINT)) return;

    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileW((dir + L"\\*").c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        if (!wcscmp(fd.cFileName, L".") || !wcscmp(fd.cFileName, L"..")) continue;
        std::wstring child = dir + L"\\" + fd.cFileName;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) continue; // never follow junctions
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            walkCacheDir(child, deleteFiles, b);
            if (deleteFiles) RemoveDirectoryW(child.c_str());
        } else {
            ULONGLONG fsz = ((ULONGLONG)fd.nFileSizeHigh << 32) | fd.nFileSizeLow;
            ++b.files;
            b.bytes += fsz;
            if (deleteFiles) {
                if (fd.dwFileAttributes & FILE_ATTRIBUTE_READONLY)
                    SetFileAttributesW(child.c_str(), fd.dwFileAttributes & ~FILE_ATTRIBUTE_READONLY);
                if (DeleteFileW(child.c_str())) {
                    ++b.deletedFiles;
                    b.freedBytes += fsz;
                } else {
                    ++b.skippedLocked;
                }
            }
        }
    } while (FindNextFileW(h, &fd));
    FindClose(h);
}

CacheCleanResult cleanSystemCaches(bool dryRun, bool includeDism, const std::wstring& extraSafeDir,
                                   const LogFn& log) {
    CacheCleanResult r;
    struct Def { const wchar_t* name; const wchar_t* path; };
    std::vector<std::pair<std::wstring, std::wstring>> targets;

    if (!extraSafeDir.empty()) {
        targets.push_back({L"Custom Cache Target", expandEnv(extraSafeDir)});
    } else {
        static const Def kDefs[] = {
            {L"DirectX Shader Cache", L"%LOCALAPPDATA%\\D3DSCache"},
            {L"NVIDIA DXCache", L"%LOCALAPPDATA%\\NVIDIA\\DXCache"},
            {L"NVIDIA GLCache", L"%LOCALAPPDATA%\\NVIDIA\\GLCache"},
            {L"AMD DxCache", L"%LOCALAPPDATA%\\AMD\\DxCache"},
            {L"User Temp", L"%TEMP%"},
            {L"Windows Temp", L"%WINDIR%\\Temp"},
            {L"Windows Update Download Cache", L"%WINDIR%\\SoftwareDistribution\\Download"},
            {L"Delivery Optimization Cache", L"%WINDIR%\\ServiceProfiles\\NetworkService\\AppData\\Local\\Microsoft\\Windows\\DeliveryOptimization\\Cache"},
        };
        for (const auto& d : kDefs) targets.push_back({d.name, expandEnv(d.path)});
    }

    log.info(format(L"=== AtlasKit Storage & Shader Cache Cleaner%s ===",
                    dryRun ? L" (dry-run)" : L""));
    for (const auto& t : targets) {
        CacheBucket b;
        b.name = t.first;
        b.path = t.second;
        walkCacheDir(b.path, !dryRun, b);
        r.totalFiles += b.files;
        r.totalBytes += b.bytes;
        r.totalDeleted += b.deletedFiles;
        r.totalFreed += b.freedBytes;
        log.info(format(L"  %-30s %5d file(s)  %7.2f MB%s",
                        b.name.c_str(), b.files, b.bytes / (1024.0 * 1024.0),
                        dryRun ? L""
                               : format(L"  -> freed %.2f MB (%d deleted, %d locked)",
                                        b.freedBytes / (1024.0 * 1024.0), b.deletedFiles, b.skippedLocked).c_str()));
        r.buckets.push_back(b);
    }

    if (includeDism) {
        r.dismRan = true;
        if (dryRun) {
            log.info(L"  DISM StartComponentCleanup     : dry-run (would run DISM /Online /Cleanup-Image /StartComponentCleanup)");
            r.dismOk = true;
        } else {
            std::wstring dismExe = nativeSystemDir() + L"\\dism.exe";
            std::wstring out;
            DWORD ec = 0;
            bool ran = runHiddenCapture(L"\"" + dismExe + L"\" /Online /Cleanup-Image /StartComponentCleanup",
                                        out, ec, 180000);
            r.dismOk = ran && ec == 0;
            log.info(format(L"  DISM StartComponentCleanup     : %s (exit=%lu)",
                            r.dismOk ? L"ok" : L"failed", (unsigned long)ec));
        }
    }

    log.info(format(L"clean-caches: total=%d file(s) (%.2f MB), %s=%.2f MB",
                    r.totalFiles, r.totalBytes / (1024.0 * 1024.0),
                    dryRun ? L"reclaimable" : L"freed",
                    (dryRun ? r.totalBytes : r.totalFreed) / (1024.0 * 1024.0)));
    return r;
}

// ============================================================================
// 8. Network Stack, DoH DNS, TCP Congestion & Ping Jitter Suite
// ============================================================================
static std::wstring sockaddrToString(const SOCKET_ADDRESS& sa) {
    if (!sa.lpSockaddr) return L"";
    wchar_t buf[64] = {0};
    if (sa.lpSockaddr->sa_family == AF_INET) {
        auto* in = (sockaddr_in*)sa.lpSockaddr;
        InetNtopW(AF_INET, &in->sin_addr, buf, 64);
        return buf;
    }
    if (sa.lpSockaddr->sa_family == AF_INET6) {
        auto* in6 = (sockaddr_in6*)sa.lpSockaddr;
        InetNtopW(AF_INET6, &in6->sin6_addr, buf, 64);
        return buf;
    }
    return L"";
}

NetAuditResult runNetworkAudit(const LogFn& log) {
    NetAuditResult r;
    ULONG sz = 32768;
    std::vector<BYTE> buf(sz);
    ULONG flags = GAA_FLAG_INCLUDE_PREFIX | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST;
    ULONG rc = GetAdaptersAddresses(AF_UNSPEC, flags, nullptr, (PIP_ADAPTER_ADDRESSES)buf.data(), &sz);
    if (rc == ERROR_BUFFER_OVERFLOW) {
        buf.resize(sz);
        rc = GetAdaptersAddresses(AF_UNSPEC, flags, nullptr, (PIP_ADAPTER_ADDRESSES)buf.data(), &sz);
    }
    if (rc == NO_ERROR) {
        for (auto* a = (PIP_ADAPTER_ADDRESSES)buf.data(); a; a = a->Next) {
            if (a->IfType == IF_TYPE_SOFTWARE_LOOPBACK || a->IfType == IF_TYPE_TUNNEL) continue;
            NetAdapterInfo ni;
            ni.name = a->FriendlyName ? a->FriendlyName : L"";
            ni.description = a->Description ? a->Description : L"";
            if (a->AdapterName) {
                int n = MultiByteToWideChar(CP_ACP, 0, a->AdapterName, -1, nullptr, 0);
                if (n > 1) {
                    ni.guid.resize((size_t)(n - 1));
                    MultiByteToWideChar(CP_ACP, 0, a->AdapterName, -1, &ni.guid[0], n);
                }
            }
            ni.up = (a->OperStatus == IfOperStatusUp);
            ni.ethernet = (a->IfType == IF_TYPE_ETHERNET_CSMACD);
            for (auto* u = a->FirstUnicastAddress; u; u = u->Next) {
                if (u->Address.lpSockaddr && u->Address.lpSockaddr->sa_family == AF_INET) {
                    ni.ipv4 = sockaddrToString(u->Address);
                    break;
                }
            }
            for (auto* d = a->FirstDnsServerAddress; d; d = d->Next) {
                std::wstring ds = sockaddrToString(d->Address);
                if (!ds.empty() && ds.find(L"fec0:") != 0) ni.dns.push_back(ds);
            }
            if (!ni.guid.empty()) {
                std::wstring nbKey = L"SYSTEM\\CurrentControlSet\\Services\\NetBT\\Parameters\\Interfaces\\Tcpip_" + ni.guid;
                readDwordReg(HKEY_LOCAL_MACHINE, nbKey.c_str(), L"NetbiosOptions", ni.netbiosOpt);
            }
            r.adapters.push_back(ni);
        }
    }

    readDwordReg(HKEY_LOCAL_MACHINE,
                 L"SYSTEM\\CurrentControlSet\\Services\\Dnscache\\Parameters",
                 L"EnableAutoDoh", r.autoDoh);

    std::wstring netsh = nativeSystemDir() + L"\\netsh.exe";
    std::wstring out;
    DWORD ec = 0;
    if (runHiddenCapture(L"\"" + netsh + L"\" int tcp show supplemental", out, ec, 10000) && ec == 0) {
        std::wistringstream ss(out);
        std::wstring line;
        while (std::getline(ss, line)) {
            if (lower(line).find(L"congestion provider") != std::wstring::npos) {
                r.tcpCongestion = trim(line);
                break;
            }
        }
    }
    if (runHiddenCapture(L"\"" + netsh + L"\" interface teredo show state", out, ec, 10000) && ec == 0) {
        std::wistringstream ss(out);
        std::wstring line;
        while (std::getline(ss, line)) {
            if (lower(line).find(L"type") != std::wstring::npos) {
                r.teredoState = trim(line);
                break;
            }
        }
    }

    log.info(L"=== AtlasKit Network Stack & DNS/DoH Audit ===");
    log.info(format(L"  Auto-DoH Policy : %lu (2=auto-upgrade enabled, 0=off)", (unsigned long)r.autoDoh));
    log.info(L"  TCP Congestion  : " + (r.tcpCongestion.empty() ? L"(unknown)" : r.tcpCongestion));
    log.info(L"  IPv6 Teredo     : " + (r.teredoState.empty() ? L"(unknown)" : r.teredoState));
    for (const auto& a : r.adapters) {
        std::wstring dnsStr;
        for (size_t i = 0; i < a.dns.size(); ++i) {
            if (i) dnsStr += L", ";
            dnsStr += a.dns[i];
        }
        log.info(format(L"  [%s] %-18s IP=%-15s NetBIOS=%lu DNS=[%s]",
                        a.up ? L"UP  " : L"DOWN", a.name.c_str(),
                        a.ipv4.empty() ? L"-" : a.ipv4.c_str(),
                        (unsigned long)a.netbiosOpt,
                        dnsStr.empty() ? L"dhcp" : dnsStr.c_str()));
    }
    return r;
}

bool configureNetworkDns(const std::wstring& preset, const std::wstring& adapterFilter,
                         bool dryRun, const LogFn& log) {
    std::wstring p = lower(trim(preset));
    std::wstring d1, d2, doh1, doh2;
    bool isDhcp = false;
    if (p == L"cloudflare") {
        d1 = L"1.1.1.1"; d2 = L"1.0.0.1";
        doh1 = L"https://cloudflare-dns.com/dns-query"; doh2 = doh1;
    } else if (p == L"quad9") {
        d1 = L"9.9.9.9"; d2 = L"149.112.112.112";
        doh1 = L"https://dns.quad9.net/dns-query"; doh2 = doh1;
    } else if (p == L"nextdns") {
        d1 = L"45.90.28.0"; d2 = L"45.90.30.0";
        doh1 = L"https://dns.nextdns.io"; doh2 = doh1;
    } else if (p == L"dhcp" || p == L"default") {
        isDhcp = true;
    } else {
        log.err(L"unknown --net-dns preset: " + preset + L" (use cloudflare|quad9|nextdns|dhcp)");
        return false;
    }

    LogFn quiet;
    NetAuditResult audit = runNetworkAudit(quiet);
    std::vector<std::wstring> targetNames;
    for (const auto& a : audit.adapters) {
        if (!adapterFilter.empty()) {
            if (lower(a.name).find(lower(adapterFilter)) == std::wstring::npos) continue;
        } else {
            if (!a.up) continue;
        }
        targetNames.push_back(a.name);
    }
    if (targetNames.empty()) {
        log.warn(L"net-dns: no matching active network adapters found");
        return false;
    }

    std::wstring netsh = nativeSystemDir() + L"\\netsh.exe";
    bool allOk = true;
    for (const auto& name : targetNames) {
        if (dryRun) {
            log.info(format(L"  dry-run: adapter '%s' -> DNS=%s%s", name.c_str(),
                            isDhcp ? L"DHCP" : (d1 + L", " + d2).c_str(),
                            isDhcp ? L"" : L" (DoH auto-upgrade)"));
            continue;
        }
        std::wstring out;
        DWORD ec = 0;
        if (isDhcp) {
            runHiddenCapture(L"\"" + netsh + L"\" interface ipv4 set dnsservers name=\"" + name + L"\" source=dhcp", out, ec);
            if (ec != 0) allOk = false;
            log.info(format(L"  adapter '%s': restored DHCP DNS (exit=%lu)", name.c_str(), (unsigned long)ec));
        } else {
            runHiddenCapture(L"\"" + netsh + L"\" interface ipv4 set dnsservers name=\"" + name + L"\" static " + d1 + L" primary validate=no", out, ec);
            if (ec != 0) allOk = false;
            runHiddenCapture(L"\"" + netsh + L"\" interface ipv4 add dnsservers name=\"" + name + L"\" " + d2 + L" index=2 validate=no", out, ec);
            runHiddenCapture(L"\"" + netsh + L"\" dns add encryption server=" + d1 + L" dohtemplate=" + doh1 + L" autoupgrade=yes udpfallback=no", out, ec);
            runHiddenCapture(L"\"" + netsh + L"\" dns add encryption server=" + d2 + L" dohtemplate=" + doh2 + L" autoupgrade=yes udpfallback=no", out, ec);
            std::wstring st;
            regWrite(L"HKLM\\SYSTEM\\CurrentControlSet\\Services\\Dnscache\\Parameters",
                     L"EnableAutoDoh", L"dword", L"2", nullptr, st);
            log.info(format(L"  adapter '%s': configured %s (%s, %s + DoH)", name.c_str(), p.c_str(), d1.c_str(), d2.c_str()));
        }
    }
    return allOk;
}

bool configureTcpCongestion(const std::wstring& provider, bool dryRun, const LogFn& log) {
    std::wstring p = lower(trim(provider));
    if (p != L"bbr2" && p != L"cubic" && p != L"ctcp" && p != L"default") {
        log.err(L"unknown --net-tcp provider: " + provider + L" (use bbr2|cubic|ctcp|default)");
        return false;
    }
    std::wstring target = (p == L"default") ? L"cubic" : p;
    if (dryRun) {
        log.info(L"  dry-run: would set TCP congestionprovider=" + target + L" (internet/datacenter templates)");
        return true;
    }
    std::wstring netsh = nativeSystemDir() + L"\\netsh.exe";
    std::wstring out;
    DWORD ec = 0;
    bool ok = runHiddenCapture(L"\"" + netsh + L"\" int tcp set supplemental template=internet congestionprovider=" + target,
                               out, ec, 10000) && ec == 0;
    log.info(format(L"  net-tcp: set congestionprovider=%s -> %s", target.c_str(),
                    ok ? L"ok" : trim(out).c_str()));
    return ok;
}

NetBenchResult runNetworkBenchmark(const std::wstring& host, int port, int samples, const LogFn& log) {
    NetBenchResult r;
    r.target = host.empty() ? L"1.1.1.1" : host;
    r.port = port > 0 ? port : 443;
    if (samples < 1) samples = 5;
    if (samples > 20) samples = 20;

    WSADATA wsa{};
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        log.err(L"net-bench: WSAStartup failed");
        return r;
    }

    ADDRINFOW hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;
    ADDRINFOW* res = nullptr;
    std::wstring portStr = format(L"%d", r.port);
    if (GetAddrInfoW(r.target.c_str(), portStr.c_str(), &hints, &res) != 0 || !res) {
        log.err(L"net-bench: failed to resolve " + r.target);
        WSACleanup();
        return r;
    }

    LARGE_INTEGER freq{};
    QueryPerformanceFrequency(&freq);
    std::vector<double> rtts;
    for (int i = 0; i < samples; ++i) {
        ++r.sent;
        SOCKET s = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
        if (s == INVALID_SOCKET) continue;
        u_long nb = 1;
        ioctlsocket(s, FIONBIO, &nb);
        LARGE_INTEGER t0{}, t1{};
        QueryPerformanceCounter(&t0);
        int cr = connect(s, res->ai_addr, (int)res->ai_addrlen);
        bool connected = false;
        if (cr == 0) {
            connected = true;
        } else if (WSAGetLastError() == WSAEWOULDBLOCK) {
            fd_set wfds, efds;
            FD_ZERO(&wfds); FD_ZERO(&efds);
            FD_SET(s, &wfds); FD_SET(s, &efds);
            timeval tv{};
            tv.tv_sec = 2;
            tv.tv_usec = 0;
            if (select(0, nullptr, &wfds, &efds, &tv) > 0 && FD_ISSET(s, &wfds)) {
                int soErr = 0;
                int soLen = sizeof(soErr);
                if (getsockopt(s, SOL_SOCKET, SO_ERROR, (char*)&soErr, &soLen) == 0 && soErr == 0)
                    connected = true;
            }
        }
        QueryPerformanceCounter(&t1);
        closesocket(s);
        if (connected) {
            double ms = (double)(t1.QuadPart - t0.QuadPart) * 1000.0 / (double)freq.QuadPart;
            rtts.push_back(ms);
            ++r.received;
        }
    }
    FreeAddrInfoW(res);
    WSACleanup();

    if (!rtts.empty()) {
        r.ok = true;
        r.minMs = r.maxMs = rtts[0];
        double sum = 0.0;
        for (double v : rtts) {
            if (v < r.minMs) r.minMs = v;
            if (v > r.maxMs) r.maxMs = v;
            sum += v;
        }
        r.avgMs = sum / (double)rtts.size();
        if (rtts.size() > 1) {
            double jsum = 0.0;
            for (size_t i = 1; i < rtts.size(); ++i) jsum += std::fabs(rtts[i] - rtts[i - 1]);
            r.jitterMs = jsum / (double)(rtts.size() - 1);
        }
    }

    log.info(format(L"net-bench (%s:%d): %d/%d ok  min=%.2f ms  avg=%.2f ms  max=%.2f ms  jitter=%.2f ms",
                    r.target.c_str(), r.port, r.received, r.sent, r.minMs, r.avgMs, r.maxMs, r.jitterMs));
    return r;
}

// ============================================================================
// 9. GPU & Display Low-Latency Live Audit
// ============================================================================
GpuDisplayAudit runGpuDisplayAudit(const LogFn& log) {
    GpuDisplayAudit r;
    r.overlayTestModePresent = readDwordReg(HKEY_LOCAL_MACHINE,
                                            L"SOFTWARE\\Microsoft\\Windows\\Dwm",
                                            L"OverlayTestMode", r.overlayTestMode);
    r.mpoDisabled = (r.overlayTestModePresent && r.overlayTestMode == 5);

    DWORD hags = 0;
    if (readDwordReg(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\GraphicsDrivers",
                     L"HwSchMode", hags)) {
        r.hagsEnabled = (hags == 2);
    }
    r.fsePresent = readDwordReg(HKEY_CURRENT_USER, L"System\\GameConfigStore",
                                L"GameDVR_FSEBehaviorMode", r.fseBehaviorMode);
    readStringReg(HKEY_CURRENT_USER, L"Software\\Microsoft\\DirectX\\UserGpuPreferences",
                  L"DirectXUserGlobalSettings", r.directXGlobal);

    std::wstring nvStart, nvState;
    if (queryService(L"NvTelemetryContainer", nvStart, nvState))
        r.nvTelemetryState = nvStart + L"/" + nvState;
    else
        r.nvTelemetryState = L"not installed";

    // Inspect display adapters under Display class key
    const wchar_t* cls = L"SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e968-e325-11ce-bfc1-08002be10318}";
    for (int i = 0; i < 8; ++i) {
        std::wstring sub = format(L"%s\\%04d", cls, i);
        std::wstring desc, drvVer;
        if (!readStringReg(HKEY_LOCAL_MACHINE, sub.c_str(), L"DriverDesc", desc)) continue;
        readStringReg(HKEY_LOCAL_MACHINE, sub.c_str(), L"DriverVersion", drvVer);
        r.adapters.push_back(desc + (drvVer.empty() ? L"" : L" (drv " + drvVer + L")"));
        DWORD ulps = 0;
        if (readDwordReg(HKEY_LOCAL_MACHINE, sub.c_str(), L"EnableUlps", ulps)) {
            r.amdUlpsFound = true;
            r.amdUlpsVal = ulps;
        }
    }

    log.info(L"=== AtlasKit GPU & Display Low-Latency Audit ===");
    for (const auto& a : r.adapters) log.info(L"  Adapter        : " + a);
    log.info(format(L"  MPO State      : %s (OverlayTestMode=%s)",
                    r.mpoDisabled ? L"DISABLED (low-stutter)" : L"enabled (default)",
                    r.overlayTestModePresent ? format(L"%lu", (unsigned long)r.overlayTestMode).c_str() : L"unset"));
    log.info(format(L"  HAGS           : %s", r.hagsEnabled ? L"ENABLED (HwSchMode=2)" : L"disabled/unset"));
    log.info(format(L"  FSO Global     : %s",
                    r.fsePresent ? format(L"GameDVR_FSEBehaviorMode=%lu", (unsigned long)r.fseBehaviorMode).c_str()
                                 : L"default (unset)"));
    log.info(L"  Windowed/VRR   : " + (r.directXGlobal.empty() ? L"(default)" : r.directXGlobal));
    log.info(L"  NV Telemetry   : " + r.nvTelemetryState);
    if (r.amdUlpsFound)
        log.info(format(L"  AMD ULPS       : %lu (%s)", (unsigned long)r.amdUlpsVal,
                        r.amdUlpsVal == 0 ? L"disabled" : L"enabled"));
    return r;
}

// ============================================================================
// 10. Safe Profile Import Validator & Pre-Risky Safety Backup
// ============================================================================
ImportAuditReport validateImportProfile(const std::wstring& confPath, const Manifest& shipped,
                                        const LogFn& log) {
    ImportAuditReport r;
    if (!loadManifest(confPath, r.imported, r.parseError)) {
        log.err(L"import-profile: parse failed: " + r.parseError);
        return r;
    }
    r.parsedOk = true;
    r.totalActions = (int)r.imported.actions.size();

    std::vector<const Action*> combined;
    for (const auto& a : shipped.actions) if (a.usable()) combined.push_back(&a);

    for (auto& a : r.imported.actions) {
        if (!a.usable()) continue;
        bool blocked = false;
        if (a.boot == BOOT_NEVER) {
            ++r.refusedBootNever;
            a.dropped = L"boot=never refused by safety validator";
            r.findings.push_back(L"REFUSED [boot=never] " + a.id);
            blocked = true;
        }
        if (!blocked && (a.kind == K_FILE || a.kind == K_DIR)) {
            if (pathBootCritical(a.filePath)) {
                ++r.refusedBootCritical;
                a.dropped = L"boot-critical path refused";
                r.findings.push_back(L"REFUSED [boot-critical] " + a.id + L" -> " + a.filePath);
                blocked = true;
            } else {
                std::wstring why;
                if (!pathAllowedForDelete(a.filePath, why)) {
                    ++r.refusedAllowList;
                    a.dropped = why;
                    r.findings.push_back(L"REFUSED [allow-list] " + a.id + L" -> " + a.filePath);
                    blocked = true;
                }
            }
        }
        if (!blocked && a.kind == K_SVC && isBootOrSystemService(a.svcName)) {
            ++r.refusedBootCritical;
            a.dropped = L"boot/system-start service refused";
            r.findings.push_back(L"REFUSED [boot/system svc] " + a.id + L" -> " + a.svcName);
            blocked = true;
        }
        if (!blocked) {
            ++r.safeActions;
            combined.push_back(&a);
        }
    }

    // Check conflicts against shipped manifest via arbitrateByTarget
    std::vector<HeldBack> held;
    RunGates gates;
    gates.redAllowed = true;
    gates.assumeYes = true;
    gates.winreOk = true;
    arbitrateByTarget(combined, held, gates);

    std::set<const Action*> importedPtrs;
    for (const auto& a : r.imported.actions) importedPtrs.insert(&a);
    for (const auto& h : held) {
        if (importedPtrs.count(h.action) || importedPtrs.count(h.winner)) {
            ++r.conflictsWithShipped;
            r.findings.push_back(L"CONFLICT: " + conflictLine(h));
        }
    }

    log.info(format(L"import-profile: %s -> total=%d safe=%d refused(boot=%d allowlist=%d never=%d) conflicts=%d",
                    confPath.c_str(), r.totalActions, r.safeActions, r.refusedBootCritical,
                    r.refusedAllowList, r.refusedBootNever, r.conflictsWithShipped));
    for (const auto& f : r.findings) log.warn(L"  " + f);
    return r;
}

SafetyBackupResult createSafetyBackup(const std::wstring& customDir, bool dryRun, const LogFn& log) {
    SafetyBackupResult r;
    r.backupDir = customDir.empty() ? (dataDir() + L"\\backups\\" + nowStamp()) : customDir;

    struct RegSub { const wchar_t* file; const wchar_t* key; };
    static const RegSub kKeys[] = {
        {L"policies-windows.reg", L"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows"},
        {L"dwm.reg", L"HKLM\\SOFTWARE\\Microsoft\\Windows\\Dwm"},
        {L"graphics-drivers.reg", L"HKLM\\SYSTEM\\CurrentControlSet\\Control\\GraphicsDrivers"},
        {L"priority-control.reg", L"HKLM\\SYSTEM\\CurrentControlSet\\Control\\PriorityControl"},
        {L"gameconfigstore.reg", L"HKCU\\System\\GameConfigStore"},
    };

    log.info(format(L"=== AtlasKit Pre-Risky Safety Backup%s ===", dryRun ? L" (dry-run)" : L""));
    log.info(L"  Destination : " + r.backupDir);
    if (dryRun) {
        log.info(L"  dry-run: would export BCD store (bcd.bak) and 5 registry subtrees");
        r.ok = true;
        return r;
    }

    if (!ensureDir(r.backupDir)) {
        log.err(L"backup-safety: cannot create directory " + r.backupDir);
        return r;
    }

    // Export BCD store (only succeeds when elevated; non-fatal if non-admin or sandboxed)
    std::wstring bcdExe = nativeSystemDir() + L"\\bcdedit.exe";
    std::wstring bcdOut;
    DWORD ec = 0;
    std::wstring bcdFile = r.backupDir + L"\\bcd.bak";
    if (runHiddenCapture(L"\"" + bcdExe + L"\" /export \"" + bcdFile + L"\"", bcdOut, ec, 15000) &&
        ec == 0 && fileExists(bcdFile)) {
        r.bcdExported = true;
        log.info(L"  BCD export  : ok (" + bcdFile + L")");
    } else {
        log.warn(L"  BCD export  : skipped/unavailable (" + trim(bcdOut) + L")");
    }

    std::wstring regExe = nativeSystemDir() + L"\\reg.exe";
    for (const auto& k : kKeys) {
        std::wstring dst = r.backupDir + L"\\" + k.file;
        std::wstring out;
        ec = 0;
        if (runHiddenCapture(L"\"" + regExe + L"\" export \"" + k.key + L"\" \"" + dst + L"\" /y",
                             out, ec, 15000) && ec == 0 && fileExists(dst)) {
            ++r.regExportsOk;
            log.info(format(L"  REG export  : ok (%s)", k.file));
        } else {
            ++r.regExportsFailed;
            log.info(format(L"  REG export  : skipped (%s not present or denied)", k.key));
        }
    }

    std::wostringstream meta;
    meta << L"AtlasKit Safety Backup\r\n"
         << L"Version: " << AK_VERSION << L"\r\n"
         << L"Timestamp: " << nowStamp() << L"\r\n"
         << L"BCD Exported: " << (r.bcdExported ? L"yes" : L"no") << L"\r\n"
         << L"Registry Exports: " << r.regExportsOk << L"\r\n"
         << L"Restore BCD: bcdedit /import \"" << bcdFile << L"\"\r\n";
    writeUtf8File(r.backupDir + L"\\backup-manifest.txt", meta.str());
    r.ok = (r.regExportsOk > 0 || r.bcdExported);
    log.info(format(L"backup-safety: %s (bcd=%s, reg=%d)",
                    r.ok ? L"complete" : L"failed", r.bcdExported ? L"ok" : L"no", r.regExportsOk));
    return r;
}

} // namespace ak
