// AtlasKit 1.32.0 native features implementation.
// Pure Win32 C++17, zero external dependencies, -fno-exceptions -fno-rtti clean.
#include "v132_features.h"
#include "engine.h"
#include "elevate_feat.h"
#include "adv_features.h"
#include "arbitrate.h"
#include "centres.h"
#include "centres2.h"
#include <shlobj.h>
#include <shellapi.h>
#include <tlhelp32.h>
#include <algorithm>
#include <cwctype>

namespace ak {
namespace {

std::wstring selfExePath() {
    wchar_t buf[MAX_PATH * 2] = {0};
    DWORD n = GetModuleFileNameW(nullptr, buf, (DWORD)(sizeof(buf) / sizeof(buf[0])));
    return n ? std::wstring(buf, n) : L"AtlasKit.exe";
}

bool writeUtf8NoBom(const std::wstring& path, const std::wstring& text) {
    int need = WideCharToMultiByte(CP_UTF8, 0, text.c_str(), (int)text.size(),
                                   nullptr, 0, nullptr, nullptr);
    std::string utf8(need > 0 ? (size_t)need : 0, '\0');
    if (need > 0)
        WideCharToMultiByte(CP_UTF8, 0, text.c_str(), (int)text.size(),
                            &utf8[0], need, nullptr, nullptr);
    HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    DWORD wrote = 0;
    BOOL ok = utf8.empty() ? TRUE : WriteFile(h, utf8.data(), (DWORD)utf8.size(), &wrote, nullptr);
    CloseHandle(h);
    return ok != FALSE;
}

bool readUtf8File(const std::wstring& path, std::wstring& out) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER sz{};
    GetFileSizeEx(h, &sz);
    if (sz.QuadPart <= 0 || sz.QuadPart > 16 * 1024 * 1024) { CloseHandle(h); return false; }
    std::string raw((size_t)sz.QuadPart, '\0');
    DWORD got = 0;
    BOOL ok = ReadFile(h, &raw[0], (DWORD)raw.size(), &got, nullptr);
    CloseHandle(h);
    if (!ok) return false;
    raw.resize(got);
    size_t off = (raw.size() >= 3 && (unsigned char)raw[0] == 0xEF &&
                  (unsigned char)raw[1] == 0xBB && (unsigned char)raw[2] == 0xBF) ? 3 : 0;
    int n = MultiByteToWideChar(CP_UTF8, 0, raw.data() + off, (int)(raw.size() - off), nullptr, 0);
    out.assign(n > 0 ? (size_t)n : 0, L'\0');
    if (n > 0)
        MultiByteToWideChar(CP_UTF8, 0, raw.data() + off, (int)(raw.size() - off), &out[0], n);
    return true;
}

bool runHiddenCmd(const std::wstring& cmdline, std::wstring& out, DWORD& exitCode,
                  DWORD timeoutMs = 60000) {
    std::vector<wchar_t> buf(cmdline.begin(), cmdline.end());
    buf.push_back(0);
    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = TRUE;
    HANDLE rd = nullptr, wr = nullptr;
    if (!CreatePipe(&rd, &wr, &sa, 0)) return false;
    SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESHOWWINDOW | STARTF_USESTDHANDLES;
    si.wShowWindow = SW_HIDE;
    si.hStdOutput = wr;
    si.hStdError = wr;

    PROCESS_INFORMATION pi{};
    BOOL ok = CreateProcessW(nullptr, buf.data(), nullptr, nullptr, TRUE, CREATE_NO_WINDOW,
                             nullptr, nullptr, &si, &pi);
    CloseHandle(wr);
    if (!ok) {
        CloseHandle(rd);
        return false;
    }
    char chunk[512];
    DWORD got = 0;
    while (ReadFile(rd, chunk, sizeof(chunk), &got, nullptr) && got > 0)
        out.append(chunk, chunk + got);
    CloseHandle(rd);
    WaitForSingleObject(pi.hProcess, timeoutMs);
    exitCode = 1;
    GetExitCodeProcess(pi.hProcess, &exitCode);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return true;
}

std::wstring xmlEscape(const std::wstring& s) {
    std::wstring o;
    o.reserve(s.size() + 16);
    for (wchar_t c : s) {
        switch (c) {
        case L'&': o += L"&amp;"; break;
        case L'<': o += L"&lt;"; break;
        case L'>': o += L"&gt;"; break;
        case L'"': o += L"&quot;"; break;
        case L'\'': o += L"&apos;"; break;
        default: o.push_back(c); break;
        }
    }
    return o;
}

std::wstring percentDecodeUtf8(const std::wstring& in) {
    std::string bytes;
    bytes.reserve(in.size());
    auto hexVal = [](wchar_t c) -> int {
        if (c >= L'0' && c <= L'9') return c - L'0';
        if (c >= L'a' && c <= L'f') return 10 + (c - L'a');
        if (c >= L'A' && c <= L'F') return 10 + (c - L'A');
        return -1;
    };
    for (size_t i = 0; i < in.size(); ++i) {
        if (in[i] == L'%' && i + 2 < in.size()) {
            int hi = hexVal(in[i + 1]), lo = hexVal(in[i + 2]);
            if (hi >= 0 && lo >= 0) {
                bytes.push_back((char)((hi << 4) | lo));
                i += 2;
                continue;
            }
        }
        if (in[i] < 0x80) bytes.push_back((char)in[i]);
        else bytes.push_back('?');
    }
    int n = MultiByteToWideChar(CP_UTF8, 0, bytes.data(), (int)bytes.size(), nullptr, 0);
    std::wstring out(n > 0 ? (size_t)n : 0, L'\0');
    if (n > 0) MultiByteToWideChar(CP_UTF8, 0, bytes.data(), (int)bytes.size(), &out[0], n);
    return out;
}

std::wstring readRegSzLocal(HKEY root, const wchar_t* sub, const wchar_t* val) {
    HKEY k = nullptr;
    if (RegOpenKeyExW(root, sub, 0, KEY_READ | KEY_WOW64_64KEY, &k) != ERROR_SUCCESS) return L"";
    wchar_t buf[1024] = {0};
    DWORD sz = sizeof(buf), ty = 0;
    std::wstring out;
    if (RegQueryValueExW(k, val, nullptr, &ty, (BYTE*)buf, &sz) == ERROR_SUCCESS &&
        (ty == REG_SZ || ty == REG_EXPAND_SZ))
        out = trim(buf);
    RegCloseKey(k);
    return out;
}

DWORD readRegDwLocal(HKEY root, const wchar_t* sub, const wchar_t* val, DWORD defVal) {
    HKEY k = nullptr;
    if (RegOpenKeyExW(root, sub, 0, KEY_READ | KEY_WOW64_64KEY, &k) != ERROR_SUCCESS) return defVal;
    DWORD v = defVal, sz = sizeof(v), ty = 0;
    if (RegQueryValueExW(k, val, nullptr, &ty, (BYTE*)&v, &sz) != ERROR_SUCCESS || ty != REG_DWORD)
        v = defVal;
    RegCloseKey(k);
    return v;
}

bool isBootCriticalExeName(const std::wstring& exeLower) {
    static const wchar_t* kProtected[] = {
        L"system", L"smss.exe", L"csrss.exe", L"wininit.exe", L"winlogon.exe",
        L"services.exe", L"lsass.exe", L"lsaiso.exe", L"fontdrvhost.exe",
        L"memory compression", L"registry", L"ntoskrnl.exe",
    };
    for (const wchar_t* p : kProtected)
        if (exeLower == p) return true;
    return false;
}

std::wstring sanitizeExeBasename(const std::wstring& in) {
    std::wstring s = trim(in);
    size_t sl = s.find_last_of(L"\\/");
    if (sl != std::wstring::npos) s = s.substr(sl + 1);
    if (s.empty()) return L"";
    for (wchar_t c : s) {
        if (c == L'\\' || c == L'/' || c == L':' || c == L'*' || c == L'?' ||
            c == L'"' || c == L'<' || c == L'>' || c == L'|')
            return L"";
    }
    if (!iEndsWith(s, L".exe")) s += L".exe";
    return s;
}

bool openTaggedJournal(Journal& j, const std::wstring& tag) {
    std::wstring dir = dataDir() + L"\\journal";
    ensureDir(dir);
    SYSTEMTIME st{};
    GetLocalTime(&st);
    std::wstring p = format(L"%s\\%s-%04u%02u%02u-%02u%02u%02u.tsv",
                            dir.c_str(), tag.c_str(),
                            st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
    return j.open(p);
}

bool deleteRegSubtree(HKEY root, const std::wstring& sub, std::wstring& status) {
    HKEY k = nullptr;
    REGSAM view = (root == HKEY_LOCAL_MACHINE) ? KEY_WOW64_64KEY : 0;
    LONG r = RegOpenKeyExW(root, sub.c_str(), 0,
                           DELETE | KEY_ENUMERATE_SUB_KEYS | KEY_READ | KEY_WRITE | view, &k);
    if (r == ERROR_FILE_NOT_FOUND) { status = L"already absent"; return true; }
    if (r != ERROR_SUCCESS) { status = strerr(r); return false; }
    RegDeleteTreeW(k, nullptr);
    RegCloseKey(k);
    r = RegDeleteKeyExW(root, sub.c_str(), view, 0);
    if (r == ERROR_SUCCESS || r == ERROR_FILE_NOT_FOUND) { status = L"deleted"; return true; }
    status = strerr(r);
    return false;
}

} // namespace

// ============================================================================
// 1. Instant shell refresh & Explorer restart
// ============================================================================
void broadcastShellRefresh(bool includeEnv, const LogFn* log) {
    DWORD_PTR res = 0;
    if (includeEnv) {
        SendMessageTimeoutW(HWND_BROADCAST, WM_SETTINGCHANGE, 0, (LPARAM)L"Environment",
                            SMTO_ABORTIFHUNG, 1500, &res);
    }
    SendMessageTimeoutW(HWND_BROADCAST, WM_SETTINGCHANGE, 0, (LPARAM)L"Policy",
                        SMTO_ABORTIFHUNG, 1000, &res);
    SendMessageTimeoutW(HWND_BROADCAST, WM_SETTINGCHANGE, 0, (LPARAM)L"ShellState",
                        SMTO_ABORTIFHUNG, 1000, &res);
    SHChangeNotify(SHCNE_ASSOCCHANGED, SHCNF_IDLIST, nullptr, nullptr);
    if (log)
        log->info(includeEnv
            ? L"shell-refresh: broadcast WM_SETTINGCHANGE (Environment, Policy, ShellState) + SHChangeNotify"
            : L"shell-refresh: broadcast WM_SETTINGCHANGE (Policy, ShellState) + SHChangeNotify");
}

bool restartExplorerShell(const LogFn& log) {
    log.info(L"restart-explorer: stopping explorer.exe instances...");
    int killed = 0;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap != INVALID_HANDLE_VALUE) {
        PROCESSENTRY32W pe{};
        pe.dwSize = sizeof(pe);
        if (Process32FirstW(snap, &pe)) {
            do {
                if (lower(pe.szExeFile) == L"explorer.exe") {
                    HANDLE h = OpenProcess(PROCESS_TERMINATE | SYNCHRONIZE, FALSE, pe.th32ProcessID);
                    if (h) {
                        if (TerminateProcess(h, 0)) {
                            WaitForSingleObject(h, 2500);
                            ++killed;
                        }
                        CloseHandle(h);
                    }
                }
            } while (Process32NextW(snap, &pe));
        }
        CloseHandle(snap);
    }
    Sleep(350);
    wchar_t winDir[MAX_PATH] = {0};
    GetWindowsDirectoryW(winDir, MAX_PATH);
    std::wstring expPath = std::wstring(winDir) + L"\\explorer.exe";
    HINSTANCE r = ShellExecuteW(nullptr, L"open", expPath.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
    bool launched = ((INT_PTR)r > 32);
    if (!launched) {
        STARTUPINFOW si{};
        si.cb = sizeof(si);
        PROCESS_INFORMATION pi{};
        std::vector<wchar_t> cmd(expPath.begin(), expPath.end());
        cmd.push_back(0);
        if (CreateProcessW(expPath.c_str(), cmd.data(), nullptr, nullptr, FALSE, 0,
                           nullptr, nullptr, &si, &pi)) {
            launched = true;
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
    }
    broadcastShellRefresh(true, nullptr);
    if (launched)
        log.info(format(L"restart-explorer: restarted %s (%d previous instance(s) stopped)",
                        expPath.c_str(), killed));
    else
        log.err(L"restart-explorer: failed to relaunch " + expPath);
    return launched;
}

// ============================================================================
// 2. Native microsoft-edge: protocol redirector
// ============================================================================
std::wstring extractEdgeRedirectTarget(const std::wstring& rawArg) {
    std::wstring s = trim(rawArg);
    if (s.size() >= 2 && s.front() == L'"' && s.back() == L'"')
        s = s.substr(1, s.size() - 2);
    if (iStartsWith(s, L"microsoft-edge:")) s = s.substr(15);
    while (!s.empty() && s[0] == L'/') s.erase(s.begin());

    std::wstring candidate;
    // Form 1: ?url=https%3A%2F%2F... or ?...&url=...
    std::wstring ls = lower(s);
    size_t p = ls.find(L"url=");
    if (p != std::wstring::npos && (p == 0 || s[p - 1] == L'?' || s[p - 1] == L'&')) {
        size_t start = p + 4;
        size_t end = s.find(L'&', start);
        candidate = (end == std::wstring::npos) ? s.substr(start) : s.substr(start, end - start);
        candidate = percentDecodeUtf8(candidate);
    } else if (iStartsWith(s, L"http://") || iStartsWith(s, L"https://")) {
        candidate = s;
    } else {
        std::wstring dec = percentDecodeUtf8(s);
        if (iStartsWith(dec, L"http://") || iStartsWith(dec, L"https://"))
            candidate = dec;
    }
    candidate = trim(candidate);
    // Strict scheme validation: only allow http:// or https://, reject control chars/quotes.
    if (!iStartsWith(candidate, L"http://") && !iStartsWith(candidate, L"https://"))
        return L"";
    for (wchar_t c : candidate) {
        if (c < 0x20 || c == L'"' || c == L'\'' || c == L'\r' || c == L'\n')
            return L"";
    }
    return candidate;
}

bool isEdgeRedirectInstalled() {
    std::wstring cmd = readRegSzLocal(
        HKEY_CURRENT_USER, L"Software\\Classes\\microsoft-edge\\shell\\open\\command", nullptr);
    return lower(cmd).find(L"--edge-redirect") != std::wstring::npos;
}

int installEdgeRedirect(bool dryRun, const LogFn& log) {
    std::wstring exe = selfExePath();
    std::wstring cmd = L"\"" + exe + L"\" --edge-redirect \"%1\"";
    if (dryRun) {
        log.info(L"edge-redirect [dry-run]: would register HKCU\\Software\\Classes\\microsoft-edge -> " + cmd);
        return 0;
    }
    Journal j;
    bool ok = openTaggedJournal(j, L"edge-redirect");
    std::wstring s1, s2, s3;
    bool w1 = regWrite(L"HKCU\\Software\\Classes\\microsoft-edge", L"", L"sz", L"URL:microsoft-edge", ok ? &j : nullptr, s1);
    bool w2 = regWrite(L"HKCU\\Software\\Classes\\microsoft-edge", L"URL Protocol", L"sz", L"", ok ? &j : nullptr, s2);
    bool w3 = regWrite(L"HKCU\\Software\\Classes\\microsoft-edge\\shell\\open\\command", L"", L"sz", cmd, ok ? &j : nullptr, s3);
    if (ok) j.close();
    if (w1 && w2 && w3) {
        broadcastShellRefresh(false, nullptr);
        log.info(L"edge-redirect: installed microsoft-edge: protocol handler -> " + cmd + L" (undoable via --undo or --edge-redirect-remove)");
        return 0;
    }
    log.err(L"edge-redirect: install failed (" + s1 + L" / " + s2 + L" / " + s3 + L")");
    return 1;
}

int removeEdgeRedirect(bool dryRun, const LogFn& log) {
    if (dryRun) {
        log.info(L"edge-redirect [dry-run]: would remove HKCU\\Software\\Classes\\microsoft-edge");
        return 0;
    }
    std::wstring st;
    if (deleteRegSubtree(HKEY_CURRENT_USER, L"Software\\Classes\\microsoft-edge", st)) {
        broadcastShellRefresh(false, nullptr);
        log.info(L"edge-redirect: removed custom microsoft-edge: handler (" + st + L")");
        return 0;
    }
    log.warn(L"edge-redirect: remove note: " + st);
    return 0;
}

static std::wstring findNonEdgeBrowserExe() {
    // 1. Check user's configured default HTTPS handler first.
    std::wstring progId = readRegSzLocal(
        HKEY_CURRENT_USER,
        L"Software\\Microsoft\\Windows\\Shell\\Associations\\UrlAssociations\\https\\UserChoice",
        L"ProgId");
    if (!progId.empty() && lower(progId).find(L"edge") == std::wstring::npos) {
        std::wstring cmd = readRegSzLocal(
            HKEY_CLASSES_ROOT, (progId + L"\\shell\\open\\command").c_str(), nullptr);
        if (!cmd.empty() && lower(cmd).find(L"msedge.exe") == std::wstring::npos) {
            if (cmd.front() == L'"') {
                size_t q = cmd.find(L'"', 1);
                if (q != std::wstring::npos) return cmd.substr(1, q - 1);
            } else {
                size_t sp = cmd.find(L' ');
                return sp == std::wstring::npos ? cmd : cmd.substr(0, sp);
            }
        }
    }
    // 2. Fallback: look up installed third-party browsers via App Paths.
    static const wchar_t* kBrowsers[] = {
        L"firefox.exe", L"brave.exe", L"chrome.exe", L"vivaldi.exe", L"opera.exe", L"zen.exe",
    };
    for (const wchar_t* b : kBrowsers) {
        std::wstring sub = L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Paths\\" + std::wstring(b);
        std::wstring p = readRegSzLocal(HKEY_LOCAL_MACHINE, sub.c_str(), nullptr);
        if (p.empty()) p = readRegSzLocal(HKEY_CURRENT_USER, sub.c_str(), nullptr);
        if (!p.empty() && GetFileAttributesW(p.c_str()) != INVALID_FILE_ATTRIBUTES)
            return p;
    }
    return L"";
}

int handleEdgeRedirectUrl(const std::wstring& rawArg, const LogFn& log) {
    std::wstring target = extractEdgeRedirectTarget(rawArg);
    if (target.empty()) {
        log.warn(L"edge-redirect: ignored non-HTTP(S) or empty URI: " + rawArg);
        return 2;
    }
    std::wstring browser = findNonEdgeBrowserExe();
    HINSTANCE r = nullptr;
    if (!browser.empty()) {
        std::wstring params = L"\"" + target + L"\"";
        r = ShellExecuteW(nullptr, L"open", browser.c_str(), params.c_str(), nullptr, SW_SHOWNORMAL);
        log.info(L"edge-redirect: opened " + target + L" in " + browser);
    } else {
        r = ShellExecuteW(nullptr, L"open", target.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
        log.info(L"edge-redirect: opened " + target + L" via system default handler");
    }
    return ((INT_PTR)r > 32) ? 0 : 1;
}

// ============================================================================
// 3. Zero-bloat Windows 11 autounattend.xml generator & USB $OEM$ stager
// ============================================================================
std::wstring generateAutoUnattendXml(const AutoUnattendOptions& opt) {
    std::wstring preset = opt.preset.empty() ? L"win11-annoyances" : opt.preset;
    std::wstring xml;
    xml += L"<?xml version=\"1.0\" encoding=\"utf-8\"?>\r\n";
    xml += L"<!-- Generated by AtlasKit " AK_VERSION L" (Zero-Bloat Windows 11 Unattended Setup) -->\r\n";
    xml += L"<unattend xmlns=\"urn:schemas-microsoft-com:unattend\" xmlns:wcm=\"http://schemas.microsoft.com/WMIConfig/2002/State\">\r\n";

    // Pass 1: windowsPE — hardware requirement bypasses
    xml += L"  <settings pass=\"windowsPE\">\r\n";
    xml += L"    <component name=\"Microsoft-Windows-Setup\" processorArchitecture=\"amd64\" publicKeyToken=\"31bf3856ad364e35\" language=\"neutral\" versionScope=\"nonSxS\">\r\n";
    if (opt.skipTpm) {
        xml += L"      <RunSynchronous>\r\n";
        xml += L"        <RunSynchronousCommand wcm:action=\"add\"><Order>1</Order><Path>reg add HKLM\\SYSTEM\\Setup\\LabConfig /v BypassTPMCheck /t REG_DWORD /d 1 /f</Path></RunSynchronousCommand>\r\n";
        xml += L"        <RunSynchronousCommand wcm:action=\"add\"><Order>2</Order><Path>reg add HKLM\\SYSTEM\\Setup\\LabConfig /v BypassSecureBootCheck /t REG_DWORD /d 1 /f</Path></RunSynchronousCommand>\r\n";
        xml += L"        <RunSynchronousCommand wcm:action=\"add\"><Order>3</Order><Path>reg add HKLM\\SYSTEM\\Setup\\LabConfig /v BypassRAMCheck /t REG_DWORD /d 1 /f</Path></RunSynchronousCommand>\r\n";
        xml += L"        <RunSynchronousCommand wcm:action=\"add\"><Order>4</Order><Path>reg add HKLM\\SYSTEM\\Setup\\LabConfig /v BypassCPUCheck /t REG_DWORD /d 1 /f</Path></RunSynchronousCommand>\r\n";
        xml += L"        <RunSynchronousCommand wcm:action=\"add\"><Order>5</Order><Path>reg add HKLM\\SYSTEM\\Setup\\LabConfig /v BypassStorageCheck /t REG_DWORD /d 1 /f</Path></RunSynchronousCommand>\r\n";
        xml += L"      </RunSynchronous>\r\n";
    }
    xml += L"      <UserData><AcceptEula>true</AcceptEula></UserData>\r\n";
    xml += L"    </component>\r\n";
    xml += L"  </settings>\r\n";

    // Pass 2: specialize — BypassNRO for offline local account
    if (opt.bypassMsa) {
        xml += L"  <settings pass=\"specialize\">\r\n";
        xml += L"    <component name=\"Microsoft-Windows-Deployment\" processorArchitecture=\"amd64\" publicKeyToken=\"31bf3856ad364e35\" language=\"neutral\" versionScope=\"nonSxS\">\r\n";
        xml += L"      <RunSynchronous>\r\n";
        xml += L"        <RunSynchronousCommand wcm:action=\"add\"><Order>1</Order><Path>reg add HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\OOBE /v BypassNRO /t REG_DWORD /d 1 /f</Path></RunSynchronousCommand>\r\n";
        xml += L"      </RunSynchronous>\r\n";
        xml += L"    </component>\r\n";
        xml += L"  </settings>\r\n";
    }

    // Pass 3: oobeSystem — skip OOBE nags + optional local user + FirstLogon AtlasKit preset
    xml += L"  <settings pass=\"oobeSystem\">\r\n";
    xml += L"    <component name=\"Microsoft-Windows-Shell-Setup\" processorArchitecture=\"amd64\" publicKeyToken=\"31bf3856ad364e35\" language=\"neutral\" versionScope=\"nonSxS\">\r\n";
    xml += L"      <OOBE>\r\n";
    xml += L"        <HideEULAPage>true</HideEULAPage>\r\n";
    xml += L"        <HideOEMRegistrationScreen>true</HideOEMRegistrationScreen>\r\n";
    if (opt.bypassMsa) {
        xml += L"        <HideOnlineAccountScreens>true</HideOnlineAccountScreens>\r\n";
        xml += L"        <HideWirelessSetupInOOBE>true</HideWirelessSetupInOOBE>\r\n";
    }
    if (opt.skipPrivacy) {
        xml += L"        <ProtectYourPC>3</ProtectYourPC>\r\n";
    }
    xml += L"      </OOBE>\r\n";
    if (!opt.localUser.empty()) {
        std::wstring u = xmlEscape(opt.localUser);
        xml += L"      <UserAccounts>\r\n";
        xml += L"        <LocalAccounts>\r\n";
        xml += L"          <LocalAccount wcm:action=\"add\">\r\n";
        xml += L"            <Name>" + u + L"</Name>\r\n";
        xml += L"            <DisplayName>" + u + L"</DisplayName>\r\n";
        xml += L"            <Group>Administrators</Group>\r\n";
        xml += L"            <Password><Value></Value><PlainText>true</PlainText></Password>\r\n";
        xml += L"          </LocalAccount>\r\n";
        xml += L"        </LocalAccounts>\r\n";
        xml += L"      </UserAccounts>\r\n";
    }
    std::wstring cmdLine = L"cmd.exe /c if exist C:\\AtlasKit\\AtlasKit.exe C:\\AtlasKit\\AtlasKit.exe --preset " +
                           xmlEscape(preset) + L" --apply --yes --no-restore-point";
    xml += L"      <FirstLogonCommands>\r\n";
    xml += L"        <SynchronousCommand wcm:action=\"add\">\r\n";
    xml += L"          <Order>1</Order>\r\n";
    xml += L"          <Description>AtlasKit zero-bloat first-logon setup</Description>\r\n";
    xml += L"          <CommandLine>" + cmdLine + L"</CommandLine>\r\n";
    xml += L"        </SynchronousCommand>\r\n";
    xml += L"      </FirstLogonCommands>\r\n";
    xml += L"    </component>\r\n";
    xml += L"  </settings>\r\n";
    xml += L"</unattend>\r\n";
    return xml;
}

int writeAutoUnattendAndStage(const AutoUnattendOptions& opt, bool dryRun, const LogFn& log) {
    std::wstring xml = generateAutoUnattendXml(opt);
    std::wstring targetXml = opt.outPath;
    std::wstring usb = trim(opt.stageUsbDrive);
    if (!usb.empty()) {
        if (usb.back() == L'\\') usb.pop_back();
        if (usb.size() == 1) usb += L":";
        if (targetXml.empty()) targetXml = usb + L"\\autounattend.xml";
    }
    if (targetXml.empty()) targetXml = dataDir() + L"\\autounattend.xml";

    if (dryRun) {
        log.info(format(L"autounattend [dry-run]: would write %s (%zu bytes, preset=%s, skipTpm=%s, bypassMsa=%s, skipPrivacy=%s%s)",
                        targetXml.c_str(), xml.size(), opt.preset.c_str(),
                        opt.skipTpm ? L"on" : L"off", opt.bypassMsa ? L"on" : L"off",
                        opt.skipPrivacy ? L"on" : L"off",
                        opt.localUser.empty() ? L"" : (L", localUser=" + opt.localUser).c_str()));
        if (!usb.empty())
            log.info(L"autounattend [dry-run]: would stage AtlasKit.exe + profiles into " +
                     usb + L"\\sources\\$OEM$\\$1\\AtlasKit\\");
        return 0;
    }

    size_t sl = targetXml.find_last_of(L"\\/");
    if (sl != std::wstring::npos) ensureDir(targetXml.substr(0, sl));
    if (!writeUtf8NoBom(targetXml, xml)) {
        log.err(L"autounattend: failed to write " + targetXml);
        return 1;
    }
    log.info(format(L"autounattend: wrote %s (%zu bytes, preset=%s)",
                    targetXml.c_str(), xml.size(), opt.preset.c_str()));

    if (!usb.empty()) {
        std::wstring oemDir = usb + L"\\sources\\$OEM$\\$1\\AtlasKit";
        std::wstring profDir = oemDir + L"\\profiles";
        if (!ensureDir(profDir)) {
            log.err(L"autounattend: cannot create USB OEM directory " + profDir);
            return 1;
        }
        std::wstring dstExe = oemDir + L"\\AtlasKit.exe";
        if (!CopyFileW(selfExePath().c_str(), dstExe.c_str(), FALSE)) {
            log.err(L"autounattend: failed copying AtlasKit.exe to " + dstExe);
            return 1;
        }
        int profCount = 0;
        std::wstring est;
        extractEmbeddedProfiles(profDir, profCount, est);
        std::wstring usbXml = usb + L"\\autounattend.xml";
        if (lower(usbXml) != lower(targetXml)) writeUtf8NoBom(usbXml, xml);
        log.info(format(L"autounattend: staged USB at %s (AtlasKit.exe + %d profiles + autounattend.xml)",
                        oemDir.c_str(), profCount));
    }
    return 0;
}

// ============================================================================
// 4. Post-Windows-Update Self-Healing Drift Guard
// ============================================================================
static const wchar_t* kGuardTask = L"AtlasKitUpdateGuard";

std::wstring currentWindowsBuildStamp() {
    std::wstring build = readRegSzLocal(
        HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", L"CurrentBuild");
    DWORD ubr = readRegDwLocal(
        HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", L"UBR", 0);
    if (build.empty()) return L"unknown";
    return format(L"%s.%lu", build.c_str(), (unsigned long)ubr);
}

int runUpdateGuard(const Manifest& m, const std::wstring& subcmd,
                   bool autoHeal, bool dryRun, const LogFn& log) {
    std::wstring sub = lower(trim(subcmd));
    if (sub.empty()) sub = L"status";
    std::wstring dir = dataDir();
    std::wstring statePath = dir + L"\\guard-state.ini";
    std::wstring cmdPath = dir + L"\\update-guard.cmd";
    std::wstring logPath = dir + L"\\update-guard.log";
    std::wstring liveBuild = currentWindowsBuildStamp();

    if (sub == L"status") {
        std::wstring out;
        DWORD code = 0;
        bool installed = runHiddenCmd(L"schtasks.exe /Query /TN " + std::wstring(kGuardTask), out, code) && code == 0;
        std::wstring saved;
        readUtf8File(statePath, saved);
        saved = trim(saved);
        log.info(format(L"update-guard: task=%s  liveBuild=%s  savedBuild=%s",
                        installed ? L"INSTALLED" : L"off", liveBuild.c_str(),
                        saved.empty() ? L"(none)" : saved.c_str()));
        if (!saved.empty() && saved != liveBuild)
            log.warn(L"update-guard: Windows Update changed build (" + saved + L" -> " + liveBuild +
                     L") - run --update-guard run-now [--auto-heal]");
        return 0;
    }

    if (sub == L"off") {
        if (dryRun) {
            log.info(L"update-guard [dry-run]: would remove task " + std::wstring(kGuardTask));
            return 0;
        }
        std::wstring out;
        DWORD code = 0;
        runHiddenCmd(L"schtasks.exe /Delete /TN " + std::wstring(kGuardTask) + L" /F", out, code);
        DeleteFileW(cmdPath.c_str());
        log.info(L"update-guard: removed task " + std::wstring(kGuardTask) + L" and wrapper script");
        return 0;
    }

    if (sub == L"on") {
        if (dryRun) {
            log.info(format(L"update-guard [dry-run]: would install ONLOGON task %s (autoHeal=%s, baseline=%s)",
                            kGuardTask, autoHeal ? L"on" : L"off", liveBuild.c_str()));
            return 0;
        }
        ensureDir(dir);
        writeUtf8NoBom(statePath, liveBuild + L"\r\n");
        std::wstring wrapper = format(
            L"@echo off\r\n"
            L"rem AtlasKit Post-Windows-Update Drift Guard\r\n"
            L"\"%s\" --update-guard run-now%s >>\"%s\" 2>&1\r\n",
            selfExePath().c_str(), autoHeal ? L" --auto-heal" : L"", logPath.c_str());
        if (!writeUtf8NoBom(cmdPath, wrapper)) {
            log.err(L"update-guard: cannot write " + cmdPath);
            return 1;
        }
        std::wstring out;
        DWORD code = 0;
        std::wstring sc = L"schtasks.exe /Create /TN " + std::wstring(kGuardTask) +
                          L" /TR \"" + cmdPath + L"\" /SC ONLOGON /RL HIGHEST /F";
        if (!runHiddenCmd(sc, out, code) || code != 0) {
            log.err(L"update-guard: schtasks /Create failed: " + trim(out));
            return 1;
        }
        log.info(format(L"update-guard: installed ONLOGON task %s (baseline=%s, autoHeal=%s, log=%s)",
                        kGuardTask, liveBuild.c_str(), autoHeal ? L"on" : L"off", logPath.c_str()));
        return 0;
    }

    if (sub == L"run-now") {
        std::wstring saved;
        readUtf8File(statePath, saved);
        saved = trim(saved);
        bool buildChanged = (!saved.empty() && saved != liveBuild);
        log.info(format(L"update-guard: checking drift (saved=%s, live=%s, changed=%s)",
                        saved.empty() ? L"(first-run)" : saved.c_str(),
                        liveBuild.c_str(), buildChanged ? L"YES" : L"no"));

        // Inspect all curated verified green/amber actions that were previously applied
        // (via --reapply-drifted engine or full curated verify scan).
        Engine eng(log);
        std::vector<const Action*> drifted;
        int checked = 0;
        for (const auto& a : m.actions) {
            if (!a.usable() || a.verify.empty()) continue;
            if (a.tier == TIER_RED) continue; // never auto-heal red-tier actions silently
            if (iStartsWith(a.id, L"elev.") || iStartsWith(a.id, L"dr.")) continue;
            // Only guard default-on tweaks or tweaks present in saved journals
            if (!a.defaultOn) continue;
            ++checked;
            std::wstring st;
            if (!eng.verify(a, st)) drifted.push_back(&a);
        }
        log.info(format(L"update-guard: checked %d baseline curated verify= actions, %d drifted",
                        checked, (int)drifted.size()));
        for (const Action* a : drifted)
            log.warn(L"update-guard DRIFT: " + a->id + L" (" + a->title + L")");

        if (autoHeal && !drifted.empty()) {
            if (dryRun) {
                log.info(format(L"update-guard [dry-run]: would auto-heal %d drifted green/amber action(s)",
                                (int)drifted.size()));
            } else {
                Journal j;
                openTaggedJournal(j, L"update-guard-heal");
                int ok = 0, fail = 0;
                for (const Action* a : drifted) {
                    std::wstring ast;
                    if (eng.apply(*a, j, ast)) ++ok;
                    else ++fail;
                }
                j.close();
                if (ok > 0) broadcastShellRefresh(true, nullptr);
                log.info(format(L"update-guard: auto-healed %d action(s) (%d failed, journalled)", ok, fail));
            }
        }
        if (!dryRun) {
            ensureDir(dir);
            writeUtf8NoBom(statePath, liveBuild + L"\r\n");
        }
        return drifted.empty() ? 0 : 3;
    }

    log.err(L"update-guard: unknown subcommand '" + subcmd + L"' (use status | on | off | run-now)");
    return 2;
}

// ============================================================================
// 5. Persistent Process Priority & I/O Priority Centre (IFEO PerfOptions)
// ============================================================================
const wchar_t* cpuPriorityLabel(int v) {
    switch (v) {
    case 1: return L"Idle (1)";
    case 2: return L"Normal (2)";
    case 3: return L"High (3)";
    case 5: return L"BelowNormal (5)";
    case 6: return L"AboveNormal (6)";
    default: return L"Default";
    }
}

const wchar_t* ioPriorityLabel(int v) {
    switch (v) {
    case 0: return L"VeryLow (0)";
    case 1: return L"Low (1)";
    case 2: return L"Normal (2)";
    case 3: return L"High (3)";
    default: return L"Default";
    }
}

std::vector<PerfOptionEntry> listPerfOptions() {
    std::vector<PerfOptionEntry> out;
    const wchar_t* base = L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options";
    HKEY k = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, base, 0, KEY_READ | KEY_WOW64_64KEY, &k) != ERROR_SUCCESS)
        return out;
    wchar_t name[256];
    for (DWORD idx = 0;; ++idx) {
        DWORD nsz = 256;
        if (RegEnumKeyExW(k, idx, name, &nsz, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS)
            break;
        std::wstring sub = std::wstring(base) + L"\\" + name + L"\\PerfOptions";
        HKEY pk = nullptr;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, sub.c_str(), 0, KEY_READ | KEY_WOW64_64KEY, &pk) != ERROR_SUCCESS)
            continue;
        PerfOptionEntry e;
        e.exeName = name;
        DWORD v = 0, sz = sizeof(v), ty = 0;
        if (RegQueryValueExW(pk, L"CpuPriorityClass", nullptr, &ty, (BYTE*)&v, &sz) == ERROR_SUCCESS && ty == REG_DWORD)
            e.cpuPriority = (int)v;
        sz = sizeof(v);
        if (RegQueryValueExW(pk, L"IoPriority", nullptr, &ty, (BYTE*)&v, &sz) == ERROR_SUCCESS && ty == REG_DWORD)
            e.ioPriority = (int)v;
        sz = sizeof(v);
        if (RegQueryValueExW(pk, L"PagePriority", nullptr, &ty, (BYTE*)&v, &sz) == ERROR_SUCCESS && ty == REG_DWORD)
            e.pagePriority = (int)v;
        RegCloseKey(pk);
        if (e.cpuPriority != 0 || e.ioPriority >= 0 || e.pagePriority != 0)
            out.push_back(e);
    }
    RegCloseKey(k);
    std::sort(out.begin(), out.end(), [](const PerfOptionEntry& a, const PerfOptionEntry& b) {
        return lower(a.exeName) < lower(b.exeName);
    });
    return out;
}

int setPerfOptions(const std::wstring& exeName, int cpuPrio, int ioPrio, int pagePrio,
                   bool dryRun, const LogFn& log) {
    std::wstring clean = sanitizeExeBasename(exeName);
    if (clean.empty()) {
        log.err(L"perf-options: invalid executable name: " + exeName);
        return 2;
    }
    if (isBootCriticalExeName(lower(clean))) {
        log.err(L"perf-options: refused to modify critical Windows system process: " + clean);
        return 2;
    }
    std::wstring path = L"HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\" +
                        clean + L"\\PerfOptions";
    if (dryRun) {
        log.info(format(L"perf-options [dry-run]: would write %s (CPU=%s, IO=%s, Page=%d)",
                        path.c_str(), cpuPriorityLabel(cpuPrio), ioPriorityLabel(ioPrio), pagePrio));
        return 0;
    }
    Journal j;
    bool jok = openTaggedJournal(j, L"perf-options");
    bool ok = true;
    std::wstring st;
    if (cpuPrio > 0)
        ok &= regWrite(path, L"CpuPriorityClass", L"dword", format(L"%d", cpuPrio), jok ? &j : nullptr, st);
    if (ioPrio >= 0)
        ok &= regWrite(path, L"IoPriority", L"dword", format(L"%d", ioPrio), jok ? &j : nullptr, st);
    if (pagePrio > 0)
        ok &= regWrite(path, L"PagePriority", L"dword", format(L"%d", pagePrio), jok ? &j : nullptr, st);
    if (jok) j.close();
    if (ok) {
        log.info(format(L"perf-options: configured %s (CPU=%s, IO=%s, Page=%d) - journalled/undoable",
                        clean.c_str(), cpuPriorityLabel(cpuPrio), ioPriorityLabel(ioPrio), pagePrio));
        return 0;
    }
    log.err(L"perf-options: failed writing " + path + L": " + st);
    return 1;
}

int removePerfOptions(const std::wstring& exeName, bool dryRun, const LogFn& log) {
    std::wstring clean = sanitizeExeBasename(exeName);
    if (clean.empty()) { log.err(L"perf-options: invalid executable name"); return 2; }
    std::wstring sub = L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\" +
                       clean + L"\\PerfOptions";
    if (dryRun) {
        log.info(L"perf-options [dry-run]: would remove HKLM\\" + sub);
        return 0;
    }
    std::wstring st;
    if (deleteRegSubtree(HKEY_LOCAL_MACHINE, sub, st)) {
        log.info(L"perf-options: removed PerfOptions for " + clean + L" (" + st + L")");
        return 0;
    }
    log.warn(L"perf-options: " + clean + L" note: " + st);
    return 0;
}

// ============================================================================
// 6. Portable Machine Migration Bundle (.akbackup)
// ============================================================================
int exportMigrationBundle(const Manifest& m, const std::wstring& outDir,
                          bool dryRun, const LogFn& log) {
    std::wstring dest = trim(outDir);
    if (dest.empty()) dest = dataDir() + L"\\migration-bundle.akbackup";
    if (dryRun) {
        log.info(L"bundle-export [dry-run]: would export settings, holding curated profile, hosts, power plan, BCD & winget list to " + dest);
        return 0;
    }
    if (!ensureDir(dest)) {
        log.err(L"bundle-export: cannot create " + dest);
        return 1;
    }
    std::wstring srcSet = dataDir() + L"\\settings.ini";
    bool hasSettings = (CopyFileW(srcSet.c_str(), (dest + L"\\settings.ini").c_str(), FALSE) != FALSE);

    std::wstring holdingPath = dest + L"\\holding.conf";
    int holdingCount = 0;
    exportCurrentProfile(m, holdingPath, holdingCount, log);

    wchar_t sysDir[MAX_PATH] = {0};
    GetSystemDirectoryW(sysDir, MAX_PATH);
    std::wstring hostsSrc = std::wstring(sysDir) + L"\\drivers\\etc\\hosts";
    bool hasHosts = (CopyFileW(hostsSrc.c_str(), (dest + L"\\hosts.bak").c_str(), FALSE) != FALSE);

    std::wstring out;
    DWORD code = 0;
    bool hasPow = runHiddenCmd(L"powercfg.exe /export \"" + dest + L"\\power-active.pow\" SCHEME_CURRENT", out, code) && code == 0;
    out.clear();
    bool hasBcd = runHiddenCmd(L"bcdedit.exe /export \"" + dest + L"\\bcd-backup.bcd\"", out, code) && code == 0;
    out.clear();
    bool hasWinget = runHiddenCmd(L"winget.exe export -o \"" + dest + L"\\winget-apps.json\" --accept-source-agreements", out, code, 45000) && code == 0;

    SYSTEMTIME st{};
    GetLocalTime(&st);
    std::wstring stamp = format(L"%04u-%02u-%02uT%02u:%02u:%02u",
                                st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
    std::wstring meta = format(
        L"{\r\n"
        L"  \"format\": \"akbackup-1\",\r\n"
        L"  \"atlaskitVersion\": \"%s\",\r\n"
        L"  \"windowsBuild\": \"%s\",\r\n"
        L"  \"createdAt\": \"%s\",\r\n"
        L"  \"holdingCuratedActions\": %d,\r\n"
        L"  \"settings\": %s,\r\n"
        L"  \"hosts\": %s,\r\n"
        L"  \"powerScheme\": %s,\r\n"
        L"  \"bcd\": %s,\r\n"
        L"  \"wingetList\": %s\r\n"
        L"}\r\n",
        AK_VERSION, currentWindowsBuildStamp().c_str(), stamp.c_str(), holdingCount,
        hasSettings ? L"true" : L"false", hasHosts ? L"true" : L"false",
        hasPow ? L"true" : L"false", hasBcd ? L"true" : L"false",
        hasWinget ? L"true" : L"false");
    writeUtf8NoBom(dest + L"\\bundle.json", meta);
    log.info(format(L"bundle-export: wrote %s (holding=%d, settings=%s, hosts=%s, power=%s, bcd=%s, winget=%s)",
                    dest.c_str(), holdingCount, hasSettings ? L"ok" : L"skip",
                    hasHosts ? L"ok" : L"skip", hasPow ? L"ok" : L"skip",
                    hasBcd ? L"ok" : L"skip", hasWinget ? L"ok" : L"skip"));
    return 0;
}

int importMigrationBundle(const Manifest& m, const std::wstring& inDir,
                          bool applyNow, bool includeRed, const LogFn& log) {
    (void)m;
    std::wstring src = trim(inDir);
    if (src.empty()) { log.err(L"bundle-import: specify bundle directory path"); return 2; }
    std::wstring meta;
    if (!readUtf8File(src + L"\\bundle.json", meta)) {
        log.err(L"bundle-import: missing or unreadable " + src + L"\\bundle.json");
        return 1;
    }
    log.info(L"bundle-import: loaded metadata from " + src + L"\\bundle.json");
    std::wstring holdingPath = src + L"\\holding.conf";
    Manifest bm;
    std::wstring err;
    bool hasHolding = (GetFileAttributesW(holdingPath.c_str()) != INVALID_FILE_ATTRIBUTES) &&
                      loadManifest(holdingPath, bm, err);
    bool hasSettings = (GetFileAttributesW((src + L"\\settings.ini").c_str()) != INVALID_FILE_ATTRIBUTES);

    if (!applyNow) {
        log.info(format(L"bundle-import [dry-run]: %d profile action(s) in holding.conf, settings.ini=%s - add --apply to restore",
                        hasHolding ? (int)bm.actions.size() : 0, hasSettings ? L"present" : L"absent"));
        return 0;
    }

    if (hasSettings) {
        ensureDir(dataDir());
        if (CopyFileW((src + L"\\settings.ini").c_str(), (dataDir() + L"\\settings.ini").c_str(), FALSE))
            log.info(L"bundle-import: restored settings.ini");
    }
    int ok = 0, fail = 0, skippedRed = 0;
    if (hasHolding && !bm.actions.empty()) {
        Engine eng(log);
        Journal j;
        openTaggedJournal(j, L"bundle-import");
        for (const auto& a : bm.actions) {
            if (!a.usable()) continue;
            if (a.tier == TIER_RED && !includeRed) { ++skippedRed; continue; }
            std::wstring ast;
            if (eng.apply(a, j, ast)) ++ok;
            else ++fail;
        }
        j.close();
        if (ok > 0) broadcastShellRefresh(true, nullptr);
    }
    log.info(format(L"bundle-import: applied=%d failed=%d skippedRed=%d (journalled)",
                    ok, fail, skippedRed));
    return fail == 0 ? 0 : 1;
}

} // namespace ak
