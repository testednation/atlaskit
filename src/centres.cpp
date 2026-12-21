// See centres.h. Clean-room from public category descriptions only.
#include "centres.h"
#include "runner.h"
#include "optimize.h"
#include "adv_features.h"
#include <algorithm>
#include <map>
#include <set>
#include <cstdio>
#include <shlobj.h>
#include <shellapi.h>
#include <roapi.h>
#include <winstring.h>

namespace ak {
namespace {

// ---------- small shared helpers ----------
std::wstring fmtBytesImpl(ULONGLONG b) {
    if (b < 1024) return format(L"%llu B", (unsigned long long)b);
    if (b < 1024ULL * 1024) return format(L"%.1f KB", b / 1024.0);
    if (b < 1024ULL * 1024 * 1024) return format(L"%.1f MB", b / (1024.0 * 1024.0));
    return format(L"%.2f GB", b / (1024.0 * 1024.0 * 1024.0));
}

bool splitRoot(const std::wstring& full, HKEY& root, std::wstring& rootName,
               std::wstring& sub) {
    size_t bs = full.find(L'\\');
    rootName = bs == std::wstring::npos ? full : full.substr(0, bs);
    sub = bs == std::wstring::npos ? L"" : full.substr(bs + 1);
    std::wstring r = lower(rootName);
    if (r == L"hklm" || r == L"hkey_local_machine") root = HKEY_LOCAL_MACHINE;
    else if (r == L"hkcu" || r == L"hkey_current_user") root = HKEY_CURRENT_USER;
    else if (r == L"hkcr" || r == L"hkey_classes_root") root = HKEY_CLASSES_ROOT;
    else if (r == L"hku" || r == L"hkey_users") root = HKEY_USERS;
    else return false;
    return true;
}

std::vector<std::wstring> regSubkeys(const std::wstring& full) {
    std::vector<std::wstring> out;
    HKEY root = nullptr; std::wstring rn, sub;
    if (!splitRoot(full, root, rn, sub)) return out;
    HKEY k = nullptr;
    if (RegOpenKeyExW(root, sub.c_str(), 0, KEY_READ | KEY_WOW64_64KEY, &k) != ERROR_SUCCESS)
        return out;
    for (DWORD i = 0;; ++i) {
        wchar_t name[512]; DWORD len = 512;
        if (RegEnumKeyExW(k, i, name, &len, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS)
            break;
        out.push_back(name);
        if (cancelRequested()) break;
    }
    RegCloseKey(k);
    return out;
}

struct RegVal { std::wstring name; DWORD type = 0; std::vector<BYTE> data; };
std::vector<RegVal> regValues(const std::wstring& full) {
    std::vector<RegVal> out;
    HKEY root = nullptr; std::wstring rn, sub;
    if (!splitRoot(full, root, rn, sub)) return out;
    HKEY k = nullptr;
    if (RegOpenKeyExW(root, sub.c_str(), 0, KEY_READ | KEY_WOW64_64KEY, &k) != ERROR_SUCCESS)
        return out;
    for (DWORD i = 0;; ++i) {
        wchar_t name[1024]; DWORD nlen = 1024, type = 0, dlen = 0;
        LONG rc = RegEnumValueW(k, i, name, &nlen, nullptr, &type, nullptr, &dlen);
        if (rc != ERROR_SUCCESS) break;
        RegVal v; v.name = name; v.type = type; v.data.assign(dlen ? dlen : 1, 0);
        DWORD got = dlen;
        RegQueryValueExW(k, name, nullptr, &type, v.data.data(), &got);
        v.data.resize(got);
        out.push_back(v);
        if (cancelRequested()) break;
    }
    RegCloseKey(k);
    return out;
}

std::wstring valString(const RegVal& v) {
    if (v.type != REG_SZ && v.type != REG_EXPAND_SZ) return L"";
    std::wstring s((const wchar_t*)v.data.data(), v.data.size() / sizeof(wchar_t));
    size_t nul = s.find(L'\0');
    if (nul != std::wstring::npos) s.resize(nul);
    return s;
}

std::wstring regGet(const std::wstring& full, const std::wstring& value, bool& present) {
    return regReadString(full, value, present);
}

bool regKeyExists(const std::wstring& full) {
    HKEY root = nullptr; std::wstring rn, sub;
    if (!splitRoot(full, root, rn, sub)) return false;
    HKEY k = nullptr;
    LONG rc = RegOpenKeyExW(root, sub.c_str(), 0, KEY_READ | KEY_WOW64_64KEY, &k);
    if (rc == ERROR_SUCCESS) RegCloseKey(k);
    return rc == ERROR_SUCCESS;
}

// Run a hidden child, capture output, cancel terminates it, heartbeat on long runs.
int runCapture(const std::wstring& cmdline, std::wstring& out, const LogFn& log,
               const wchar_t* waitingWhat) {
    SECURITY_ATTRIBUTES sa{sizeof(sa), nullptr, TRUE};
    HANDLE rd = nullptr, wr = nullptr;
    if (!CreatePipe(&rd, &wr, &sa, 0)) return -1;
    SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdOutput = wr; si.hStdError = wr;
    si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
    std::vector<wchar_t> buf(cmdline.begin(), cmdline.end());
    buf.push_back(0);
    PROCESS_INFORMATION pi{};
    BOOL started = CreateProcessW(nullptr, buf.data(), nullptr, nullptr, TRUE,
                                  CREATE_NO_WINDOW | BELOW_NORMAL_PRIORITY_CLASS, nullptr,
                                  nullptr, &si, &pi);
    CloseHandle(wr);
    if (!started) {
        CloseHandle(rd);
        log.err(L"cannot start: " + cmdline + L" (" + strerr(GetLastError()) + L")");
        return -1;
    }
    std::string raw;
    ULONGLONG start = GetTickCount64(), lastBeat = 0;
    for (;;) {
        DWORD avail = 0;
        if (PeekNamedPipe(rd, nullptr, 0, nullptr, &avail, nullptr) && avail) {
            char chunk[4096]; DWORD got = 0;
            if (ReadFile(rd, chunk, sizeof(chunk), &got, nullptr) && got) raw.append(chunk, got);
            continue;
        }
        if (WaitForSingleObject(pi.hProcess, 250) == WAIT_OBJECT_0) {
            char chunk[4096]; DWORD got = 0;
            while (ReadFile(rd, chunk, sizeof(chunk), &got, nullptr) && got) raw.append(chunk, got);
            break;
        }
        ULONGLONG now = GetTickCount64();
        if (cancelRequested()) {
            log.warn(L"cancelled - terminating the child process");
            TerminateProcess(pi.hProcess, 1);
            WaitForSingleObject(pi.hProcess, 5000);
            break;
        }
        if (now - start >= 5000 && now - lastBeat >= 10000) {
            lastBeat = now;
            log.info(format(L"still running (%llu s) - waiting on %s",
                            (now - start) / 1000, waitingWhat));
        }
    }
    DWORD code = 1;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess); CloseHandle(rd);
    int n = MultiByteToWideChar(CP_OEMCP, 0, raw.data(), (int)raw.size(), nullptr, 0);
    out.assign(n > 0 ? n : 0, L'\0');
    if (n > 0) MultiByteToWideChar(CP_OEMCP, 0, raw.data(), (int)raw.size(), &out[0], n);
    return (int)code;
}

std::wstring toolQ(const wchar_t* name) {
    std::wstring path = resolveTool(name);
    if (path.empty()) path = nativeSystemDir() + L"\\" + name;
    return L"\"" + path + L"\"";
}

void logTail(const std::wstring& text, const LogFn& log, int maxLines = 16) {
    int shown = 0;
    for (const auto& line : split(text, L'\n')) {
        std::wstring t = trim(line);
        if (t.empty()) continue;
        if (++shown > maxLines) { log.info(L"  ... (output truncated)"); break; }
        log.info(L"  " + t);
    }
}

// Junction-safe tree measure/delete (never follows reparse points).
void measureTree(const std::wstring& dir, ULONGLONG& bytes, int& files, int depth = 0) {
    if (depth > 24 || cancelRequested()) return;
    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileW((dir + L"\\*").c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        std::wstring name = fd.cFileName;
        if (name == L"." || name == L"..") continue;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) continue;
        std::wstring full = dir + L"\\" + name;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) measureTree(full, bytes, files, depth + 1);
        else { ++files; bytes += ((ULONGLONG)fd.nFileSizeHigh << 32) | fd.nFileSizeLow; }
    } while (FindNextFileW(h, &fd));
    FindClose(h);
}

int deleteTreeContents(const std::wstring& dir, ULONGLONG& freed, int depth = 0) {
    int deleted = 0;
    if (depth > 24 || cancelRequested()) return 0;
    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileW((dir + L"\\*").c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return 0;
    std::vector<std::wstring> subdirs;
    do {
        std::wstring name = fd.cFileName;
        if (name == L"." || name == L"..") continue;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) continue;
        std::wstring full = dir + L"\\" + name;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) subdirs.push_back(full);
        else {
            ULONGLONG sz = ((ULONGLONG)fd.nFileSizeHigh << 32) | fd.nFileSizeLow;
            SetFileAttributesW(full.c_str(), FILE_ATTRIBUTE_NORMAL);
            if (DeleteFileW(full.c_str())) { ++deleted; freed += sz; }
        }
        if ((deleted & 63) == 0) yieldBetweenActions();
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    for (const auto& sd : subdirs) {
        deleted += deleteTreeContents(sd, freed, depth + 1);
        RemoveDirectoryW(sd.c_str());
    }
    return deleted;
}

bool dirExists(const std::wstring& p) {
    DWORD a = GetFileAttributesW(p.c_str());
    return a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY);
}

// First executable-looking token of a command line, env-expanded.
std::wstring exeFromCommand(const std::wstring& cmd) {
    std::wstring c = trim(expandEnv(cmd));
    if (c.empty()) return L"";
    if (c[0] == L'"') {
        size_t q = c.find(L'"', 1);
        return q == std::wstring::npos ? c.substr(1) : c.substr(1, q - 1);
    }
    // Unquoted: take up to ".exe" if present, else first token.
    std::wstring lc = lower(c);
    size_t e = lc.find(L".exe");
    if (e != std::wstring::npos) return c.substr(0, e + 4);
    size_t sp = c.find(L' ');
    return sp == std::wstring::npos ? c : c.substr(0, sp);
}

// Publisher (CompanyName) from version info; empty when unavailable.
std::wstring filePublisher(const std::wstring& path) {
    DWORD handle = 0;
    DWORD sz = GetFileVersionInfoSizeW(path.c_str(), &handle);
    if (!sz) return L"";
    std::vector<BYTE> buf(sz);
    if (!GetFileVersionInfoW(path.c_str(), 0, sz, buf.data())) return L"";
    struct LangCp { WORD lang, cp; }* trans = nullptr;
    UINT tlen = 0;
    if (!VerQueryValueW(buf.data(), L"\\VarFileInfo\\Translation", (void**)&trans, &tlen) || !tlen)
        return L"";
    std::wstring q = format(L"\\StringFileInfo\\%04x%04x\\CompanyName", trans[0].lang, trans[0].cp);
    wchar_t* val = nullptr; UINT vlen = 0;
    if (!VerQueryValueW(buf.data(), q.c_str(), (void**)&val, &vlen) || !val) return L"";
    return trim(val);
}

bool writeTextFile(const std::wstring& path, const std::wstring& text, bool utf16) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    DWORD wrote = 0;
    if (utf16) {
        WORD bom = 0xFEFF;
        WriteFile(h, &bom, 2, &wrote, nullptr);
        WriteFile(h, text.data(), (DWORD)(text.size() * sizeof(wchar_t)), &wrote, nullptr);
    } else {
        int n = WideCharToMultiByte(CP_UTF8, 0, text.data(), (int)text.size(), nullptr, 0,
                                    nullptr, nullptr);
        std::string s(n > 0 ? n : 0, '\0');
        if (n > 0) WideCharToMultiByte(CP_UTF8, 0, text.data(), (int)text.size(), &s[0], n,
                                       nullptr, nullptr);
        WriteFile(h, s.data(), (DWORD)s.size(), &wrote, nullptr);
    }
    CloseHandle(h);
    return true;
}

std::wstring readTextFile(const std::wstring& path) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return L"";
    LARGE_INTEGER li{};
    GetFileSizeEx(h, &li);
    std::string raw((size_t)li.QuadPart, '\0');
    DWORD got = 0;
    ReadFile(h, raw.data(), (DWORD)raw.size(), &got, nullptr);
    CloseHandle(h);
    raw.resize(got);
    if (raw.size() >= 2 && (BYTE)raw[0] == 0xFF && (BYTE)raw[1] == 0xFE)
        return std::wstring((const wchar_t*)(raw.data() + 2), (raw.size() - 2) / 2);
    int n = MultiByteToWideChar(CP_UTF8, 0, raw.data(), (int)raw.size(), nullptr, 0);
    std::wstring out(n > 0 ? n : 0, L'\0');
    if (n > 0) MultiByteToWideChar(CP_UTF8, 0, raw.data(), (int)raw.size(), &out[0], n);
    return out;
}

} // namespace

std::wstring fmtBytes(ULONGLONG b) { return fmtBytesImpl(b); }

// ---- 1. Tile-app restore ---------------------------------------------------
namespace {

// Package identity pieces from a full name: Name_Version_Arch__PublisherId
std::wstring pkgBaseName(const std::wstring& full) {
    size_t u = full.find(L'_');
    return u == std::wstring::npos ? full : full.substr(0, u);
}

struct AppCand {
    std::wstring name;        // base name e.g. Microsoft.WindowsStore
    std::wstring fullName;    // staged/installed full name if known
    std::wstring manifest;    // AppxManifest.xml path if files present
    std::wstring state;       // installed | staged | provisioned | gone
    std::wstring source;      // where we learned about it
};

std::vector<AppCand> collectApps(const Manifest& m) {
    std::map<std::wstring, AppCand> byName;  // lower base name -> cand
    auto touch = [&](const std::wstring& base, const std::wstring& source) -> AppCand& {
        std::wstring key = lower(base);
        auto it = byName.find(key);
        if (it == byName.end()) {
            AppCand c; c.name = base; c.state = L"gone"; c.source = source;
            it = byName.emplace(key, c).first;
        }
        return it->second;
    };
    // Known tile apps from the manifest's appx actions.
    for (const auto& a : m.actions) {
        if (a.kind != K_APPX && a.kind != K_APPX_PROV) continue;
        for (const auto& pat : a.appxMatch) {
            std::wstring base = pat;
            while (!base.empty() && base.back() == L'*') base.pop_back();
            if (!base.empty() && base.find(L'*') == std::wstring::npos)
                touch(base, L"AtlasKit profile " + a.group);
        }
    }
    // Installed (AppModel repository) + all-user store.
    for (const wchar_t* key : {
             L"HKLM\\SOFTWARE\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\"
             L"CurrentVersion\\AppModel\\Repository\\Packages",
             L"HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Appx\\AppxAllUserStore\\"
             L"Applications"}) {
        for (const auto& full : regSubkeys(key)) {
            AppCand& c = touch(pkgBaseName(full), L"installed");
            c.fullName = full;
            c.state = L"installed";
            c.source = L"installed";
        }
    }
    // Provisioned (inbox) packages.
    for (const auto& full : regSubkeys(
             L"HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Appx\\AppxAllUserStore\\"
             L"InboxApplications")) {
        AppCand& c = touch(pkgBaseName(full), L"provisioned");
        if (c.state == L"gone") { c.state = L"provisioned"; c.fullName = full; }
    }
    // Staged payloads on disk: WindowsApps + SystemApps folders with a manifest.
    std::vector<std::wstring> roots;
    roots.push_back(expandEnv(L"%ProgramFiles%\\WindowsApps"));
    wchar_t win[MAX_PATH] = {0};
    GetWindowsDirectoryW(win, MAX_PATH);
    roots.push_back(std::wstring(win) + L"\\SystemApps");
    for (const auto& root : roots) {
        WIN32_FIND_DATAW fd{};
        HANDLE h = FindFirstFileW((root + L"\\*").c_str(), &fd);
        if (h == INVALID_HANDLE_VALUE) continue;  // ACL'd without admin: honest empty
        do {
            if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
            std::wstring dir = fd.cFileName;
            if (dir == L"." || dir == L"..") continue;
            std::wstring manifest = root + L"\\" + dir + L"\\AppxManifest.xml";
            if (!fileExists(manifest)) continue;
            AppCand& c = touch(pkgBaseName(dir), L"staged payload");
            if (c.state != L"installed") {
                c.state = L"staged";
                c.fullName = dir;
                c.manifest = manifest;
                c.source = L"staged payload in " + root;
            } else if (c.manifest.empty()) {
                c.manifest = manifest;
            }
        } while (FindNextFileW(h, &fd) && !cancelRequested());
        FindClose(h);
    }
    std::vector<AppCand> out;
    for (auto& kv : byName) out.push_back(kv.second);
    std::sort(out.begin(), out.end(),
              [](const AppCand& a, const AppCand& b) { return lower(a.name) < lower(b.name); });
    return out;
}

// Native re-register via IPackageManager::RegisterPackageAsync (slot 10).
// Vtable layout follows the Windows SDK windows.management.deployment.h order:
// 6 AddPackageAsync, 7 UpdatePackageAsync, 8 RemovePackageAsync,
// 9 StagePackageAsync, 10 RegisterPackageAsync(Uri, IIterable<Uri>, DeploymentOptions).
struct IInspectableAbi2 {
    HRESULT(STDMETHODCALLTYPE* QueryInterface)(void*, REFIID, void**);
    ULONG(STDMETHODCALLTYPE* AddRef)(void*);
    ULONG(STDMETHODCALLTYPE* Release)(void*);
};
struct IActivationFactoryAbi2 {
    void* qi; void* addref; void* release;
    void* GetIids; void* GetRuntimeClassName; void* GetTrustLevel;
    HRESULT(STDMETHODCALLTYPE* ActivateInstance)(void*, void**);
};
struct IUriFactoryAbi {
    void* qi; void* addref; void* release;
    void* GetIids; void* GetRuntimeClassName; void* GetTrustLevel;
    HRESULT(STDMETHODCALLTYPE* CreateUri)(void*, HSTRING, void**);
};
struct IPackageManagerRegAbi {
    void* qi; void* addref; void* release;
    void* GetIids; void* GetRuntimeClassName; void* GetTrustLevel;
    void* AddPackageAsync; void* UpdatePackageAsync; void* RemovePackageAsync;
    void* StagePackageAsync;
    HRESULT(STDMETHODCALLTYPE* RegisterPackageAsync)(void*, void*, void*, int, void**);
};
struct IAsyncOpAbi2 {
    void* qi; void* addref; void* release;
    void* GetIids; void* GetRuntimeClassName; void* GetTrustLevel;
    void* get_Progress; void* put_Progress; void* get_Completed; void* put_Completed;
    HRESULT(STDMETHODCALLTYPE* GetResults)(void*, void**);
    HRESULT(STDMETHODCALLTYPE* get_Status)(void*, int*);
    HRESULT(STDMETHODCALLTYPE* get_ErrorCode)(void*, HRESULT*);
    HRESULT(STDMETHODCALLTYPE* Cancel)(void*);
};

bool registerManifestNative(const std::wstring& manifestPath, std::wstring& status) {
    static HRESULT initHr = E_FAIL;
    if (initHr == E_FAIL) {
        initHr = RoInitialize(RO_INIT_MULTITHREADED);
        if (initHr == RPC_E_CHANGED_MODE) initHr = S_OK;
    }
    if (FAILED(initHr)) { status = L"RoInitialize failed"; return false; }
    auto mkString = [](const wchar_t* s, HSTRING& h) {
        return SUCCEEDED(WindowsCreateString(s, (UINT32)wcslen(s), &h));
    };
    // Uri for the manifest path.
    void* uri = nullptr;
    {
        HSTRING cls = nullptr;
        if (!mkString(L"Windows.Foundation.Uri", cls)) { status = L"WindowsCreateString"; return false; }
        static const GUID IID_IUriFactory = {0x44a9796f, 0x723e, 0x4fdf,
                                             {0xa2, 0x18, 0x03, 0x3e, 0x75, 0xb0, 0xc8, 0x4a}};
        IUriFactoryAbi* fac = nullptr;
        HRESULT hr = RoGetActivationFactory(cls, IID_IUriFactory, (void**)&fac);
        WindowsDeleteString(cls);
        if (FAILED(hr) || !fac) { status = format(L"Uri factory 0x%08lX", (unsigned long)hr); return false; }
        HSTRING pathH = nullptr;
        mkString(manifestPath.c_str(), pathH);
        hr = fac->CreateUri(fac, pathH, &uri);
        WindowsDeleteString(pathH);
        ((IInspectableAbi2*)fac)->Release(fac);
        if (FAILED(hr) || !uri) { status = format(L"CreateUri 0x%08lX", (unsigned long)hr); return false; }
    }
    // PackageManager instance.
    IPackageManagerRegAbi* pm = nullptr;
    {
        HSTRING cls = nullptr;
        mkString(L"Windows.Management.Deployment.PackageManager", cls);
        static const GUID IID_IActFac = {0x00000035, 0x0000, 0x0000,
                                         {0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46}};
        IActivationFactoryAbi2* fac = nullptr;
        HRESULT hr = RoGetActivationFactory(cls, IID_IActFac, (void**)&fac);
        WindowsDeleteString(cls);
        if (FAILED(hr) || !fac) {
            ((IInspectableAbi2*)uri)->Release(uri);
            status = format(L"PackageManager factory 0x%08lX", (unsigned long)hr);
            return false;
        }
        void* inst = nullptr;
        hr = fac->ActivateInstance(fac, &inst);
        ((IInspectableAbi2*)fac)->Release(fac);
        if (FAILED(hr) || !inst) {
            ((IInspectableAbi2*)uri)->Release(uri);
            status = format(L"ActivateInstance 0x%08lX", (unsigned long)hr);
            return false;
        }
        static const GUID IID_IPM = {0x9a7d4b65, 0x5e8f, 0x4fc7,
                                     {0xa2, 0xe5, 0x7f, 0x69, 0x25, 0xcb, 0x8b, 0x53}};
        hr = ((IInspectableAbi2*)inst)->QueryInterface(inst, IID_IPM, (void**)&pm);
        ((IInspectableAbi2*)inst)->Release(inst);
        if (FAILED(hr) || !pm) {
            ((IInspectableAbi2*)uri)->Release(uri);
            status = format(L"QueryInterface(IPackageManager) 0x%08lX", (unsigned long)hr);
            return false;
        }
    }
    void* op = nullptr;
    // DeploymentOptions: 0 = None (== Add-AppxPackage -Register -DisableDevelopmentMode).
    HRESULT hr = pm->RegisterPackageAsync(pm, uri, nullptr, 0, &op);
    ((IInspectableAbi2*)uri)->Release(uri);
    ((IInspectableAbi2*)pm)->Release(pm);
    if (FAILED(hr) || !op) {
        status = format(L"RegisterPackageAsync 0x%08lX", (unsigned long)hr);
        return false;
    }
    auto* a = (IAsyncOpAbi2*)op;
    bool ok = false;
    for (int waited = 0; waited < 120000; waited += 250) {
        if (cancelRequested()) { a->Cancel(a); status = L"cancelled"; break; }
        int st = -1;
        if (FAILED(a->get_Status(a, &st))) { status = L"get_Status failed"; break; }
        if (st == 1) { ok = true; status = L"registered"; break; }       // Completed
        if (st == 2) { status = L"deployment cancelled by Windows"; break; }
        if (st == 3) {
            HRESULT ec = E_FAIL;
            a->get_ErrorCode(a, &ec);
            status = format(L"deployment error 0x%08lX", (unsigned long)ec);
            break;
        }
        Sleep(250);
    }
    if (!ok && status.empty()) status = L"timed out waiting for deployment";
    ((IInspectableAbi2*)op)->Release(op);
    return ok;
}

} // namespace

std::vector<CentreRow> scanAppRestore(const Manifest& m, const LogFn& log) {
    lowerThreadPriority();
    auto apps = collectApps(m);
    std::vector<CentreRow> rows;
    int installed = 0, staged = 0, prov = 0, gone = 0;
    for (const auto& c : apps) {
        CentreRow r;
        r.id = c.name;
        r.c1 = c.name;
        r.c2 = c.state;
        r.c3 = c.state == L"installed" ? L"already installed"
               : c.state == L"staged" ? L"re-register from staged files"
               : c.state == L"provisioned" ? L"provisioned; registers at next logon / re-register"
                                           : L"files gone - Microsoft Store / winget only";
        r.c4 = c.fullName;
        r.detail = c.source + (c.manifest.empty() ? L"" : L"\n" + c.manifest);
        r.actionable = (c.state == L"staged" || c.state == L"provisioned");
        r.checked = false;
        if (c.state == L"installed") ++installed;
        else if (c.state == L"staged") ++staged;
        else if (c.state == L"provisioned") ++prov;
        else ++gone;
        rows.push_back(r);
    }
    log.info(format(L"app-restore scan: %d known tile app(s): %d installed, %d staged "
                    L"(re-registerable), %d provisioned, %d gone (Store/winget only)%s",
                    (int)rows.size(), installed, staged, prov, gone,
                    isAdmin() ? L"" : L" - not elevated: WindowsApps payloads may be hidden"));
    return rows;
}

int restoreApps(const Manifest& m, const std::vector<std::wstring>& ids, bool all,
                bool dryRun, Journal* j, const LogFn& log) {
    lowerThreadPriority();
    auto apps = collectApps(m);
    std::set<std::wstring> want;
    for (const auto& id : ids) want.insert(lower(id));
    int done = 0, failed = 0, skipped = 0;
    for (const auto& c : apps) {
        if (cancelRequested()) { log.warn(L"app-restore: cancelled"); break; }
        bool picked = all ? (c.state == L"staged" || c.state == L"provisioned")
                          : want.count(lower(c.name)) > 0;
        if (!picked) continue;
        if (c.state == L"installed") { log.info(L"  " + c.name + L": already installed"); ++skipped; continue; }
        if (c.state == L"gone" || c.manifest.empty()) {
            log.warn(L"  " + c.name + L": package files are gone - only the Microsoft Store "
                     L"or winget can bring it back (see --store-recovery)");
            ++failed;
            continue;
        }
        if (dryRun) {
            log.info(L"  dry-run: would re-register " + c.name + L" from " + c.manifest);
            ++done;
            continue;
        }
        log.info(L"  restoring " + c.name + L" (re-registering staged package)...");
        std::wstring st;
        bool ok = registerManifestNative(c.manifest, st);
        if (!ok) {
            // Fallback: the inbox PowerShell cmdlet does the same registration.
            log.warn(L"  native register failed (" + st + L") - trying Add-AppxPackage");
            std::wstring out;
            std::wstring cmd = toolQ(L"powershell.exe") +
                L" -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "
                L"\"Add-AppxPackage -DisableDevelopmentMode -Register '\"" + c.manifest + L"\"'\"";
            int rc = runCapture(cmd, out, log, L"Add-AppxPackage registration");
            logTail(out, log, 8);
            ok = (rc == 0);
            st = ok ? L"registered via Add-AppxPackage" : format(L"Add-AppxPackage exit %d", rc);
        }
        if (ok) {
            ++done;
            log.info(L"  ok: " + c.name + L" " + st);
            if (j) j->add({L"appxrestore", c.fullName, c.manifest, L"", L""});
        } else {
            ++failed;
            log.err(L"  FAIL: " + c.name + L" - " + st);
        }
        yieldBetweenActions();
    }
    log.info(format(L"app-restore: restored=%d failed=%d skipped=%d%s", done, failed, skipped,
                    dryRun ? L" (dry-run)" : L""));
    return failed ? 3 : 0;
}

int storeRecovery(bool dryRun, const LogFn& log) {
    lowerThreadPriority();
    log.info(L"store-recovery: Microsoft Store / winget path for packages whose files are gone");
    auto appsState = [&](const wchar_t* base) {
        for (const auto& full : regSubkeys(
                 L"HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Appx\\AppxAllUserStore\\"
                 L"Applications"))
            if (lower(pkgBaseName(full)) == lower(base)) return true;
        return false;
    };
    bool storeOk = appsState(L"Microsoft.WindowsStore");
    bool wingetOk = appsState(L"Microsoft.DesktopAppInstaller") ||
                    fileExists(expandEnv(L"%LOCALAPPDATA%\\Microsoft\\WindowsApps\\winget.exe"));
    log.info(format(L"  Microsoft Store: %s", storeOk ? L"installed" : L"MISSING"));
    log.info(format(L"  App Installer / winget: %s", wingetOk ? L"installed" : L"MISSING"));
    if (storeOk && wingetOk) {
        log.info(L"  both present: reinstall missing tile apps from the Store, or "
                 L"'winget install <id>' / 'winget source reset --force' if sources broke");
        return 0;
    }
    if (dryRun) {
        log.info(L"  dry-run: would (1) re-register staged Store/AppInstaller manifests if "
                 L"present, (2) wsreset.exe to clear the Store cache, (3) DISM check for "
                 L"the DesktopAppInstaller feature-on-demand");
        return 0;
    }
    if (!isAdmin()) { log.err(L"store-recovery: needs administrator rights"); return 2; }
    // 1) Re-register any staged Store / AppInstaller payload.
    Manifest empty;
    int rc = restoreApps(empty, {L"Microsoft.WindowsStore", L"Microsoft.DesktopAppInstaller",
                                  L"Microsoft.StorePurchaseApp"},
                         false, false, nullptr, log);
    // 2) wsreset clears a wedged Store cache.
    std::wstring out;
    runCapture(toolQ(L"wsreset.exe"), out, log, L"wsreset Store cache reset");
    log.info(L"  wsreset done");
    if (!wingetOk) {
        log.warn(L"  winget still missing: install 'App Installer' from the Store, or the "
                 L"DesktopAppInstaller MSIX bundle from Microsoft; AtlasKit does not download "
                 L"packages itself (no network fetches)");
    }
    return rc;
}

// ---- 2. Startup manager ----------------------------------------------------
namespace {

// StartupApproved state (Task Manager parity): first byte 2=enabled, 3=disabled.
bool startupApprovedDisabled(const std::wstring& hive, const std::wstring& name) {
    std::wstring key = hive + L"\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\"
                              L"StartupApproved\\Run";
    for (const auto& v : regValues(key))
        if (lower(v.name) == lower(name) && !v.data.empty())
            return v.data[0] == 3;
    return false;
}

std::vector<std::wstring> parseCsvLine(const std::wstring& line) {
    std::vector<std::wstring> out;
    std::wstring cur;
    bool inQ = false;
    for (size_t i = 0; i < line.size(); ++i) {
        wchar_t c = line[i];
        if (inQ) {
            if (c == L'"') {
                if (i + 1 < line.size() && line[i + 1] == L'"') { cur += L'"'; ++i; }
                else inQ = false;
            } else cur += c;
        } else if (c == L'"') inQ = true;
        else if (c == L',') { out.push_back(cur); cur.clear(); }
        else cur += c;
    }
    out.push_back(cur);
    return out;
}

struct TaskRow { std::wstring name, schedule, run, status; };
std::vector<TaskRow> logonTasks(const LogFn& log) {
    std::vector<TaskRow> out;
    std::wstring text;
    int rc = runCapture(toolQ(L"schtasks.exe") + L" /query /fo CSV /v", text, log,
                        L"Task Scheduler enumeration");
    if (rc != 0) return out;
    std::vector<std::wstring> header;
    for (const auto& line : split(text, L'\n')) {
        std::wstring t = trim(line);
        if (t.empty()) continue;
        auto cols = parseCsvLine(t);
        if (!cols.empty() && lower(cols[0]) == L"hostname") { header = cols; continue; }
        if (header.empty() || cols.size() < header.size()) continue;
        auto col = [&](const wchar_t* name) {
            for (size_t i = 0; i < header.size(); ++i)
                if (lower(trim(header[i])) == lower(name)) return trim(cols[i]);
            return std::wstring();
        };
        std::wstring sched = col(L"Schedule Type");
        std::wstring ls = lower(sched);
        if (ls.find(L"logon") == std::wstring::npos && ls.find(L"startup") == std::wstring::npos &&
            ls.find(L"boot") == std::wstring::npos)
            continue;
        TaskRow tr;
        tr.name = col(L"TaskName");
        tr.schedule = sched;
        tr.run = col(L"Task To Run");
        tr.status = col(L"Status");
        if (!tr.name.empty()) out.push_back(tr);
        if (cancelRequested()) break;
    }
    return out;
}

} // namespace

std::vector<CentreRow> scanStartup(const LogFn& log) {
    lowerThreadPriority();
    std::vector<CentreRow> rows;
    // Registry + folder entries via the existing autoruns scanner (extended here
    // with StartupApproved state, publisher, and file-exists detail).
    for (const auto& e : scanAutoruns()) {
        if (e.category == L"ShellExt") continue;  // context-menu centre owns those
        CentreRow r;
        r.id = e.id;
        r.c1 = e.name;
        r.c2 = e.category + (e.disabled ? L" (disabled)" : L"");
        std::wstring exe = exeFromCommand(e.command);
        bool exists = !exe.empty() && fileExists(exe);
        bool tmDisabled = false;
        if (e.category == L"Run" || e.category == L"RunOnce") {
            std::wstring hive = iStartsWith(e.location, L"HKCU") ? L"HKCU" : L"HKLM";
            tmDisabled = startupApprovedDisabled(hive, e.name);
        }
        r.c3 = e.disabled || tmDisabled ? L"disabled" : L"enabled";
        if (tmDisabled && !e.disabled) r.c3 = L"disabled (Task Manager)";
        r.c4 = e.command;
        std::wstring pub = exists ? filePublisher(exe) : L"";
        r.detail = e.location + L"\n" + e.command +
                   (exe.empty() ? L"" : L"\nExe: " + exe + (exists ? L"" : L"  [MISSING]")) +
                   (pub.empty() ? L"" : L"\nPublisher: " + pub);
        r.checked = false;
        rows.push_back(r);
    }
    // Disabled Startup-folder items (moved aside by the toggle above).
    for (const wchar_t* base : {L"%APPDATA%\\Microsoft\\Windows\\Start Menu\\Programs",
                                L"%PROGRAMDATA%\\Microsoft\\Windows\\Start Menu\\Programs"}) {
        std::wstring dir = expandEnv(base) + L"\\StartupDisabled";
        WIN32_FIND_DATAW fd{};
        HANDLE h = FindFirstFileW((dir + L"\\*").c_str(), &fd);
        if (h == INVALID_HANDLE_VALUE) continue;
        do {
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
            if (_wcsicmp(fd.cFileName, L"desktop.ini") == 0) continue;
            CentreRow r;
            r.id = std::wstring(L"StartupDisabled:") + fd.cFileName;
            r.c1 = fd.cFileName;
            r.c2 = L"StartupFolder (disabled)";
            r.c3 = L"disabled";
            r.c4 = dir + L"\\" + fd.cFileName;
            r.detail = dir + L"\\" + fd.cFileName;
            rows.push_back(r);
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }
    // Logon/boot scheduled tasks.
    for (const auto& t : logonTasks(log)) {
        CentreRow r;
        r.id = L"Task:" + t.name;
        r.c1 = t.name;
        r.c2 = L"ScheduledTask (" + t.schedule + L")";
        r.c3 = lower(t.status) == L"disabled" ? L"disabled" : L"enabled";
        r.c4 = t.run;
        std::wstring exe = exeFromCommand(t.run);
        r.detail = L"Task Scheduler: " + t.name + L"\n" + t.run +
                   (exe.empty() ? L"" : L"\nExe: " + exe +
                    (fileExists(exe) ? L"" : L"  [MISSING]"));
        rows.push_back(r);
    }
    // Auto-start services summary (report rows; toggling lives in svc presets).
    {
        SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ENUMERATE_SERVICE);
        if (scm) {
            DWORD need = 0, count = 0, resume = 0;
            EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_STATE_ALL,
                                  nullptr, 0, &need, &count, &resume, nullptr);
            std::vector<BYTE> buf(need ? need : 65536);
            if (EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_STATE_ALL,
                                      buf.data(), (DWORD)buf.size(), &need, &count, &resume,
                                      nullptr)) {
                auto* svcs = (ENUM_SERVICE_STATUS_PROCESSW*)buf.data();
                int autoCount = 0;
                for (DWORD i = 0; i < count; ++i) {
                    std::wstring start, state;
                    if (!queryService(svcs[i].lpServiceName, start, state)) continue;
                    if (start != L"auto") continue;
                    ++autoCount;
                    CentreRow r;
                    r.id = std::wstring(L"Service:") + svcs[i].lpServiceName;
                    r.c1 = svcs[i].lpServiceName;
                    r.c2 = L"Service (auto-start)";
                    r.c3 = state;
                    r.c4 = svcs[i].lpDisplayName ? svcs[i].lpDisplayName : L"";
                    r.detail = L"Auto-start service. Change start type via Services "
                               L"configurator / svc presets, not here.";
                    r.actionable = false;
                    rows.push_back(r);
                    if (cancelRequested()) break;
                }
                log.info(format(L"startup scan: %d auto-start service(s) listed report-only",
                                autoCount));
            }
            CloseServiceHandle(scm);
        }
    }
    log.info(format(L"startup scan: %d entr(ies) total", (int)rows.size()));
    return rows;
}

bool setStartupEnabled(const std::wstring& selector, bool enable, bool dryRun,
                       Journal* j, std::wstring& status) {
    std::wstring sel = trim(selector);
    if (iStartsWith(sel, L"Task:")) {
        std::wstring task = sel.substr(5);
        if (dryRun) {
            status = format(L"dry-run: would %s scheduled task %s",
                            enable ? L"enable" : L"disable", task.c_str());
            return true;
        }
        LogFn quiet;
        std::wstring out;
        int rc = runCapture(toolQ(L"schtasks.exe") + L" /change /tn \"" + task + L"\" " +
                                (enable ? L"/enable" : L"/disable"),
                            out, quiet, L"Task Scheduler change");
        if (rc != 0) { status = L"schtasks exit " + std::to_wstring(rc) + L": " + trim(out); return false; }
        if (j) j->add({L"taskstate", task, enable ? L"disabled" : L"enabled", L"", L""});
        status = format(L"%s scheduled task %s", enable ? L"enabled" : L"disabled", task.c_str());
        return true;
    }
    if (iStartsWith(sel, L"Service:")) {
        status = L"services are report-only here - use the Services configurator";
        return false;
    }
    if (iStartsWith(sel, L"StartupDisabled:")) {
        if (!enable) { status = L"already disabled"; return true; }
        std::wstring name = sel.substr(16);
        for (const wchar_t* base : {L"%APPDATA%\\Microsoft\\Windows\\Start Menu\\Programs",
                                    L"%PROGRAMDATA%\\Microsoft\\Windows\\Start Menu\\Programs"}) {
            std::wstring src = expandEnv(base) + L"\\StartupDisabled\\" + name;
            if (!fileExists(src)) continue;
            std::wstring dst = expandEnv(base) + L"\\Startup\\" + name;
            if (dryRun) { status = L"dry-run: would move " + src + L" -> " + dst; return true; }
            ensureDir(expandEnv(base) + L"\\Startup");
            if (!MoveFileExW(src.c_str(), dst.c_str(), MOVEFILE_COPY_ALLOWED)) {
                status = L"move failed: " + strerr(GetLastError());
                return false;
            }
            if (j) j->add({L"filemove", dst, src, L"", L""});
            status = L"enabled startup item " + name;
            return true;
        }
        status = L"disabled startup item not found: " + name;
        return false;
    }
    // Registry / folder entries via autoruns machinery (exact id match first).
    auto items = scanAutoruns();
    const AutorunEntry* hit = nullptr;
    for (const auto& e : items)
        if (lower(e.id) == lower(sel)) { hit = &e; break; }
    if (!hit) { status = L"startup entry not found: " + sel; return false; }
    if (hit->category == L"StartupFolder") {
        // Reversible folder toggle: move to/from a StartupDisabled sibling folder.
        std::wstring dir = hit->location;
        std::wstring parent = dir.substr(0, dir.find_last_of(L'\\'));
        std::wstring disabledDir = parent + L"\\StartupDisabled";
        bool currentlyDisabled = iEndsWith(dir, L"\\StartupDisabled");
        if (enable == !currentlyDisabled) { status = L"already in that state"; return true; }
        std::wstring src = dir + L"\\" + hit->name;
        std::wstring dst = (enable ? parent + L"\\Startup" : disabledDir) + L"\\" + hit->name;
        if (dryRun) { status = L"dry-run: would move " + src + L" -> " + dst; return true; }
        ensureDir(enable ? parent + L"\\Startup" : disabledDir);
        if (!MoveFileExW(src.c_str(), dst.c_str(), MOVEFILE_COPY_ALLOWED)) {
            status = L"move failed: " + strerr(GetLastError());
            return false;
        }
        if (j) j->add({L"filemove", dst, src, L"", L""});
        status = format(L"%s startup item %s", enable ? L"enabled" : L"disabled",
                        hit->name.c_str());
        return true;
    }
    if (enable) {
        if (!hit->disabled) {
            // May be Task-Manager-disabled via StartupApproved: clear that flag.
            std::wstring hive = iStartsWith(hit->location, L"HKCU") ? L"HKCU" : L"HKLM";
            if (startupApprovedDisabled(hive, hit->name)) {
                if (dryRun) { status = L"dry-run: would clear StartupApproved disable"; return true; }
                std::wstring key = hive + L"\\Software\\Microsoft\\Windows\\CurrentVersion\\"
                                          L"Explorer\\StartupApproved\\Run";
                std::wstring st;
                bool ok = regWrite(key, hit->name, L"delete", L"", j, st);
                status = ok ? L"enabled (cleared Task Manager disable)" : st;
                return ok;
            }
            status = L"already enabled";
            return true;
        }
        return restoreAutorun(hit->id, dryRun, L"", status);
    }
    if (hit->disabled) { status = L"already disabled"; return true; }
    return disableAutorun(hit->id, dryRun, L"", j, status);
}

bool addStartupEntry(const std::wstring& name, const std::wstring& command, bool elevated,
                     int delaySecs, bool dryRun, Journal* j, std::wstring& status) {
    if (trim(name).empty() || trim(command).empty()) {
        status = L"name and command are required";
        return false;
    }
    if (!elevated) {
        std::wstring key = L"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run";
        if (dryRun) { status = L"dry-run: would add Run value '" + name + L"' = " + command; return true; }
        return regWrite(key, name, L"sz", command, j, status);
    }
    // Elevated: logon scheduled task with highest privileges (+ optional delay).
    std::wstring task = L"\\AtlasKit\\Startup-" + name;
    std::wstring cmd = toolQ(L"schtasks.exe") + L" /create /f /tn \"" + task +
                       L"\" /sc onlogon /rl highest /tr \"" + command + L"\"";
    if (delaySecs > 0) {
        int mm = delaySecs / 60, ss = delaySecs % 60;
        cmd += format(L" /delay %04d:%02d", mm, ss);
    }
    if (dryRun) { status = L"dry-run: would create elevated logon task " + task; return true; }
    LogFn quiet;
    std::wstring out;
    int rc = runCapture(cmd, out, quiet, L"Task Scheduler create");
    if (rc != 0) { status = L"schtasks exit " + std::to_wstring(rc) + L": " + trim(out); return false; }
    if (j) j->add({L"taskdel", task, L"", L"", L""});
    status = L"created elevated logon task " + task +
             (delaySecs > 0 ? format(L" (delay %d s)", delaySecs) : L"");
    return true;
}

bool jumpToStartupLocation(const std::wstring& selector, std::wstring& status) {
    std::wstring sel = trim(selector);
    if (iStartsWith(sel, L"Task:")) {
        HINSTANCE h = ShellExecuteW(nullptr, L"open", L"taskschd.msc", nullptr, nullptr,
                                    SW_SHOWNORMAL);
        status = (INT_PTR)h > 32 ? L"opened Task Scheduler" : L"could not open Task Scheduler";
        return (INT_PTR)h > 32;
    }
    auto items = scanAutoruns();
    for (const auto& e : items) {
        if (lower(e.id) != lower(sel)) continue;
        if (e.category == L"StartupFolder") {
            HINSTANCE h = ShellExecuteW(nullptr, L"open", L"explorer.exe",
                                        (L"/select,\"" + e.command + L"\"").c_str(), nullptr,
                                        SW_SHOWNORMAL);
            status = (INT_PTR)h > 32 ? L"opened Startup folder" : L"could not open Explorer";
            return (INT_PTR)h > 32;
        }
        // Registry: point regedit at the key via LastKey, then launch it.
        std::wstring full = e.location;
        std::wstring st;
        regWrite(L"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Applets\\Regedit",
                 L"LastKey", L"sz",
                 (iStartsWith(full, L"HKCU") ? L"Computer\\HKEY_CURRENT_USER" + full.substr(4)
                                             : L"Computer\\HKEY_LOCAL_MACHINE" + full.substr(4)),
                 nullptr, st);
        HINSTANCE h = ShellExecuteW(nullptr, L"open", L"regedit.exe", nullptr, nullptr,
                                    SW_SHOWNORMAL);
        status = (INT_PTR)h > 32 ? L"opened Registry Editor at " + full
                                 : L"could not open Registry Editor";
        return (INT_PTR)h > 32;
    }
    status = L"startup entry not found: " + sel;
    return false;
}

// ---- 3. Cleanup centre -----------------------------------------------------
namespace {

struct CleanCat {
    std::wstring id, title;
    std::vector<std::wstring> paths;  // env-expanded at scan time
    bool reportOnly = false;          // measure only, never delete here
    bool safeAuto = false;            // included in silent /clean
    std::wstring note;
};

std::vector<CleanCat> cleanCats() {
    std::vector<CleanCat> cats;
    auto add = [&](const wchar_t* id, const wchar_t* title,
                   std::vector<std::wstring> paths, bool safeAuto,
                   const wchar_t* note, bool reportOnly = false) {
        CleanCat c; c.id = id; c.title = title; c.paths = paths;
        c.safeAuto = safeAuto; c.note = note; c.reportOnly = reportOnly;
        cats.push_back(c);
    };
    add(L"temp-user", L"User Temp files", {L"%TEMP%"}, true, L"per-user %TEMP% contents");
    add(L"temp-windows", L"Windows Temp files", {L"%WINDIR%\\Temp"}, true, L"system temp");
    add(L"wu-download", L"Windows Update download cache",
        {L"%WINDIR%\\SoftwareDistribution\\Download"}, true,
        L"downloaded update payloads (re-downloaded if needed)");
    add(L"delivery-opt", L"Delivery Optimization cache",
        {L"%WINDIR%\\SoftwareDistribution\\DeliveryOptimization\\Cache",
         L"%ProgramData%\\Microsoft\\Windows\\DeliveryOptimization\\Cache"},
        true, L"peer/update delivery cache");
    add(L"shader-dx", L"DirectX shader cache",
        {L"%LOCALAPPDATA%\\D3DSCache"}, true, L"rebuilt on demand");
    add(L"shader-nvidia", L"NVIDIA shader caches",
        {L"%LOCALAPPDATA%\\NVIDIA\\DXCache", L"%LOCALAPPDATA%\\NVIDIA\\GLCache",
         L"%ProgramData%\\NVIDIA Corporation\\NV_Cache"},
        true, L"rebuilt on demand");
    add(L"shader-amd", L"AMD shader caches",
        {L"%LOCALAPPDATA%\\AMD\\DxCache", L"%LOCALAPPDATA%\\AMD\\DxcCache",
         L"%LOCALAPPDATA%\\AMD\\GLCache"},
        true, L"rebuilt on demand");
    add(L"shader-intel", L"Intel shader cache",
        {L"%LOCALAPPDATA%\\Intel\\ShaderCache"}, true, L"rebuilt on demand");
    add(L"thumb-icon", L"Thumbnail & icon caches",
        {L"%LOCALAPPDATA%\\Microsoft\\Windows\\Explorer"}, false,
        L"thumbcache_*.db / iconcache_*.db only; Explorer rebuilds them");
    add(L"font-cache", L"Font cache",
        {L"%WINDIR%\\ServiceProfiles\\LocalService\\AppData\\Local\\FontCache"}, false,
        L"rebuilt by the FontCache service");
    add(L"wer", L"Error reports (WER)",
        {L"%ProgramData%\\Microsoft\\Windows\\WER\\ReportArchive",
         L"%ProgramData%\\Microsoft\\Windows\\WER\\ReportQueue",
         L"%LOCALAPPDATA%\\Microsoft\\Windows\\WER"},
        true, L"queued/archived crash reports");
    add(L"crash-dumps", L"Crash dumps",
        {L"%LOCALAPPDATA%\\CrashDumps", L"%WINDIR%\\Minidump"}, false,
        L"app crash dumps + kernel minidumps (memory.dmp itself is left alone)");
    add(L"recycle-bin", L"Recycle Bin (all drives)", {}, false,
        L"empties every drive's Recycle Bin - gone for good");
    add(L"browser-edge", L"Microsoft Edge cache (opt-in)",
        {L"%LOCALAPPDATA%\\Microsoft\\Edge\\User Data\\Default\\Cache"}, false,
        L"browser cache only, not history/passwords");
    add(L"browser-chrome", L"Google Chrome cache (opt-in)",
        {L"%LOCALAPPDATA%\\Google\\Chrome\\User Data\\Default\\Cache"}, false,
        L"browser cache only, not history/passwords");
    add(L"browser-firefox", L"Firefox cache (opt-in)",
        {L"%LOCALAPPDATA%\\Mozilla\\Firefox\\Profiles"}, false,
        L"cache2 folders under each profile");
    add(L"windows-old", L"Windows.old (report only)", {}, false,
        L"previous Windows install; remove via Settings > Storage or Disk Cleanup",
        true);
    add(L"component-store", L"Component store WinSxS (report only)",
        {L"%WINDIR%\\WinSxS"}, false,
        L"size includes hardlinks shared with the live system; reclaim via "
        L"--clean-caches --dism-cleanup (DISM StartComponentCleanup)", true);
    return cats;
}

void measureCat(const CleanCat& c, ULONGLONG& bytes, int& files) {
    bytes = 0; files = 0;
    if (c.id == L"recycle-bin") {
        SHQUERYRBINFO info{};
        info.cbSize = sizeof(info);
        if (SUCCEEDED(SHQueryRecycleBinW(nullptr, &info))) {
            bytes = (ULONGLONG)info.i64Size;
            files = (int)info.i64NumItems;
        }
        return;
    }
    if (c.id == L"windows-old") {
        wchar_t win[MAX_PATH] = {0};
        GetWindowsDirectoryW(win, MAX_PATH);
        std::wstring root = std::wstring(win).substr(0, 3) + L"Windows.old";
        if (dirExists(root)) measureTree(root, bytes, files);
        return;
    }
    for (const auto& p0 : c.paths) {
        std::wstring p = expandEnv(p0);
        if (c.id == L"thumb-icon") {
            // Only the cache DB files, not the whole Explorer folder.
            WIN32_FIND_DATAW fd{};
            HANDLE h = FindFirstFileW((p + L"\\*cache_*.db").c_str(), &fd);
            if (h != INVALID_HANDLE_VALUE) {
                do {
                    if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
                    ++files;
                    bytes += ((ULONGLONG)fd.nFileSizeHigh << 32) | fd.nFileSizeLow;
                } while (FindNextFileW(h, &fd));
                FindClose(h);
            }
            continue;
        }
        if (c.id == L"browser-firefox") {
            WIN32_FIND_DATAW fd{};
            HANDLE h = FindFirstFileW((p + L"\\*").c_str(), &fd);
            if (h != INVALID_HANDLE_VALUE) {
                do {
                    if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
                    std::wstring cache = p + L"\\" + fd.cFileName + L"\\cache2";
                    if (dirExists(cache)) measureTree(cache, bytes, files);
                } while (FindNextFileW(h, &fd) && !cancelRequested());
                FindClose(h);
            }
            continue;
        }
        if (dirExists(p)) measureTree(p, bytes, files);
    }
}

} // namespace

std::vector<CentreRow> scanCleanupCentre(const LogFn& log) {
    lowerThreadPriority();
    std::vector<CentreRow> rows;
    ULONGLONG total = 0;
    for (const auto& c : cleanCats()) {
        if (cancelRequested()) { log.warn(L"cleanup scan: cancelled"); break; }
        ULONGLONG bytes = 0; int files = 0;
        measureCat(c, bytes, files);
        CentreRow r;
        r.id = c.id;
        r.c1 = c.title;
        r.c2 = fmtBytes(bytes);
        r.c3 = format(L"%d file(s)", files);
        r.c4 = c.reportOnly ? L"report only" : (c.safeAuto ? L"safe (in /clean)" : L"opt-in");
        r.detail = c.note;
        for (const auto& p : c.paths) r.detail += L"\n" + expandEnv(p);
        r.bytes = bytes;
        r.actionable = !c.reportOnly;
        r.checked = c.safeAuto && bytes > 0;
        if (!c.reportOnly) total += bytes;
        rows.push_back(r);
        log.info(format(L"  %-38s %10s  %d file(s)%s", c.title.c_str(),
                        fmtBytes(bytes).c_str(), files,
                        c.reportOnly ? L"  [report only]" : L""));
    }
    log.info(format(L"cleanup centre: %s reclaimable across ticked-safe categories "
                    L"(report-only sizes excluded)", fmtBytes(total).c_str()));
    return rows;
}

int cleanCleanupCentre(const std::vector<std::wstring>& ids, bool dryRun,
                       Journal* j, const LogFn& log) {
    lowerThreadPriority();
    std::set<std::wstring> want;
    for (const auto& id : ids) want.insert(lower(id));
    int catsDone = 0, filesDeleted = 0;
    ULONGLONG freed = 0;
    for (const auto& c : cleanCats()) {
        if (cancelRequested()) { log.warn(L"cleanup: cancelled - partial"); break; }
        if (!want.count(lower(c.id))) continue;
        if (c.reportOnly) {
            log.warn(L"  " + c.title + L": report-only category, nothing deleted");
            continue;
        }
        ULONGLONG bytes = 0; int files = 0;
        measureCat(c, bytes, files);
        if (dryRun) {
            log.info(format(L"  dry-run: %s would free %s (%d file(s))", c.title.c_str(),
                            fmtBytes(bytes).c_str(), files));
            ++catsDone;
            continue;
        }
        log.info(format(L"  cleaning %s (%s)...", c.title.c_str(), fmtBytes(bytes).c_str()));
        ULONGLONG catFreed = 0;
        int catFiles = 0;
        if (c.id == L"recycle-bin") {
            HRESULT hr = SHEmptyRecycleBinW(nullptr, nullptr,
                                            SHERB_NOCONFIRMATION | SHERB_NOPROGRESSUI |
                                                SHERB_NOSOUND);
            if (SUCCEEDED(hr)) { catFreed = bytes; catFiles = files; }
            else log.warn(L"    Recycle Bin empty failed (may already be empty)");
        } else if (c.id == L"thumb-icon") {
            std::wstring p = expandEnv(c.paths[0]);
            WIN32_FIND_DATAW fd{};
            HANDLE h = FindFirstFileW((p + L"\\*cache_*.db").c_str(), &fd);
            if (h != INVALID_HANDLE_VALUE) {
                do {
                    if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
                    std::wstring full = p + L"\\" + fd.cFileName;
                    ULONGLONG sz = ((ULONGLONG)fd.nFileSizeHigh << 32) | fd.nFileSizeLow;
                    if (DeleteFileW(full.c_str())) { ++catFiles; catFreed += sz; }
                    else log.warn(L"    locked (Explorer running): " + std::wstring(fd.cFileName) +
                                  L" - skipped");
                } while (FindNextFileW(h, &fd) && !cancelRequested());
                FindClose(h);
            }
        } else if (c.id == L"browser-firefox") {
            std::wstring p = expandEnv(c.paths[0]);
            WIN32_FIND_DATAW fd{};
            HANDLE h = FindFirstFileW((p + L"\\*").c_str(), &fd);
            if (h != INVALID_HANDLE_VALUE) {
                do {
                    if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
                    std::wstring cache = p + L"\\" + fd.cFileName + L"\\cache2";
                    if (dirExists(cache)) catFiles += deleteTreeContents(cache, catFreed);
                } while (FindNextFileW(h, &fd) && !cancelRequested());
                FindClose(h);
            }
        } else {
            for (const auto& p0 : c.paths) {
                std::wstring p = expandEnv(p0);
                // Allow-list discipline: only the named cache roots, never a drive
                // root or a system folder itself.
                std::wstring why;
                if (p.size() <= 3 || lower(p) == lower(expandEnv(L"%WINDIR%")) ||
                    lower(p) == lower(expandEnv(L"%ProgramFiles%"))) {
                    log.warn(L"    refusing unsafe cleanup root: " + p);
                    continue;
                }
                if (dirExists(p)) catFiles += deleteTreeContents(p, catFreed);
            }
        }
        ++catsDone;
        filesDeleted += catFiles;
        freed += catFreed;
        log.info(format(L"    freed %s (%d file(s) deleted)", fmtBytes(catFreed).c_str(),
                        catFiles));
        if (j) j->add({L"cleanup", c.id, format(L"%llu", (unsigned long long)catFreed),
                       format(L"%d", catFiles), L""});
        yieldBetweenActions();
    }
    log.info(format(L"cleanup centre: %d categor(ies), %d file(s), %s freed%s", catsDone,
                    filesDeleted, fmtBytes(freed).c_str(), dryRun ? L" (dry-run)" : L""));
    return 0;
}

// ---- 4. Registry orphan cleaner --------------------------------------------
namespace {

// True when a command/path string points at a file that does not exist.
// Conservative: env-expanded, quotes stripped, arguments ignored; anything
// ambiguous (relative name resolvable via PATH/System32, MSI product codes,
// rundll hosts) counts as existing so we never flag it.
bool pathMissing(const std::wstring& raw) {
    std::wstring exe = exeFromCommand(raw);
    if (exe.empty()) return false;
    if (exe.find(L':') == std::wstring::npos && exe.find(L'\\') == std::wstring::npos) {
        // Bare name: resolvable via System32 / PATH search.
        wchar_t buf[MAX_PATH];
        return SearchPathW(nullptr, exe.c_str(), nullptr, MAX_PATH, buf, nullptr) == 0;
    }
    if (fileExists(exe)) return false;
    // WOW6432 mirror: a 32-bit path under Program Files (x86) vs Program Files.
    return true;
}

struct Orphan {
    std::wstring kind;      // uninstall | apppath | muicache | com | shareddll
    std::wstring keyPath;   // full key containing the item
    std::wstring valueName; // empty = whole key is the orphan
    std::wstring label;
    std::wstring evidence;
};

std::vector<Orphan> collectOrphans() {
    std::vector<Orphan> out;
    // Uninstall entries whose uninstaller is gone.
    for (const wchar_t* root : {
             L"HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall",
             L"HKLM\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall",
             L"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall"}) {
        for (const auto& sub : regSubkeys(root)) {
            if (cancelRequested()) return out;
            std::wstring key = std::wstring(root) + L"\\" + sub;
            bool present = false;
            std::wstring un = regGet(key, L"UninstallString", present);
            if (!present || trim(un).empty()) continue;
            std::wstring lc = lower(un);
            if (lc.find(L"msiexec") != std::wstring::npos) continue;  // MSI: product-code based
            if (!pathMissing(un)) continue;
            std::wstring name = regGet(key, L"DisplayName", present);
            out.push_back({L"uninstall", key, L"",
                           name.empty() ? sub : name,
                           L"UninstallString target missing: " + un});
        }
    }
    // App Paths pointing at missing binaries.
    for (const wchar_t* root : {
             L"HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Paths",
             L"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\App Paths"}) {
        for (const auto& sub : regSubkeys(root)) {
            if (cancelRequested()) return out;
            std::wstring key = std::wstring(root) + L"\\" + sub;
            bool present = false;
            std::wstring def = regGet(key, L"", present);
            if (!present || trim(def).empty()) continue;
            if (!pathMissing(def)) continue;
            out.push_back({L"apppath", key, L"", sub, L"App Paths target missing: " + def});
        }
    }
    // MUI cache entries for missing binaries.
    {
        std::wstring key = L"HKCU\\Software\\Classes\\Local Settings\\Software\\Microsoft\\"
                           L"Windows\\Shell\\MuiCache";
        for (const auto& v : regValues(key)) {
            if (cancelRequested()) return out;
            std::wstring name = v.name;
            // Names look like C:\path\app.exe.FriendlyAppName / .ApplicationCompany
            std::wstring lc = lower(name);
            size_t e = lc.rfind(L".exe");
            if (e == std::wstring::npos) continue;
            std::wstring exe = name.substr(0, e + 4);
            if (fileExists(expandEnv(exe))) continue;
            out.push_back({L"muicache", key, name, exe, L"MUI cache for missing binary"});
        }
    }
    // Dead COM InprocServer32 paths (HKCR\CLSID\{...}\InprocServer32 default).
    {
        std::wstring root = L"HKCR\\CLSID";
        int scanned = 0;
        for (const auto& clsid : regSubkeys(root)) {
            if (cancelRequested()) return out;
            if (++scanned > 20000) break;  // bounded scan, heartbeat via caller log
            std::wstring key = root + L"\\" + clsid + L"\\InprocServer32";
            bool present = false;
            std::wstring def = regGet(key, L"", present);
            if (!present || trim(def).empty()) continue;
            std::wstring p = expandEnv(trim(def));
            if (p.find(L':') == std::wstring::npos) continue;  // relative: skip (conservative)
            if (fileExists(p)) continue;
            out.push_back({L"com", root + L"\\" + clsid, L"", clsid,
                           L"InprocServer32 missing: " + def});
        }
    }
    // SharedDLLs refcounts for missing files.
    {
        std::wstring key = L"HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\SharedDLLs";
        for (const auto& v : regValues(key)) {
            if (cancelRequested()) return out;
            std::wstring p = expandEnv(v.name);
            if (p.find(L':') == std::wstring::npos) continue;
            if (fileExists(p)) continue;
            out.push_back({L"shareddll", key, v.name, v.name,
                           L"SharedDLLs refcount for missing file"});
        }
    }
    return out;
}

std::wstring orphanId(const Orphan& o) {
    return o.kind + L"|" + o.keyPath + L"|" + o.valueName;
}

// .reg export of one key subtree (values + subkeys), appended to text.
std::wstring regEscape(const std::wstring& s) {
    std::wstring out;
    for (wchar_t c : s) {
        if (c == L'\\' || c == L'"') out += L'\\';
        out += c;
    }
    return out;
}
void exportKeyReg(const std::wstring& full, std::wstring& text, int depth = 0) {
    if (depth > 16) return;
    HKEY root = nullptr; std::wstring rn, sub;
    if (!splitRoot(full, root, rn, sub)) return;
    std::wstring longRoot = rn == L"HKLM" ? L"HKEY_LOCAL_MACHINE"
                            : rn == L"HKCU" ? L"HKEY_CURRENT_USER"
                            : rn == L"HKCR" ? L"HKEY_CLASSES_ROOT" : L"HKEY_USERS";
    text += L"\r\n[" + longRoot + (sub.empty() ? L"" : L"\\" + sub) + L"]\r\n";
    for (const auto& v : regValues(full)) {
        std::wstring name = v.name.empty() ? L"@" : L"\"" + regEscape(v.name) + L"\"";
        if (v.type == REG_SZ) {
            text += name + L"=\"" + regEscape(valString(v)) + L"\"\r\n";
        } else if (v.type == REG_EXPAND_SZ) {
            text += name + L"=hex(2):";
            for (size_t i = 0; i < v.data.size(); ++i)
                text += format(L"%02x%s", v.data[i], i + 1 < v.data.size() ? L"," : L"");
            text += L"\r\n";
        } else if (v.type == REG_DWORD && v.data.size() >= 4) {
            DWORD d = *(const DWORD*)v.data.data();
            text += name + format(L"=dword:%08lx\r\n", (unsigned long)d);
        } else {
            text += name + format(L"=hex(%lx):", (unsigned long)v.type);
            for (size_t i = 0; i < v.data.size(); ++i)
                text += format(L"%02x%s", v.data[i], i + 1 < v.data.size() ? L"," : L"");
            text += L"\r\n";
        }
    }
    for (const auto& s : regSubkeys(full)) exportKeyReg(full + L"\\" + s, text, depth + 1);
}

bool deleteRegKeyTree(const std::wstring& full) {
    HKEY root = nullptr; std::wstring rn, sub;
    if (!splitRoot(full, root, rn, sub)) return false;
    LONG rc = RegDeleteTreeW(root, sub.c_str());
    if (rc == ERROR_SUCCESS || rc == ERROR_FILE_NOT_FOUND) return true;
    std::wstring st;
    if (grantAdminRegAccessTree(rn, sub, st)) {
        rc = RegDeleteTreeW(root, sub.c_str());
        return rc == ERROR_SUCCESS || rc == ERROR_FILE_NOT_FOUND;
    }
    return false;
}

} // namespace

std::vector<CentreRow> scanRegOrphans(const LogFn& log) {
    lowerThreadPriority();
    log.info(L"registry orphan scan (report-first, conservative): uninstall entries, "
             L"App Paths, MUI cache, COM InprocServer32, SharedDLLs...");
    auto orphans = collectOrphans();
    std::vector<CentreRow> rows;
    std::map<std::wstring, int> byKind;
    for (const auto& o : orphans) {
        ++byKind[o.kind];
        CentreRow r;
        r.id = orphanId(o);
        r.c1 = o.kind;
        r.c2 = o.label;
        r.c3 = o.valueName.empty() ? L"whole key" : L"value";
        r.c4 = o.keyPath;
        r.detail = o.evidence + L"\n" + o.keyPath +
                   (o.valueName.empty() ? L"" : L"\nValue: " + o.valueName);
        r.checked = false;  // report-first: nothing pre-ticked
        rows.push_back(r);
    }
    for (const auto& kv : byKind)
        log.info(format(L"  %-10s %d orphan(s)", kv.first.c_str(), kv.second));
    log.info(format(L"registry orphans: %d found. Report only until you tick items and "
                    L"clean; a .reg backup is exported before any deletion.",
                    (int)rows.size()));
    return rows;
}

int cleanRegOrphans(const std::vector<std::wstring>& ids, bool dryRun,
                    Journal* j, std::wstring& backupPathOut, const LogFn& log) {
    lowerThreadPriority();
    backupPathOut.clear();
    std::set<std::wstring> want;
    for (const auto& id : ids) want.insert(lower(id));
    auto orphans = collectOrphans();
    std::vector<Orphan> picked;
    for (const auto& o : orphans)
        if (want.count(lower(orphanId(o)))) picked.push_back(o);
    if (picked.empty()) {
        log.warn(L"reg-orphans: none of the ticked items still exist - nothing to do");
        return 0;
    }
    if (dryRun) {
        for (const auto& o : picked)
            log.info(L"  dry-run: would delete " + o.kind + L" " +
                     (o.valueName.empty() ? o.keyPath : o.keyPath + L" [" + o.valueName + L"]"));
        log.info(format(L"reg-orphans: dry-run, %d item(s) would be deleted after a .reg "
                        L"backup export", (int)picked.size()));
        return 0;
    }
    // Backup first: .reg export of every picked key/value's parent key.
    std::wstring dir = dataDir() + L"\\reg-backups";
    ensureDir(dir);
    backupPathOut = dir + L"\\reg-orphans-" + nowStamp() + L".reg";
    std::wstring text = L"Windows Registry Editor Version 5.00\r\n"
                        L"; AtlasKit registry-orphan backup - import to undo\r\n";
    std::set<std::wstring> exported;
    for (const auto& o : picked) {
        if (exported.insert(lower(o.keyPath)).second) exportKeyReg(o.keyPath, text);
    }
    if (!writeTextFile(backupPathOut, text, true)) {
        log.err(L"reg-orphans: could not write backup " + backupPathOut + L" - aborting");
        return 3;
    }
    log.info(L"reg-orphans: backup exported to " + backupPathOut);
    if (j) j->add({L"regorphan", backupPathOut, format(L"%d", (int)picked.size()), L"", L""});
    int deleted = 0, failed = 0;
    for (const auto& o : picked) {
        if (cancelRequested()) { log.warn(L"reg-orphans: cancelled - partial"); break; }
        bool ok = false;
        if (o.valueName.empty()) {
            ok = deleteRegKeyTree(o.keyPath);
        } else {
            std::wstring st;
            ok = regWrite(o.keyPath, o.valueName, L"delete", L"", j, st);
            if (!ok) log.warn(L"  " + o.label + L": " + st);
        }
        if (ok) ++deleted;
        else { ++failed; log.err(L"  FAIL delete " + o.kind + L" " + o.label); }
        yieldBetweenActions();
    }
    log.info(format(L"reg-orphans: deleted=%d failed=%d; undo = import %s (or AtlasKit "
                    L"--undo on this journal)", deleted, failed, backupPathOut.c_str()));
    return failed ? 3 : 0;
}

// ---- 5. Services intelligent configurator ----------------------------------
SvcAutoResult svcAutoRecommend(const Manifest& m, const LogFn& log) {
    lowerThreadPriority();
    SvcAutoResult res;
    std::vector<std::wstring> signals;
    auto dirAny = [](std::initializer_list<const wchar_t*> paths) {
        for (const wchar_t* p : paths) if (dirExists(expandEnv(p))) return true;
        return false;
    };
    bool gaming = dirAny({L"%ProgramFiles(x86)%\\Steam", L"%ProgramFiles%\\Steam",
                          L"%ProgramFiles%\\Epic Games", L"%ProgramFiles(x86)%\\GOG Galaxy",
                          L"%ProgramFiles%\\EA Games", L"%ProgramFiles(x86)%\\Battle.net"});
    bool office = dirAny({L"%ProgramFiles%\\Microsoft Office",
                          L"%ProgramFiles(x86)%\\Microsoft Office",
                          L"%ProgramFiles%\\Microsoft Office 15"}) ||
                  regKeyExists(L"HKLM\\SOFTWARE\\Microsoft\\Office\\ClickToRun");
    bool dev = dirAny({L"%ProgramFiles%\\Microsoft Visual Studio",
                       L"%ProgramFiles%\\Microsoft VS Code", L"%ProgramFiles%\\Git",
                       L"%ProgramFiles%\\Docker", L"%ProgramFiles%\\JetBrains"}) ||
               regKeyExists(L"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Lxss");
    bool hyperv = false, bluetooth = false, printer = false;
    {
        std::wstring start, state;
        hyperv = queryService(L"vmms", start, state) && start != L"disabled";
        bluetooth = queryService(L"bthserv", start, state) && start != L"disabled";
    }
    printer = !regSubkeys(L"HKCU\\Software\\Microsoft\\Windows NT\\CurrentVersion\\Devices")
                   .empty();
    bool server = false;
    {
        bool present = false;
        std::wstring inst = regGet(L"HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion",
                                   L"InstallationType", present);
        server = present && lower(inst).find(L"server") != std::wstring::npos;
    }
    if (gaming) signals.push_back(L"game launchers installed");
    if (office) signals.push_back(L"Microsoft Office installed");
    if (dev) signals.push_back(L"dev tools / WSL present");
    if (hyperv) signals.push_back(L"Hyper-V (vmms) enabled");
    if (bluetooth) signals.push_back(L"Bluetooth service enabled");
    if (printer) signals.push_back(L"printers configured");
    if (server) signals.push_back(L"Windows Server installation");
    if (signals.empty()) signals.push_back(L"no strong usage signals");

    // Recommendation: dev wins over gaming (dev boxes often have launchers too),
    // office next, then gaming; server/no-signal gets the conservative office set
    // unless nothing at all is installed, where maximum is the honest choice.
    if (dev || hyperv) res.preset = L"dev";
    else if (office || printer) res.preset = L"office";
    else if (gaming) res.preset = L"gaming";
    else if (server) res.preset = L"office";
    else res.preset = L"maximum";

    std::wstring desc;
    res.actions = servicePreset(m, res.preset, desc);
    // Protect services the signals say are in use, whatever the preset says.
    std::set<std::wstring> protect;
    if (printer) { protect.insert(L"spooler"); protect.insert(L"printnotify"); }
    if (bluetooth) { protect.insert(L"bthserv"); protect.insert(L"bthhfsrv"); }
    if (hyperv) { protect.insert(L"vmms"); protect.insert(L"vmcompute"); }
    if (office) { protect.insert(L"wsearch"); protect.insert(L"spooler"); }
    std::vector<const Action*> kept;
    for (const Action* a : res.actions) {
        if (protect.count(lower(a->svcName))) {
            log.info(L"  svc-auto: protecting " + a->svcName + L" (in use on this machine)");
            continue;
        }
        kept.push_back(a);
    }
    res.actions = kept;
    for (size_t i = 0; i < signals.size(); ++i)
        res.signals += (i ? L"; " : L"") + signals[i];
    log.info(L"svc-auto signals: " + res.signals);
    log.info(format(L"svc-auto recommends preset '%s': %s", res.preset.c_str(), desc.c_str()));
    // Service-by-service diff vs current state.
    for (const Action* a : res.actions) {
        std::wstring start, state;
        bool presentSvc = queryService(a->svcName, start, state);
        CentreRow r;
        r.id = a->id;
        r.c1 = a->svcName;
        r.c2 = presentSvc ? start + L" / " + state : L"absent";
        r.c3 = L"disabled";
        r.c4 = a->title;
        r.detail = a->why;
        r.checked = presentSvc && start != L"disabled";
        r.actionable = presentSvc;
        res.diff.push_back(r);
        log.info(format(L"  %-28s current=%-18s -> disabled%s", a->svcName.c_str(),
                        r.c2.c_str(), r.checked ? L"" : L"  (already there / absent)"));
        if (cancelRequested()) break;
    }
    return res;
}

// ---- 7. Context-menu manager -----------------------------------------------
namespace {

struct CtxGroup {
    std::wstring id, title;
    std::vector<const Action*> actions;
    bool isAdd = false;             // add-verb group vs removal group
    std::wstring probeKey;          // key whose presence means "verb present"
};

std::vector<CtxGroup> ctxGroups(const Manifest& m) {
    // Group w10t-context-menu actions into user-facing verbs by id prefix.
    static const struct { const wchar_t* prefix; const wchar_t* title; bool isAdd; } kDefs[] = {
        {L"w10t.context.takeownership", L"Take Ownership (files)", true},
        {L"w10t.context.firewall.block", L"Block program in Windows Firewall", true},
        {L"w10t.context.firewall.unblock", L"Unblock program in Windows Firewall", true},
        {L"w10t.context.notepad", L"Open with Notepad", true},
        {L"w10t.context.unblock", L"Remove Mark of the Web (Unblock)", true},
        {L"w10t.context.wmp", L"Remove Windows Media Player verbs", false},
        {L"w10t.context.photos", L"Hide Photos 'Edit' verb", false},
        {L"w10t.context.paint", L"Block Paint 'Edit' verb", false},
        {L"w10t.context.rotate", L"Remove Rotate image verbs", false},
        {L"w10t.context.share", L"Remove Share (ModernSharing) handlers", false},
    };
    std::vector<CtxGroup> out;
    for (const auto& d : kDefs) {
        CtxGroup g;
        g.id = d.prefix; g.title = d.title; g.isAdd = d.isAdd;
        for (const auto& a : m.actions)
            if (a.group == L"w10t-context-menu" && iStartsWith(a.id, d.prefix))
                g.actions.push_back(&a);
        if (!g.actions.empty()) {
            // Probe = first action's registry path (verb key or handler key).
            g.probeKey = g.actions[0]->regPath;
            out.push_back(g);
        }
    }
    return out;
}

bool ctxGroupOn(const CtxGroup& g) {
    if (g.isAdd) return regKeyExists(g.probeKey);
    // Removal groups are "on" when the handler/verb keys are gone (or blocked).
    for (const Action* a : g.actions) {
        if (a->kind == K_REGKEY && regKeyExists(a->regPath)) return false;
        if (a->kind == K_REG) {
            bool present = false;
            regGet(a->regPath, a->regValue, present);
            if (!present) return false;
        }
    }
    return true;
}

} // namespace

std::vector<CentreRow> scanContextMenu(const Manifest& m, const LogFn& log) {
    lowerThreadPriority();
    std::vector<CentreRow> rows;
    for (const auto& g : ctxGroups(m)) {
        bool on = ctxGroupOn(g);
        CentreRow r;
        r.id = g.id;
        r.c1 = g.title;
        r.c2 = on ? L"ON" : L"OFF";
        r.c3 = format(L"%d action(s)", (int)g.actions.size());
        r.c4 = g.isAdd ? L"adds a verb" : L"removes/hides handlers";
        r.detail = L"Probe: " + g.probeKey + L"\nTick + Apply turns ON; tick + Revert "
                   L"turns OFF (best-effort recreation for removed handlers). "
                   L"Explorer may need a restart to show changes.";
        r.checked = false;
        rows.push_back(r);
        log.info(format(L"  %-46s %s", g.title.c_str(), on ? L"ON" : L"OFF"));
    }
    return rows;
}

int setContextMenu(const Manifest& m, const std::vector<std::wstring>& ids, bool on,
                   bool dryRun, Journal* j, const LogFn& log) {
    lowerThreadPriority();
    std::set<std::wstring> want;
    for (const auto& id : ids) want.insert(lower(id));
    Engine e(log);
    int done = 0, failed = 0;
    for (const auto& g : ctxGroups(m)) {
        if (cancelRequested()) { log.warn(L"context-menu: cancelled"); break; }
        if (!want.count(lower(g.id))) continue;
        if (on) {
            for (const Action* a : g.actions) {
                if (dryRun) { log.info(L"  dry-run: would apply " + a->id); ++done; continue; }
                std::wstring st;
                Journal scratch;
                if (e.apply(*a, j ? *j : scratch, st)) ++done;
                else { ++failed; log.err(L"  FAIL " + a->id + L": " + st); }
            }
            log.info(L"context-menu: " + g.title + L" -> ON");
            continue;
        }
        // Revert.
        if (g.isAdd) {
            // Delete the verb key tree (probe key is the verb root).
            if (dryRun) { log.info(L"  dry-run: would delete verb key " + g.probeKey); ++done; continue; }
            if (j) j->add({L"regkey", g.probeKey, L"", L"", L""});
            if (deleteRegKeyTree(g.probeKey)) ++done;
            else { ++failed; log.err(L"  FAIL delete " + g.probeKey); }
        } else {
            // Best-effort recreation of removed handlers / unblocking.
            for (const Action* a : g.actions) {
                if (dryRun) { log.info(L"  dry-run: would revert " + a->id); ++done; continue; }
                std::wstring st;
                bool ok = false;
                if (a->kind == K_REG) {
                    // Hide/block values: deleting the value un-hides/unblocks.
                    ok = regWrite(a->regPath, a->regValue, L"delete", L"", j, st);
                } else if (a->kind == K_REGKEY) {
                    // Recreate handler key with its well-known default where known.
                    std::wstring def;
                    std::wstring lp = lower(a->regPath);
                    if (lp.find(L"shellimagepreview") != std::wstring::npos)
                        def = L"{FFE2A43C-56B9-4CBA-B955-992E8C3E4B38}";
                    else if (lp.find(L"modernsharing") != std::wstring::npos)
                        def = L"{E2BF9676-5F8F-435C-97EB-11607A5BEDF7}";
                    ok = regWrite(a->regPath, L"", L"sz", def, j, st);
                    if (ok && lp.find(L"\\shell\\") != std::wstring::npos &&
                        (iEndsWith(lp, L"\\enqueue") || iEndsWith(lp, L"\\play"))) {
                        // WMP verbs: recreate the command subkey (best-effort).
                        std::wstring verb = iEndsWith(lp, L"\\enqueue") ? L"Enqueue" : L"Play";
                        std::wstring cmd = L"\"%ProgramFiles%\\Windows Media Player\\"
                                           L"wmplayer.exe\" /" + verb + L" \"%L\"";
                        regWrite(a->regPath + L"\\command", L"", L"expand_sz", cmd, j, st);
                    }
                }
                if (ok) ++done;
                else { ++failed; log.err(L"  FAIL revert " + a->id + L": " + st); }
            }
            log.info(L"context-menu: " + g.title +
                     L" -> OFF (best-effort recreation; Explorer restart may be needed)");
        }
        yieldBetweenActions();
    }
    log.info(format(L"context-menu: %s done=%d failed=%d%s", on ? L"apply" : L"revert",
                    done, failed, dryRun ? L" (dry-run)" : L""));
    return failed ? 3 : 0;
}

// ---- 8. Settings export/import ---------------------------------------------
namespace {

const wchar_t* kSettingKeys[] = {L"restorePoint", L"trustedInstaller", L"includeRed",
                                 L"forceClose", L"ownedFiles", L"keepFiles",
                                 L"noRebootDelete", L"verbose"};

std::wstring categoryOf(const Action& a) {
    // Win10Tweaker-category grouping for the export, profile group otherwise.
    if (iStartsWith(a.group, L"w10t-")) return L"Win10Tweaker/" + a.group.substr(5);
    return a.group;
}

} // namespace

bool exportSettings(const Manifest& m, const std::wstring& path,
                    const std::set<std::wstring>& checkedOn,
                    const std::set<std::wstring>& checkedOff, const LogFn& log) {
    lowerThreadPriority();
    Engine e(log);
    std::wstring text;
    text += L"# AtlasKit settings export (portable)\r\n";
    text += L"format=atlaskit-settings-1\r\n";
    text += L"version=" AK_VERSION L"\r\n";
    text += L"exported=" + nowStamp() + L"\r\n";
    for (const wchar_t* k : kSettingKeys) {
        std::wstring v = settingGet(k, L"");
        if (!v.empty()) text += std::wstring(L"setting.") + k + L"=" + v + L"\r\n";
    }
    int on = 0, off = 0, holding = 0;
    for (const auto& a : m.actions) {
        if (!a.usable()) continue;
        bool ticked = checkedOn.count(a.id) || (a.defaultOn && !checkedOff.count(a.id));
        text += L"select." + categoryOf(a) + L"|" + a.id + L"=" + (ticked ? L"on" : L"off") +
                L"\r\n";
        if (ticked) ++on; else ++off;
        if (cancelRequested()) break;
    }
    // Applied-state: verify-holding actions on this machine.
    for (const auto& a : m.actions) {
        if (!a.usable() || a.verify.empty()) continue;
        std::wstring st;
        if (e.verify(a, st)) {
            text += L"applied." + categoryOf(a) + L"|" + a.id + L"=holding\r\n";
            ++holding;
        }
        if (cancelRequested()) break;
    }
    if (!writeTextFile(path, text, false)) {
        log.err(L"export-settings: cannot write " + path);
        return false;
    }
    log.info(format(L"export-settings: %s (%d selected on, %d off, %d applied-holding, "
                    L"preferences included)", path.c_str(), on, off, holding));
    return true;
}

SettingsImport previewImportSettings(const Manifest& m, const std::wstring& path,
                                     const LogFn& log) {
    lowerThreadPriority();
    SettingsImport res;
    std::wstring text = readTextFile(path);
    if (text.empty()) { log.err(L"import-settings: cannot read " + path); return res; }
    if (text.find(L"format=atlaskit-settings-1") == std::wstring::npos) {
        log.err(L"import-settings: not an AtlasKit settings file (format marker missing)");
        return res;
    }
    std::map<std::wstring, const Action*> byId;
    for (const auto& a : m.actions) byId[lower(a.id)] = &a;
    Engine e(log);
    int unknown = 0, prefCount = 0;
    for (const auto& line0 : split(text, L'\n')) {
        std::wstring line = trim(line0);
        if (line.empty() || line[0] == L'#') continue;
        size_t eq = line.find(L'=');
        if (eq == std::wstring::npos) continue;
        std::wstring key = line.substr(0, eq), val = trim(line.substr(eq + 1));
        if (iStartsWith(key, L"setting.")) {
            ++prefCount;
            CentreRow r;
            r.id = key; r.c1 = L"preference"; r.c2 = key.substr(8);
            r.c3 = settingGet(key.substr(8), L"(unset)") + L" -> " + val;
            r.c4 = L"applied on import";
            res.diff.push_back(r);
            continue;
        }
        bool isSelect = iStartsWith(key, L"select.");
        bool isApplied = iStartsWith(key, L"applied.");
        if (!isSelect && !isApplied) continue;
        size_t bar = key.find(L'|');
        if (bar == std::wstring::npos) continue;
        std::wstring cat = key.substr(isSelect ? 7 : 8, bar - (isSelect ? 7 : 8));
        std::wstring id = key.substr(bar + 1);
        auto it = byId.find(lower(id));
        if (it == byId.end()) { ++unknown; continue; }
        if (isSelect) {
            if (val == L"on") res.tickOn.push_back(it->second->id);
            else res.tickOff.push_back(it->second->id);
        } else {
            // Applied on the source machine: show whether it holds here too.
            std::wstring st;
            bool holds = !it->second->verify.empty() && e.verify(*it->second, st);
            CentreRow r;
            r.id = it->second->id;
            r.c1 = cat;
            r.c2 = it->second->id;
            r.c3 = holds ? L"already holding here" : L"not holding here (tick + Apply to match)";
            r.c4 = it->second->title;
            r.checked = !holds;
            res.diff.push_back(r);
        }
        if (cancelRequested()) break;
    }
    res.ok = true;
    res.summary = format(L"%d ticked on, %d off, %d preference(s), %d applied-state row(s), "
                         L"%d unknown id(s) ignored",
                         (int)res.tickOn.size(), (int)res.tickOff.size(), prefCount,
                         (int)res.diff.size() - prefCount, unknown);
    log.info(L"import-settings preview: " + res.summary);
    log.info(L"  nothing applied yet - import loads the checklist ticks + preferences; "
             L"review, then Apply checked");
    return res;
}


int applySettingsPreferences(const std::wstring& path, const LogFn& log) {
    std::wstring text = readTextFile(path);
    if (text.empty()) return 0;
    int applied = 0;
    for (const auto& line0 : split(text, L'\n')) {
        std::wstring line = trim(line0);
        if (!iStartsWith(line, L"setting.")) continue;
        size_t eq = line.find(L'=');
        if (eq == std::wstring::npos) continue;
        std::wstring key = line.substr(8, eq - 8), val = trim(line.substr(eq + 1));
        for (const wchar_t* k : kSettingKeys)
            if (lower(key) == lower(k) && (val == L"on" || val == L"off")) {
                settingPut(k, val);
                ++applied;
                log.info(L"  preference " + std::wstring(k) + L" = " + val);
            }
    }
    return applied;
}

// ---- 6b. RAM watcher + automation ------------------------------------------
namespace {
const wchar_t* kWatcherValue = L"AtlasKitRamWatcher";
std::wstring watcherCommand(ULONGLONG ceilingMB) {
    wchar_t exe[MAX_PATH * 2] = {0};
    GetModuleFileNameW(nullptr, exe, MAX_PATH * 2);
    return format(L"\"%s\" --ram-watch-loop --ram-ceiling-mb %llu", exe,
                  (unsigned long long)ceilingMB);
}
} // namespace

bool ramWatcherRegistered(ULONGLONG& ceilingOut) {
    bool present = false;
    std::wstring v = regGet(L"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
                            kWatcherValue, present);
    ceilingOut = 0;
    if (!present) return false;
    size_t p = v.find(L"--ram-ceiling-mb");
    if (p != std::wstring::npos) ceilingOut = _wtoi64(v.c_str() + p + 16);
    return true;
}

bool setRamWatcher(bool on, ULONGLONG ceilingMB, bool dryRun, Journal* j,
                   std::wstring& status) {
    std::wstring key = L"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run";
    if (dryRun) {
        status = on ? L"dry-run: would register RAM watcher (ceiling " +
                          std::to_wstring(ceilingMB) + L" MB) in HKCU Run"
                    : L"dry-run: would unregister the RAM watcher";
        return true;
    }
    if (on) {
        bool ok = regWrite(key, kWatcherValue, L"sz", watcherCommand(ceilingMB), j, status);
        if (ok) status = format(L"RAM watcher registered (trims standby above %llu MB; "
                                L"starts at next logon, tray-less)", (unsigned long long)ceilingMB);
        return ok;
    }
    bool ok = regWrite(key, kWatcherValue, L"delete", L"", j, status);
    if (ok) status = L"RAM watcher unregistered (a running loop exits on its own check)";
    return ok;
}

int ramWatchLoop(ULONGLONG ceilingMB, const LogFn& log) {
    lowerThreadPriority();
    if (ceilingMB == 0) ceilingMB = 1024;
    log.info(format(L"ram-watch-loop: ceiling %llu MB standby; checking every 30 s "
                    L"(Ctrl+C / cancel to stop)", (unsigned long long)ceilingMB));
    int trims = 0;
    for (;;) {
        if (cancelRequested()) break;
        ULONGLONG standby = standbyListMB();
        if (standby > ceilingMB) {
            log.info(format(L"ram-watch: standby %llu MB > ceiling %llu MB - trimming",
                            (unsigned long long)standby, (unsigned long long)ceilingMB));
            if (ramTrim(ceilingMB, 0, false, log) == 0) ++trims;
        }
        for (int i = 0; i < 300 && !cancelRequested(); ++i) Sleep(100);  // 30 s
    }
    log.info(format(L"ram-watch-loop: stopped after %d trim(s)", trims));
    return 0;
}

bool setAutoCleanupTask(bool on, const std::wstring& weeklyTime, bool dryRun,
                        Journal* j, std::wstring& status) {
    std::wstring task = L"\\AtlasKit\\AutoCleanup";
    LogFn quiet;
    std::wstring out;
    if (!on) {
        if (dryRun) { status = L"dry-run: would delete scheduled task " + task; return true; }
        int rc = runCapture(toolQ(L"schtasks.exe") + L" /delete /f /tn \"" + task + L"\"",
                            out, quiet, L"Task Scheduler delete");
        if (j && rc == 0) j->add({L"taskdel", task, L"", L"", L""});
        status = rc == 0 ? L"auto-cleanup task removed" : L"schtasks exit " + std::to_wstring(rc);
        return rc == 0;
    }
    std::wstring when = trim(weeklyTime).empty() ? L"03:30" : trim(weeklyTime);
    wchar_t exe[MAX_PATH * 2] = {0};
    GetModuleFileNameW(nullptr, exe, MAX_PATH * 2);
    std::wstring cmd = toolQ(L"schtasks.exe") + L" /create /f /tn \"" + task +
                       L"\" /sc weekly /d SUN /st " + when + L" /rl highest /tr \"\\\"" +
                       exe + L"\\\" /clean\"";
    if (dryRun) {
        status = L"dry-run: would create weekly auto-cleanup task Sundays " + when +
                 L" running AtlasKit /clean";
        return true;
    }
    int rc = runCapture(cmd, out, quiet, L"Task Scheduler create");
    if (rc != 0) { status = L"schtasks exit " + std::to_wstring(rc) + L": " + trim(out); return false; }
    if (j) j->add({L"taskdel", task, L"", L"", L""});
    status = L"auto-cleanup task created (weekly Sunday " + when + L", silent /clean)";
    return true;
}

int automationClean(bool dryRun, const LogFn& log) {
    // /clean: silent cleanup of the safe categories only.
    std::vector<std::wstring> ids;
    for (const auto& c : cleanCats()) if (c.safeAuto) ids.push_back(c.id);
    log.info(L"/clean: silent cleanup of safe categories (temp, WU/DO cache, shader "
             L"caches, WER)");
    std::wstring jdir = dataDir() + L"\\journal";
    ensureDir(jdir);
    Journal j;
    std::wstring jp = newJournalPath(jdir);
    bool opened = !dryRun && j.open(jp);
    int rc = cleanCleanupCentre(ids, dryRun, opened ? &j : nullptr, log);
    if (opened) { j.close(); dropEmptyJournal(jp); }
    return rc;
}

int automationKill(bool dryRun, const LogFn& log) {
    // /kill: standby/RAM trim now (Win10Tweaker-style automation switch).
    log.info(L"/kill: purging standby RAM now");
    return ramTrim(0, 0, dryRun, log);
}

} // namespace ak
