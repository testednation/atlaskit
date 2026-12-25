// Appx removal, natively, with no C++/WinRT and no PowerShell.
//
// The WinRT ABI below was generated from the Windows SDK's own winrt headers
// (windows.management.deployment.h, 10.0.26100.0), so the vtable slots are exact:
//   IPackageManager  IID 9a7d4b65-5e8f-4fc7-a2e5-7f6925cb8b53
//     slot 6  AddPackageAsync          slot 8  RemovePackageAsync   <- the one we call
//   IAsyncOperationWithProgress<T,P>
//     slot 6 get_Progress, 7 put_Progress, 8 get_Completed, 9 put_Completed,
//     slot 10 GetResults, 11 get_Status, 12 get_ErrorCode, 13 Cancel
#include "atlas.h"
#include "engine.h"
#include <algorithm>
#include <roapi.h>
#include <winstring.h>

namespace ak {

static const GUID IID_IPackageManager_ = {0x9a7d4b65, 0x5e8f, 0x4fc7, {0xa2, 0xe5, 0x7f, 0x69, 0x25, 0xcb, 0x8b, 0x53}};
static const GUID IID_IActivationFactory_ = {0x00000035, 0x0000, 0x0000, {0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46}};
static const GUID IID_IInspectable_ = {0xAF86E2E0, 0xB12D, 0x4C6A, {0x9C, 0x5A, 0xD7, 0xAA, 0x65, 0x10, 0x1E, 0x90}};

typedef HRESULT(STDMETHODCALLTYPE *FnQueryInterface)(void*, REFIID, void**);
typedef ULONG(STDMETHODCALLTYPE *FnAddRef)(void*);
typedef ULONG(STDMETHODCALLTYPE *FnRelease)(void*);

struct IInspectableAbi {
    FnQueryInterface QueryInterface; FnAddRef AddRef; FnRelease Release;
};

struct IActivationFactoryAbi {
    FnQueryInterface QueryInterface; FnAddRef AddRef; FnRelease Release;
    void* GetIids; void* GetRuntimeClassName; void* GetTrustLevel;
    HRESULT(STDMETHODCALLTYPE *ActivateInstance)(void*, IInspectableAbi**);
};

// Only the slots up to RemovePackageAsync are typed; the rest keep their distance.
struct IPackageManagerAbi {
    FnQueryInterface QueryInterface; FnAddRef AddRef; FnRelease Release;
    void* GetIids; void* GetRuntimeClassName; void* GetTrustLevel;      // 3..5
    void* AddPackageAsync;                                             // 6
    void* UpdatePackageAsync;                                          // 7
    HRESULT(STDMETHODCALLTYPE *RemovePackageAsync)(void*, HSTRING, void**); // 8
    void* rest[16];
};

struct IAsyncOpAbi {
    FnQueryInterface QueryInterface; FnAddRef AddRef; FnRelease Release;
    void* GetIids; void* GetRuntimeClassName; void* GetTrustLevel;
    void* get_Progress; void* put_Progress; void* get_Completed; void* put_Completed;
    HRESULT(STDMETHODCALLTYPE *GetResults)(void*, void**);
    HRESULT(STDMETHODCALLTYPE *get_Status)(void*, int*);
    HRESULT(STDMETHODCALLTYPE *get_ErrorCode)(void*, HRESULT*);
    HRESULT(STDMETHODCALLTYPE *Cancel)(void*);
};

static bool ensureWinRt(std::wstring& status) {
    static HRESULT initHr = E_FAIL;
    if (initHr == E_FAIL) {
        initHr = RoInitialize(RO_INIT_MULTITHREADED);
        if (initHr == RPC_E_CHANGED_MODE) initHr = S_OK; // already STA is fine
    }
    if (FAILED(initHr)) {
        status = format(L"RoInitialize failed: 0x%08lX", (unsigned long)initHr);
        return false;
    }
    return true;
}

static bool openPackageManager(IPackageManagerAbi** pm, std::wstring& status) {
    if (!ensureWinRt(status)) return false;
    HSTRING cls = nullptr;
    const wchar_t* name = L"Windows.Management.Deployment.PackageManager";
    if (FAILED(WindowsCreateString(name, (UINT32)wcslen(name), &cls))) {
        status = L"WindowsCreateString failed";
        return false;
    }
    IActivationFactoryAbi* fac = nullptr;
    HRESULT hr = RoGetActivationFactory(cls, IID_IActivationFactory_, (void**)&fac);
    WindowsDeleteString(cls);
    if (FAILED(hr) || !fac) {
        status = format(L"RoGetActivationFactory failed: 0x%08lX", (unsigned long)hr);
        return false;
    }
    IInspectableAbi* inst = nullptr;
    hr = fac->ActivateInstance(fac, &inst);
    fac->Release(fac);
    if (FAILED(hr) || !inst) {
        status = format(L"ActivateInstance failed: 0x%08lX", (unsigned long)hr);
        return false;
    }
    IPackageManagerAbi* mgr = nullptr;
    hr = inst->QueryInterface(inst, IID_IPackageManager_, (void**)&mgr);
    inst->Release(inst);
    if (FAILED(hr) || !mgr) {
        status = format(L"QueryInterface(IPackageManager) failed: 0x%08lX", (unsigned long)hr);
        return false;
    }
    *pm = mgr;
    return true;
}

// Wait for an IAsyncOperationWithProgress to finish. Returns the operation status.
static int waitAsync(void* op, HRESULT& errCode, int timeoutMs) {
    auto* a = (IAsyncOpAbi*)op;
    errCode = S_OK;
    for (int waited = 0; waited < timeoutMs; waited += 250) {
        int st = -1;
        if (FAILED(a->get_Status(a, &st))) {
            errCode = E_FAIL;
            return -1;
        }
        if (st != 0) { // 0 = Started
            if (st == 3) a->get_ErrorCode(a, &errCode);
            return st;
        }
        Sleep(250);
    }
    return 0; // still running
}

static bool globMatch(const std::wstring& pattern, const std::wstring& text) {
    // '*' wildcard, case-insensitive — enough for package name families
    std::wstring p = lower(pattern), t = lower(text);
    size_t pi = 0, ti = 0, star = std::wstring::npos, mark = 0;
    while (ti < t.size()) {
        if (pi < p.size() && (p[pi] == t[ti] || p[pi] == L'?')) { ++pi; ++ti; }
        else if (pi < p.size() && p[pi] == L'*') { star = pi++; mark = ti; }
        else if (star != std::wstring::npos) { pi = star + 1; ti = ++mark; }
        else return false;
    }
    while (pi < p.size() && p[pi] == L'*') ++pi;
    return pi == p.size();
}

static void enumSubkeys(HKEY root, const wchar_t* path, std::vector<std::wstring>& out) {
    HKEY k = nullptr;
    if (RegOpenKeyExW(root, path, 0, KEY_READ, &k) != ERROR_SUCCESS) return;
    for (DWORD i = 0;; ++i) {
        wchar_t name[512];
        DWORD len = 512;
        if (RegEnumKeyExW(k, i, name, &len, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
        if (std::find(out.begin(), out.end(), name) == out.end()) out.push_back(name);
    }
    RegCloseKey(k);
}

// Enumerate PackageFullName strings without WinRT. Two sources, because they disagree: the
// per-machine AppModel repository can be missing a package that AppxAllUserStore still lists
// (SecHealthUI on a debloated box), and the store is what Get-AppxPackage -AllUsers reads.
// Only repository names may be passed to PackageManager.RemovePackageAsync: a store-only name
// has no registration there and the call crashes inside Windows, so the two lists stay apart.
static std::vector<std::wstring> repoFullNames() {
    std::vector<std::wstring> out;
    enumSubkeys(HKEY_LOCAL_MACHINE,
                L"SOFTWARE\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\CurrentVersion\\"
                L"AppModel\\Repository\\Packages",
                out);
    return out;
}

static std::vector<std::wstring> storeFullNames() {
    std::vector<std::wstring> out;
    enumSubkeys(HKEY_LOCAL_MACHINE,
                L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Appx\\AppxAllUserStore\\Applications",
                out);
    return out;
}

bool execAppx(const Action& a, Journal& j, std::wstring& status) {
    if (a.appxMatch.empty()) {
        status = L"no match= patterns";
        return false;
    }
    std::vector<std::wstring> targets;
    for (const auto& full : repoFullNames()) {
        std::wstring base = full; // Name_Version_Arch__Publisher
        size_t us = base.find(L'_');
        if (us != std::wstring::npos) base = base.substr(0, us);
        for (const auto& pat : a.appxMatch) {
            if (globMatch(pat, base) || globMatch(pat, full)) {
                targets.push_back(full);
                break;
            }
        }
    }
    if (targets.empty()) {
        // Say what is actually there: a store-only package is installed for users but has no
        // repository registration, so the package API cannot remove it on this machine.
        bool inStore = false;
        for (const auto& full : storeFullNames()) {
            std::wstring base = full.substr(0, full.find(L'_'));
            for (const auto& pat : a.appxMatch)
                if (globMatch(pat, base) || globMatch(pat, full)) inStore = true;
        }
        status = inStore ? L"present in AppxAllUserStore but not in the package repository — the "
                           L"package API cannot remove it here (needs DISM)"
                         : L"no package matched in either registry source (nothing removed)";
        return !inStore;
    }

    IPackageManagerAbi* pm = nullptr;
    if (!openPackageManager(&pm, status)) return false;

    int removed = 0, failed = 0;
    for (const auto& full : targets) {
        HSTRING h = nullptr;
        if (FAILED(WindowsCreateString(full.c_str(), (UINT32)full.size(), &h))) continue;
        void* op = nullptr;
        HRESULT hr = pm->RemovePackageAsync(pm, h, &op);
        WindowsDeleteString(h);
        if (FAILED(hr) || !op) {
            failed++;
            status += format(L"RemovePackageAsync('%s') 0x%08lX; ", full.c_str(), (unsigned long)hr);
            continue;
        }
        HRESULT errCode = S_OK;
        int st = waitAsync(op, errCode, 120000);
        ((IAsyncOpAbi*)op)->Release(op);
        if (st == 1) {
            removed++;
            j.add({L"appx", full, L"", L"", L""});
        } else {
            failed++;
            status += format(L"'%s' status=%d err=0x%08lX; ", full.c_str(), st, (unsigned long)errCode);
        }
    }
    pm->Release(pm);
    status = format(L"%d removed, %d failed", removed, failed) + (status.empty() ? L"" : L" — " + status);
    return failed == 0;
}

// Provisioned packages: removing these is what stops Windows reinstalling an app for new users.
// The w64devkit dismapi.h predates these exports, so they are resolved from DismApi.dll at runtime.
namespace {

typedef UINT DismSession_;
typedef HRESULT(WINAPI* FnDismInit)(UINT, PCWSTR, PCWSTR);
typedef HRESULT(WINAPI* FnDismOpen)(PCWSTR, PCWSTR, PCWSTR, DismSession_*);
typedef HRESULT(WINAPI* FnDismRemoveProv)(DismSession_, PCWSTR);
typedef HRESULT(WINAPI* FnDismClose)(DismSession_);
typedef HRESULT(WINAPI* FnDismShutdown)();

struct Dism {
    HMODULE lib = nullptr;
    FnDismInit init = nullptr;
    FnDismOpen open = nullptr;
    FnDismRemoveProv removeProv = nullptr;
    FnDismClose close = nullptr;
    FnDismShutdown shutdown = nullptr;
    bool load() {
        if (lib) return true;
        lib = LoadLibraryW(L"DismApi.dll");
        if (!lib) return false;
        init = (FnDismInit)(void*)GetProcAddress(lib, "DismInitialize");
        open = (FnDismOpen)(void*)GetProcAddress(lib, "DismOpenSession");
        removeProv = (FnDismRemoveProv)(void*)GetProcAddress(lib, "DismRemoveProvisionedAppxPackage");
        close = (FnDismClose)(void*)GetProcAddress(lib, "DismCloseSession");
        shutdown = (FnDismShutdown)(void*)GetProcAddress(lib, "DismShutdown");
        return init && open && removeProv && close;
    }
};

// Names of packages staged/provisioned for new users.
std::vector<std::wstring> provisionedCandidates() {
    std::vector<std::wstring> out;
    HKEY k = nullptr;
    const wchar_t* path =
        L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Appx\\AppxAllUserStore\\Applications";
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, path, 0, KEY_READ, &k) != ERROR_SUCCESS) return out;
    for (DWORD i = 0;; ++i) {
        wchar_t name[512];
        DWORD len = 512;
        if (RegEnumKeyExW(k, i, name, &len, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
        out.push_back(name);
    }
    RegCloseKey(k);
    return out;
}

} // namespace

bool execAppxProv(const Action& a, Journal& j, std::wstring& status) {
    Dism d;
    if (!d.load()) {
        status = L"DismApi.dll unavailable — provisioned packages left alone";
        return false;
    }
    HRESULT hr = d.init(2 /*DismLogErrorsWarningsInfo*/, nullptr, nullptr);
    if (FAILED(hr) && hr != (HRESULT)0x800700B7) { // already initialized
        status = format(L"DismInitialize failed: 0x%08lX", (unsigned long)hr);
        return false;
    }
    DismSession_ session = 0;
    hr = d.open(L"DISM_{53BFAE52-256D-4F94-AF71-4BEF1E7A5B0D}" /*DISM_ONLINE_IMAGE*/, nullptr,
                nullptr, &session);
        if (FAILED(hr)) {
        // DismApi keeps internal threads alive after a successful initialize; leaving without
        // DismShutdown made the DLL crash while unloading at process exit.
        if (d.shutdown) d.shutdown();
        // DismApi keeps internal threads alive after a successful initialize; leaving without
        // DismShutdown made the DLL crash while unloading at process exit.
        if (d.shutdown) d.shutdown();
        status = format(L"DismOpenSession failed: 0x%08lX", (unsigned long)hr);
        return false;
    }

    int removed = 0, failed = 0, seen = 0;
    for (const auto& full : provisionedCandidates()) {
        size_t us = full.find(L'_');
        std::wstring base = us == std::wstring::npos ? full : full.substr(0, us);
        bool match = false;
        for (const auto& pat : a.appxMatch)
            if (globMatch(pat, base) || globMatch(pat, full)) { match = true; break; }
        if (!match) continue;
        ++seen;
        HRESULT r = d.removeProv(session, full.c_str());
        if (FAILED(r)) r = d.removeProv(session, base.c_str());
        if (SUCCEEDED(r)) {
            ++removed;
            j.add({L"appxprov", full, L"", L"", L""});
        } else {
            ++failed;
        }
    }
    d.close(session);
    if (d.shutdown) d.shutdown();
    status = format(L"%d provisioned package(s) removed, %d failed (%d matched)", removed, failed, seen);
    return failed == 0;
}

} // namespace ak
