// Services + scheduled tasks.
//
// Boot-chain guard lives here: a service whose current start type is BOOT_START or
// SYSTEM_START is refused outright (that is the class of change that yields
// 0x7B INACCESSIBLE_BOOT_DEVICE). This is enforced in code, not just in the profile.
#include "atlas.h"
#include "deferred.h"
#include "engine.h"
#include <taskschd.h>

namespace ak {

static const wchar_t* startName(DWORD v) {
    switch (v) {
    case SERVICE_BOOT_START: return L"boot";
    case SERVICE_SYSTEM_START: return L"system";
    case SERVICE_AUTO_START: return L"auto";
    case SERVICE_DEMAND_START: return L"manual";
    case SERVICE_DISABLED: return L"disabled";
    default: return L"?";
    }
}
static bool parseStart(const std::wstring& s, DWORD& out) {
    if (s == L"auto") { out = SERVICE_AUTO_START; return true; }
    if (s == L"manual") { out = SERVICE_DEMAND_START; return true; }
    if (s == L"disabled") { out = SERVICE_DISABLED; return true; }
    return false;
}
static const wchar_t* stateName(DWORD v) {
    switch (v) {
    case SERVICE_RUNNING: return L"running";
    case SERVICE_STOPPED: return L"stopped";
    case SERVICE_STOP_PENDING: return L"stop_pending";
    case SERVICE_START_PENDING: return L"start_pending";
    default: return L"other";
    }
}

// Read a service's start type and state without opening it for change: this is what a
// verify=svc: check needs, and it must never require SeTakeOwnership over a live service.
bool queryService(const std::wstring& name, std::wstring& startOut, std::wstring& stateOut) {
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) return false;
    SC_HANDLE svc = OpenServiceW(scm, name.c_str(), SERVICE_QUERY_CONFIG | SERVICE_QUERY_STATUS);
    bool ok = false;
    if (svc) {
        DWORD bytesNeeded = 0;
        QueryServiceConfigW(svc, nullptr, 0, &bytesNeeded);
        std::vector<BYTE> buf(bytesNeeded ? bytesNeeded : 4096);
        auto* cfg = (QUERY_SERVICE_CONFIGW*)buf.data();
        if (QueryServiceConfigW(svc, cfg, (DWORD)buf.size(), &bytesNeeded)) {
            startOut = startName(cfg->dwStartType);
            ok = true;
        }
        SERVICE_STATUS st{};
        if (QueryServiceStatus(svc, &st)) stateOut = stateName(st.dwCurrentState);
        CloseServiceHandle(svc);
    } else {
        stateOut = L"absent";
    }
    CloseServiceHandle(scm);
    return ok;
}

bool execSvc(const Action& a, Journal& j, std::wstring& status) {
    bool wantDisableOrStop = (lower(a.svcStart) == L"disabled" || lower(a.svcState) == L"stopped");
    if (wantDisableOrStop && isBootCriticalService(a.svcName)) {
        status = format(L"REFUSED: '%s' is boot-critical / 0x7E BSOD-guarded — not touched",
                        a.svcName.c_str());
        return false;
    }

    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) {
        status = L"OpenSCManagerW failed: " + strerr(GetLastError());
        return false;
    }
    // Ask for the rights we need; fall back to query-only for the guard check.
    // SERVICE_START is required for state=started: without it StartServiceW fails with
    // 0x5 even for an administrator, which is how EventLog "failed" while `sc start` worked.
    SC_HANDLE svc = OpenServiceW(scm, a.svcName.c_str(),
                                 SERVICE_QUERY_CONFIG | SERVICE_CHANGE_CONFIG |
                                     SERVICE_QUERY_STATUS | SERVICE_STOP | SERVICE_START);
    if (!svc) {
        DWORD e = GetLastError();
        CloseServiceHandle(scm);
        status = format(L"service '%s' not present (%s)", a.svcName.c_str(), strerr(e).c_str());
        return false;
    }

    DWORD bytesNeeded = 0;
    QueryServiceConfigW(svc, nullptr, 0, &bytesNeeded);
    std::vector<BYTE> buf(bytesNeeded ? bytesNeeded : 4096);
    auto* cfg = (QUERY_SERVICE_CONFIGW*)buf.data();
    bool haveCfg = QueryServiceConfigW(svc, cfg, (DWORD)buf.size(), &bytesNeeded) != FALSE;
    DWORD oldStart = haveCfg ? cfg->dwStartType : (DWORD)-1;
    bool isKernelDriver = haveCfg &&
        (cfg->dwServiceType == SERVICE_KERNEL_DRIVER ||
         cfg->dwServiceType == SERVICE_FILE_SYSTEM_DRIVER);

    SERVICE_STATUS st{};
    bool haveState = QueryServiceStatus(svc, &st) != FALSE;
    DWORD oldState = haveState ? st.dwCurrentState : (DWORD)-1;

    if (oldStart == SERVICE_BOOT_START || oldStart == SERVICE_SYSTEM_START) {
        status = format(L"REFUSED: '%s' is a %s-start service — changing it can prevent Windows "
                        L"from booting",
                        a.svcName.c_str(), startName(oldStart));
        CloseServiceHandle(svc);
        CloseServiceHandle(scm);
        return false;
    }

    j.add({L"svc", a.svcName, haveCfg ? startName(oldStart) : L"?", haveState ? stateName(oldState) : L"?", L""});

    bool ok = true;
    if (!a.svcStart.empty()) {
        DWORD want = 0;
        if (!parseStart(a.svcStart, want)) {
            status = L"bad start type: " + a.svcStart;
            CloseServiceHandle(svc);
            CloseServiceHandle(scm);
            return false;
        }
        if (!ChangeServiceConfigW(svc, SERVICE_NO_CHANGE, want, SERVICE_NO_CHANGE, nullptr, nullptr,
                                  nullptr, nullptr, nullptr, nullptr, nullptr)) {
            status = L"ChangeServiceConfigW failed: " + strerr(GetLastError());
            ok = false;
        }
    }
    if (ok) {
        // state=started|running stops being a no-op: a service that was set to disabled and
        // then needs to be live again (EventLog, for instance) can be brought up in the same
        // action, and undo can put the running state back.
        bool wantRunning = (a.svcState == L"started" || a.svcState == L"running");
        if (wantRunning && oldState != SERVICE_RUNNING) {
            if (!StartServiceW(svc, 0, nullptr)) {
                DWORD e = GetLastError();
                if (e != ERROR_SERVICE_ALREADY_RUNNING) {
                    status = L"StartServiceW failed: " + strerr(e);
                    ok = false;
                }
            }
        } else if (a.svcState == L"stopped" && oldState == SERVICE_RUNNING) {
            if (isKernelDriver) {
                // 0x7E BSOD guard: NEVER unload/stop a kernel or filesystem driver live.
                // Start type was staged above and takes effect cleanly at next reboot.
                status = L"driver/filter start staged only (not stopped live — 0x7E guard)";
            } else {
                SERVICE_STATUS st2{};
                if (QueryServiceStatus(svc, &st2) && !(st2.dwControlsAccepted & SERVICE_ACCEPT_STOP)) {
                    // EventLog and friends cannot be stopped; asking would only produce a failure
                    // for a state the service itself refuses to leave.
                } else if (!ControlService(svc, SERVICE_CONTROL_STOP, &st2))
                    status = L"ControlService(STOP) failed: " + strerr(GetLastError());
            }
        }
    }
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return ok;
}

// ---- scheduled tasks (COM, native) ----
// A task that is already gone is a success, not a failure: half of the telemetry task set is
// missing on any given build, and reporting "FAIL not found" for those would be noise.
static bool taskMissing(long hr) {
    return hr == (long)HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND) ||
           hr == (long)HRESULT_FROM_WIN32(ERROR_PATH_NOT_FOUND) || hr == (long)0x80070002L ||
           hr == (long)0x80070003L;
}

bool execTask(const Action& a, Journal& j, std::wstring& status) {
    // The task scheduler is an in-process COM server: a thread must join an apartment first.
    // The GUI thread already has one, the CLI thread does not, so initialise defensively.
    HRESULT hrInit = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    bool weInitialized = SUCCEEDED(hrInit);
    struct Uninit {
        bool active;
        ~Uninit() { if (active) CoUninitialize(); }
    } uninit{weInitialized};

    ITaskService* svc = nullptr;
    HRESULT hr = CoCreateInstance(CLSID_TaskScheduler, nullptr, CLSCTX_INPROC_SERVER,
                                  __uuidof(ITaskService), (void**)&svc);
    if (FAILED(hr) || !svc) {
        status = format(L"CoCreateInstance(CLSID_TaskScheduler) failed: 0x%08lX", (unsigned long)hr);
        return false;
    }
    VARIANT v[4];
    for (int i = 0; i < 4; ++i) VariantInit(&v[i]);
    hr = svc->Connect(v[0], v[1], v[2], v[3]);
    if (FAILED(hr)) {
        svc->Release();
        status = format(L"ITaskService::Connect failed: 0x%08lX", (unsigned long)hr);
        return false;
    }

    // Split "\Microsoft\Windows\Foo\Bar" into folder + name.
    std::wstring full = a.taskPath;
    size_t last = full.find_last_of(L'\\');
    std::wstring folderPath = last == std::wstring::npos ? L"\\" : full.substr(0, last);
    std::wstring name = last == std::wstring::npos ? full : full.substr(last + 1);

    ITaskFolder* folder = nullptr;
    BSTR bs = SysAllocString(folderPath.c_str());
    hr = svc->GetFolder(bs, &folder);
    SysFreeString(bs);
    if (FAILED(hr) || !folder) {
        svc->Release();
        if (taskMissing(hr)) {
            status = L"absent (n/a) — task folder does not exist";
            return true;
        }
        status = format(L"task folder '%s' not found", folderPath.c_str());
        return false;
    }
    BSTR bn = SysAllocString(name.c_str());
    hr = folder->DeleteTask(bn, 0);
    SysFreeString(bn);
    folder->Release();
    svc->Release();

    if (taskMissing(hr)) {
        status = L"absent (n/a)";
        return true;
    }
    if (FAILED(hr)) {
        status = format(L"DeleteTask failed: 0x%08lX", (unsigned long)hr);
        return false;
    }
    j.add({L"task", a.taskPath, L"", L"", L""});
    return true;
}

} // namespace ak
