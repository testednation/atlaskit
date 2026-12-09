// TrustedInstaller impersonation.
//
// TrustedInstaller.exe runs as NT SERVICE\TrustedInstaller and is the owner of the
// protected registry keys and component-store files that Defender / WaaS policies live
// in. An elevated admin process can borrow that identity for the duration of the run:
// enable SeDebugPrivilege, duplicate the service's token, ImpersonateLoggedOnUser.
// Every mutation after that point passes ACL checks as TrustedInstaller, and
// RevertToSelf() puts the process back.
#include "atlas.h"
#include "engine.h"
#include <tlhelp32.h>

namespace ak {

static bool g_impersonating = false;
static HANDLE g_tok = nullptr;   // duplicated TrustedInstaller token, kept for resume

bool impersonatingTrustedInstaller() { return g_impersonating; }

static DWORD findProcess(const wchar_t* exe) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;
    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    DWORD pid = 0;
    if (Process32FirstW(snap, &pe)) {
        do {
            if (_wcsicmp(pe.szExeFile, exe) == 0) { pid = pe.th32ProcessID; break; }
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return pid;
}

static bool enablePrivilege(HANDLE tok, const wchar_t* name) {
    LUID luid{};
    if (!LookupPrivilegeValueW(nullptr, name, &luid)) return false;
    TOKEN_PRIVILEGES tp{};
    tp.PrivilegeCount = 1;
    tp.Privileges[0].Luid = luid;
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    SetLastError(0);
    if (!AdjustTokenPrivileges(tok, FALSE, &tp, sizeof(tp), nullptr, nullptr)) return false;
    return GetLastError() == ERROR_SUCCESS;
}

static bool startTheService() {
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) return false;
    SC_HANDLE svc = OpenServiceW(scm, L"TrustedInstaller", SERVICE_START | SERVICE_QUERY_STATUS);
    if (!svc) {
        CloseServiceHandle(scm);
        return false;
    }
    bool ok = StartServiceW(svc, 0, nullptr) != FALSE ||
              GetLastError() == ERROR_SERVICE_ALREADY_RUNNING;
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return ok;
}

static std::wstring accountName(HANDLE tok) {
    DWORD need = 0;
    GetTokenInformation(tok, TokenUser, nullptr, 0, &need);
    std::vector<BYTE> buf(need ? need : 512);
    if (!GetTokenInformation(tok, TokenUser, buf.data(), (DWORD)buf.size(), &need))
        return L"?";
    auto* tu = (TOKEN_USER*)buf.data();
    wchar_t name[256] = {0}, domain[256] = {0};
    DWORD nl = 256, dl = 256;
    SID_NAME_USE use;
    if (!LookupAccountSidW(nullptr, tu->User.Sid, name, &nl, domain, &dl, &use)) return L"?";
    return std::wstring(domain) + L"\\" + name;
}

bool acquireTrustedInstaller(std::wstring& detail) {
    if (g_impersonating) {
        detail = L"already running as TrustedInstaller";
        return true;
    }
    HANDLE self = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_ADJUST_PRIVILEGES, &self)) {
        detail = L"cannot open own token (" + strerr(GetLastError()) + L") — elevate first";
        return false;
    }
    bool haveDebug = enablePrivilege(self, SE_DEBUG_NAME);
    enablePrivilege(self, SE_IMPERSONATE_NAME);
    CloseHandle(self);
    if (!haveDebug) {
        detail = L"SeDebugPrivilege is not available — start AtlasKit as administrator";
        return false;
    }

    DWORD pid = findProcess(L"TrustedInstaller.exe");
    if (!pid) {
        startTheService();
        for (int i = 0; i < 40 && !pid; ++i) {
            Sleep(250);
            pid = findProcess(L"TrustedInstaller.exe");
        }
    }
    if (!pid) {
        detail = L"TrustedInstaller.exe is not running and its service would not start";
        return false;
    }

    HANDLE proc = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, pid);
    if (!proc) {
        detail = L"cannot open TrustedInstaller.exe (" + strerr(GetLastError()) + L")";
        return false;
    }
    HANDLE ptok = nullptr;
    bool gotTok = OpenProcessToken(proc, TOKEN_DUPLICATE | TOKEN_QUERY, &ptok) != FALSE;
    CloseHandle(proc);
    if (!gotTok) {
        detail = L"cannot read the TrustedInstaller token (" + strerr(GetLastError()) + L")";
        return false;
    }

    HANDLE dup = nullptr;
    SECURITY_ATTRIBUTES sa{sizeof(sa), nullptr, FALSE};
    bool duped = DuplicateTokenEx(ptok, MAXIMUM_ALLOWED, &sa, SecurityImpersonation,
                                  TokenImpersonation, &dup) != FALSE;
    if (!duped) {
        detail = L"DuplicateTokenEx failed: " + strerr(GetLastError());
        CloseHandle(ptok);
        return false;
    }
    CloseHandle(ptok);
    if (!ImpersonateLoggedOnUser(dup)) {
        detail = L"ImpersonateLoggedOnUser failed: " + strerr(GetLastError());
        CloseHandle(dup);
        return false;
    }
    std::wstring who = accountName(dup);
    g_tok = dup;
    g_impersonating = true;
    detail = L"impersonating " + who;
    return true;
}

// HKCU must be written with the interactive user's token: under impersonation it would
// resolve to TrustedInstaller's own profile hive instead. Suspend around HKCU actions.
void suspendTrustedInstaller() {
    if (!g_impersonating) return;
    RevertToSelf();
    g_impersonating = false;
}

void resumeTrustedInstaller() {
    if (g_impersonating || !g_tok) return;
    if (ImpersonateLoggedOnUser(g_tok)) g_impersonating = true;
}

void releaseTrustedInstaller() {
    if (g_impersonating) {
        RevertToSelf();
        g_impersonating = false;
    }
    if (g_tok) {
        CloseHandle(g_tok);
        g_tok = nullptr;
    }
}

} // namespace ak
