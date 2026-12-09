// Access fallback for keys and files that even an elevated administrator cannot write.
//
// Two ways exist to get past an ACL that denies Administrators:
//   1. borrow TrustedInstaller's token          (ti.cpp — the token handle is not always
//      grantable: on hardened builds TOKEN_DUPLICATE on the servicing token is denied)
//   2. take ownership of the object and grant    (this file — always available to an
//      Administrators token holding SeTakeOwnershipPrivilege / SeRestorePrivilege)
//
// This is the fallback path. It is additive: an Administrators ACE is appended to the
// existing DACL and no other entry changes. Every use is reported so the user knows an
// ACL was touched.
#include "atlas.h"
#include "engine.h"
#include <aclapi.h>

namespace ak {

static bool enablePriv(const wchar_t* name) {
    HANDLE tok = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tok))
        return false;
    LUID luid{};
    bool ok = false;
    if (LookupPrivilegeValueW(nullptr, name, &luid)) {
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

// S-1-5-32-544 spelled out, so no SDDL string parsing is needed.
static PSID adminSid() {
    static SID_IDENTIFIER_AUTHORITY nt = SECURITY_NT_AUTHORITY;
    static PSID sid = nullptr;
    if (!sid) {
        if (!AllocateAndInitializeSid(&nt, 2, SECURITY_BUILTIN_DOMAIN_RID, DOMAIN_ALIAS_RID_ADMINS,
                                      0, 0, 0, 0, 0, 0, &sid))
            return nullptr;
    }
    return sid;
}

// Append an Administrators ACE to whatever DACL the object has now - never replace it, so
// nothing that was already allowed stops working. Called after the owner is Administrators,
// on a handle opened for WRITE_DAC (the owner always gets that).
static bool appendAdminAce(HANDLE h, const wchar_t* objectName, SE_OBJECT_TYPE type,
                           std::wstring& status) {
    PSID admins = adminSid();
    if (!admins) {
        status = L"cannot build the Administrators SID";
        return false;
    }
    PACL oldAcl = nullptr;
    PSECURITY_DESCRIPTOR sd = nullptr;
    DWORD e2;
    if (h)
        e2 = GetSecurityInfo(h, type, DACL_SECURITY_INFORMATION, nullptr, nullptr, &oldAcl, nullptr, &sd);
    else
        e2 = GetNamedSecurityInfoW(const_cast<wchar_t*>(objectName), type,
                                   DACL_SECURITY_INFORMATION, nullptr, nullptr, &oldAcl, nullptr, &sd);
    if (e2 != ERROR_SUCCESS) {
        status = format(L"cannot read the DACL: %s", strerr(e2).c_str());
        return false;
    }
    EXPLICIT_ACCESSW ea{};
    ea.grfAccessPermissions = (type == SE_REGISTRY_KEY) ? KEY_ALL_ACCESS : FILE_ALL_ACCESS;
    ea.grfAccessMode = GRANT_ACCESS;
    ea.grfInheritance = SUB_CONTAINERS_AND_OBJECTS_INHERIT;
    ea.Trustee.TrusteeForm = TRUSTEE_IS_SID;
    ea.Trustee.TrusteeType = TRUSTEE_IS_GROUP;
    ea.Trustee.ptstrName = (LPWSTR)admins;

    PACL newAcl = nullptr;
    DWORD e3 = SetEntriesInAclW(1, &ea, oldAcl, &newAcl);
    if (e3 != ERROR_SUCCESS) {
        if (sd) LocalFree(sd);
        status = format(L"SetEntriesInAcl failed: %s", strerr(e3).c_str());
        return false;
    }
    DWORD e4;
    if (h)
        e4 = SetSecurityInfo(h, type, DACL_SECURITY_INFORMATION, nullptr, nullptr, newAcl, nullptr);
    else
        e4 = SetNamedSecurityInfoW(const_cast<wchar_t*>(objectName), type,
                                   DACL_SECURITY_INFORMATION, nullptr, nullptr, newAcl, nullptr);
    LocalFree(newAcl);
    if (sd) LocalFree(sd);
    if (e4 != ERROR_SUCCESS) {
        status = format(L"cannot write the DACL: %s", strerr(e4).c_str());
        return false;
    }
    status = L"ownership taken, Administrators granted full control";
    return true;
}

// A 32-bit build must ask for the native registry view, or it would grant access to the
// WOW6432Node copy that Windows never reads for these policies.
static REGSAM nativeView(HKEY root) {
#ifdef _WIN64
    (void)root;
    return 0;
#else
    return root == HKEY_LOCAL_MACHINE ? KEY_WOW64_64KEY : 0;
#endif
}

bool grantAdminRegAccess(const std::wstring& rootName, const std::wstring& sub,
                         std::wstring& status) {
    std::wstring r = lower(rootName);
    HKEY root = HKEY_LOCAL_MACHINE;
    if (r == L"hkcu") root = HKEY_CURRENT_USER;
    else if (r == L"hkcr") root = HKEY_CLASSES_ROOT;
    else if (r == L"hku") root = HKEY_USERS;
    else if (r == L"hkcc") root = HKEY_CURRENT_CONFIG;

    // The privilege must already be enabled for WRITE_OWNER to be granted on the open.
    enablePriv(SE_TAKE_OWNERSHIP_NAME);
    enablePriv(SE_RESTORE_NAME);

    // Two opens, in this order, and the order is the whole trick: WRITE_OWNER is granted
    // implicitly when SeTakeOwnershipPrivilege is enabled, but WRITE_DAC is not - asking for
    // both at once made the open fail with Access denied and the takeover never happened.
    // After step 1 the owner is Administrators, and the owner is always allowed WRITE_DAC.
    HKEY k = nullptr;
    LONG e = RegOpenKeyExW(root, sub.c_str(), 0, WRITE_OWNER, &k);
    if (e != ERROR_SUCCESS) {
        status = format(L"cannot open the key for WRITE_OWNER: %s", strerr(e).c_str());
        return false;
    }
    std::wstring ownStatus;
    // 1. own it. WRITE_OWNER is the one access SeTakeOwnershipPrivilege forces through, so
    //    this is the only place a protected object can be detected honestly.
    PSID admins = adminSid();
    DWORD ownErr = admins ? SetSecurityInfo(k, SE_REGISTRY_KEY, OWNER_SECURITY_INFORMATION, admins,
                                            nullptr, nullptr, nullptr)
                          : ERROR_INVALID_SID;
    RegCloseKey(k);
    if (ownErr != ERROR_SUCCESS) {
        status = ownErr == ERROR_ACCESS_DENIED
                     ? std::wstring(L"cannot take ownership: access denied even with "
                                    L"SeTakeOwnershipPrivilege (tamper protection or a "
                                    L"protected object)")
                     : format(L"cannot set owner: %s", strerr(ownErr).c_str());
        return false;
    }

    // 2. append the ACE on a second handle opened for WRITE_DAC: we are the owner now, so
    //    Windows grants it. Asking for WRITE_DAC together with WRITE_OWNER in one open is
    //    what used to fail with Access denied and left the takeover undone.
    e = RegOpenKeyExW(root, sub.c_str(), 0, READ_CONTROL | WRITE_DAC | nativeView(root), &k);
    if (e != ERROR_SUCCESS) {
        status = L"owned it, but the DACL is still out of reach: " + strerr(e);
        return false;
    }
    bool ok = appendAdminAce(k, nullptr, SE_REGISTRY_KEY, status);
    RegCloseKey(k);
    return ok;
}

// RegDeleteTreeW needs DELETE on every key in the subtree, not just the top one. Children such as
// wscsvc\Security grant Administrators ReadKey only, and a single-key takeover leaves them
// behind - which is exactly how 36 key removals failed with Access denied even though the parent
// was already owned by Administrators. Walk the tree and fix each key before the retry.
static bool grantTreeImpl(HKEY root, const std::wstring& rootName, const std::wstring& sub,
                          int depth, int& covered, std::wstring& firstError) {
    if (depth > 12) return firstError.empty();
    std::wstring why;
    if (grantAdminRegAccess(rootName, sub, why)) ++covered;
    else if (firstError.empty()) firstError = why;

    HKEY k = nullptr;
    if (RegOpenKeyExW(root, sub.c_str(), 0, KEY_ENUMERATE_SUB_KEYS | nativeView(root), &k) !=
        ERROR_SUCCESS)
        return firstError.empty();
    std::vector<std::wstring> children;
    for (DWORD i = 0;; ++i) {
        wchar_t name[512];
        DWORD len = 512;
        if (RegEnumKeyExW(k, i, name, &len, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS)
            break;
        children.emplace_back(name, len);
    }
    RegCloseKey(k);
    bool ok = firstError.empty();
    for (const auto& c : children)
        if (!grantTreeImpl(root, rootName, sub + L"\\" + c, depth + 1, covered, firstError)) ok = false;
    return ok;
}

bool grantAdminRegAccessTree(const std::wstring& rootName, const std::wstring& sub,
                             std::wstring& status) {
    std::wstring r = lower(rootName);
    HKEY root = HKEY_LOCAL_MACHINE;
    if (r == L"hkcu") root = HKEY_CURRENT_USER;
    else if (r == L"hkcr") root = HKEY_CLASSES_ROOT;
    else if (r == L"hku") root = HKEY_USERS;
    else if (r == L"hkcc") root = HKEY_CURRENT_CONFIG;
    int covered = 0;
    std::wstring err;
    bool ok = grantTreeImpl(root, rootName, sub, 0, covered, err);
    status = ok ? format(L"tree owned: %d key(s)", covered)
                : format(L"tree owned: %d key(s), still refused: %s", covered, err.c_str());
    return ok;
}

bool grantAdminFileAccess(const std::wstring& path, std::wstring& status) {
    std::wstring full = expandEnv(path);
    PSID admins = adminSid();
    if (!admins) {
        status = L"cannot build the Administrators SID";
        return false;
    }
    enablePriv(SE_TAKE_OWNERSHIP_NAME);
    enablePriv(SE_RESTORE_NAME);
    DWORD ownErr = SetNamedSecurityInfoW(const_cast<wchar_t*>(full.c_str()), SE_FILE_OBJECT,
                                         OWNER_SECURITY_INFORMATION, admins, nullptr, nullptr, nullptr);
    if (ownErr != ERROR_SUCCESS) {
        status = ownErr == ERROR_ACCESS_DENIED
                     ? std::wstring(L"cannot take ownership of the file: access denied "
                                    L"(a filter driver or a protected file)")
                     : format(L"cannot take ownership of the file: %s", strerr(ownErr).c_str());
        return false;
    }
    return appendAdminAce(nullptr, full.c_str(), SE_FILE_OBJECT, status);
}

} // namespace ak
