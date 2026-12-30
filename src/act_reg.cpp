// Registry executor — the workhorse. Every write snapshots the previous value first so
// undo can restore it exactly, including "value did not exist" (ABSENT).
#include "atlas.h"
#include "deferred.h"
#include "engine.h"
#include <sstream>

namespace ak {

struct RegOld {
    bool present = false;
    std::wstring typeName = L"sz"; // dword | qword | sz | expandsz | binary
    std::wstring data;
};

// A 32-bit build sees HKLM\SOFTWARE\WOW6432Node unless it asks for the native view.
// Policies and IFEO live in the 64-bit view, so always request it for machine keys.
static REGSAM viewFlag(HKEY root) {
#ifdef _WIN64
    (void)root;
    return 0;
#else
    return root == HKEY_LOCAL_MACHINE ? KEY_WOW64_64KEY : 0;
#endif
}

static bool splitRoot(const std::wstring& in, HKEY& root, std::wstring& sub) {    size_t slash = in.find(L'\\');
    std::wstring rootName = slash == std::wstring::npos ? in : in.substr(0, slash);
    sub = slash == std::wstring::npos ? L"" : in.substr(slash + 1);
    std::wstring r = lower(rootName);
    if (r == L"hkcr") root = HKEY_CLASSES_ROOT;
    else if (r == L"hkcu") root = HKEY_CURRENT_USER;
    else if (r == L"hklm") root = HKEY_LOCAL_MACHINE;
    else if (r == L"hku") root = HKEY_USERS;
    else if (r == L"hkcc") root = HKEY_CURRENT_CONFIG;
    else return false;
    return true;
}

static std::wstring hexOf(const BYTE* p, DWORD n) {    std::wstring out = L"hex:";
    wchar_t hx[8];
    for (DWORD i = 0; i < n; ++i) {
        swprintf(hx, 8, L"%02X", p[i]);
        out += hx;
    }
    return out;
}

// A .reg "[-KEY]" line removes the key, its values and its subkeys. RegDeleteTreeW has no
// access-mask parameter, so the key is opened first with the rights it needs (KEY_READ + the
// DELETE and enumerate rights - opening with DELETE alone is what made these fail with
// ERROR_ACCESS_DENIED), and the emptied key is then removed: RegDeleteTreeW leaves the key
// itself behind.
static LONG deleteTree(HKEY root, const std::wstring& sub) {
    HKEY k = nullptr;
    LONG r = RegOpenKeyExW(root, sub.c_str(), 0,
                           DELETE | KEY_ENUMERATE_SUB_KEYS | KEY_READ | KEY_WRITE |
                               viewFlag(root),
                           &k);
    if (r != ERROR_SUCCESS) return r;
    r = RegDeleteTreeW(k, nullptr);
    RegCloseKey(k);
    if (r != ERROR_SUCCESS) return r;
    return RegDeleteKeyExW(root, sub.c_str(), viewFlag(root), 0);
}

static bool snapshot(HKEY root, const std::wstring& sub, const std::wstring& value, RegOld& o) {
    HKEY k = nullptr;
    if (RegOpenKeyExW(root, sub.c_str(), 0, KEY_READ | KEY_QUERY_VALUE | viewFlag(root), &k) !=
        ERROR_SUCCESS)
        return true; // key absent => value absent
    BYTE buf[16384];
    DWORD sz = sizeof(buf), type = 0;
    LONG r = RegQueryValueExW(k, value.empty() ? nullptr : value.c_str(), nullptr, &type, buf, &sz);
    if (r == ERROR_SUCCESS) {
        o.present = true;
        switch (type) {
        case REG_DWORD: o.typeName = L"dword"; o.data = format(L"0x%08lX", *(DWORD*)buf); break;
        case REG_QWORD: o.typeName = L"qword"; o.data = format(L"0x%016llX", *(unsigned long long*)buf); break;
        case REG_EXPAND_SZ: o.typeName = L"expandsz"; o.data = std::wstring((wchar_t*)buf); break;
        case REG_SZ: o.typeName = L"sz"; o.data = std::wstring((wchar_t*)buf); break;
        default: o.typeName = L"binary"; o.data = hexOf(buf, sz); break;
        }
    }
    RegCloseKey(k);
    return true;
}

static bool writeRaw(HKEY root, const std::wstring& rootName, const std::wstring& sub,
                     const std::wstring& value, const std::wstring& type, const std::wstring& data,
                     std::wstring& status, bool* denied = nullptr) {
    if (denied) *denied = false;
    HKEY k = nullptr;
    LONG r = RegCreateKeyExW(root, sub.c_str(), 0, nullptr, REG_OPTION_NON_VOLATILE,
                             KEY_SET_VALUE | viewFlag(root), nullptr, &k, nullptr);
    if (r != ERROR_SUCCESS) {
        if (denied && r == ERROR_ACCESS_DENIED) *denied = true;
        status = L"cannot open/create key: " + strerr(r);
        return false;
    }
    const wchar_t* name = value.empty() ? nullptr : value.c_str();
    std::wstring t = lower(type);
    bool ok = false;
    if (t == L"delete") {
        r = RegDeleteValueW(k, name);
        RegCloseKey(k);
        if (r == ERROR_ACCESS_DENIED && denied) *denied = true;
        return r == ERROR_SUCCESS || r == ERROR_FILE_NOT_FOUND;
    }
    if (t == L"dword") {
        DWORD d = (DWORD)wcstoul(data.c_str(), nullptr, 0);
        ok = RegSetValueExW(k, name, 0, REG_DWORD, (BYTE*)&d, sizeof(d)) == ERROR_SUCCESS;
    } else if (t == L"qword") {
        unsigned long long q = _wcstoui64(data.c_str(), nullptr, 0);
        ok = RegSetValueExW(k, name, 0, REG_QWORD, (BYTE*)&q, sizeof(q)) == ERROR_SUCCESS;
    } else if (t == L"expandsz") {
        ok = RegSetValueExW(k, name, 0, REG_EXPAND_SZ, (BYTE*)data.c_str(),
                            (DWORD)((data.size() + 1) * sizeof(wchar_t))) == ERROR_SUCCESS;
    } else if (t == L"binary") {
        std::wstring hex = iStartsWith(data, L"hex:") ? data.substr(4) : data;
        std::vector<BYTE> bytes;
        std::wstring cur;
        for (wchar_t c : hex) {
            if (c == L',' || c == L' ') continue;
            cur.push_back(c);
            if (cur.size() == 2) {
                bytes.push_back((BYTE)wcstoul(cur.c_str(), nullptr, 16));
                cur.clear();
            }
        }
        ok = RegSetValueExW(k, name, 0, REG_BINARY, bytes.data(), (DWORD)bytes.size()) == ERROR_SUCCESS;
    } else {
        ok = RegSetValueExW(k, name, 0, REG_SZ, (BYTE*)data.c_str(),
                            (DWORD)((data.size() + 1) * sizeof(wchar_t))) == ERROR_SUCCESS;
    }
    RegCloseKey(k);
    if (!ok) {
        DWORD e = GetLastError();
        if (denied && e == ERROR_ACCESS_DENIED) *denied = true;
        status = L"RegSetValueExW failed: " + strerr(e);
    }
    return ok;
}

// Write with one ACL fallback: take ownership, then retry once.
static bool writeWithFallback(HKEY root, const std::wstring& rootName, const std::wstring& sub,
                              const std::wstring& value, const std::wstring& type,
                              const std::wstring& data, std::wstring& status) {
    bool denied = false;
    if (writeRaw(root, rootName, sub, value, type, data, status, &denied)) return true;
    if (!denied) return false;
    std::wstring acl;
    if (!grantAdminRegAccess(rootName, sub, acl)) {
        // Say why the takeover failed: dropping this message left the caller with only
        // "cannot open/create key: Access is denied" and no idea which step was refused.
        status += L"  (ACL fallback: " + acl + L")";
        return false;
    }
    bool denied2 = false;
    if (writeRaw(root, rootName, sub, value, type, data, status, &denied2)) {
        status = L"key ACL taken over: " + acl;
        return true;
    }
    return false;
}

std::wstring regReadString(const std::wstring& fullPath, const std::wstring& value, bool& present) {
    HKEY root;
    std::wstring sub;
    present = false;
    if (!splitRoot(fullPath, root, sub)) return L"";
    RegOld o;
    snapshot(root, sub, value, o);
    present = o.present;
    return o.present ? o.data : L"";
}

// Runtime BSOD-avoidance guard for forward registry writes (skipped on --undo when j == nullptr).
// Catches dangerous kernel/driver/power/memory writes even when loaded from custom profiles.
static bool bsodGuardReg(HKEY root, const std::wstring& sub, const std::wstring& value,
                         const std::wstring& type, const std::wstring& data, std::wstring& status) {
    if (root != HKEY_LOCAL_MACHINE) return true;
    std::wstring p = lower(sub);
    std::wstring v = lower(value);
    std::wstring t = lower(type);
    if (t == L"delete") return true;
    unsigned long long num = _wcstoui64(data.c_str(), nullptr, 0);

    // 1. Services\<name>\Start = 4 (Disabled): enforce same boot/system-start & denylist guard as execSvc.
    const std::wstring svcMark = L"\\services\\";
    size_t sp = p.find(svcMark);
    if (sp != std::wstring::npos) {
        std::wstring rest = p.substr(sp + svcMark.size());
        size_t sl = rest.find(L'\\');
        std::wstring svcName = (sl == std::wstring::npos) ? rest : rest.substr(0, sl);
        if (sl == std::wstring::npos && v == L"start" && num == 4) {
            if (isBootCriticalService(svcName)) {
                status = format(L"REFUSED: '%s' is boot-critical / BSOD-guarded — Start=4 blocked", svcName.c_str());
                return false;
            }
            RegOld cur;
            snapshot(root, sub, L"Start", cur);
            if (cur.present) {
                DWORD curStart = (DWORD)wcstoul(cur.data.c_str(), nullptr, 0);
                if (curStart == SERVICE_BOOT_START || curStart == SERVICE_SYSTEM_START) {
                    status = format(L"REFUSED: '%s' is a boot/system-start driver (Start=%lu) — disabling risks 0x7B/0x7E BSOD",
                                    svcName.c_str(), (unsigned long)curStart);
                    return false;
                }
            }
        }
        if (v == L"dmaremappingcompatible" && num == 0) {
            status = L"REFUSED: DmaRemappingCompatible=0 under Services risks 0xE6/0x1C8 DMA violation BSOD";
            return false;
        }
    }

    // 2. RAM-floor avoidance guard for DisablePagingExecutive=1 & IoPageLockLimit (>0):
    //    Safe on >= 16 GB systems; on < 16 GB RAM it can exhaust non-paged pool (0x41/0x19/0x1A/0x7E).
    if (p.find(L"memory management") != std::wstring::npos) {
        if ((v == L"disablepagingexecutive" && num == 1) || (v == L"iopagelocklimit" && num > 0)) {
            MEMORYSTATUSEX ms{}; ms.dwLength = sizeof(ms);
            if (GlobalMemoryStatusEx(&ms)) {
                ULONGLONG totalMB = ms.ullTotalPhys / (1024ULL * 1024ULL);
                if (totalMB > 0 && totalMB < 15360ULL) {
                    status = format(L"REFUSED: %s requires >= 16 GB RAM (detected %llu MB) to avoid pool exhaustion BSOD",
                                    value.c_str(), (unsigned long long)totalMB);
                    return false;
                }
            }
        }
        if (v == L"largepagedrivers" && num != 0) {
            status = L"REFUSED: LargePageDrivers risks 0x7E/0x50 driver fault BSOD";
            return false;
        }
    }

    // 3. GraphicsDrivers known BSOD triggers (use TdrDelay=10 instead of TdrLevel=0).
    if (p.find(L"control\\graphicsdrivers") != std::wstring::npos) {
        if (v == L"tdrlevel" && num == 0) {
            status = L"REFUSED: TdrLevel=0 disables GPU TDR (causes 0x116/0x133 BSOD/hard-lock; use TdrDelay=10 instead)";
            return false;
        }
        if (v == L"dpimapiommucontiguous" && num != 0) {
            status = L"REFUSED: DpiMapIommuContiguous=1 causes 0x119/0x50 IOMMU/WDDM BSOD";
            return false;
        }
    }

    // 4. Kernel MitigationOptions blanket-disable (0x22) causes Win11 0x139/0xEF boot-loop BSOD.
    if (p.find(L"session manager\\kernel") != std::wstring::npos && v == L"mitigationoptions") {
        std::wstring dl = lower(data);
        if (dl.find(L"22,22") != std::wstring::npos || dl.find(L"2222") != std::wstring::npos) {
            status = L"REFUSED: blanket MitigationOptions 0x22 bitmap causes 0x139/0xEF BSOD on Windows 11";
            return false;
        }
    }

    // 5. Registry hive self-healing / bugcheck recovery must stay enabled (prevents 0x51 unbootable OS).
    if (p.find(L"configuration manager") != std::wstring::npos &&
        (v == L"selfhealingenabled" || v == L"bugcheckrecoveryenabled") && num == 0) {
        status = L"REFUSED: disabling Configuration Manager self-healing/bugcheck recovery risks 0x51 unbootable OS";
        return false;
    }

    // 6. Kernel power / 0ms watchdog overrides cause 0x9F/0xA0/0x124 BSODs.
    if (p.find(L"control\\power") != std::wstring::npos || p.find(L"session manager\\power") != std::wstring::npos) {
        if ((v == L"skiphibernatememorymapvalidation" && num != 0) ||
            (v == L"disableinboxpepgeneratedconstraints" && num != 0) ||
            (v == L"ignorecscompliancecheck" && num != 0) ||
            (v.find(L"powerwatchdog") != std::wstring::npos && num == 0) ||
            ((v == L"watchdogresumetimeout" || v == L"watchdogsleeptimeout") && num == 0)) {
            status = format(L"REFUSED: %s kernel power/watchdog override causes 0x9F/0xA0/0x124 BSOD", value.c_str());
            return false;
        }
    }
    return true;
}

// Write one value, journaling the previous state. `j` may be null for undo replay.
bool regWrite(const std::wstring& fullPath, const std::wstring& value, const std::wstring& type,
              const std::wstring& data, Journal* j, std::wstring& status) {
    HKEY root;
    std::wstring sub;
    if (!splitRoot(fullPath, root, sub)) {
        status = L"unknown hive in: " + fullPath;
        return false;
    }
    if (j && !bsodGuardReg(root, sub, value, type, data, status)) return false;
    std::wstring rootName = fullPath.substr(0, fullPath.find(L'\\'));
    RegOld old;
    snapshot(root, sub, value, old);
    if (!writeWithFallback(root, rootName, sub, value, type, data, status)) return false;
    if (j) j->add({L"reg", fullPath, value, old.present ? old.typeName + L"|" + old.data : L"ABSENT", L""});
    return true;
}

bool execReg(const Action& a, Journal& j, std::wstring& status) {
    if (a.kind == K_REGKEY) {
        HKEY root;
        std::wstring sub;
        if (!splitRoot(a.regPath, root, sub)) {
            status = L"unknown hive: " + a.regPath;
            return false;
        }
        std::wstring rootName = a.regPath.substr(0, a.regPath.find(L'\\'));
        bool del = (lower(a.regData) == L"delete" || lower(a.regType) == L"delete");
        if (del) {
            // Boot-critical / boot-start service key deletion guard
            if (root == HKEY_LOCAL_MACHINE) {
                std::wstring lp = lower(sub);
                const std::wstring svcMark = L"\\services\\";
                size_t sp = lp.find(svcMark);
                if (sp != std::wstring::npos) {
                    std::wstring rest = lp.substr(sp + svcMark.size());
                    if (!rest.empty() && rest.find(L'\\') == std::wstring::npos) {
                        if (isBootCriticalService(rest)) {
                            status = format(L"REFUSED: cannot delete boot-critical / BSOD-guarded service key '%s'", rest.c_str());
                            return false;
                        }
                        RegOld cur;
                        snapshot(root, sub, L"Start", cur);
                        if (cur.present) {
                            DWORD curStart = (DWORD)wcstoul(cur.data.c_str(), nullptr, 0);
                            if (curStart == SERVICE_BOOT_START || curStart == SERVICE_SYSTEM_START) {
                                status = format(L"REFUSED: cannot delete boot/system-start driver key '%s' (Start=%lu)",
                                                rest.c_str(), (unsigned long)curStart);
                                return false;
                            }
                        }
                    }
                }
            }
            LONG r = deleteTree(root, sub);
            std::wstring acl;
            if (r == ERROR_ACCESS_DENIED) {
                // RegDeleteTreeW fails on the first protected child, so the fallback has to own
                // the whole subtree; the single-key version left wscsvc/SecurityHealthService
                // (children grant Administrators ReadKey only) failing with Access denied.
                if (grantAdminRegAccessTree(rootName, sub, acl)) r = deleteTree(root, sub);
            }
            if (r != ERROR_SUCCESS && r != ERROR_FILE_NOT_FOUND) {
                // Say WHY the fallback did not help instead of only the last error code: the
                // reason names tamper protection when that is what refused the takeover.
                status = L"RegDeleteTreeW failed: " + strerr(r);
                if (!acl.empty()) status += L" (ACL fallback: " + acl + L")";
                return false;
            }
            // A delete is only done when the key is really gone. Security Center and Windows
            // Security Health recreated theirs immediately, and reporting OK for that was a
            // false success the user could not see.
            HKEY check = nullptr;
            if (RegOpenKeyExW(root, sub.c_str(), 0, KEY_READ | viewFlag(root), &check) ==
                ERROR_SUCCESS) {
                RegCloseKey(check);
                status = L"key still present after deletion - a running component recreated it "
                         L"(stop it or reboot, then rerun)";
                return false;
            }
            j.add({L"regkey", a.regPath, L"", L"", L""});
            return true;
        }
        HKEY k = nullptr;
        LONG r = RegCreateKeyExW(root, sub.c_str(), 0, nullptr, REG_OPTION_NON_VOLATILE,
                                 KEY_WRITE | viewFlag(root), nullptr, &k, nullptr);
        if (k) RegCloseKey(k);
        if (r == ERROR_ACCESS_DENIED) {
            std::wstring acl;
            if (grantAdminRegAccess(rootName, sub, acl)) {
                k = nullptr;
                r = RegCreateKeyExW(root, sub.c_str(), 0, nullptr, REG_OPTION_NON_VOLATILE,
                                    KEY_WRITE | viewFlag(root), nullptr, &k, nullptr);
                if (k) RegCloseKey(k);
            }
        }
        if (r != ERROR_SUCCESS) {
            status = L"cannot create key: " + strerr(r);
            return false;
        }
        return true;
    }
    return regWrite(a.regPath, a.regValue, a.regType, a.regData, &j, status);
}

} // namespace ak
