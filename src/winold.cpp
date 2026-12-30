// Windows.old inspection, ACL repair, standalone extraction, and in-place restoration.
// Safety rules enforced in code (never overridable):
//   - Hard OS exclusion list blocks Windows/, WinSxS/, WindowsApps/, Windows Defender,
//     Microsoft/Windows AppData, inbox Microsoft drivers, and OS-versioned registry keys.
//   - Offline hives (SOFTWARE, SYSTEM, NTUSER.DAT) are loaded via RegLoadKeyW behind an RAII
//     guard that always unloads them on scope exit so Windows.old files are never left locked.
//   - Reparse points / junctions are never followed during ACL repair or recursive copy.
#include "winold.h"
#include <aclapi.h>
#include <set>
#include <map>
#include <algorithm>

namespace ak {
namespace {

bool enablePrivilege(const wchar_t* name) {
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

std::wstring currentUserName() {
    wchar_t buf[256] = {0};
    DWORD n = 256;
    if (GetUserNameW(buf, &n) && n > 1) return buf;
    return L"Administrator";
}

std::wstring systemDriveRoot() {
    wchar_t win[MAX_PATH] = {0};
    UINT n = GetWindowsDirectoryW(win, MAX_PATH);
    if (n >= 2 && win[1] == L':') return std::wstring(win, 2);
    return L"C:";
}

std::wstring stripTrailingSlash(std::wstring s) {
    while (s.size() > 3 && (s.back() == L'\\' || s.back() == L'/')) s.pop_back();
    if (s.size() == 3 && s[1] == L':' && s[2] == L'\\') s.pop_back();
    return s;
}

bool dirExists(const std::wstring& path) {
    DWORD a = GetFileAttributesW(path.c_str());
    return a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY) != 0;
}

bool isReparse(DWORD attrs) {
    return attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
}

// Hard exclusion list: OS-owned folders that must NEVER be extracted/migrated into a live OS.
bool isExcludedFolder(const std::wstring& area, const std::wstring& leaf) {
    std::wstring l = lower(leaf);
    std::wstring a = lower(area);
    static const wchar_t* kAlways[] = {
        L"windows", L"winsxs", L"windowsapps", L"windows defender",
        L"windows defender advanced threat protection", L"windows nt",
        L"windows mail", L"windows media player", L"windows photo viewer",
        L"windows portable devices", L"windows security", L"windows sidebar",
        L"windowspowershell", L"internet explorer", L"modifiablewindowsapps",
        L"reference assemblies", L"msbuild", L"common files", L"uninstall information",
        L"microsoft.net", L"package cache", L"packages", L"temp", L"tmp",
        L"crashdumps", L"d3dscache", L"fontcache", L"iconcache", L"comms",
        L"connecteddevicesplatform", L"publishers", L"speech", L"virtualstore",
        L"elevateddiagnostics", L"diagnostics", L"squirreltemp",
    };
    for (const wchar_t* x : kAlways)
        if (l == x) return true;
    if (a.find(L"programdata") != std::wstring::npos || a.find(L"appdata") != std::wstring::npos) {
        if (l == L"microsoft" || l == L"packages" || l == L"windows" || l == L"application data" ||
            l == L"start menu" || l == L"desktop" || l == L"documents" || l == L"templates" ||
            l == L"usoshared" || l == L"usoprivate" || l == L"regid.1991-06.com.microsoft")
            return true;
    }
    return false;
}

// Inbox / OS-owned registry vendor keys that must never be copied across installs.
bool isExcludedVendorKey(const std::wstring& keyName) {
    std::wstring k = lower(keyName);
    static const wchar_t* kOs[] = {
        L"microsoft", L"classes", L"clients", L"policies", L"registeredapplications",
        L"wow6432node", L"odbc", L"windows", L"windows nt", L"defaultuserenvironment",
    };
    for (const wchar_t* x : kOs)
        if (k == x) return true;
    return false;
}

bool isInboxService(const std::wstring& imagePath) {
    std::wstring p = lower(imagePath);
    if (p.empty()) return true;
    if (p.find(L"\\windows\\") != std::wstring::npos ||
        p.find(L"%systemroot%") != std::wstring::npos ||
        p.find(L"%windir%") != std::wstring::npos ||
        p.find(L"system32\\") != std::wstring::npos ||
        p.find(L"syswow64\\") != std::wstring::npos ||
        p.find(L"svchost.exe") != std::wstring::npos)
        return true;
    return false;
}

// RAII offline hive loader: always calls RegUnLoadKeyW on destruction.
struct OfflineHive {
    std::wstring mountName;
    bool loaded = false;

    bool load(const std::wstring& mount, const std::wstring& hiveFile) {
        unload();
        if (!fileExists(hiveFile)) return false;
        enablePrivilege(SE_BACKUP_NAME);
        enablePrivilege(SE_RESTORE_NAME);
        mountName = mount;
        LONG r = RegLoadKeyW(HKEY_LOCAL_MACHINE, mountName.c_str(), hiveFile.c_str());
        if (r == ERROR_SUCCESS) {
            loaded = true;
            return true;
        }
        // Retry once after taking ownership if Windows.old ACL blocked RegLoadKeyW
        std::wstring acl;
        if (r == ERROR_ACCESS_DENIED && grantAdminFileAccess(hiveFile, acl)) {
            r = RegLoadKeyW(HKEY_LOCAL_MACHINE, mountName.c_str(), hiveFile.c_str());
            if (r == ERROR_SUCCESS) {
                loaded = true;
                return true;
            }
        }
        return false;
    }

    void unload() {
        if (loaded) {
            RegUnLoadKeyW(HKEY_LOCAL_MACHINE, mountName.c_str());
            loaded = false;
        }
    }

    ~OfflineHive() { unload(); }
};

std::wstring regQueryStr(HKEY root, const std::wstring& sub, const wchar_t* valName) {
    HKEY k = nullptr;
    if (RegOpenKeyExW(root, sub.c_str(), 0, KEY_READ | KEY_WOW64_64KEY, &k) != ERROR_SUCCESS)
        return L"";
    wchar_t buf[2048] = {0};
    DWORD sz = sizeof(buf), type = 0;
    std::wstring out;
    if (RegQueryValueExW(k, valName, nullptr, &type, (BYTE*)buf, &sz) == ERROR_SUCCESS &&
        (type == REG_SZ || type == REG_EXPAND_SZ)) {
        out = buf;
    }
    RegCloseKey(k);
    return out;
}

DWORD regQueryDword(HKEY root, const std::wstring& sub, const wchar_t* valName, DWORD defVal) {
    HKEY k = nullptr;
    if (RegOpenKeyExW(root, sub.c_str(), 0, KEY_READ | KEY_WOW64_64KEY, &k) != ERROR_SUCCESS)
        return defVal;
    DWORD v = defVal, sz = sizeof(v), type = 0;
    if (RegQueryValueExW(k, valName, nullptr, &type, (BYTE*)&v, &sz) != ERROR_SUCCESS ||
        type != REG_DWORD)
        v = defVal;
    RegCloseKey(k);
    return v;
}

// Measure folder size and file count (bounded depth, never follows junctions).
void measureTree(const std::wstring& dir, ULONGLONG& bytes, int& files, bool& aclDenied, int depth = 0) {
    if (depth > 24) return;
    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileW((dir + L"\\*").c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) {
        if (GetLastError() == ERROR_ACCESS_DENIED) aclDenied = true;
        return;
    }
    do {
        if (!wcscmp(fd.cFileName, L".") || !wcscmp(fd.cFileName, L"..")) continue;
        if (isReparse(fd.dwFileAttributes)) continue;
        std::wstring child = dir + L"\\" + fd.cFileName;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            measureTree(child, bytes, files, aclDenied, depth + 1);
        } else {
            ++files;
            ULARGE_INTEGER sz{};
            sz.LowPart = fd.nFileSizeLow;
            sz.HighPart = fd.nFileSizeHigh;
            bytes += sz.QuadPart;
            // Probe DACL readability once per subtree (without FILE_FLAG_BACKUP_SEMANTICS so
            // SeBackupPrivilege does not hide SYSTEM/TrustedInstaller-only ACLs).
            if (!aclDenied) {
                HANDLE tf = CreateFileW(child.c_str(), GENERIC_READ,
                                        FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
                                        FILE_ATTRIBUTE_NORMAL, nullptr);
                if (tf != INVALID_HANDLE_VALUE) CloseHandle(tf);
                else if (GetLastError() == ERROR_ACCESS_DENIED) aclDenied = true;
            }
        }
    } while (FindNextFileW(h, &fd));
    FindClose(h);
}

bool matchesAppFilter(const std::vector<std::wstring>& filter, const std::wstring& name) {
    if (filter.empty()) return true;
    std::wstring ln = lower(name);
    for (const auto& f : filter) {
        std::wstring lf = lower(trim(f));
        if (lf.empty()) continue;
        if (ln == lf || ln.find(lf) != std::wstring::npos) return true;
    }
    return false;
}

// Rewrite any stale "C:\Windows.old\" prefix to "<targetDrive>\" inside migrated strings.
std::wstring normalizeOldPathData(const std::wstring& in, const std::wstring& sourceRoot,
                                  const std::wstring& liveRoot) {
    std::wstring low = lower(in);
    std::wstring srcLow = lower(sourceRoot);
    size_t pos = low.find(srcLow);
    if (pos == std::wstring::npos) return in;
    std::wstring out = in;
    while (pos != std::wstring::npos) {
        out.replace(pos, srcLow.size(), liveRoot);
        low = lower(out);
        pos = low.find(srcLow, pos + liveRoot.size());
    }
    return out;
}

// Read tiny UTF-8/ANSI/UTF-16LE .inf file to inspect Provider= and Class=
bool parseInfMeta(const std::wstring& infPath, std::wstring& provider, std::wstring& drvClass) {
    HANDLE h = CreateFileW(infPath.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    DWORD sz = GetFileSize(h, nullptr);
    if (sz == INVALID_FILE_SIZE || sz == 0) { CloseHandle(h); return false; }
    if (sz > 131072) sz = 131072; // header + [Strings] sits near top/end; 128 KB is plenty
    std::string raw(sz, '\0');
    DWORD got = 0;
    ReadFile(h, raw.data(), sz, &got, nullptr);
    CloseHandle(h);
    raw.resize(got);

    std::wstring text;
    if (raw.size() >= 2 && (unsigned char)raw[0] == 0xFF && (unsigned char)raw[1] == 0xFE) {
        text.assign((const wchar_t*)(raw.data() + 2), (raw.size() - 2) / 2);
    } else {
        int n = MultiByteToWideChar(CP_UTF8, 0, raw.c_str(), (int)raw.size(), nullptr, 0);
        text.resize((size_t)n);
        MultiByteToWideChar(CP_UTF8, 0, raw.c_str(), (int)raw.size(), &text[0], n);
    }

    std::map<std::wstring, std::wstring> strings;
    bool inVersion = false, inStrings = false;
    std::wstring rawProv;
    size_t p = 0;
    while (p < text.size()) {
        size_t nl = text.find(L'\n', p);
        if (nl == std::wstring::npos) nl = text.size();
        std::wstring line = trim(text.substr(p, nl - p));
        p = nl + 1;
        size_t semi = line.find(L';');
        if (semi != std::wstring::npos) line = trim(line.substr(0, semi));
        if (line.empty()) continue;
        if (line.front() == L'[' && line.back() == L']') {
            std::wstring sec = lower(trim(line.substr(1, line.size() - 2)));
            inVersion = (sec == L"version");
            inStrings = (sec == L"strings");
            continue;
        }
        size_t eq = line.find(L'=');
        if (eq == std::wstring::npos) continue;
        std::wstring k = lower(trim(line.substr(0, eq)));
        std::wstring v = trim(line.substr(eq + 1));
        if (v.size() >= 2 && v.front() == L'"' && v.back() == L'"')
            v = v.substr(1, v.size() - 2);
        if (inVersion) {
            if (k == L"provider") rawProv = v;
            else if (k == L"class") drvClass = v;
        } else if (inStrings) {
            strings[k] = v;
        }
    }
    if (rawProv.size() >= 3 && rawProv.front() == L'%' && rawProv.back() == L'%') {
        std::wstring sym = lower(rawProv.substr(1, rawProv.size() - 2));
        auto it = strings.find(sym);
        provider = (it != strings.end()) ? it->second : rawProv;
    } else {
        provider = rawProv;
    }
    return !provider.empty() || !drvClass.empty();
}

bool isMicrosoftProvider(const std::wstring& prov) {
    std::wstring p = lower(prov);
    return p.empty() || p.find(L"microsoft") != std::wstring::npos ||
           p == L"%msft%" || p == L"%stdmfg%" || p.find(L"windows") != std::wstring::npos;
}

// Escape string for .reg file export
std::wstring regEscape(const std::wstring& s) {
    std::wstring out;
    out.reserve(s.size() + 8);
    for (wchar_t c : s) {
        if (c == L'\\' || c == L'"') out.push_back(L'\\');
        out.push_back(c);
    }
    return out;
}

// Recursively export an offline key subtree into a UTF-16LE .reg buffer.
void exportKeyToRegText(HKEY root, const std::wstring& subPath, const std::wstring& displayKey,
                        const std::wstring& sourceRoot, const std::wstring& liveRoot,
                        std::wstring& out, int& keyCount, int depth = 0) {
    if (depth > 16) return;
    HKEY k = nullptr;
    if (RegOpenKeyExW(root, subPath.c_str(), 0, KEY_READ | KEY_WOW64_64KEY, &k) != ERROR_SUCCESS)
        return;

    out += L"\r\n[" + displayKey + L"]\r\n";
    ++keyCount;

    DWORD idx = 0;
    wchar_t vname[512];
    BYTE data[16384];
    for (;;) {
        DWORD vlen = 512, dlen = sizeof(data), type = 0;
        LONG r = RegEnumValueW(k, idx++, vname, &vlen, nullptr, &type, data, &dlen);
        if (r != ERROR_SUCCESS) break;
        std::wstring lhs = (vlen == 0) ? L"@" : (L"\"" + regEscape(std::wstring(vname, vlen)) + L"\"");
        if (type == REG_SZ) {
            std::wstring val((const wchar_t*)data);
            val = normalizeOldPathData(val, sourceRoot, liveRoot);
            out += lhs + L"=\"" + regEscape(val) + L"\"\r\n";
        } else if (type == REG_DWORD && dlen >= 4) {
            out += lhs + format(L"=dword:%08lx\r\n", (unsigned long)*(DWORD*)data);
        } else if (type == REG_QWORD && dlen >= 8) {
            out += lhs + L"=hex(b):";
            for (DWORD i = 0; i < 8; ++i) {
                if (i) out.push_back(L',');
                out += format(L"%02x", data[i]);
            }
            out += L"\r\n";
        } else if (type == REG_EXPAND_SZ) {
            std::wstring val((const wchar_t*)data);
            val = normalizeOldPathData(val, sourceRoot, liveRoot);
            out += lhs + L"=hex(2):";
            const BYTE* bp = (const BYTE*)val.c_str();
            DWORD blen = (DWORD)((val.size() + 1) * sizeof(wchar_t));
            for (DWORD i = 0; i < blen; ++i) {
                if (i) out.push_back(L',');
                out += format(L"%02x", bp[i]);
            }
            out += L"\r\n";
        } else if (type == REG_BINARY) {
            out += lhs + L"=hex:";
            for (DWORD i = 0; i < dlen; ++i) {
                if (i) out.push_back(L',');
                out += format(L"%02x", data[i]);
            }
            out += L"\r\n";
        }
    }

    DWORD sidx = 0;
    wchar_t sname[256];
    for (;;) {
        DWORD slen = 256;
        LONG r = RegEnumKeyExW(k, sidx++, sname, &slen, nullptr, nullptr, nullptr, nullptr);
        if (r != ERROR_SUCCESS) break;
        std::wstring child(sname, slen);
        exportKeyToRegText(root, subPath + L"\\" + child, displayKey + L"\\" + child,
                           sourceRoot, liveRoot, out, keyCount, depth + 1);
    }
    RegCloseKey(k);
}

bool writeUtf16File(const std::wstring& path, const std::wstring& content) {
    size_t slash = path.find_last_of(L'\\');
    if (slash != std::wstring::npos) ensureDir(path.substr(0, slash));
    HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    const WORD bom = 0xFEFF;
    DWORD w = 0;
    WriteFile(h, &bom, sizeof(bom), &w, nullptr);
    BOOL ok = WriteFile(h, content.data(), (DWORD)(content.size() * sizeof(wchar_t)), &w, nullptr);
    CloseHandle(h);
    return ok != FALSE;
}

// Recursively import an offline registry subtree into live registry (journalled via regWrite).
void importKeyTree(HKEY offlineRoot, const std::wstring& offlineSub,
                   const std::wstring& liveFullPath, const std::wstring& sourceRoot,
                   const std::wstring& liveRoot, WinOldConflict conflict, bool dryRun,
                   Journal& j, int& restoredValues, int depth = 0) {
    if (depth > 16) return;
    HKEY k = nullptr;
    if (RegOpenKeyExW(offlineRoot, offlineSub.c_str(), 0, KEY_READ | KEY_WOW64_64KEY, &k) !=
        ERROR_SUCCESS)
        return;

    DWORD idx = 0;
    wchar_t vname[512];
    BYTE data[16384];
    for (;;) {
        DWORD vlen = 512, dlen = sizeof(data), type = 0;
        LONG r = RegEnumValueW(k, idx++, vname, &vlen, nullptr, &type, data, &dlen);
        if (r != ERROR_SUCCESS) break;
        std::wstring name(vname, vlen);

        if (conflict == WO_SKIP) {
            bool present = false;
            regReadString(liveFullPath, name, present);
            if (present) continue;
        }

        std::wstring akType, akData;
        if (type == REG_SZ) {
            akType = L"sz";
            akData = normalizeOldPathData(std::wstring((const wchar_t*)data), sourceRoot, liveRoot);
        } else if (type == REG_EXPAND_SZ) {
            akType = L"expandsz";
            akData = normalizeOldPathData(std::wstring((const wchar_t*)data), sourceRoot, liveRoot);
        } else if (type == REG_DWORD && dlen >= 4) {
            akType = L"dword";
            akData = format(L"%lu", (unsigned long)*(DWORD*)data);
        } else if (type == REG_QWORD && dlen >= 8) {
            akType = L"qword";
            akData = format(L"%llu", *(unsigned long long*)data);
        } else if (type == REG_BINARY) {
            akType = L"binary";
            akData = L"hex:";
            for (DWORD i = 0; i < dlen; ++i) akData += format(L"%02X", data[i]);
        } else {
            continue;
        }

        if (dryRun) {
            ++restoredValues;
        } else {
            std::wstring st;
            if (regWrite(liveFullPath, name, akType, akData, &j, st)) ++restoredValues;
        }
    }

    DWORD sidx = 0;
    wchar_t sname[256];
    for (;;) {
        DWORD slen = 256;
        LONG r = RegEnumKeyExW(k, sidx++, sname, &slen, nullptr, nullptr, nullptr, nullptr);
        if (r != ERROR_SUCCESS) break;
        std::wstring child(sname, slen);
        importKeyTree(offlineRoot, offlineSub + L"\\" + child, liveFullPath + L"\\" + child,
                      sourceRoot, liveRoot, conflict, dryRun, j, restoredValues, depth + 1);
    }
    RegCloseKey(k);
}

// Copy one file with ACL-fix retry and conflict handling.
bool copyOneFile(const std::wstring& src, const std::wstring& dst, WinOldConflict conflict,
                 bool dryRun, Journal* j, WinOldStats& stats, const LogFn& log) {
    bool existed = fileExists(dst);
    if (existed) {
        if (conflict == WO_SKIP) {
            ++stats.filesSkipped;
            return true;
        }
        if (conflict == WO_BACKUP && !dryRun) {
            std::wstring bak = dst + L".atlaskit-bak-" + nowStamp();
            MoveFileExW(dst.c_str(), bak.c_str(), MOVEFILE_REPLACE_EXISTING);
            ++stats.filesBackedUp;
        }
    }
    if (dryRun) {
        ++stats.filesCopied;
        return true;
    }
    size_t slash = dst.find_last_of(L'\\');
    if (slash != std::wstring::npos) ensureDir(dst.substr(0, slash));
    if (!CopyFileW(src.c_str(), dst.c_str(), FALSE)) {
        DWORD e = GetLastError();
        if (e == ERROR_ACCESS_DENIED) {
            std::wstring acl;
            if (grantAdminFileAccess(src, acl)) {
                ++stats.aclsFixed;
                if (CopyFileW(src.c_str(), dst.c_str(), FALSE)) {
                    ++stats.filesCopied;
                    if (j && !existed) j->add({L"winold_file", dst, L"", L"", L""});
                    return true;
                }
                e = GetLastError();
            }
        }
        ++stats.filesFailed;
        log.warn(format(L"winold: copy failed %s -> %s (%s)", src.c_str(), dst.c_str(), strerr(e).c_str()));
        return false;
    }
    ++stats.filesCopied;
    if (j && !existed) j->add({L"winold_file", dst, L"", L"", L""});
    return true;
}

// Junction-safe recursive tree copy with on-demand ACL repair.
void copyTree(const std::wstring& srcDir, const std::wstring& dstDir, WinOldConflict conflict,
              bool dryRun, Journal* j, WinOldStats& stats, const LogFn& log, int depth = 0) {
    if (depth > 32) return;
    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileW((srcDir + L"\\*").c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE && GetLastError() == ERROR_ACCESS_DENIED && !dryRun) {
        std::wstring acl;
        if (grantAdminFileAccess(srcDir, acl)) {
            ++stats.aclsFixed;
            h = FindFirstFileW((srcDir + L"\\*").c_str(), &fd);
        }
    }
    if (h == INVALID_HANDLE_VALUE) {
        if (GetLastError() == ERROR_ACCESS_DENIED) ++stats.filesFailed;
        return;
    }
    bool dstExisted = dirExists(dstDir);
    if (!dryRun && !dstExisted) {
        if (ensureDir(dstDir) && j) j->add({L"winold_dir", dstDir, L"", L"", L""});
    }
    do {
        if (!wcscmp(fd.cFileName, L".") || !wcscmp(fd.cFileName, L"..")) continue;
        if (isReparse(fd.dwFileAttributes)) continue;
        std::wstring s = srcDir + L"\\" + fd.cFileName;
        std::wstring d = dstDir + L"\\" + fd.cFileName;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            copyTree(s, d, conflict, dryRun, j, stats, log, depth + 1);
        } else {
            copyOneFile(s, d, conflict, dryRun, j, stats, log);
        }
    } while (FindNextFileW(h, &fd));
    FindClose(h);
}

void fixAclTree(const std::wstring& dir, bool dryRun, int& fixedDirs, int& fixedFiles, int& failed,
                int depth = 0) {
    if (depth > 32) return;
    DWORD attrs = GetFileAttributesW(dir.c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES || isReparse(attrs)) return;

    if (dryRun) {
        ++fixedDirs;
    } else {
        std::wstring acl;
        if (grantAdminFileAccess(dir, acl)) ++fixedDirs;
        else ++failed;
    }

    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileW((dir + L"\\*").c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        if (!wcscmp(fd.cFileName, L".") || !wcscmp(fd.cFileName, L"..")) continue;
        if (isReparse(fd.dwFileAttributes)) continue;
        std::wstring child = dir + L"\\" + fd.cFileName;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            fixAclTree(child, dryRun, fixedDirs, fixedFiles, failed, depth + 1);
        } else if (dryRun) {
            ++fixedFiles;
        } else {
            // Only rewrite file ACL if unreadable by current elevated token
            HANDLE tf = CreateFileW(child.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                    nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
            if (tf != INVALID_HANDLE_VALUE) {
                CloseHandle(tf);
            } else if (GetLastError() == ERROR_ACCESS_DENIED) {
                std::wstring acl;
                if (grantAdminFileAccess(child, acl)) ++fixedFiles;
                else ++failed;
            }
        }
    } while (FindNextFileW(h, &fd));
    FindClose(h);
}

std::wstring safeFileName(const std::wstring& s) {
    std::wstring out;
    for (wchar_t c : s) {
        if ((c >= L'a' && c <= L'z') || (c >= L'A' && c <= L'Z') || (c >= L'0' && c <= L'9') ||
            c == L'-' || c == L'_' || c == L'.')
            out.push_back(c);
        else
            out.push_back(L'_');
    }
    return out.empty() ? L"app" : out;
}

void collectShortcuts(const std::wstring& srcDir, const std::wstring& liveDir,
                      const std::wstring& area, std::vector<WinOldShortcut>& out, int depth = 0) {
    if (depth > 4 || !dirExists(srcDir)) return;
    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileW((srcDir + L"\\*").c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        if (!wcscmp(fd.cFileName, L".") || !wcscmp(fd.cFileName, L"..")) continue;
        if (isReparse(fd.dwFileAttributes)) continue;
        std::wstring s = srcDir + L"\\" + fd.cFileName;
        std::wstring d = liveDir + L"\\" + fd.cFileName;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            std::wstring ln = lower(fd.cFileName);
            if (ln == L"windows tools" || ln == L"administrative tools" || ln == L"system tools" ||
                ln == L"accessibility" || ln == L"maintenance" || ln == L"windows powershell")
                continue;
            collectShortcuts(s, d, area, out, depth + 1);
        } else if (iEndsWith(fd.cFileName, L".lnk")) {
            WinOldShortcut sc;
            sc.area = area;
            sc.sourcePath = s;
            sc.livePath = d;
            sc.fileName = fd.cFileName;
            sc.existsLive = fileExists(d);
            out.push_back(sc);
        }
    } while (FindNextFileW(h, &fd));
    FindClose(h);
}

void diffEnvironment(HKEY oldRoot, const std::wstring& oldSub, const std::wstring& liveRegPath,
                     bool isMachine, std::vector<WinOldEnvDiff>& out) {
    HKEY k = nullptr;
    if (RegOpenKeyExW(oldRoot, oldSub.c_str(), 0, KEY_READ | KEY_WOW64_64KEY, &k) != ERROR_SUCCESS)
        return;

    DWORD idx = 0;
    wchar_t name[256];
    wchar_t data[16384];
    for (;;) {
        DWORD nlen = 256, dlen = sizeof(data), type = 0;
        if (RegEnumValueW(k, idx++, name, &nlen, nullptr, &type, (BYTE*)data, &dlen) != ERROR_SUCCESS)
            break;
        if (type != REG_SZ && type != REG_EXPAND_SZ) continue;
        std::wstring vname(name, nlen);
        std::wstring vval(data);
        std::wstring lv = lower(vname);
        if (lv == L"temp" || lv == L"tmp" || lv == L"os" || lv == L"comspec" || lv == L"windir" ||
            lv == L"systemroot" || lv == L"processor_architecture" || lv == L"number_of_processors" ||
            lv == L"processor_identifier" || lv == L"processor_level" || lv == L"processor_revision" ||
            lv == L"pathext" || lv == L"psmodulepath" || lv == L"onedrive")
            continue;

        bool livePresent = false;
        std::wstring liveVal = regReadString(liveRegPath, vname, livePresent);
        if (lv == L"path") {
            auto oldParts = split(vval, L';');
            auto liveParts = split(liveVal, L';');
            std::set<std::wstring> have;
            for (const auto& lp : liveParts) {
                std::wstring t = lower(stripTrailingSlash(trim(lp)));
                if (!t.empty()) have.insert(t);
            }
            for (const auto& op : oldParts) {
                std::wstring clean = stripTrailingSlash(trim(op));
                std::wstring lc = lower(clean);
                if (clean.empty() || have.count(lc)) continue;
                if (lc.find(L"\\windows\\system32") != std::wstring::npos || lc == L"%systemroot%")
                    continue;
                have.insert(lc);
                out.push_back({isMachine, L"Path", clean, true});
            }
        } else if (!livePresent && !vval.empty()) {
            out.push_back({isMachine, vname, vval, false});
        }
    }
    RegCloseKey(k);
}

void scanUninstallMetadata(HKEY root, const std::wstring& subPath, bool perUser, bool wow64,
                           std::map<std::wstring, WinOldApp>& byFolder,
                           std::vector<WinOldApp>& unlinked) {
    HKEY k = nullptr;
    if (RegOpenKeyExW(root, subPath.c_str(), 0, KEY_READ | KEY_WOW64_64KEY, &k) != ERROR_SUCCESS)
        return;
    DWORD idx = 0;
    wchar_t sname[256];
    for (;;) {
        DWORD slen = 256;
        if (RegEnumKeyExW(k, idx++, sname, &slen, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS)
            break;
        std::wstring keyName(sname, slen);
        std::wstring fullSub = subPath + L"\\" + keyName;
        std::wstring dname = regQueryStr(root, fullSub, L"DisplayName");
        if (dname.empty()) continue;
        if (regQueryDword(root, fullSub, L"SystemComponent", 0) == 1) continue;
        std::wstring loc = stripTrailingSlash(trim(regQueryStr(root, fullSub, L"InstallLocation")));
        std::wstring pub = trim(regQueryStr(root, fullSub, L"Publisher"));
        std::wstring ver = trim(regQueryStr(root, fullSub, L"DisplayVersion"));
        std::wstring lowLoc = lower(loc);

        bool matched = false;
        for (auto& kv : byFolder) {
            std::wstring liveLow = lower(kv.second.livePath);
            if ((!lowLoc.empty() && (lowLoc == liveLow || iStartsWith(lowLoc, liveLow + L"\\"))) ||
                lower(kv.second.name) == lower(dname)) {
                if (kv.second.uninstallKey.empty()) {
                    kv.second.uninstallKey = keyName;
                    kv.second.uninstallPerUser = perUser;
                    kv.second.uninstallWow64 = wow64;
                    if (kv.second.publisher.empty()) kv.second.publisher = pub;
                    if (kv.second.version.empty()) kv.second.version = ver;
                }
                matched = true;
                break;
            }
        }
        (void)matched;
        (void)unlinked;
    }
    RegCloseKey(k);
}

} // namespace

bool scanWinOld(const WinOldOptions& opt, WinOldScan& out, const LogFn& log) {
    out = WinOldScan();
    out.sourceRoot = stripTrailingSlash(opt.sourceRoot);
    out.userName = opt.userName.empty() ? currentUserName() : opt.userName;
    std::wstring liveRoot = opt.targetRoot.empty() ? systemDriveRoot() : stripTrailingSlash(opt.targetRoot);

    if (!dirExists(out.sourceRoot)) {
        log.err(L"winold: source directory not found: " + out.sourceRoot);
        return false;
    }

    // 1. Scan application directories in Windows.old
    struct AreaSpec {
        const wchar_t* area;
        std::wstring relPath;
        bool isAppData;
    };
    std::vector<AreaSpec> areas = {
        {L"Program Files",       L"Program Files", false},
        {L"Program Files (x86)", L"Program Files (x86)", false},
        {L"ProgramData",         L"ProgramData", false},
        {L"AppData\\Local",      L"Users\\" + out.userName + L"\\AppData\\Local", true},
        {L"AppData\\Roaming",    L"Users\\" + out.userName + L"\\AppData\\Roaming", true},
    };

    std::map<std::wstring, WinOldApp> appMap;
    for (const auto& ar : areas) {
        std::wstring sdir = out.sourceRoot + L"\\" + ar.relPath;
        if (!dirExists(sdir)) continue;
        WIN32_FIND_DATAW fd{};
        HANDLE h = FindFirstFileW((sdir + L"\\*").c_str(), &fd);
        if (h == INVALID_HANDLE_VALUE) {
            if (GetLastError() == ERROR_ACCESS_DENIED) ++out.aclBlockedDirs;
            continue;
        }
        do {
            if (!wcscmp(fd.cFileName, L".") || !wcscmp(fd.cFileName, L"..")) continue;
            if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) || isReparse(fd.dwFileAttributes))
                continue;
            std::wstring leaf = fd.cFileName;
            if (isExcludedFolder(ar.area, leaf)) continue;

            WinOldApp a;
            a.name = leaf;
            a.sourceArea = ar.area;
            a.sourcePath = sdir + L"\\" + leaf;
            a.livePath = liveRoot + L"\\" + ar.relPath + L"\\" + leaf;
            a.existsLive = dirExists(a.livePath);
            measureTree(a.sourcePath, a.bytes, a.files, a.aclBlocked);
            if (a.aclBlocked) ++out.aclBlockedDirs;
            if (a.files == 0 && !a.aclBlocked) continue; // skip empty shells
            appMap[lower(a.sourcePath)] = a;
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }

    // 2. Load offline hives (RAII unload guarantees Windows.old is never left locked)
    OfflineHive swHive, sysHive, usrHive;
    std::wstring swPath = out.sourceRoot + L"\\Windows\\System32\\config\\SOFTWARE";
    std::wstring sysPath = out.sourceRoot + L"\\Windows\\System32\\config\\SYSTEM";
    std::wstring usrPath = out.sourceRoot + L"\\Users\\" + out.userName + L"\\NTUSER.DAT";

    if (swHive.load(L"_AtlasKit_OldSW", swPath)) {
        out.hasSoftwareHive = true;
        out.oldOsName = regQueryStr(HKEY_LOCAL_MACHINE,
                                    L"_AtlasKit_OldSW\\Microsoft\\Windows NT\\CurrentVersion",
                                    L"ProductName");
        out.oldOsBuild = regQueryStr(HKEY_LOCAL_MACHINE,
                                     L"_AtlasKit_OldSW\\Microsoft\\Windows NT\\CurrentVersion",
                                     L"CurrentBuild");
        std::vector<WinOldApp> dummy;
        scanUninstallMetadata(HKEY_LOCAL_MACHINE,
                              L"_AtlasKit_OldSW\\Microsoft\\Windows\\CurrentVersion\\Uninstall",
                              false, false, appMap, dummy);
        scanUninstallMetadata(HKEY_LOCAL_MACHINE,
                              L"_AtlasKit_OldSW\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall",
                              false, true, appMap, dummy);
    }
    if (usrHive.load(L"_AtlasKit_OldUSR", usrPath)) {
        out.hasUserHive = true;
        std::vector<WinOldApp> dummy;
        scanUninstallMetadata(HKEY_LOCAL_MACHINE,
                              L"_AtlasKit_OldUSR\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall",
                              true, false, appMap, dummy);
        diffEnvironment(HKEY_LOCAL_MACHINE, L"_AtlasKit_OldUSR\\Environment",
                        L"HKCU\\Environment", false, out.envDiffs);
    }
    if (sysHive.load(L"_AtlasKit_OldSYS", sysPath)) {
        out.hasSystemHive = true;
        diffEnvironment(HKEY_LOCAL_MACHINE,
                        L"_AtlasKit_OldSYS\\ControlSet001\\Control\\Session Manager\\Environment",
                        L"HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment",
                        true, out.envDiffs);

        // Scan third-party services in offline SYSTEM hive
        HKEY sk = nullptr;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"_AtlasKit_OldSYS\\ControlSet001\\Services", 0,
                          KEY_READ | KEY_WOW64_64KEY, &sk) == ERROR_SUCCESS) {
            DWORD idx = 0;
            wchar_t sname[256];
            for (;;) {
                DWORD slen = 256;
                if (RegEnumKeyExW(sk, idx++, sname, &slen, nullptr, nullptr, nullptr, nullptr) !=
                    ERROR_SUCCESS)
                    break;
                std::wstring svcName(sname, slen);
                std::wstring sub = L"_AtlasKit_OldSYS\\ControlSet001\\Services\\" + svcName;
                DWORD stype = regQueryDword(HKEY_LOCAL_MACHINE, sub, L"Type", 0);
                DWORD start = regQueryDword(HKEY_LOCAL_MACHINE, sub, L"Start", SERVICE_DISABLED);
                if ((stype != SERVICE_WIN32_OWN_PROCESS && stype != SERVICE_WIN32_SHARE_PROCESS) ||
                    start == SERVICE_DISABLED)
                    continue;
                std::wstring img = regQueryStr(HKEY_LOCAL_MACHINE, sub, L"ImagePath");
                if (isInboxService(img)) continue;
                WinOldService ws;
                ws.name = svcName;
                ws.displayName = regQueryStr(HKEY_LOCAL_MACHINE, sub, L"DisplayName");
                ws.imagePath = img;
                ws.startType = start;
                ws.serviceType = stype;
                std::wstring curStart, curState;
                ws.existsLive = queryService(svcName, curStart, curState);
                out.services.push_back(ws);
            }
            RegCloseKey(sk);
        }
    }

    for (auto& kv : appMap) out.apps.push_back(kv.second);

    // 3. Scan shortcuts (Start Menu + Desktop)
    collectShortcuts(out.sourceRoot + L"\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs",
                     liveRoot + L"\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs",
                     L"StartMenuAll", out.shortcuts);
    collectShortcuts(out.sourceRoot + L"\\Users\\" + out.userName +
                         L"\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs",
                     liveRoot + L"\\Users\\" + out.userName +
                         L"\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs",
                     L"StartMenuUser", out.shortcuts);
    collectShortcuts(out.sourceRoot + L"\\Users\\" + out.userName + L"\\Desktop",
                     liveRoot + L"\\Users\\" + out.userName + L"\\Desktop",
                     L"DesktopUser", out.shortcuts);

    // 4. Scan third-party OEM driver packages in Windows.old DriverStore
    std::wstring drvRepo = out.sourceRoot + L"\\Windows\\System32\\DriverStore\\FileRepository";
    std::wstring liveRepo = liveRoot + L"\\Windows\\System32\\DriverStore\\FileRepository";
    if (dirExists(drvRepo)) {
        WIN32_FIND_DATAW fd{};
        HANDLE h = FindFirstFileW((drvRepo + L"\\*").c_str(), &fd);
        if (h != INVALID_HANDLE_VALUE) {
            do {
                if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) ||
                    !wcscmp(fd.cFileName, L".") || !wcscmp(fd.cFileName, L".."))
                    continue;
                std::wstring folder = fd.cFileName;
                std::wstring full = drvRepo + L"\\" + folder;
                WIN32_FIND_DATAW ifd{};
                HANDLE ih = FindFirstFileW((full + L"\\*.inf").c_str(), &ifd);
                if (ih == INVALID_HANDLE_VALUE) continue;
                std::wstring infPath = full + L"\\" + ifd.cFileName;
                FindClose(ih);

                std::wstring prov, cls;
                if (!parseInfMeta(infPath, prov, cls)) continue;
                if (isMicrosoftProvider(prov)) continue;

                WinOldDriver d;
                d.folderName = folder;
                d.infPath = infPath;
                d.provider = prov;
                d.driverClass = cls;
                d.alreadyLive = dirExists(liveRepo + L"\\" + folder);
                out.drivers.push_back(d);
            } while (FindNextFileW(h, &fd));
            FindClose(h);
        }
    }

    return true;
}

bool fixWinOldAcls(const std::wstring& root, bool dryRun, int& fixedDirs, int& fixedFiles,
                   int& failed, const LogFn& log, ProgressFn progress) {
    fixedDirs = fixedFiles = failed = 0;
    std::wstring base = stripTrailingSlash(root);
    if (!dirExists(base)) {
        log.err(L"winold: directory not found: " + base);
        return false;
    }
    if (!dryRun && !isAdmin()) {
        log.err(L"winold: --winold-fix-acl requires administrator rights");
        return false;
    }
    if (progress) progress(0, 1);
    fixAclTree(base, dryRun, fixedDirs, fixedFiles, failed);
    if (progress) progress(1, 1);
    log.info(format(L"winold-acl: %s %d dir(s), %d file(s), %d failed",
                    dryRun ? L"would fix" : L"fixed", fixedDirs, fixedFiles, failed));
    return failed == 0;
}

bool extractWinOld(const WinOldOptions& opt, const std::wstring& destDir, WinOldStats& stats,
                   const LogFn& log, ProgressFn progress) {
    stats = WinOldStats();
    WinOldScan scan;
    if (!scanWinOld(opt, scan, log)) return false;

    std::wstring dest = stripTrailingSlash(destDir);
    std::wstring liveRoot = opt.targetRoot.empty() ? systemDriveRoot() : stripTrailingSlash(opt.targetRoot);
    if (!opt.dryRun && !ensureDir(dest)) {
        log.err(L"winold-extract: cannot create destination: " + dest);
        return false;
    }

    OfflineHive swHive, usrHive;
    if (opt.wantReg) {
        swHive.load(L"_AtlasKit_OldSW", scan.sourceRoot + L"\\Windows\\System32\\config\\SOFTWARE");
        usrHive.load(L"_AtlasKit_OldUSR", scan.sourceRoot + L"\\Users\\" + scan.userName + L"\\NTUSER.DAT");
    }

    std::wstring manifest = L"AtlasKit Windows.old Extract Manifest\r\nSource: " + scan.sourceRoot +
                            L"\r\nUser: " + scan.userName + L"\r\n\r\n";

    int totalSteps = (int)scan.apps.size() + (opt.wantDrivers ? (int)scan.drivers.size() : 0) + 1;
    int doneSteps = 0;

    // 1. Extract selected Apps & AppData (+ per-app .reg files)
    for (const auto& a : scan.apps) {
        if (progress) progress(doneSteps++, totalSteps);
        bool isAppData = iStartsWith(a.sourceArea, L"AppData");
        if (isAppData && !opt.wantAppData) continue;
        if (!isAppData && !opt.wantApps) continue;
        if (!matchesAppFilter(opt.appFilter, a.name)) continue;

        std::wstring dstSub = dest + L"\\" + a.sourceArea + L"\\" + a.name;
        copyTree(a.sourcePath, dstSub, WO_OVERWRITE, opt.dryRun, nullptr, stats, log);
        ++stats.appsProcessed;
        manifest += format(L"[%s] %s (%d files, %llu KB)\r\n", a.sourceArea.c_str(), a.name.c_str(),
                           a.files, (unsigned long long)(a.bytes / 1024));

        if (opt.wantReg && (swHive.loaded || usrHive.loaded)) {
            std::wstring regText = L"Windows Registry Editor Version 5.00\r\n";
            int keys = 0;
            if (!a.uninstallKey.empty()) {
                if (a.uninstallPerUser && usrHive.loaded) {
                    exportKeyToRegText(HKEY_LOCAL_MACHINE,
                                       L"_AtlasKit_OldUSR\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\" + a.uninstallKey,
                                       L"HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\" + a.uninstallKey,
                                       scan.sourceRoot, liveRoot, regText, keys);
                } else if (swHive.loaded) {
                    std::wstring rel = a.uninstallWow64
                                           ? L"WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\" + a.uninstallKey
                                           : L"Microsoft\\Windows\\CurrentVersion\\Uninstall\\" + a.uninstallKey;
                    exportKeyToRegText(HKEY_LOCAL_MACHINE, L"_AtlasKit_OldSW\\" + rel,
                                       L"HKEY_LOCAL_MACHINE\\SOFTWARE\\" + rel,
                                       scan.sourceRoot, liveRoot, regText, keys);
                }
            }
            if (!isExcludedVendorKey(a.name)) {
                if (swHive.loaded)
                    exportKeyToRegText(HKEY_LOCAL_MACHINE, L"_AtlasKit_OldSW\\" + a.name,
                                       L"HKEY_LOCAL_MACHINE\\SOFTWARE\\" + a.name,
                                       scan.sourceRoot, liveRoot, regText, keys);
                if (usrHive.loaded)
                    exportKeyToRegText(HKEY_LOCAL_MACHINE, L"_AtlasKit_OldUSR\\Software\\" + a.name,
                                       L"HKEY_CURRENT_USER\\Software\\" + a.name,
                                       scan.sourceRoot, liveRoot, regText, keys);
            }
            if (keys > 0) {
                stats.regKeysExported += keys;
                if (!opt.dryRun) {
                    writeUtf16File(dest + L"\\Registry\\" + safeFileName(a.name) + L".reg", regText);
                }
            }
        }
    }

    // 2. Shortcuts
    if (opt.wantShortcuts) {
        for (const auto& sc : scan.shortcuts) {
            if (!opt.appFilter.empty() && !matchesAppFilter(opt.appFilter, sc.fileName)) continue;
            std::wstring dst = dest + L"\\Shortcuts\\" + sc.area + L"\\" + sc.fileName;
            copyOneFile(sc.sourcePath, dst, WO_OVERWRITE, opt.dryRun, nullptr, stats, log);
            ++stats.shortcutsRestored;
        }
    }

    // 3. Third-party OEM drivers
    if (opt.wantDrivers) {
        for (const auto& d : scan.drivers) {
            if (progress) progress(doneSteps++, totalSteps);
            if (!opt.appFilter.empty() && !matchesAppFilter(opt.appFilter, d.folderName) &&
                !matchesAppFilter(opt.appFilter, d.provider))
                continue;
            std::wstring srcDir = d.infPath.substr(0, d.infPath.find_last_of(L'\\'));
            std::wstring dstDir = dest + L"\\Drivers\\" + d.folderName;
            copyTree(srcDir, dstDir, WO_OVERWRITE, opt.dryRun, nullptr, stats, log);
            ++stats.driversProcessed;
            manifest += format(L"[Driver] %s (%s / %s)\r\n", d.folderName.c_str(),
                               d.provider.c_str(), d.driverClass.c_str());
        }
    }

    if (!opt.dryRun) writeUtf16File(dest + L"\\manifest.txt", manifest);
    if (progress) progress(totalSteps, totalSteps);
    log.info(format(L"winold-extract: %s apps=%d files=%d regKeys=%d shortcuts=%d drivers=%d failed=%d -> %s",
                    opt.dryRun ? L"(dry-run)" : L"done", stats.appsProcessed, stats.filesCopied,
                    stats.regKeysExported, stats.shortcutsRestored, stats.driversProcessed,
                    stats.filesFailed, dest.c_str()));
    return stats.filesFailed == 0;
}

bool restoreWinOld(const WinOldOptions& origOpt, Journal& j, WinOldStats& stats, const LogFn& log,
                   ProgressFn progress) {
    stats = WinOldStats();
    WinOldOptions opt = origOpt;
    if (opt.soldierMode) {
        opt.wantApps = opt.wantAppData = opt.wantReg = opt.wantShortcuts = opt.wantEnv = true;
        opt.wantDrivers = opt.wantServices = true;
        opt.conflict = WO_BACKUP;
        log.info(L"winold: SOLDIER MODE active - repairing ACLs + restoring apps, AppData, registry, "
                 L"shortcuts, env/PATH, OEM drivers, and 3rd-party services (backing up conflicts)");
    }

    if (!opt.dryRun && opt.regTestRoot.empty() && !isAdmin()) {
        log.err(L"winold-restore: administrator rights required");
        return false;
    }

    // Soldier Mode runs an upfront ACL pass on Windows.old before migrating
    if (opt.soldierMode && !opt.dryRun) {
        int fd = 0, ff = 0, fl = 0;
        fixWinOldAcls(opt.sourceRoot, false, fd, ff, fl, log);
        stats.aclsFixed += fd + ff;
    }

    WinOldScan scan;
    if (!scanWinOld(opt, scan, log)) return false;

    std::wstring liveRoot = opt.targetRoot.empty() ? systemDriveRoot() : stripTrailingSlash(opt.targetRoot);
    OfflineHive swHive, usrHive;
    if (opt.wantReg) {
        swHive.load(L"_AtlasKit_OldSW", scan.sourceRoot + L"\\Windows\\System32\\config\\SOFTWARE");
        usrHive.load(L"_AtlasKit_OldUSR", scan.sourceRoot + L"\\Users\\" + scan.userName + L"\\NTUSER.DAT");
    }

    int totalSteps = (int)scan.apps.size() + (opt.wantDrivers ? (int)scan.drivers.size() : 0) +
                     (opt.wantServices ? (int)scan.services.size() : 0) + 2;
    int doneSteps = 0;

    // 1. Restore Apps + AppData + per-app Registry keys
    for (const auto& a : scan.apps) {
        if (progress) progress(doneSteps++, totalSteps);
        bool isAppData = iStartsWith(a.sourceArea, L"AppData");
        if (isAppData && !opt.wantAppData) continue;
        if (!isAppData && !opt.wantApps) continue;
        if (!matchesAppFilter(opt.appFilter, a.name)) continue;

        if (opt.verbose || opt.dryRun) {
            log.info(format(L"  %s [%s] %s -> %s (%d files)",
                            opt.dryRun ? L"DRY" : L"COPY", a.sourceArea.c_str(),
                            a.name.c_str(), a.livePath.c_str(), a.files));
        }
        copyTree(a.sourcePath, a.livePath, opt.conflict, opt.dryRun, &j, stats, log);
        ++stats.appsProcessed;

        if (opt.wantReg && (swHive.loaded || usrHive.loaded)) {
            auto mapLiveReg = [&](const std::wstring& realPath) -> std::wstring {
                if (opt.regTestRoot.empty()) return realPath;
                // In sandboxed test mode, redirect all registry writes under HKCU test key
                size_t sl = realPath.find(L'\\');
                return opt.regTestRoot + (sl == std::wstring::npos ? L"" : realPath.substr(sl));
            };
            if (!a.uninstallKey.empty()) {
                if (a.uninstallPerUser && usrHive.loaded) {
                    importKeyTree(HKEY_LOCAL_MACHINE,
                                  L"_AtlasKit_OldUSR\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\" + a.uninstallKey,
                                  mapLiveReg(L"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\" + a.uninstallKey),
                                  scan.sourceRoot, liveRoot, opt.conflict, opt.dryRun, j,
                                  stats.regValuesRestored);
                } else if (swHive.loaded) {
                    std::wstring rel = a.uninstallWow64
                                           ? L"WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\" + a.uninstallKey
                                           : L"Microsoft\\Windows\\CurrentVersion\\Uninstall\\" + a.uninstallKey;
                    importKeyTree(HKEY_LOCAL_MACHINE, L"_AtlasKit_OldSW\\" + rel,
                                  mapLiveReg(L"HKLM\\SOFTWARE\\" + rel), scan.sourceRoot, liveRoot,
                                  opt.conflict, opt.dryRun, j, stats.regValuesRestored);
                }
            }
            if (!isExcludedVendorKey(a.name)) {
                if (swHive.loaded)
                    importKeyTree(HKEY_LOCAL_MACHINE, L"_AtlasKit_OldSW\\" + a.name,
                                  mapLiveReg(L"HKLM\\SOFTWARE\\" + a.name), scan.sourceRoot,
                                  liveRoot, opt.conflict, opt.dryRun, j, stats.regValuesRestored);
                if (usrHive.loaded)
                    importKeyTree(HKEY_LOCAL_MACHINE, L"_AtlasKit_OldUSR\\Software\\" + a.name,
                                  mapLiveReg(L"HKCU\\Software\\" + a.name), scan.sourceRoot,
                                  liveRoot, opt.conflict, opt.dryRun, j, stats.regValuesRestored);
            }
        }
    }

    // 2. Restore Shortcuts
    if (opt.wantShortcuts) {
        for (const auto& sc : scan.shortcuts) {
            if (!opt.appFilter.empty() && !matchesAppFilter(opt.appFilter, sc.fileName)) continue;
            if (copyOneFile(sc.sourcePath, sc.livePath, opt.conflict, opt.dryRun, &j, stats, log))
                ++stats.shortcutsRestored;
        }
    }

    // 3. Merge missing custom PATH entries & Environment variables
    if (opt.wantEnv && !scan.envDiffs.empty()) {
        std::wstring machPathAdd, userPathAdd;
        for (const auto& e : scan.envDiffs) {
            if (e.isPathSegment) {
                std::wstring checkDir = expandEnv(e.value);
                if (!dirExists(checkDir) && opt.targetRoot.empty()) continue;
                if (e.isMachine) {
                    if (!machPathAdd.empty()) machPathAdd += L";";
                    machPathAdd += e.value;
                } else {
                    if (!userPathAdd.empty()) userPathAdd += L";";
                    userPathAdd += e.value;
                }
                ++stats.envMerged;
            } else {
                std::wstring regPath = e.isMachine
                    ? L"HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment"
                    : L"HKCU\\Environment";
                if (!opt.regTestRoot.empty())
                    regPath = opt.regTestRoot + (e.isMachine ? L"\\EnvMachine" : L"\\EnvUser");
                if (!opt.dryRun) {
                    std::wstring st;
                    if (regWrite(regPath, e.name, L"expandsz", e.value, &j, st)) ++stats.envMerged;
                } else {
                    ++stats.envMerged;
                }
            }
        }
        auto appendPath = [&](const std::wstring& regPath, const std::wstring& add) {
            if (add.empty() || opt.dryRun) return;
            bool p = false;
            std::wstring cur = regReadString(regPath, L"Path", p);
            std::wstring next = cur.empty() ? add : (cur.back() == L';' ? cur + add : cur + L";" + add);
            std::wstring st;
            regWrite(regPath, L"Path", L"expandsz", next, &j, st);
        };
        std::wstring mReg = opt.regTestRoot.empty()
            ? L"HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment"
            : opt.regTestRoot + L"\\EnvMachine";
        std::wstring uReg = opt.regTestRoot.empty() ? L"HKCU\\Environment"
                                                    : opt.regTestRoot + L"\\EnvUser";
        appendPath(mReg, machPathAdd);
        appendPath(uReg, userPathAdd);
        if (!opt.dryRun && stats.envMerged > 0 && opt.regTestRoot.empty()) {
            DWORD_PTR res = 0;
            SendMessageTimeoutW(HWND_BROADCAST, WM_SETTINGCHANGE, 0, (LPARAM)L"Environment",
                                SMTO_ABORTIFHUNG, 2000, &res);
        }
    }

    // 4. Install missing third-party OEM drivers via pnputil.exe
    if (opt.wantDrivers) {
        for (const auto& d : scan.drivers) {
            if (progress) progress(doneSteps++, totalSteps);
            if (d.alreadyLive) continue;
            if (!opt.appFilter.empty() && !matchesAppFilter(opt.appFilter, d.folderName) &&
                !matchesAppFilter(opt.appFilter, d.provider))
                continue;
            if (opt.dryRun) {
                log.info(format(L"  DRY [Driver] pnputil /add-driver \"%s\" /install (%s)",
                                d.infPath.c_str(), d.provider.c_str()));
                ++stats.driversProcessed;
                continue;
            }
            if (!opt.regTestRoot.empty()) { ++stats.driversProcessed; continue; }
            Action run;
            run.kind = K_RUN;
            run.cmd = L"pnputil.exe /add-driver \"" + d.infPath + L"\" /install";
            std::wstring st;
            if (execRun(run, j, st)) {
                ++stats.driversProcessed;
            } else {
                log.warn(format(L"winold: driver install skipped/failed %s (%s)",
                                d.folderName.c_str(), st.c_str()));
            }
        }
    }

    // 5. Re-register third-party services whose binary exists on disk
    if (opt.wantServices) {
        SC_HANDLE scm = (!opt.dryRun && opt.regTestRoot.empty())
                            ? OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CREATE_SERVICE)
                            : nullptr;
        for (const auto& s : scan.services) {
            if (progress) progress(doneSteps++, totalSteps);
            if (s.existsLive) continue;
            if (!opt.appFilter.empty() && !matchesAppFilter(opt.appFilter, s.name) &&
                !matchesAppFilter(opt.appFilter, s.displayName))
                continue;
            std::wstring img = normalizeOldPathData(s.imagePath, scan.sourceRoot, liveRoot);
            // Verify binary exists before creating service record
            std::wstring exe = trim(expandEnv(img));
            if (!exe.empty() && exe.front() == L'"') {
                size_t q = exe.find(L'"', 1);
                if (q != std::wstring::npos) exe = exe.substr(1, q - 1);
            } else {
                size_t sp = exe.find(L' ');
                if (sp != std::wstring::npos) exe = exe.substr(0, sp);
            }
            if (!fileExists(exe)) continue;
            if (opt.dryRun) {
                log.info(format(L"  DRY [Service] create %s -> %s", s.name.c_str(), img.c_str()));
                ++stats.servicesRestored;
                continue;
            }
            if (!scm) continue;
            SC_HANDLE h = CreateServiceW(
                scm, s.name.c_str(), s.displayName.empty() ? s.name.c_str() : s.displayName.c_str(),
                SERVICE_ALL_ACCESS, s.serviceType, s.startType, SERVICE_ERROR_NORMAL, img.c_str(),
                nullptr, nullptr, nullptr, nullptr, nullptr);
            if (h) {
                CloseServiceHandle(h);
                j.add({L"winold_svc", s.name, img, L"", L""});
                ++stats.servicesRestored;
            } else if (GetLastError() != ERROR_SERVICE_EXISTS) {
                log.warn(format(L"winold: CreateService(%s) failed: %s", s.name.c_str(),
                                strerr(GetLastError()).c_str()));
            }
        }
        if (scm) CloseServiceHandle(scm);
    }

    if (progress) progress(totalSteps, totalSteps);
    log.info(format(L"winold-restore: %s apps=%d files=%d skipped=%d backedUp=%d regVals=%d "
                    L"shortcuts=%d env=%d drivers=%d services=%d failed=%d",
                    opt.dryRun ? L"(dry-run)" : L"done", stats.appsProcessed, stats.filesCopied,
                    stats.filesSkipped, stats.filesBackedUp, stats.regValuesRestored,
                    stats.shortcutsRestored, stats.envMerged, stats.driversProcessed,
                    stats.servicesRestored, stats.filesFailed));
    return stats.filesFailed == 0;
}

bool removeMigratedService(const std::wstring& name, std::wstring& status) {
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) { status = L"OpenSCManagerW failed"; return false; }
    SC_HANDLE svc = OpenServiceW(scm, name.c_str(),
                                 SERVICE_QUERY_CONFIG | DELETE | SERVICE_STOP | SERVICE_QUERY_STATUS);
    if (!svc) {
        DWORD e = GetLastError();
        CloseServiceHandle(scm);
        if (e == ERROR_SERVICE_DOES_NOT_EXIST) { status = L"already absent"; return true; }
        status = strerr(e);
        return false;
    }
    DWORD need = 0;
    QueryServiceConfigW(svc, nullptr, 0, &need);
    if (need > 0) {
        std::vector<BYTE> cbuf(need);
        auto* q = (QUERY_SERVICE_CONFIGW*)cbuf.data();
        if (QueryServiceConfigW(svc, q, need, &need) &&
            (q->dwStartType == SERVICE_BOOT_START || q->dwStartType == SERVICE_SYSTEM_START ||
             q->dwServiceType == SERVICE_KERNEL_DRIVER || q->dwServiceType == SERVICE_FILE_SYSTEM_DRIVER)) {
            status = L"REFUSED: boot/system-start or kernel driver (0x7E guard)";
            CloseServiceHandle(svc);
            CloseServiceHandle(scm);
            return false;
        }
    }
    SERVICE_STATUS ss{};
    if (QueryServiceStatus(svc, &ss) && ss.dwCurrentState != SERVICE_STOPPED)
        ControlService(svc, SERVICE_CONTROL_STOP, &ss);
    bool ok = DeleteService(svc) != FALSE;
    if (!ok) status = strerr(GetLastError());
    else status = L"migrated service removed";
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return ok;
}

} // namespace ak
