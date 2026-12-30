// See centres2.h. Clean-room; no third-party code/text/assets.
#include "centres2.h"
#include "runner.h"
#include "telemetry_etw.h"
#include <algorithm>
#include <map>
#include <set>
#include <cstdio>
#include <cstring>
#include <shlobj.h>
#include <shellapi.h>
#include <winhttp.h>
#include <bcrypt.h>
#include <memory>

namespace ak {
namespace {

// ---------- shared helpers (local copies; centres.cpp keeps its own) ----------
std::wstring stripTrailingSlash(std::wstring p) {
    while (p.size() > 3 && (p.back() == L'\\' || p.back() == L'/')) p.pop_back();
    return p;
}
bool isDir(const std::wstring& p) {
    DWORD a = GetFileAttributesW(p.c_str());
    return a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY);
}
bool copyFileSimple(const std::wstring& src, const std::wstring& dst) {
    return CopyFileW(src.c_str(), dst.c_str(), FALSE) != FALSE;
}
std::wstring readTextFile(const std::wstring& path) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return L"";
    std::string raw;
    char buf[8192]; DWORD got = 0;
    while (ReadFile(h, buf, sizeof(buf), &got, nullptr) && got) raw.append(buf, got);
    CloseHandle(h);
    // UTF-8 when a BOM or valid sequences say so; hosts/task XML are ASCII/UTF-16.
    if (raw.size() >= 2 && (unsigned char)raw[0] == 0xFF && (unsigned char)raw[1] == 0xFE)
        return std::wstring((const wchar_t*)(raw.data() + 2), (raw.size() - 2) / 2);
    int n = MultiByteToWideChar(CP_UTF8, 0, raw.data(), (int)raw.size(), nullptr, 0);
    std::wstring out(n > 0 ? n : 0, L'\0');
    if (n > 0) MultiByteToWideChar(CP_UTF8, 0, raw.data(), (int)raw.size(), &out[0], n);
    if (!out.empty() && out[0] == 0xFEFF) out.erase(out.begin());
    return out;
}
bool writeTextFileUtf8(const std::wstring& path, const std::wstring& text) {
    int n = WideCharToMultiByte(CP_UTF8, 0, text.c_str(), (int)text.size(), nullptr, 0,
                                nullptr, nullptr);
    std::string bytes(n > 0 ? n : 0, '\0');
    if (n > 0)
        WideCharToMultiByte(CP_UTF8, 0, text.c_str(), (int)text.size(), &bytes[0], n,
                            nullptr, nullptr);
    HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    DWORD wrote = 0;
    BOOL ok = WriteFile(h, bytes.data(), (DWORD)bytes.size(), &wrote, nullptr);
    CloseHandle(h);
    return ok && wrote == bytes.size();
}
// Run a hidden child, capture output, cancel terminates it, heartbeat on long runs.
int runCapture2(const std::wstring& cmdline, std::wstring& out, const LogFn& log,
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
        out = L"cannot start: " + cmdline + L" (" + strerr(GetLastError()) + L")";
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
std::wstring toolQ2(const wchar_t* name) {
    std::wstring path = resolveTool(name);
    if (path.empty()) path = nativeSystemDir() + L"\\" + name;
    return L"\"" + path + L"\"";
}
std::vector<std::wstring> linesOf(const std::wstring& text) {
    std::vector<std::wstring> out;
    for (const auto& l : split(text, L'\n')) {
        std::wstring t = trim(l);
        if (!t.empty()) out.push_back(t);
    }
    return out;
}
bool enablePrivilege(const wchar_t* name) {
    HANDLE tok = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tok))
        return false;
    TOKEN_PRIVILEGES tp{};
    tp.PrivilegeCount = 1;
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    bool ok = LookupPrivilegeValueW(nullptr, name, &tp.Privileges[0].Luid) &&
              AdjustTokenPrivileges(tok, FALSE, &tp, sizeof(tp), nullptr, nullptr) &&
              GetLastError() == ERROR_SUCCESS;
    CloseHandle(tok);
    return ok;
}
// RAII loaded hive under a temp key. Unloads on destruction (flush first).
struct LoadedHive {
    HKEY root = nullptr;        // HKEY_LOCAL_MACHINE or HKEY_USERS
    std::wstring tempName;      // subkey name under root
    bool loaded = false;
    std::wstring fullPrefix() const {
        return std::wstring(root == HKEY_USERS ? L"HKU\\" : L"HKLM\\") + tempName;
    }
    bool load(HKEY r, const std::wstring& name, const std::wstring& file, std::wstring& err) {
        root = r; tempName = name;
        enablePrivilege(SE_RESTORE_NAME);
        enablePrivilege(SE_BACKUP_NAME);
        LONG rc = RegLoadKeyW(root, tempName.c_str(), file.c_str());
        if (rc != ERROR_SUCCESS) {
            err = L"RegLoadKey " + file + L" failed: " + strerr(rc) +
                  L" (needs administrator + SeRestorePrivilege; hive must not be in use)";
            return false;
        }
        loaded = true;
        return true;
    }
    void unload() {
        if (!loaded) return;
        HKEY k = nullptr;
        if (RegOpenKeyExW(root, tempName.c_str(), 0, KEY_WRITE, &k) == ERROR_SUCCESS) {
            RegFlushKey(k);
            RegCloseKey(k);
        }
        RegUnLoadKeyW(root, tempName.c_str());
        loaded = false;
    }
    ~LoadedHive() { unload(); }
};
std::wstring tempKeyName(const wchar_t* tag) {
    return format(L"AtlasKit%s-%lu", tag, (unsigned long)GetCurrentProcessId());
}
std::wstring sha256File(const std::wstring& path) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return L"";
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    std::wstring out;
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) == 0 &&
        BCryptCreateHash(alg, &hash, nullptr, 0, nullptr, 0, 0) == 0) {
        BYTE buf[65536]; DWORD got = 0;
        bool ok = true;
        while (ReadFile(h, buf, sizeof(buf), &got, nullptr) && got)
            if (BCryptHashData(hash, buf, got, 0) != 0) { ok = false; break; }
        BYTE digest[32];
        if (ok && BCryptFinishHash(hash, digest, sizeof(digest), 0) == 0) {
            wchar_t hx[65];
            for (int i = 0; i < 32; ++i) swprintf(hx + i * 2, 3, L"%02x", digest[i]);
            out = hx;
        }
    }
    if (hash) BCryptDestroyHash(hash);
    if (alg) BCryptCloseAlgorithmProvider(alg, 0);
    CloseHandle(h);
    return out;
}
std::wstring htmlEscape(const std::wstring& s) {
    std::wstring o;
    for (wchar_t c : s) {
        switch (c) {
        case L'&': o += L"&amp;"; break;
        case L'<': o += L"&lt;"; break;
        case L'>': o += L"&gt;"; break;
        case L'"': o += L"&quot;"; break;
        default: o += c;
        }
    }
    return o;
}

} // namespace

// ================= 1. Offline image mode =====================================
OfflineInfo inspectOfflineImage(const std::wstring& dirIn) {
    OfflineInfo info;
    std::wstring dir = stripTrailingSlash(trim(dirIn));
    if (dir.empty()) { info.why = L"no directory given"; return info; }
    // Accept image root (D:\) or the Windows folder itself (D:\Windows).
    std::wstring root = dir, win = dir + L"\\Windows";
    if (!isDir(win + L"\\System32\\config")) {
        if (isDir(dir + L"\\System32\\config")) { win = dir; root = dir.substr(0, dir.find_last_of(L"\\/")); if (root.size() == 2) root += L"\\"; }
        else {
            info.why = dir + L" does not look like a Windows install (no Windows\\System32\\config)";
            return info;
        }
    }
    info.root = root;
    info.winDir = win;
    for (const wchar_t* hive : {L"SYSTEM", L"SOFTWARE", L"DEFAULT"}) {
        if (!fileExists(win + L"\\System32\\config\\" + hive)) {
            info.why = L"missing registry hive: " + win + L"\\System32\\config\\" + hive;
            return info;
        }
    }
    // User profiles with a loadable NTUSER.DAT.
    std::wstring usersDir = root + (root.back() == L'\\' ? L"" : L"\\") + L"Users";
    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileW((usersDir + L"\\*").c_str(), &fd);
    if (h != INVALID_HANDLE_VALUE) {
        do {
            std::wstring name = fd.cFileName;
            if (name == L"." || name == L".." || name == L"Public" || name == L"All Users")
                continue;
            if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) &&
                fileExists(usersDir + L"\\" + name + L"\\NTUSER.DAT"))
                info.users.push_back(name);
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }
    std::sort(info.users.begin(), info.users.end());
    info.ok = true;
    return info;
}

bool runningInWinPE() {
    HKEY k = nullptr;
    bool miniNt = RegOpenKeyExW(HKEY_LOCAL_MACHINE,
                                L"SYSTEM\\CurrentControlSet\\Control\\MiniNT", 0,
                                KEY_READ, &k) == ERROR_SUCCESS;
    if (k) RegCloseKey(k);
    if (miniNt) return true;
    wchar_t sysDir[MAX_PATH] = {0};
    GetSystemDirectoryW(sysDir, MAX_PATH);
    // WinPE boots from X: (RAM disk) in the standard layout.
    return (sysDir[0] == L'X' || sysDir[0] == L'x') && sysDir[1] == L':';
}

std::vector<std::wstring> detectOfflineInstalls(const LogFn& log) {
    std::vector<std::wstring> out;
    wchar_t sysDir[MAX_PATH] = {0};
    GetSystemDirectoryW(sysDir, MAX_PATH);
    wchar_t curDrive = sysDir[0];
    DWORD drives = GetLogicalDrives();
    for (int i = 0; i < 26; ++i) {
        if (!(drives & (1u << i))) continue;
        wchar_t letter = (wchar_t)(L'A' + i);
        if (letter == curDrive || letter == curDrive - 32 || letter == curDrive + 32)
            continue;  // never offer the running system as "offline"
        std::wstring root = std::wstring(1, letter) + L":\\";
        if (GetDriveTypeW(root.c_str()) == DRIVE_CDROM) continue;
        OfflineInfo info = inspectOfflineImage(root);
        if (info.ok) {
            out.push_back(root);
            log.info(L"offline candidate: " + root + L" (" +
                     std::to_wstring(info.users.size()) + L" user profile(s))");
        }
        if (cancelRequested()) break;
    }
    if (out.empty()) log.info(L"offline detect: no other Windows install found on fixed drives");
    return out;
}

namespace {
// Translate an online registry path to a loaded offline hive path.
// Returns empty + reason when the target has no offline equivalent.
std::wstring offlineRegTarget(const std::wstring& regPath, const std::wstring& swPrefix,
                              const std::wstring& sysPrefix, const std::wstring& defPrefix,
                              const std::wstring& controlSet, std::wstring& why) {
    size_t bs = regPath.find(L'\\');
    std::wstring root = lower(bs == std::wstring::npos ? regPath : regPath.substr(0, bs));
    std::wstring sub = bs == std::wstring::npos ? L"" : regPath.substr(bs + 1);
    std::wstring lsub = lower(sub);
    if (root == L"hkcu" || root == L"hkey_current_user")
        return defPrefix + (sub.empty() ? L"" : L"\\" + sub);
    if (root == L"hkcr" || root == L"hkey_classes_root")
        return swPrefix + L"\\Classes" + (sub.empty() ? L"" : L"\\" + sub);
    if (root != L"hklm" && root != L"hkey_local_machine") {
        why = L"hive " + root + L" has no offline equivalent";
        return L"";
    }
    if (lsub == L"software" || iStartsWith(lsub, L"software\\"))
        return swPrefix + (sub.size() > 8 ? sub.substr(8) : L"");
    if (lsub == L"system" || iStartsWith(lsub, L"system\\")) {
        std::wstring rest = sub.size() > 6 ? sub.substr(6) : L"";  // leading \ kept
        std::wstring lrest = lower(rest);
        if (iStartsWith(lrest, L"\\currentcontrolset"))
            rest = L"\\" + controlSet + rest.substr(18);
        return sysPrefix + rest;
    }
    why = L"HKLM\\" + sub.substr(0, sub.find(L'\\')) +
          L" is not in the SYSTEM/SOFTWARE hives (skipped offline)";
    return L"";
}
DWORD svcStartDword(const std::wstring& start, bool& known, bool& delayed) {
    std::wstring s = lower(trim(start));
    delayed = s.find(L"delayed") != std::wstring::npos;
    known = true;
    if (s.find(L"boot") != std::wstring::npos) return 0;
    if (s.find(L"system") != std::wstring::npos) return 1;
    if (s.find(L"auto") != std::wstring::npos) return 2;
    if (s.find(L"manual") != std::wstring::npos || s.find(L"demand") != std::wstring::npos) return 3;
    if (s.find(L"disabled") != std::wstring::npos || s == L"off") return 4;
    known = false;
    return 3;
}
} // namespace

int offlineApply(const Manifest& m, const std::vector<const Action*>& sel,
                 const std::wstring& dir, bool dryRun, bool includeRed,
                 Journal* j, const LogFn& log) {
    (void)m;
    OfflineInfo info = inspectOfflineImage(dir);
    if (!info.ok) {
        log.err(L"offline: refused - " + info.why);
        return 2;
    }
    log.info(format(L"offline image: %s (Windows at %s, %d user profile(s): %s)%s",
                    info.root.c_str(), info.winDir.c_str(), (int)info.users.size(),
                    info.users.empty() ? L"none" : info.users[0].c_str(),
                    dryRun ? L" [dry-run]" : L""));
    if (runningInWinPE())
        log.info(L"offline: running in WinPE - host registry untouched, image hives only");

    // Classify first so the dry-run report is exact and apply never surprises.
    struct Plan { const Action* a; std::wstring how; };
    std::vector<Plan> plan;
    int skipped = 0;
    for (const Action* a : sel) {
        if (cancelRequested()) break;
        if (a->boot == BOOT_NEVER) { ++skipped; continue; }
        if (a->tier == TIER_RED && !includeRed) { ++skipped; continue; }
        std::wstring why, how;
        switch (a->kind) {
        case K_REG: case K_REGKEY: {
            std::wstring t = offlineRegTarget(a->regPath, L"<SOFTWARE>", L"<SYSTEM>",
                                              L"<DEFAULT+users>", L"ControlSet001", why);
            if (t.empty()) { log.warn(L"  skip " + a->id + L": " + why); ++skipped; continue; }
            how = L"registry -> " + t;
            break;
        }
        case K_SVC: how = L"service Start value in SYSTEM hive"; break;
        case K_TASK: how = L"task file renamed .atlaskit-disabled (backup kept)"; break;
        case K_APPX: case K_APPX_PROV:
            how = L"provisioned-app removal -> offline DISM manifest (not executed)"; break;
        case K_HOSTS: how = L"offline hosts managed block"; break;
        case K_FILE: how = L"offline file delete (backup copy first)"; break;
        default:
            log.warn(L"  skip " + a->id + L": kind has no offline equivalent");
            ++skipped;
            continue;
        }
        plan.push_back({a, how});
        if (dryRun) log.info(L"  would apply " + a->id + L" - " + how);
    }
    log.info(format(L"offline: %d action(s) applicable, %d skipped%s",
                    (int)plan.size(), skipped, dryRun ? L" (dry-run, nothing written)" : L""));
    if (dryRun) return 0;
    if (!isAdmin()) {
        log.err(L"offline apply needs administrator rights (hive load)");
        return 2;
    }

    // Backup hive copies before any write: undo = put these files back.
    std::wstring backupDir = dataDir() + L"\\offline-backup-" + nowStamp();
    ensureDir(backupDir);
    std::wstring cfg = info.winDir + L"\\System32\\config\\";
    for (const wchar_t* hive : {L"SYSTEM", L"SOFTWARE", L"DEFAULT"}) {
        if (!copyFileSimple(cfg + hive, backupDir + L"\\" + hive)) {
            log.err(L"offline: cannot back up hive " + cfg + hive + L" - refusing to write");
            return 3;
        }
    }
    std::wstring usersDir = info.root + (info.root.back() == L'\\' ? L"" : L"\\") + L"Users\\";
    for (const auto& u : info.users) {
        ensureDir(backupDir + L"\\Users\\" + u);
        copyFileSimple(usersDir + u + L"\\NTUSER.DAT",
                       backupDir + L"\\Users\\" + u + L"\\NTUSER.DAT");
    }
    writeTextFileUtf8(backupDir + L"\\offline-info.txt",
                      L"root=" + info.root + L"\nwinDir=" + info.winDir +
                      L"\nversion=" + AK_VERSION + L"\n");
    log.info(L"offline: hive backups in " + backupDir);
    if (j) j->add({L"offline", info.root, backupDir, L"", L""});

    LoadedHive sw, sys, def;
    std::wstring err;
    if (!sw.load(HKEY_LOCAL_MACHINE, tempKeyName(L"OffSW"), cfg + L"SOFTWARE", err) ||
        !sys.load(HKEY_LOCAL_MACHINE, tempKeyName(L"OffSYS"), cfg + L"SYSTEM", err) ||
        !def.load(HKEY_LOCAL_MACHINE, tempKeyName(L"OffDEF"), cfg + L"DEFAULT", err)) {
        log.err(L"offline: " + err);
        return 3;
    }
    // ControlSet mapping from Select\Current in the offline SYSTEM hive.
    std::wstring controlSet = L"ControlSet001";
    {
        bool present = false;
        std::wstring cur = regReadString(sys.fullPrefix() + L"\\Select", L"Current", present);
        if (present && !cur.empty()) {
            DWORD n = (DWORD)wcstoul(cur.c_str(), nullptr, 0);
            if (n >= 1 && n <= 9) controlSet = format(L"ControlSet%03lu", (unsigned long)n);
        }
    }
    log.info(L"offline: CurrentControlSet -> " + controlSet);
    // Load user hives too (HKCU actions go to Default + every user).
    struct UserLoaded { std::wstring name; LoadedHive hive; };
    std::vector<UserLoaded> userHives;
    for (const auto& u : info.users) {
        userHives.emplace_back();
        userHives.back().name = u;
        std::wstring e2;
        if (!userHives.back().hive.load(HKEY_USERS,
                                        tempKeyName(L"OffUsr") + L"-" + u,
                                        usersDir + u + L"\\NTUSER.DAT", e2))
            log.warn(L"offline: user hive " + u + L" not loaded (" + e2 + L")");
    }

    std::vector<std::wstring> dismLines;
    int applied = 0, failed = 0;
    int offlineSeq = 0;
    for (const auto& p : plan) {
        if (cancelRequested()) { log.warn(L"offline: cancelled between actions"); break; }
        const Action* a = p.a;
        runLogStepStart(a->id, L"offline: " + a->title,
                        p.how + L" image=" + info.root);
        ULONGLONG offlineStart = GetTickCount64();
        ++offlineSeq;
        std::wstring why, status;
        bool ok = false;
        switch (a->kind) {
        case K_REG: {
            // HKCU targets fan out to Default + each loaded user hive.
            size_t bs = a->regPath.find(L'\\');
            std::wstring root = lower(bs == std::wstring::npos ? a->regPath
                                                               : a->regPath.substr(0, bs));
            if (root == L"hkcu" || root == L"hkey_current_user") {
                std::wstring sub = bs == std::wstring::npos ? L"" : a->regPath.substr(bs + 1);
                ok = regWrite(def.fullPrefix() + (sub.empty() ? L"" : L"\\" + sub),
                              a->regValue, a->regType, a->regData, j, status);
                for (auto& uh : userHives) {
                    if (!uh.hive.loaded) continue;
                    std::wstring st2;
                    if (!regWrite(uh.hive.fullPrefix() + (sub.empty() ? L"" : L"\\" + sub),
                                  a->regValue, a->regType, a->regData, j, st2))
                        log.warn(L"  user " + uh.name + L": " + st2);
                }
            } else {
                std::wstring t = offlineRegTarget(a->regPath, sw.fullPrefix(),
                                                  sys.fullPrefix(), def.fullPrefix(),
                                                  controlSet, why);
                ok = !t.empty() && regWrite(t, a->regValue, a->regType, a->regData, j, status);
                if (t.empty()) status = why;
            }
            break;
        }
        case K_REGKEY: {
            std::wstring t = offlineRegTarget(a->regPath, sw.fullPrefix(), sys.fullPrefix(),
                                              def.fullPrefix(), controlSet, why);
            if (t.empty()) { status = why; break; }
            Action copy = *a;
            copy.regPath = t;
            Journal dummy;
            ok = execReg(copy, j ? *j : dummy, status);
            break;
        }
        case K_SVC: {
            bool known = false, delayed = false;
            DWORD start = svcStartDword(a->svcStart, known, delayed);
            if (!known && a->svcStart.empty()) { ok = true; status = L"state-only service action: nothing offline"; break; }
            if (!known) { status = L"unknown service start: " + a->svcStart; break; }
            std::wstring key = sys.fullPrefix() + L"\\" + controlSet + L"\\Services\\" +
                               a->svcName;
            ok = regWrite(key, L"Start", L"dword", std::to_wstring(start), j, status);
            if (ok && delayed)
                regWrite(key, L"DelayedAutostart", L"dword", L"1", j, status);
            break;
        }
        case K_TASK: {
            std::wstring taskFile = info.winDir + L"\\System32\\Tasks" +
                (a->taskPath.empty() || a->taskPath[0] == L'\\' ? a->taskPath
                                                               : L"\\" + a->taskPath);
            if (!fileExists(taskFile)) { ok = true; status = L"task file absent offline"; break; }
            ensureDir(backupDir + L"\\Tasks");
            std::wstring leaf = taskFile.substr(taskFile.find_last_of(L"\\") + 1);
            copyFileSimple(taskFile, backupDir + L"\\Tasks\\" + leaf);
            ok = MoveFileExW(taskFile.c_str(),
                             (taskFile + L".atlaskit-disabled").c_str(),
                             MOVEFILE_REPLACE_EXISTING) != FALSE;
            status = ok ? L"disabled offline task file" : strerr(GetLastError());
            if (j && ok) j->add({L"offlinetask", taskFile, backupDir, L"", L""});
            break;
        }
        case K_APPX: case K_APPX_PROV: {
            for (const auto& pat : a->appxMatch)
                dismLines.push_back(L"DISM /Image:\"" + info.root +
                    L"\" /Remove-ProvisionedAppxPackage /PackageName:<resolve " + pat + L">");
            ok = true;
            status = L"written to offline DISM manifest";
            break;
        }
        case K_HOSTS: {
            std::wstring hostsPath = info.winDir + L"\\System32\\drivers\\etc\\hosts";
            std::wstring text = readTextFile(hostsPath);
            copyFileSimple(hostsPath, backupDir + L"\\hosts");
            std::wstring block = L"\r\n# >>> AtlasKit telemetry block (managed) >>>\r\n";
            for (const auto& d : a->hosts)
                if (lower(text).find(lower(d)) == std::wstring::npos)
                    block += (a->hostIp.empty() ? L"0.0.0.0" : a->hostIp) + L" " + d + L"\r\n";
            block += L"# <<< AtlasKit telemetry block (managed) <<<\r\n";
            ok = writeTextFileUtf8(hostsPath, text + block);
            status = ok ? L"offline hosts block written" : L"cannot write offline hosts";
            break;
        }
        case K_FILE: {
            std::wstring p2 = a->filePath;
            // Translate the usual online prefixes into the image.
            auto swapPrefix = [&](const wchar_t* from, const std::wstring& to) {
                if (iStartsWith(p2, from)) p2 = to + p2.substr(wcslen(from));
            };
            swapPrefix(L"%WINDIR%", info.winDir);
            swapPrefix(L"%SystemRoot%", info.winDir);
            swapPrefix(L"C:\\Windows", info.winDir);
            if (!fileExists(p2)) { ok = true; status = L"file absent offline"; break; }
            ensureDir(backupDir + L"\\Files");
            std::wstring leaf = p2.substr(p2.find_last_of(L"\\") + 1);
            copyFileSimple(p2, backupDir + L"\\Files\\" + leaf);
            ok = DeleteFileW(p2.c_str()) != FALSE;
            status = ok ? L"deleted offline file (backup kept)" : strerr(GetLastError());
            break;
        }
        default: status = L"no offline equivalent"; break;
        }
        runLogStepDone(a->id, ok, GetTickCount64() - offlineStart, status);
        if (ok) ++applied; else { ++failed; log.warn(L"  fail " + a->id + L": " + status); }
        yieldBetweenActions();
    }
    if (!dismLines.empty()) {
        std::wstring manifestPath = backupDir + L"\\offline-dism-manifest.txt";
        std::wstring text = L"# AtlasKit offline provisioned-app removal manifest\r\n"
            L"# Resolve each package name with: DISM /Image:\"" + info.root +
            L"\" /Get-ProvisionedAppxPackages\r\n";
        for (const auto& l : dismLines) text += l + L"\r\n";
        writeTextFileUtf8(manifestPath, text);
        log.info(L"offline: DISM manifest (review + run manually): " + manifestPath);
    }
    for (auto& uh : userHives) uh.hive.unload();
    def.unload(); sys.unload(); sw.unload();
    log.info(format(L"offline: applied=%d failed=%d skipped=%d backup=%s",
                    applied, failed, skipped, backupDir.c_str()));
    log.info(L"offline undo: --offline-undo \"" + backupDir + L"\" (image not booted)");
    return failed ? 3 : 0;
}

int offlineUndo(const std::wstring& backupDirIn, const LogFn& log) {
    std::wstring backupDir = stripTrailingSlash(trim(backupDirIn));
    std::wstring meta = readTextFile(backupDir + L"\\offline-info.txt");
    std::wstring winDir;
    for (const auto& line : linesOf(meta))
        if (iStartsWith(line, L"winDir=")) winDir = trim(line.substr(7));
    if (winDir.empty() || !isDir(winDir + L"\\System32\\config")) {
        log.err(L"offline-undo: backup dir has no usable offline-info.txt: " + backupDir);
        return 2;
    }
    std::wstring cfg = winDir + L"\\System32\\config\\";
    int restored = 0, failed = 0;
    for (const wchar_t* hive : {L"SYSTEM", L"SOFTWARE", L"DEFAULT"}) {
        if (copyFileSimple(backupDir + L"\\" + hive, cfg + hive)) ++restored;
        else { ++failed; log.err(L"offline-undo: cannot restore " + cfg + hive +
                                  L" (image booted or hive loaded?)"); }
    }
    // User hives + hosts + task files.
    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileW((backupDir + L"\\Users\\*").c_str(), &fd);
    if (h != INVALID_HANDLE_VALUE) {
        std::wstring root = winDir.substr(0, winDir.find_last_of(L"\\/"));
        do {
            std::wstring name = fd.cFileName;
            if (name == L"." || name == L"..") continue;
            std::wstring src = backupDir + L"\\Users\\" + name + L"\\NTUSER.DAT";
            std::wstring dst = root + L"\\Users\\" + name + L"\\NTUSER.DAT";
            if (fileExists(src) && copyFileSimple(src, dst)) ++restored;
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }
    if (fileExists(backupDir + L"\\hosts"))
        copyFileSimple(backupDir + L"\\hosts",
                       winDir + L"\\System32\\drivers\\etc\\hosts");
    log.info(format(L"offline-undo: restored=%d failed=%d from %s",
                    restored, failed, backupDir.c_str()));
    return failed ? 3 : 0;
}

// ================= 2. Multi-user apply =======================================
std::vector<UserHive> listUserHives(const LogFn& log) {
    std::vector<UserHive> out;
    const std::wstring profileList =
        L"HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList";
    HKEY k = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
                      L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList", 0,
                      KEY_READ | KEY_WOW64_64KEY, &k) == ERROR_SUCCESS) {
        for (DWORD i = 0;; ++i) {
            wchar_t sid[256]; DWORD len = 256;
            if (RegEnumKeyExW(k, i, sid, &len, nullptr, nullptr, nullptr, nullptr) !=
                ERROR_SUCCESS)
                break;
            bool present = false;
            std::wstring path = regReadString(profileList + L"\\" + sid,
                                              L"ProfileImagePath", present);
            if (!present || path.empty()) continue;
            path = expandEnv(path);
            std::wstring ntuser = path + L"\\NTUSER.DAT";
            if (!fileExists(ntuser)) continue;
            std::wstring name = path.substr(path.find_last_of(L"\\") + 1);
            out.push_back({name, ntuser, false});
        }
        RegCloseKey(k);
    }
    // Default profile: new users inherit these HKCU values.
    wchar_t sysDrive[MAX_PATH] = {0};
    GetEnvironmentVariableW(L"SystemDrive", sysDrive, MAX_PATH);
    std::wstring defPath = std::wstring(sysDrive[0] ? sysDrive : L"C:") +
                           L"\\Users\\Default\\NTUSER.DAT";
    if (fileExists(defPath)) out.push_back({L"Default", defPath, true});
    log.info(format(L"all-users: %d user hive(s) found", (int)out.size()));
    for (const auto& u : out)
        log.info(L"  user " + u.name + L" - " + u.ntuserPath);
    return out;
}

int applyAllUsers(const Manifest& m, const std::vector<const Action*>& sel, bool dryRun,
                  Journal* j, const LogFn& log) {
    (void)m;
    std::vector<const Action*> hkcu;
    for (const Action* a : sel) {
        if (a->kind != K_REG && a->kind != K_REGKEY) continue;
        size_t bs = a->regPath.find(L'\\');
        std::wstring root = lower(bs == std::wstring::npos ? a->regPath
                                                           : a->regPath.substr(0, bs));
        if (root == L"hkcu" || root == L"hkey_current_user") hkcu.push_back(a);
    }
    auto users = listUserHives(log);
    log.info(format(L"all-users: %d HKCU action(s) x %d user(s)%s",
                    (int)hkcu.size(), (int)users.size(),
                    dryRun ? L" [dry-run]" : L""));
    if (dryRun) {
        for (const Action* a : hkcu) log.info(L"  would apply " + a->id + L" to every user");
        return 0;
    }
    if (users.empty()) { log.warn(L"all-users: no user hives to apply to"); return 3; }
    int totalOk = 0, totalFail = 0;
    for (const auto& u : users) {
        if (cancelRequested()) { log.warn(L"all-users: cancelled"); break; }
        LoadedHive hive;
        std::wstring err;
        // A logged-on user's hive is already loaded under their SID; loading the
        // file again fails, and that user's HKCU is the live one (apply covers it).
        if (!hive.load(HKEY_USERS, tempKeyName(L"Usr") + L"-" + u.name, u.ntuserPath, err)) {
            log.warn(L"all-users: " + u.name + L" skipped (" + err +
                     L") - if logged on, their live HKCU is covered by the normal apply");
            continue;
        }
        int ok = 0, fail = 0;
        runLogStepStart(L"all-users." + u.name, L"Apply HKCU actions to user hive",
                        u.ntuserPath);
        ULONGLONG userStart = GetTickCount64();
        for (const Action* a : hkcu) {
            runLogStepStart(a->id, L"all-users " + u.name + L": " + a->title,
                            u.name + L" " + a->regPath);
            ULONGLONG actStart = GetTickCount64();
            if (cancelRequested()) break;
            size_t bs = a->regPath.find(L'\\');
            std::wstring sub = bs == std::wstring::npos ? L"" : a->regPath.substr(bs + 1);
            std::wstring target = hive.fullPrefix() + (sub.empty() ? L"" : L"\\" + sub);
            std::wstring status;
            bool good;
            if (a->kind == K_REGKEY) {
                Action copy = *a;
                copy.regPath = target;
                Journal dummy;
                good = execReg(copy, j ? *j : dummy, status);
            } else {
                good = regWrite(target, a->regValue, a->regType, a->regData, j, status);
            }
            runLogStepDone(a->id, good, GetTickCount64() - actStart,
                           u.name + L" " + status);
            if (good) ++ok;
            else { ++fail; log.warn(L"  " + u.name + L" " + a->id + L": " + status); }
            yieldBetweenActions();
        }
        hive.unload();
        runLogStepDone(L"all-users." + u.name, fail == 0,
                       GetTickCount64() - userStart,
                       format(L"applied=%d failed=%d", ok, fail));
        log.info(format(L"all-users: %s applied=%d failed=%d", u.name.c_str(), ok, fail));
        totalOk += ok; totalFail += fail;
    }
    log.info(format(L"all-users: total applied=%d failed=%d (journal HKU entries; "
                    L"undo with --undo-all-users)", totalOk, totalFail));
    return totalFail ? 3 : 0;
}

int undoAllUsers(const std::wstring& journalPath, const LogFn& log) {
    auto users = listUserHives(log);
    std::vector<std::unique_ptr<LoadedHive>> loaded;
    for (const auto& u : users) {
        auto hive = std::make_unique<LoadedHive>();
        std::wstring err;
        if (hive->load(HKEY_USERS, tempKeyName(L"Usr") + L"-" + u.name, u.ntuserPath, err))
            loaded.push_back(std::move(hive));
        else
            log.warn(L"undo-all-users: " + u.name + L" hive not loaded (" + err + L")");
    }
    Engine e(log);
    int restored = 0, failed = 0, irr = 0;
    bool ok = e.undo(journalPath, restored, failed, irr);
    for (auto& h : loaded) h->unload();
    log.info(format(L"undo-all-users: restored=%d failed=%d irreversible=%d",
                    restored, failed, irr));
    return ok ? 0 : 3;
}

// ================= 3. Self-update checker ====================================
int compareVersions(const std::wstring& aIn, const std::wstring& bIn) {
    auto parse = [](std::wstring s) {
        s = trim(s);
        if (!s.empty() && (s[0] == L'v' || s[0] == L'V')) s.erase(s.begin());
        std::vector<int> parts;
        for (const auto& p : split(s, L'.')) parts.push_back(_wtoi(trim(p).c_str()));
        while (parts.size() < 3) parts.push_back(0);
        return parts;
    };
    auto a = parse(aIn), b = parse(bIn);
    for (size_t i = 0; i < a.size() && i < b.size(); ++i)
        if (a[i] != b[i]) return a[i] < b[i] ? -1 : 1;
    return 0;
}

namespace {
// Minimal HTTPS GET via WinHTTP. Returns body (UTF-8 -> wide) or empty + error.
std::wstring httpsGet(const wchar_t* host, const std::wstring& path, std::wstring& err,
                      std::string* rawOut = nullptr) {
    HINTERNET session = WinHttpOpen(L"AtlasKit/" AK_VERSION,
                                    WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
                                    WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!session) { err = L"WinHttpOpen failed: " + strerr(GetLastError()); return L""; }
    WinHttpSetTimeouts(session, 5000, 5000, 10000, 15000);
    HINTERNET conn = WinHttpConnect(session, host, INTERNET_DEFAULT_HTTPS_PORT, 0);
    HINTERNET req = conn ? WinHttpOpenRequest(conn, L"GET", path.c_str(), nullptr,
                                              WINHTTP_NO_REFERER,
                                              WINHTTP_DEFAULT_ACCEPT_TYPES,
                                              WINHTTP_FLAG_SECURE)
                         : nullptr;
    std::string raw;
    bool ok = false;
    if (req && WinHttpSendRequest(req, WINHTTP_NO_ADDITIONAL_HEADERS, 0,
                                  WINHTTP_NO_REQUEST_DATA, 0, 0, 0) &&
        WinHttpReceiveResponse(req, nullptr)) {
        DWORD status = 0, sz = sizeof(status);
        WinHttpQueryHeaders(req, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                            WINHTTP_HEADER_NAME_BY_INDEX, &status, &sz,
                            WINHTTP_NO_HEADER_INDEX);
        if (status >= 200 && status < 300) {
            ok = true;
            for (;;) {
                DWORD avail = 0;
                if (!WinHttpQueryDataAvailable(req, &avail) || avail == 0) break;
                std::string chunk(avail, '\0');
                DWORD got = 0;
                if (!WinHttpReadData(req, &chunk[0], avail, &got) || got == 0) break;
                chunk.resize(got);
                raw += chunk;
                if (cancelRequested()) { ok = false; err = L"cancelled"; break; }
            }
        } else {
            err = format(L"HTTP %lu from %s", (unsigned long)status, host);
        }
    } else {
        err = L"cannot reach " + std::wstring(host) + L" (" + strerr(GetLastError()) +
              L") - offline or blocked; nothing downloaded";
    }
    if (req) WinHttpCloseHandle(req);
    if (conn) WinHttpCloseHandle(conn);
    WinHttpCloseHandle(session);
    if (!ok) return L"";
    if (rawOut) *rawOut = raw;
    int n = MultiByteToWideChar(CP_UTF8, 0, raw.data(), (int)raw.size(), nullptr, 0);
    std::wstring out(n > 0 ? n : 0, L'\0');
    if (n > 0) MultiByteToWideChar(CP_UTF8, 0, raw.data(), (int)raw.size(), &out[0], n);
    return out;
}
// Tiny JSON string extractor: "key":"value" with \" and \n unescaping. Enough
// for the GitLab releases payload; not a general JSON parser and not used as one.
std::wstring jsonString(const std::wstring& json, const std::wstring& key, size_t from = 0) {
    std::wstring needle = L"\"" + key + L"\":\"";
    size_t p = json.find(needle, from);
    if (p == std::wstring::npos) return L"";
    p += needle.size();
    std::wstring out;
    for (size_t i = p; i < json.size(); ++i) {
        wchar_t c = json[i];
        if (c == L'\\' && i + 1 < json.size()) {
            wchar_t n = json[++i];
            switch (n) {
            case L'n': out += L'\n'; break;
            case L'r': out += L'\r'; break;
            case L't': out += L'\t'; break;
            case L'u': {
                if (i + 4 < json.size()) {
                    out += (wchar_t)wcstoul(json.substr(i + 1, 4).c_str(), nullptr, 16);
                    i += 4;
                }
                break;
            }
            default: out += n;
            }
            continue;
        }
        if (c == L'"') break;
        out += c;
    }
    return out;
}
std::wstring findShaNear(const std::wstring& text, const std::wstring& fileName) {
    // Release notes carry "name ... sha256 <hex>" or a hashes table; accept the
    // first 64-hex run on a line that mentions the file.
    for (const auto& line : linesOf(text)) {
        if (lower(line).find(lower(fileName)) == std::wstring::npos) continue;
        for (size_t i = 0; i + 64 <= line.size(); ++i) {
            bool hex = true;
            for (size_t k = 0; k < 64; ++k) {
                wchar_t c = line[i + k];
                if (!((c >= L'0' && c <= L'9') || (c >= L'a' && c <= L'f') ||
                      (c >= L'A' && c <= L'F'))) { hex = false; break; }
            }
            if (hex) return lower(line.substr(i, 64));
        }
    }
    return L"";
}
} // namespace

UpdateInfo checkForUpdate(const LogFn& log) {
    UpdateInfo info;
    std::wstring err;

    // 1. Try GitHub Releases API first (testednation/atlaskit — hosts native x64/x86/zip/setup + SHA256SUMS.txt).
    log.info(L"update check: querying GitHub Releases (testednation/atlaskit)...");
    std::wstring ghJson = httpsGet(L"api.github.com", L"/repos/testednation/atlaskit/releases/latest", err);
    if (!ghJson.empty()) {
        std::wstring tag = jsonString(ghJson, L"tag_name");
        if (!tag.empty()) {
            info.reachable = true;
            info.latestTag = tag;
            info.releaseName = jsonString(ghJson, L"name");
            info.notes = jsonString(ghJson, L"body");
            std::wstring shaUrl;
            size_t pos = 0;
            for (;;) {
                std::wstring url = jsonString(ghJson, L"browser_download_url", pos);
                if (url.empty()) break;
                pos = ghJson.find(url, pos);
                if (pos == std::wstring::npos) break;
                pos += url.size();
                std::wstring lu = lower(url);
                if (lu.find(L"setup.exe") != std::wstring::npos) info.setupUrl = url;
                else if (iEndsWith(lu, L".zip")) info.zipUrl = url;
                else if (lu.find(L"sha256sums") != std::wstring::npos) shaUrl = url;
            }
            info.setupSha256 = findShaNear(info.notes, L"setup.exe");
            info.zipSha256 = findShaNear(info.notes, L".zip");
            if ((info.setupSha256.empty() || info.zipSha256.empty()) && !shaUrl.empty()) {
                // Parse https://<host><path> for SHA256SUMS.txt
                std::wstring rest = iStartsWith(shaUrl, L"https://") ? shaUrl.substr(8) : L"";
                size_t sl = rest.find(L'/');
                if (sl != std::wstring::npos) {
                    std::wstring serr;
                    std::wstring sums = httpsGet(rest.substr(0, sl).c_str(), rest.substr(sl), serr);
                    if (!sums.empty()) {
                        if (info.setupSha256.empty()) info.setupSha256 = findShaNear(sums, L"setup.exe");
                        if (info.zipSha256.empty()) info.zipSha256 = findShaNear(sums, L".zip");
                    }
                }
            }
        }
    }

    // 2. Fallback to GitLab Releases API (ibay770/atlaskit) if GitHub was unreachable or empty.
    if (!info.reachable) {
        log.info(L"update check: falling back to gitlab.com (ibay770/atlaskit)...");
        std::wstring glErr;
        std::wstring json = httpsGet(
            L"gitlab.com",
            L"/api/v4/projects/90108178/releases?per_page=1&order_by=released_at&sort=desc",
            glErr);
        if (json.empty()) {
            info.error = !glErr.empty() ? glErr : (err.empty() ? L"update check failed (no response)" : err);
            log.warn(L"update check: " + info.error);
            return info;
        }
        info.reachable = true;
        info.latestTag = jsonString(json, L"tag_name");
        info.releaseName = jsonString(json, L"name");
        info.notes = jsonString(json, L"description");
        size_t pos = 0;
        for (;;) {
            std::wstring url = jsonString(json, L"url", pos);
            if (url.empty()) break;
            pos = json.find(url, pos);
            if (pos == std::wstring::npos) break;
            pos += url.size();
            std::wstring lu = lower(url);
            if (lu.find(L"setup.exe") != std::wstring::npos) info.setupUrl = url;
            else if (iEndsWith(lu, L".zip")) info.zipUrl = url;
        }
        info.setupSha256 = findShaNear(info.notes, L"setup.exe");
        info.zipSha256 = findShaNear(info.notes, L".zip");
    }

    info.newer = !info.latestTag.empty() &&
                 compareVersions(info.latestTag, AK_VERSION) > 0;
    log.info(format(L"update check: current %s, latest %s%s", AK_VERSION,
                    info.latestTag.empty() ? L"(unknown)" : info.latestTag.c_str(),
                    info.newer ? L" - UPDATE AVAILABLE" : L" - up to date"));
    if (info.newer) {
        int shown = 0;
        for (const auto& line : linesOf(info.notes)) {
            if (++shown > 8) break;
            log.info(L"  " + line);
        }
        log.info(L"update check: download only happens on your explicit click/flag; "
                 L"nothing is installed automatically");
    }
    return info;
}

std::wstring downloadUpdate(const UpdateInfo& info, bool wantSetup,
                            const std::wstring& destDir, const LogFn& log) {
    std::wstring url = wantSetup ? info.setupUrl : info.zipUrl;
    std::wstring wantSha = wantSetup ? info.setupSha256 : info.zipSha256;
    if (url.empty()) {
        log.err(L"update download: release has no " +
                std::wstring(wantSetup ? L"setup.exe" : L"ZIP") + L" asset link");
        return L"";
    }
    // Split https://host/path (GitLab upload links are plain https, no query).
    std::wstring rest = url;
    if (iStartsWith(rest, L"https://")) rest = rest.substr(8);
    size_t slash = rest.find(L'/');
    if (slash == std::wstring::npos) { log.err(L"update download: bad URL " + url); return L""; }
    std::wstring host = rest.substr(0, slash), path = rest.substr(slash);
    std::wstring fileName = path.substr(path.find_last_of(L'/') + 1);
    ensureDir(destDir);
    std::wstring dest = destDir + L"\\" + fileName;
    log.info(L"update download: " + url + L" -> " + dest);
    std::wstring err;
    std::string raw;
    httpsGet(host.c_str(), path, err, &raw);
    if (raw.empty()) {
        log.err(L"update download failed: " + err);
        return L"";
    }
    HANDLE h = CreateFileW(dest.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        log.err(L"update download: cannot write " + dest);
        return L"";
    }
    DWORD wrote = 0;
    WriteFile(h, raw.data(), (DWORD)raw.size(), &wrote, nullptr);
    CloseHandle(h);
    log.info(format(L"update download: %s (%llu bytes)", fileName.c_str(),
                    (unsigned long long)raw.size()));
    if (!wantSha.empty()) {
        std::wstring got = sha256File(dest);
        if (lower(got) != lower(wantSha)) {
            log.err(L"update download: SHA-256 mismatch (got " + got + L", release notes say " +
                    wantSha + L") - deleting the file, do not run it");
            DeleteFileW(dest.c_str());
            return L"";
        }
        log.info(L"update download: SHA-256 verified against release notes");
    } else {
        log.warn(L"update download: release notes carry no SHA-256 for this file; "
                 L"size only. Verify before running.");
    }
    return dest;
}

// ================= 4. Restore-point manager ==================================
std::vector<CentreRow> scanRestorePoints(const LogFn& log) {
    std::vector<CentreRow> rows;
    std::wstring out;
    int rc = runCapture2(toolQ2(L"vssadmin.exe") + L" list shadows /for=%SystemDrive%",
                         out, log, L"VSS shadow copy enumeration");
    if (rc != 0 || out.find(L"Shadow Copy ID") == std::wstring::npos) {
        log.warn(L"restore points: vssadmin found none or is unavailable "
                 L"(System Protection may be off, or not elevated)");
        CentreRow r;
        r.id = L"none";
        r.c1 = L"No restore points found";
        r.c2 = L"-";
        r.c3 = L"System Protection off or no points yet";
        r.actionable = false;
        rows.push_back(r);
        return rows;
    }
    // Parse blocks: "Contents of shadow copy set ID: {..}" / "Shadow Copy ID: {..}"
    // / "Original Volume: (C:)..." plus creation time lines from PowerShell below.
    std::map<std::wstring, std::wstring> created;
    {
        std::wstring ps;
        runCapture2(toolQ2(L"powershell.exe") +
                        L" -NoProfile -Command \"Get-ComputerRestorePoint | "
                        L"ForEach-Object { \\\"$($_.SequenceNumber)|$($_.CreationTime)|"
                        L"$($_.Description)|$($_.RestorePointType)\\\" }\"",
                    ps, log, L"PowerShell restore point list");
        for (const auto& line : linesOf(ps)) {
            auto parts = split(line, L'|');
            if (parts.size() >= 3) created[trim(parts[0])] = trim(parts[1]) + L" " + trim(parts[2]);
        }
    }
    std::wstring curId, curVol;
    for (const auto& line : linesOf(out)) {
        std::wstring t = trim(line);
        if (iStartsWith(t, L"Shadow Copy ID:")) {
            curId = trim(t.substr(15));
        } else if (iStartsWith(t, L"Original Volume:")) {
            curVol = trim(t.substr(16));
            if (!curId.empty()) {
                CentreRow r;
                r.id = curId;
                r.c1 = L"Restore point " + curId;
                r.c2 = curVol;
                r.c3 = L"shadow copy";
                r.c4 = L"delete via vssadmin (confirm first)";
                r.detail = L"Shadow Copy ID " + curId + L" on " + curVol +
                           L". Deleting is permanent; the newest point is spared "
                           L"when 'keep newest' is used.";
                rows.push_back(r);
                curId.clear();
            }
        }
    }
    if (!created.empty()) {
        log.info(L"restore points (PowerShell view):");
        for (const auto& kv : created) log.info(L"  #" + kv.first + L" " + kv.second);
    }
    log.info(format(L"restore points: %d shadow cop(ies) listed", (int)rows.size()));
    return rows;
}

int createNamedRestorePoint(const std::wstring& name, bool dryRun, const LogFn& log) {
    std::wstring desc = name.empty() ? L"AtlasKit manual restore point" : name;
    if (dryRun) {
        log.info(L"restore-points create [dry-run]: would create '" + desc + L"'");
        return 0;
    }
    Engine e(log);
    bool ok = e.createRestorePoint(desc);
    log.info(L"restore-points create: " + desc + (ok ? L" - done" : L" - FAILED (see above)"));
    return ok ? 0 : 3;
}

int deleteRestorePoints(const std::vector<std::wstring>& ids, bool keepNewest,
                        bool dryRun, Journal* j, const LogFn& log) {
    if (ids.empty()) { log.warn(L"restore-points delete: nothing ticked"); return 2; }
    std::vector<std::wstring> todo = ids;
    if (keepNewest && todo.size() > 1) {
        // vssadmin lists oldest first in practice; spare the last id given.
        log.info(L"restore-points delete: keeping newest (" + todo.back() + L")");
        todo.pop_back();
    }
    int done = 0, failed = 0;
    for (const auto& id : todo) {
        if (cancelRequested()) break;
        if (dryRun) {
            log.info(L"restore-points delete [dry-run]: would delete " + id);
            ++done;
            continue;
        }
        std::wstring out;
        int rc = runCapture2(toolQ2(L"vssadmin.exe") + L" delete shadows /shadow=" + id +
                                 L" /quiet",
                             out, log, L"VSS shadow deletion");
        if (rc == 0) {
            ++done;
            if (j) j->add({L"restorepoint-del", id, L"", L"", L""});
            log.info(L"restore-points delete: " + id + L" deleted");
        } else {
            ++failed;
            log.err(L"restore-points delete: " + id + L" failed: " + trim(out));
        }
    }
    log.info(format(L"restore-points delete: done=%d failed=%d%s", done, failed,
                    dryRun ? L" (dry-run)" : L""));
    return failed ? 3 : 0;
}

int restoreStorageReport(const LogFn& log) {
    std::wstring out;
    int rc = runCapture2(toolQ2(L"vssadmin.exe") + L" list shadowstorage", out, log,
                         L"VSS shadow storage report");
    if (rc != 0) {
        log.warn(L"restore storage: vssadmin unavailable or not elevated: " + trim(out));
        return 3;
    }
    for (const auto& line : linesOf(out)) log.info(L"  " + line);
    return 0;
}

int setRestoreMaxStorage(const std::wstring& drive, const std::wstring& maxSize,
                         bool dryRun, const LogFn& log) {
    std::wstring d = drive.empty() ? L"C:" : drive;
    if (d.size() == 1) d += L":";
    std::wstring cmd = toolQ2(L"vssadmin.exe") + L" resize shadowstorage /for=" + d +
                       L" /on=" + d + L" /maxsize=" + maxSize;
    if (dryRun) { log.info(L"restore storage [dry-run]: would run " + cmd); return 0; }
    std::wstring out;
    int rc = runCapture2(cmd, out, log, L"VSS shadow storage resize");
    log.info(L"restore storage: maxsize " + maxSize + L" on " + d +
             (rc == 0 ? L" - done" : L" - failed: " + trim(out)));
    return rc == 0 ? 0 : 3;
}

int setSystemProtection(const std::wstring& drive, bool on, bool dryRun,
                        const LogFn& log) {
    std::wstring d = drive.empty() ? L"C:" : drive;
    if (d.size() == 1) d += L":";
    std::wstring cmd = toolQ2(L"powershell.exe") + L" -NoProfile -Command \"" +
        (on ? L"Enable-ComputerRestore" : L"Disable-ComputerRestore") +
        L" -Drive '" + d + L"\\'\"";
    if (dryRun) {
        log.info(std::wstring(L"system protection [dry-run]: would ") +
                 (on ? L"enable" : L"disable") + L" on " + d);
        return 0;
    }
    std::wstring out;
    int rc = runCapture2(cmd, out, log, L"System Protection toggle");
    log.info(std::wstring(L"system protection: ") + (on ? L"enabled" : L"disabled") +
             L" on " + d + (rc == 0 ? L" - done" : L" - failed: " + trim(out)));
    return rc == 0 ? 0 : 3;
}

// ================= 5. Scheduled-tasks centre =================================
bool isTelemetryTask(const std::wstring& taskPath) {
    std::wstring p = lower(taskPath);
    static const wchar_t* kNeedles[] = {
        L"customer experience improvement", L"\\ceip\\", L"consolidator",
        L"usbceip", L"kernelceip", L"application experience", L"appraiser",
        L"programdataupdater", L"microsoft compatibility appraiser",
        L"devicecensus", L"diagnostic", L"telemetry", L"feedback",
        L"\\sqm", L"winsat", L"diskdiagnostic", L"family safety",
        L"maps\\mapsupdatetask", L"xblgamesave", L"autochk\\proxy",
    };
    for (const wchar_t* n : kNeedles)
        if (p.find(n) != std::wstring::npos) return true;
    return false;
}

std::vector<CentreRow> scanTasksCentre(const LogFn& log) {
    std::vector<CentreRow> rows;
    std::wstring out;
    int rc = runCapture2(toolQ2(L"schtasks.exe") + L" /query /fo CSV /v", out, log,
                         L"Task Scheduler enumeration");
    if (rc != 0) {
        log.warn(L"tasks: schtasks unavailable: " + trim(out));
        return rows;
    }
    // CSV header maps column names; parse quoted fields properly enough.
    auto parseCsv = [](const std::wstring& line) {
        std::vector<std::wstring> fields;
        std::wstring cur;
        bool inQ = false;
        for (size_t i = 0; i < line.size(); ++i) {
            wchar_t c = line[i];
            if (c == L'"') {
                if (inQ && i + 1 < line.size() && line[i + 1] == L'"') { cur += L'"'; ++i; }
                else inQ = !inQ;
            } else if (c == L',' && !inQ) {
                fields.push_back(cur);
                cur.clear();
            } else cur += c;
        }
        fields.push_back(cur);
        return fields;
    };
    std::map<std::wstring, int> col;
    int telemetry = 0;
    for (const auto& line : linesOf(out)) {
        auto f = parseCsv(line);
        if (!f.empty() && lower(trim(f[0])) == L"host name") {
            col.clear();
            for (int i = 0; i < (int)f.size(); ++i) col[lower(trim(f[i]))] = i;
            continue;
        }
        auto get = [&](const wchar_t* name) -> std::wstring {
            auto it = col.find(name);
            if (it == col.end() || it->second >= (int)f.size()) return L"";
            return trim(f[it->second]);
        };
        std::wstring task = get(L"taskname");
        if (task.empty()) continue;
        CentreRow r;
        r.id = task;
        bool tel = isTelemetryTask(task);
        if (tel) ++telemetry;
        r.c1 = (tel ? L"[telemetry] " : L"") + task;
        r.c2 = get(L"status");
        std::wstring state = get(L"scheduled task state");
        if (!state.empty()) r.c2 += L" / " + state;
        r.c3 = L"last " + get(L"last run time") + L" next " + get(L"next run time");
        r.c4 = get(L"task to run");
        r.detail = task + L"\nState: " + r.c2 + L"\n" + r.c3 + L"\nRuns: " + r.c4 +
                   (tel ? L"\nFlagged telemetry/CEIP - pre-ticked for one-click disable."
                        : L"");
        r.checked = tel && lower(state).find(L"disabled") == std::wstring::npos;
        rows.push_back(r);
        if (cancelRequested()) break;
    }
    std::sort(rows.begin(), rows.end(), [](const CentreRow& a, const CentreRow& b) {
        bool ta = isTelemetryTask(a.id), tb = isTelemetryTask(b.id);
        if (ta != tb) return ta > tb;
        return lower(a.id) < lower(b.id);
    });
    log.info(format(L"tasks centre: %d task(s), %d telemetry/CEIP flagged (pre-ticked)",
                    (int)rows.size(), telemetry));
    return rows;
}

int setTasksState(const std::vector<std::wstring>& ids, const std::wstring& modeIn,
                  bool dryRun, Journal* j, const LogFn& log) {
    std::wstring mode = lower(trim(modeIn));
    if (mode != L"disable" && mode != L"enable" && mode != L"run") {
        log.err(L"tasks: mode must be disable|enable|run");
        return 2;
    }
    if (ids.empty()) { log.warn(L"tasks " + mode + L": nothing ticked"); return 2; }
    std::wstring backupDir = dataDir() + L"\\task-backup-" + nowStamp();
    int done = 0, failed = 0;
    for (const auto& id : ids) {
        if (cancelRequested()) break;
        if (dryRun) {
            log.info(L"tasks " + mode + L" [dry-run]: would " + mode + L" " + id +
                     L" (XML backup first)");
            ++done;
            continue;
        }
        if (mode != L"run") {
            ensureDir(backupDir);
            std::wstring xml, leaf = id;
            for (auto& c : leaf) if (c == L'\\' || c == L'/') c = L'_';
            int rc = runCapture2(toolQ2(L"schtasks.exe") + L" /query /tn \"" + id +
                                     L"\" /xml",
                                 xml, log, L"task XML export");
            if (rc == 0 && !xml.empty())
                writeTextFileUtf8(backupDir + L"\\" + leaf + L".xml", xml);
        }
        std::wstring cmd = toolQ2(L"schtasks.exe") +
            (mode == L"run" ? L" /run /tn \"" + id + L"\""
                            : L" /change /tn \"" + id + L"\" " +
                                  (mode == L"disable" ? L"/disable" : L"/enable"));
        std::wstring out;
        int rc = runCapture2(cmd, out, log, L"Task Scheduler change");
        if (rc == 0) {
            ++done;
            if (j) j->add({L"taskstate", id, mode, backupDir, L""});
            log.info(L"tasks " + mode + L": " + id + L" - done");
        } else {
            ++failed;
            log.err(L"tasks " + mode + L": " + id + L" failed: " + trim(out));
        }
        yieldBetweenActions();
    }
    log.info(format(L"tasks %s: done=%d failed=%d%s", mode.c_str(), done, failed,
                    dryRun ? L" (dry-run)" : L""));
    if (!dryRun && mode != L"run") log.info(L"tasks: XML backups in " + backupDir);
    return failed ? 3 : 0;
}

// ================= 6. Firewall + hosts centre ================================
std::wstring backupHostsFile(const LogFn& log) {
    std::wstring src = hostsFilePath();
    std::wstring dir = dataDir() + L"\\hosts-backup";
    ensureDir(dir);
    std::wstring dst = dir + L"\\hosts-" + nowStamp() + L".bak";
    if (!copyFileSimple(src, dst)) {
        log.warn(L"hosts: backup copy failed (" + src + L")");
        return L"";
    }
    log.info(L"hosts: backup " + dst);
    return dst;
}

namespace {
struct HostsEntry { std::wstring ip, domain; bool managed = false; };
std::vector<HostsEntry> parseHosts(const std::wstring& text, int& dupes, int& conflicts) {
    std::vector<HostsEntry> out;
    std::map<std::wstring, std::wstring> seen;
    dupes = conflicts = 0;
    bool managed = false;
    for (const auto& line : linesOf(text)) {
        if (line.find(L"AtlasKit telemetry block (managed) >>>") != std::wstring::npos) {
            managed = true;
            continue;
        }
        if (line.find(L"AtlasKit telemetry block (managed) <<<") != std::wstring::npos) {
            managed = false;
            continue;
        }
        std::wstring t = trim(line);
        if (t.empty() || t[0] == L'#') continue;
        auto parts = split(t, L' ');
        std::vector<std::wstring> toks;
        for (const auto& p : parts)
            for (const auto& q : split(p, L'\t'))
                if (!trim(q).empty()) toks.push_back(trim(q));
        if (toks.size() < 2) continue;
        for (size_t i = 1; i < toks.size(); ++i) {
            if (toks[i][0] == L'#') break;
            std::wstring dom = lower(toks[i]);
            auto it = seen.find(dom);
            if (it != seen.end()) {
                if (it->second == toks[0]) ++dupes;
                else ++conflicts;
            } else seen[dom] = toks[0];
            out.push_back({toks[0], dom, managed});
        }
    }
    return out;
}
} // namespace

int auditHostsFile(const LogFn& log) {
    std::wstring path = hostsFilePath();
    std::wstring text = readTextFile(path);
    if (text.empty()) {
        log.warn(L"hosts audit: cannot read " + path);
        return 3;
    }
    int dupes = 0, conflicts = 0;
    auto entries = parseHosts(text, dupes, conflicts);
    int managed = 0;
    for (const auto& e : entries) if (e.managed) ++managed;
    log.info(format(L"hosts audit: %s - %d entr(ies), %d in AtlasKit telemetry block, "
                    L"%d duplicate(s), %d conflict(s) (same domain, different IP)",
                    path.c_str(), (int)entries.size(), managed, dupes, conflicts));
    log.info(managed > 0 ? L"hosts audit: telemetry-hosts block is ON"
                         : L"hosts audit: telemetry-hosts block is OFF (no managed entries)");
    return dupes + conflicts;
}

std::vector<CentreRow> scanFirewallHosts(const LogFn& log) {
    std::vector<CentreRow> rows;
    // AtlasKit-created block rules: context menu creates "Blocked: <exe>".
    std::wstring out;
    int rc = runCapture2(toolQ2(L"netsh.exe") +
                             L" advfirewall firewall show rule name=all dir=out",
                         out, log, L"Windows Firewall rule enumeration");
    int fwRules = 0, allowOut = 0, blockOut = 0;
    if (rc == 0) {
        std::wstring name, program, action, enabled;
        auto flush = [&]() {
            if (name.empty()) return;
            std::wstring la = lower(action);
            if (la.find(L"allow") != std::wstring::npos) ++allowOut;
            if (la.find(L"block") != std::wstring::npos) ++blockOut;
            if (iStartsWith(name, L"Blocked:") || iStartsWith(name, L"AtlasKit")) {
                ++fwRules;
                CentreRow r;
                r.id = L"fw:" + name;
                r.c1 = L"[firewall] " + name;
                r.c2 = action + L" / " + enabled;
                r.c3 = L"outbound block rule";
                r.c4 = program;
                r.detail = L"Rule: " + name + L"\nProgram: " + program +
                           L"\nAction: " + action + L" Enabled: " + enabled +
                           L"\nTick + Remove to delete this AtlasKit block rule.";
                rows.push_back(r);
            }
            name.clear(); program.clear(); action.clear(); enabled.clear();
        };
        for (const auto& line : linesOf(out)) {
            std::wstring t = trim(line);
            auto after = [&](const wchar_t* key) -> std::wstring {
                size_t p = t.find(L':');
                if (p == std::wstring::npos) return L"";
                if (lower(trim(t.substr(0, p))) != key) return L"";
                return trim(t.substr(p + 1));
            };
            std::wstring v;
            if (!(v = after(L"rule name")).empty()) { flush(); name = v; }
            else if (!(v = after(L"program")).empty()) program = v;
            else if (!(v = after(L"action")).empty()) action = v;
            else if (!(v = after(L"enabled")).empty()) enabled = v;
        }
        flush();
    } else {
        log.warn(L"firewall: netsh rule enumeration unavailable: " + trim(out));
    }
    log.info(format(L"firewall audit: %d AtlasKit block rule(s); outbound rules total: "
                    L"%d allow, %d block (summary only - allow rules are not listed)",
                    fwRules, allowOut, blockOut));
    // Hosts entries.
    std::wstring text = readTextFile(hostsFilePath());
    int dupes = 0, conflicts = 0;
    auto entries = parseHosts(text, dupes, conflicts);
    for (const auto& e : entries) {
        CentreRow r;
        r.id = L"hosts:" + e.domain;
        r.c1 = L"[hosts] " + e.domain;
        r.c2 = e.ip;
        r.c3 = e.managed ? L"AtlasKit telemetry block" : L"manual entry";
        r.c4 = hostsFilePath();
        r.detail = e.domain + L" -> " + e.ip +
                   (e.managed ? L"\nInside the AtlasKit managed telemetry block."
                              : L"\nManual hosts entry (not AtlasKit-managed).") +
                   L"\nTick + Remove deletes this line (hosts backed up first).";
        rows.push_back(r);
    }
    log.info(format(L"firewall+hosts centre: %d row(s); hosts %d entr(ies), %d dupe(s), "
                    L"%d conflict(s)", (int)rows.size(), (int)entries.size(), dupes, conflicts));
    return rows;
}

int removeFirewallRules(const std::vector<std::wstring>& names, bool dryRun,
                        Journal* j, const LogFn& log) {
    int done = 0, failed = 0;
    for (const auto& name : names) {
        if (cancelRequested()) break;
        if (dryRun) {
            log.info(L"firewall remove [dry-run]: would delete rule '" + name + L"'");
            ++done;
            continue;
        }
        std::wstring out;
        int rc = runCapture2(toolQ2(L"netsh.exe") +
                                 L" advfirewall firewall delete rule name=\"" + name + L"\"",
                             out, log, L"Windows Firewall rule delete");
        if (rc == 0) {
            ++done;
            if (j) j->add({L"fwrule-del", name, L"", L"", L""});
            log.info(L"firewall remove: '" + name + L"' deleted");
        } else {
            ++failed;
            log.err(L"firewall remove: '" + name + L"' failed: " + trim(out));
        }
    }
    log.info(format(L"firewall remove: done=%d failed=%d%s", done, failed,
                    dryRun ? L" (dry-run)" : L""));
    return failed ? 3 : 0;
}

int addFirewallBlock(const std::wstring& exePath, bool dryRun, Journal* j,
                     const LogFn& log) {
    std::wstring exe = trim(exePath);
    if (exe.empty() || !fileExists(exe)) {
        log.err(L"firewall block: exe not found: " + exe);
        return 2;
    }
    std::wstring rule = L"Blocked: " + exe;
    if (dryRun) {
        log.info(L"firewall block [dry-run]: would add outbound block rule '" + rule + L"'");
        return 0;
    }
    std::wstring out;
    int rc = runCapture2(toolQ2(L"netsh.exe") +
                             L" advfirewall firewall add rule name=\"" + rule +
                             L"\" dir=out action=block program=\"" + exe + L"\" enable=yes",
                         out, log, L"Windows Firewall rule add");
    if (rc == 0) {
        if (j) j->add({L"fwrule-add", rule, exe, L"", L""});
        log.info(L"firewall block: '" + rule + L"' added (outbound blocked)");
        return 0;
    }
    log.err(L"firewall block failed: " + trim(out));
    return 3;
}

int removeHostsDomains(const std::vector<std::wstring>& domains, bool dryRun,
                       Journal* j, const LogFn& log) {
    if (domains.empty()) return 2;
    if (dryRun) {
        for (const auto& d : domains)
            log.info(L"hosts remove [dry-run]: would remove " + d + L" (backup first)");
        return 0;
    }
    backupHostsFile(log);
    int done = 0, failed = 0;
    for (const auto& d : domains) {
        std::wstring status;
        // removeHostsEntry removes the managed-block line; manual lines are
        // removed by direct edit below when that does not apply.
        if (removeHostsEntry(d, L"0.0.0.0", status) || !hostsHasEntry(d)) {
            ++done;
            if (j) j->add({L"hosts-del", d, L"", L"", L""});
            log.info(L"hosts remove: " + d + L" removed");
            continue;
        }
        std::wstring path = hostsFilePath();
        std::wstring text = readTextFile(path);
        std::wstring kept;
        bool removed = false;
        for (const auto& line : split(text, L'\n')) {
            std::wstring t = trim(line);
            bool hit = false;
            if (!t.empty() && t[0] != L'#') {
                for (const auto& tok : split(t, L' '))
                    for (const auto& q : split(tok, L'\t'))
                        if (lower(trim(q)) == lower(d)) hit = true;
            }
            if (hit) { removed = true; continue; }
            kept += line + L"\n";
        }
        DWORD attrs = GetFileAttributesW(path.c_str());
        if (attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_READONLY))
            SetFileAttributesW(path.c_str(), attrs & ~FILE_ATTRIBUTE_READONLY);
        bool ok = removed && writeTextFileUtf8(path, kept);
        if (attrs != INVALID_FILE_ATTRIBUTES) SetFileAttributesW(path.c_str(), attrs);
        if (ok) {
            ++done;
            if (j) j->add({L"hosts-del", d, L"", L"", L""});
            log.info(L"hosts remove: " + d + L" removed (manual line)");
        } else {
            ++failed;
            log.err(L"hosts remove: " + d + L" failed (" + status + L")");
        }
    }
    log.info(format(L"hosts remove: done=%d failed=%d", done, failed));
    return failed ? 3 : 0;
}

// ================= 7. Disk space analyzer ====================================
namespace {
struct DiskItem { std::wstring path; ULONGLONG bytes = 0; bool isDir = false; };
void scanDiskTree(const std::wstring& dir, int depth, DiskScan& scan,
                  std::vector<DiskItem>& items,
                  std::map<std::wstring, ULONGLONG>& byExt,
                  ULONGLONG& dirBytes) {
    dirBytes = 0;
    if (depth > 32 || cancelRequested()) return;
    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileW((dir + L"\\*").c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        std::wstring name = fd.cFileName;
        if (name == L"." || name == L"..") continue;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) continue;
        std::wstring full = dir + L"\\" + name;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            ++scan.folders;
            ULONGLONG sub = 0;
            scanDiskTree(full, depth + 1, scan, items, byExt, sub);
            dirBytes += sub;
            if (depth <= 6) items.push_back({full, sub, true});
        } else {
            ULONGLONG sz = ((ULONGLONG)fd.nFileSizeHigh << 32) | fd.nFileSizeLow;
            ++scan.files;
            dirBytes += sz;
            items.push_back({full, sz, false});
            size_t dot = name.find_last_of(L'.');
            std::wstring ext = dot == std::wstring::npos ? L"(none)"
                                                         : lower(name.substr(dot));
            byExt[ext] += sz;
        }
        if ((scan.files & 1023) == 0) yieldBetweenActions();
    } while (FindNextFileW(h, &fd));
    FindClose(h);
}
} // namespace

DiskScan scanDiskUsage(const std::wstring& dirIn, const LogFn& log) {
    DiskScan scan;
    std::wstring dir = stripTrailingSlash(trim(dirIn));
    if (dir.empty() || !isDir(dir)) {
        log.err(L"disk-analyze: not a folder: " + dir);
        return scan;
    }
    log.info(L"disk-analyze: scanning " + dir + L" (worker thread, Cancel stops)...");
    ULONGLONG t0 = GetTickCount64();
    std::vector<DiskItem> items;
    std::map<std::wstring, ULONGLONG> byExt;
    ULONGLONG total = 0;
    scanDiskTree(dir, 0, scan, items, byExt, total);
    scan.totalBytes = total;
    std::sort(items.begin(), items.end(),
              [](const DiskItem& a, const DiskItem& b) { return a.bytes > b.bytes; });
    int shown = 0;
    for (const auto& it : items) {
        if (shown >= 100) break;
        // Skip folders that merely contain a bigger listed child at same size
        // is over-engineering; list both, sizes make the nesting obvious.
        CentreRow r;
        r.id = it.path;
        r.c1 = it.path;
        r.c2 = fmtBytes(it.bytes);
        r.c3 = it.isDir ? L"folder (recursive)" : L"file";
        r.c4 = format(L"%.1f%% of scan", total ? it.bytes * 100.0 / total : 0.0);
        r.bytes = it.bytes;
        r.detail = it.path + L"\n" + fmtBytes(it.bytes) + L" (" +
                   std::to_wstring(it.bytes) + L" bytes)" +
                   (it.isDir ? L"\nFolder total includes everything below it."
                             : L"\nTick + Delete sends it to the Recycle Bin where possible.");
        scan.rows.push_back(r);
        ++shown;
    }
    std::vector<std::pair<std::wstring, ULONGLONG>> exts(byExt.begin(), byExt.end());
    std::sort(exts.begin(), exts.end(),
              [](const auto& a, const auto& b) { return a.second > b.second; });
    int extShown = 0;
    for (const auto& e : exts) {
        if (extShown++ >= 15) break;
        CentreRow r;
        r.id = L"ext:" + e.first;
        r.c1 = L"[extension] " + e.first;
        r.c2 = fmtBytes(e.second);
        r.c3 = L"all files of this type";
        r.c4 = format(L"%.1f%% of scan", total ? e.second * 100.0 / total : 0.0);
        r.bytes = e.second;
        r.actionable = false;
        r.detail = L"Total for *" + e.first + L" under " + dir;
        scan.rows.push_back(r);
    }
    // Old large files: biggest files whose mtime is > 1 year old, from items.
    log.info(format(L"disk-analyze: %s total %s, %d file(s), %d folder(s), %llu ms%s",
                    dir.c_str(), fmtBytes(total).c_str(), scan.files, scan.folders,
                    (unsigned long long)(GetTickCount64() - t0),
                    cancelRequested() ? L" (CANCELLED - partial)" : L""));
    for (size_t i = 0; i < scan.rows.size() && i < 20; ++i)
        log.info(L"  " + scan.rows[i].c2 + L"  " + scan.rows[i].c1);
    return scan;
}

int deleteDiskItems(const std::vector<std::wstring>& paths, bool dryRun,
                    Journal* j, const LogFn& log) {
    int done = 0, failed = 0;
    for (const auto& p : paths) {
        if (cancelRequested()) break;
        if (iStartsWith(p, L"ext:")) continue;  // summary rows are not deletable
        std::wstring why;
        if (!pathAllowedForDelete(p, why)) {
            ++failed;
            log.err(L"disk delete refused: " + p + L" (" + why + L")");
            continue;
        }
        if (dryRun) {
            log.info(L"disk delete [dry-run]: would recycle " + p);
            ++done;
            continue;
        }
        std::wstring from = p + L'\0';
        SHFILEOPSTRUCTW op{};
        op.wFunc = FO_DELETE;
        op.pFrom = from.c_str();
        op.fFlags = FOF_ALLOWUNDO | FOF_NOCONFIRMATION | FOF_NOERRORUI | FOF_SILENT;
        int rc = SHFileOperationW(&op);
        if (rc == 0 && !op.fAnyOperationsAborted) {
            ++done;
            if (j) j->add({L"disk-del", p, L"recycle-bin", L"", L""});
            log.info(L"disk delete: recycled " + p);
        } else {
            ++failed;
            log.err(L"disk delete: " + p + L" failed (shell rc " + std::to_wstring(rc) + L")");
        }
        yieldBetweenActions();
    }
    log.info(format(L"disk delete: done=%d failed=%d%s", done, failed,
                    dryRun ? L" (dry-run)" : L""));
    return failed ? 3 : 0;
}

bool exportDiskReport(const DiskScan& scan, const std::wstring& dir,
                      const std::wstring& path, const LogFn& log) {
    std::wstring text = L"AtlasKit disk analysis - " + dir + L"\r\nTotal " +
                        fmtBytes(scan.totalBytes) + L" (" +
                        std::to_wstring(scan.totalBytes) + L" bytes), " +
                        std::to_wstring(scan.files) + L" files, " +
                        std::to_wstring(scan.folders) + L" folders\r\n\r\n";
    for (const auto& r : scan.rows)
        text += r.c2 + L"\t" + r.c3 + L"\t" + r.c1 + L"\r\n";
    bool ok = writeTextFileUtf8(path, text);
    log.info(L"disk-analyze report: " + path + (ok ? L" written" : L" FAILED"));
    return ok;
}

// ================= 8. Privacy dashboard + HTML report ========================
std::vector<CentreRow> scanPrivacyDashboard(const LogFn& log, int& scorePct) {
    SpyVerifyReport rep = runSpyVerify(false, log);
    int total = (int)rep.items.size();
    scorePct = total ? (rep.passed * 100) / total : 100;
    std::vector<CentreRow> rows;
    for (const auto& it : rep.items) {
        CentreRow r;
        r.id = it.fixHint;
        r.c1 = it.name;
        r.c2 = it.clean ? L"PASS" : (it.pendingReboot ? L"REBOOT" : L"LEAK");
        r.c3 = it.category;
        r.c4 = it.detail;
        r.checked = !it.clean && !it.pendingReboot;
        r.detail = it.category + L" - " + it.name + L"\n" + it.detail +
                   (it.fixHint.empty() ? L"" : L"\nFix: AtlasKit " + it.fixHint) +
                   L"\nTick leaks and use 'Apply fixing groups' to jump to the fix.";
        rows.push_back(r);
    }
    log.info(format(L"privacy dashboard: score %d%% (%d/%d checks pass, %d leak(s), "
                    L"%d pending reboot)", scorePct, rep.passed, total, rep.leaks,
                    rep.pendingReboot));
    return rows;
}

bool writeHtmlReport(const Manifest& m, const std::wstring& path, const LogFn& log) {
    LogFn quiet;
    quiet.sink = [](int, const std::wstring&) {};
    SpyVerifyReport rep = runSpyVerify(false, quiet);
    int total = (int)rep.items.size();
    int score = total ? (rep.passed * 100) / total : 100;
    Engine e(quiet);
    int verified = 0, mismatched = 0, unchecked = 0;
    std::vector<const Action*> mismatch;
    for (const auto& a : m.actions) {
        if (!a.usable()) continue;
        if (a.verify.empty()) { ++unchecked; continue; }
        std::wstring st;
        if (e.verify(a, st)) ++verified;
        else { ++mismatched; if (mismatch.size() < 200) mismatch.push_back(&a); }
        if (cancelRequested()) break;
    }
    std::wstring h;
    h += L"<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">\n";
    h += L"<title>AtlasKit report " AK_VERSION L"</title>\n";
    h += L"<style>body{font-family:Segoe UI,system-ui,sans-serif;background:#202020;"
         L"color:#e6e6e6;margin:2em}table{border-collapse:collapse}td,th{border:1px "
         L"solid #444;padding:4px 10px;text-align:left}.pass{color:#78c882}"
         L".leak{color:#e66e6e}.reboot{color:#e6b450}h1{font-size:1.4em}</style></head><body>\n";
    h += L"<h1>AtlasKit " AK_VERSION L" report</h1>\n";
    h += L"<p>by Shternware by Merkosoft - Software that shines.<br>Generated " +
         nowStamp() + L" (local). No data leaves this machine; this file is yours.</p>\n";
    h += format(L"<h2>Privacy score: %d%%</h2>\n<p>%d/%d checks pass, %d leak(s), "
                L"%d pending reboot.</p>\n",
                score, rep.passed, total, rep.leaks, rep.pendingReboot);
    h += L"<table><tr><th>Category</th><th>Check</th><th>Result</th><th>Detail</th>"
         L"<th>Fix</th></tr>\n";
    for (const auto& it : rep.items) {
        std::wstring cls = it.clean ? L"pass" : (it.pendingReboot ? L"reboot" : L"leak");
        std::wstring res = it.clean ? L"PASS" : (it.pendingReboot ? L"REBOOT" : L"LEAK");
        h += L"<tr><td>" + htmlEscape(it.category) + L"</td><td>" + htmlEscape(it.name) +
             L"</td><td class=\"" + cls + L"\">" + res + L"</td><td>" +
             htmlEscape(it.detail) + L"</td><td>" + htmlEscape(it.fixHint) +
             L"</td></tr>\n";
    }
    h += L"</table>\n";
    h += format(L"<h2>Manifest applied-state</h2>\n<p>%d group(s), %d action(s): "
                L"%d verify-holding, %d mismatched, %d without a check.</p>\n",
                (int)m.groups.size(), (int)m.actions.size(), verified, mismatched,
                unchecked);
    if (!mismatch.empty()) {
        h += L"<table><tr><th>Action</th><th>Group</th><th>Title</th></tr>\n";
        for (const Action* a : mismatch)
            h += L"<tr><td>" + htmlEscape(a->id) + L"</td><td>" + htmlEscape(a->group) +
                 L"</td><td>" + htmlEscape(a->title) + L"</td></tr>\n";
        h += L"</table>\n";
    }
    h += L"</body></html>\n";
    bool ok = writeTextFileUtf8(path, h);
    log.info(format(L"report-html: %s %s (privacy %d%%, verified=%d mismatched=%d)",
                    path.c_str(), ok ? L"written" : L"FAILED", score, verified, mismatched));
    return ok;
}


// ---- 9. Mark of the Web / no-scanning presets ------------------------------
bool isMotwToggleAction(const Action& a) {
    if (!a.usable()) return false;
    if (iStartsWith(a.id, L"shellpolicy.openfile.")) return true;
    if (iStartsWith(a.id, L"shellpolicy.motw.")) return true;
    if (iStartsWith(a.id, L"win11.openfile.")) return true;
    if (iStartsWith(a.id, L"office.openfile.")) return true;
    if (lower(a.group) == L"win11-openfile-warning" || lower(a.group) == L"office-openfile")
        return true;
    // elevate.conf equivalents (diffed, referenced not duplicated):
    if (a.group == L"elev.set-up-low-risk-files") return true;
    // Zones\3 1806 in elevate.conf: match by target, id is generated.
    if (a.kind == K_REG && a.regValue == L"1806" &&
        lower(a.regPath).find(L"internet settings\\zones\\3") != std::wstring::npos)
        return true;
    return false;
}

bool isCodesignPresetAction(const Action& a) {
    if (!a.usable()) return false;
    std::wstring g = lower(a.group);
    if (g == L"codesign-driver" || g == L"codesign-user") return true;
    // Curated existing signing/script actions referenced (not duplicated):
    if (iStartsWith(a.id, L"shellpolicy.ps.")) return true;
    if (iStartsWith(a.id, L"win11.openfile.sig.")) return true;
    std::wstring id = lower(a.id);
    if (id == L"shellpolicy.motw.zone2103" ||
        id == L"bcd.testsigning" ||
        id == L"bcd.nointegritychecks" ||
        id == L"bcd.flightsigning")
        return true;
    return false;
}

bool isNoscanPresetAction(const Action& a) {
    if (!a.usable()) return false;
    if (iStartsWith(a.group, L"noscan-")) return true;
    // Existing equivalents diffed out of noscan.conf as duplicate targets.
    static const wchar_t* kExisting[] = {
        L"anc.insecure.defender.realtime",
        L"dr.disableantivirusprotection.13", L"dr.disableantivirusprotection.11",
        L"defender.rt.scriptscan",
        L"dr.disableantivirusprotection.24", L"dr.disableantivirusprotection.25",
        L"dr.disabledefenderpolicies.2", L"dr.disabledefenderpolicies.87",
        L"dr.disabledefenderpolicies.86", L"dr.disabledefenderpolicies.65",
        L"dr.disabledefenderpolicies.69", L"dr.disabledefenderpolicies.66",
        L"dr.disabledefenderpolicies.96",
        L"dr.disabledefenderandsecuritycenternotifications.9",
        L"anc.insecure.smartscreen",
        L"elev.disable-activity-feed.989", L"elev.disable-activity-feed.988",
        L"elev.disable-activity-feed.987",
        L"atlasos.privacy.cloud.disallow.clipboard.sync.1",
        L"elev.input-telemetry.999", L"elev.disable-windows-update.1297",
        L"elev.disable-app-launch-tracking.995",
        L"atlasos.privacy.search.settings.2", L"atlasos.privacy.search.settings.4",
        L"ai.search.cortana",
        L"elev.disable-location-and-sensors.980",
        L"elev.disable-location-and-sensors.975",
        L"elev.disable-windows-update.1283",
        L"elev.disable-telemetry-improve-privacy.905",
        L"elev.do-not-use-diagnostic-data-for-tailored-experiences.951",
        L"elev.disable-cloud-content.1104",
        L"atlasos.qol.disable.windows.spotlight.1",
        L"ai.recall.policy", L"ai.copilot.policy",
        L"elev.windows-error-reporting.924",
        L"elev.disable-startup-event-loggers.885",
        L"elev.disable-startup-event-loggers.859",
        L"elev.disable-advertising-info.991",
        L"elev.disable-website-access-to-language-list.918",
        L"ai.appprivacy.generativeai",
        L"w10t.system.smartscreen.edge.policy",
        L"w10t.system.smartscreen.edge.pua",
        L"win11.edge.shopping", L"win11.edge.collections",
        L"ai.edge.sidebar", L"win11.edge.startupboost",
    };
    for (const wchar_t* e : kExisting) if (a.id == e) return true;
    return false;
}

namespace {
struct MotwStats { int scanned = 0, tagged = 0, stripped = 0, failed = 0; };
bool hasZoneStream(const std::wstring& p) {
    DWORD a = GetFileAttributesW((p + L":Zone.Identifier").c_str());
    return a != INVALID_FILE_ATTRIBUTES;
}
void stripMotwOne(const std::wstring& p, bool dryRun, Journal* j,
                  const LogFn& log, MotwStats& st) {
    ++st.scanned;
    if (!hasZoneStream(p)) return;
    ++st.tagged;
    if (dryRun) {
        log.info(L"  dry-run: would strip Zone.Identifier from " + p);
        return;
    }
    if (DeleteFileW((p + L":Zone.Identifier").c_str())) {
        ++st.stripped;
        if (j) j->add({L"motw-strip", p, L"Zone.Identifier", L"not-undoable", L""});
        log.info(L"  stripped Zone.Identifier: " + p);
    } else {
        ++st.failed;
        log.err(L"  FAIL strip " + p + L": " + strerr(GetLastError()));
    }
}
void stripMotwWalk(const std::wstring& dir, bool dryRun, Journal* j,
                   const LogFn& log, MotwStats& st, ULONGLONG& lastBeat) {
    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileW((dir + L"\\*").c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        if (cancelRequested()) break;
        std::wstring name = fd.cFileName;
        if (name == L"." || name == L"..") continue;
        std::wstring p = dir + L"\\" + name;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT))
                stripMotwWalk(p, dryRun, j, log, st, lastBeat);
        } else {
            stripMotwOne(p, dryRun, j, log, st);
        }
        ULONGLONG now = GetTickCount64();
        if (now - lastBeat > 10000) {
            lastBeat = now;
            log.info(format(L"strip-motw: still scanning %s (%d scanned, %d tagged)",
                            dir.c_str(), st.scanned, st.tagged));
            yieldBetweenActions();
        }
    } while (FindNextFileW(h, &fd));
    FindClose(h);
}
} // namespace

int stripMotw(const std::wstring& path, bool recursive, bool dryRun,
              Journal* j, const LogFn& log) {
    lowerThreadPriority();
    std::wstring p = stripTrailingSlash(path);
    DWORD attr = GetFileAttributesW(p.c_str());
    if (attr == INVALID_FILE_ATTRIBUTES) {
        log.err(L"strip-motw: not found: " + p);
        return 2;
    }
    log.warn(L"strip-motw: removing Zone.Identifier (Mark of the Web) is NOT "
             L"undoable - SmartScreen/Office lose the origin signal for these files.");
    MotwStats st;
    ULONGLONG beat = GetTickCount64();
    if (attr & FILE_ATTRIBUTE_DIRECTORY) {
        if (!recursive) {
            log.info(L"strip-motw: folder given without --recursive; "
                     L"scanning top level only");
            WIN32_FIND_DATAW fd{};
            HANDLE h = FindFirstFileW((p + L"\\*").c_str(), &fd);
            if (h != INVALID_HANDLE_VALUE) {
                do {
                    std::wstring name = fd.cFileName;
                    if (name == L"." || name == L"..") continue;
                    if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY))
                        stripMotwOne(p + L"\\" + name, dryRun, j, log, st);
                } while (FindNextFileW(h, &fd) && !cancelRequested());
                FindClose(h);
            }
        } else {
            stripMotwWalk(p, dryRun, j, log, st, beat);
        }
    } else {
        stripMotwOne(p, dryRun, j, log, st);
    }
    if (cancelRequested()) log.warn(L"strip-motw: cancelled");
    log.info(format(L"strip-motw: scanned=%d tagged=%d stripped=%d failed=%d%s",
                    st.scanned, st.tagged, st.stripped, st.failed,
                    dryRun ? L" (dry-run, nothing removed)" : L""));
    return st.failed ? 3 : 0;
}

} // namespace ak
