// See centres5.h. Clean-room documented Windows behaviour only.
#include "centres5.h"
#include "centres2.h"
#include "deferred.h"
#include "runner.h"
#include <algorithm>
#include <cstdio>
#include <map>
#include <set>
#include <lm.h>
#include <winevt.h>

namespace ak {
namespace {

CentreRow row5(const std::wstring& id, const std::wstring& c1, const std::wstring& c2,
               const std::wstring& c3, const std::wstring& c4, bool actionable = true) {
    CentreRow r;
    r.id = id; r.c1 = c1; r.c2 = c2; r.c3 = c3; r.c4 = c4; r.actionable = actionable;
    r.detail = c4;
    return r;
}
std::wstring q5(const std::wstring& s) {
    std::wstring o = L"\"";
    for (wchar_t c : s) { if (c == L'"') o += L"\\\""; else o += c; }
    return o + L"\"";
}
std::wstring tool5(const wchar_t* exe) {
    return q5(nativeSystemDir() + L"\\" + exe);
}
// Hidden child, captured output, cancel + heartbeat (centres4 pattern).
int runCap5(const std::wstring& cmdLine, std::wstring& out, const LogFn& log,
            const std::wstring& label) {
    out.clear();
    SECURITY_ATTRIBUTES sa{}; sa.nLength = sizeof(sa); sa.bInheritHandle = TRUE;
    HANDLE rd = nullptr, wr = nullptr;
    if (!CreatePipe(&rd, &wr, &sa, 0)) return -1;
    SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);
    STARTUPINFOW si{}; si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    si.hStdOutput = wr; si.hStdError = wr;
    si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
    std::vector<wchar_t> buf(cmdLine.begin(), cmdLine.end()); buf.push_back(0);
    PROCESS_INFORMATION pi{};
    BOOL started = CreateProcessW(nullptr, buf.data(), nullptr, nullptr, TRUE,
                                  CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi);
    CloseHandle(wr);
    if (!started) { CloseHandle(rd); return -1; }
    std::string bytes;
    ULONGLONG t0 = GetTickCount64(), lastBeat = t0;
    DWORD code = 1;
    for (;;) {
        DWORD avail = 0;
        if (PeekNamedPipe(rd, nullptr, 0, nullptr, &avail, nullptr) && avail) {
            char tmp[4096]; DWORD got = 0;
            if (ReadFile(rd, tmp, sizeof(tmp), &got, nullptr) && got)
                bytes.append(tmp, got);
        }
        DWORD wait = WaitForSingleObject(pi.hProcess, 200);
        ULONGLONG now = GetTickCount64();
        if (now - lastBeat > 10000) {
            lastBeat = now;
            log.info(format(L"%s: still running (%llu s, Cancel stops it)",
                            label.c_str(), (unsigned long long)((now - t0) / 1000)));
            runLogNote(L"heartbeat: " + label);
        }
        if (cancelRequested()) { TerminateProcess(pi.hProcess, 2); break; }
        if (wait == WAIT_OBJECT_0) {
            for (;;) {
                char tmp[4096]; DWORD got = 0;
                if (!ReadFile(rd, tmp, sizeof(tmp), &got, nullptr) || !got) break;
                bytes.append(tmp, got);
            }
            break;
        }
    }
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess); CloseHandle(rd);
    if (bytes.size() >= 2 && (unsigned char)bytes[0] == 0xFF &&
        (unsigned char)bytes[1] == 0xFE) {
        out.assign((const wchar_t*)(bytes.data() + 2),
                   (bytes.size() - 2) / sizeof(wchar_t));
    } else if (!bytes.empty()) {
        int need = MultiByteToWideChar(CP_OEMCP, 0, bytes.data(),
                                       (int)bytes.size(), nullptr, 0);
        if (need > 0) {
            out.resize(need);
            MultiByteToWideChar(CP_OEMCP, 0, bytes.data(), (int)bytes.size(),
                                out.data(), need);
        }
    }
    return (int)code;
}
void logOut5(const std::wstring& out, const LogFn& log, int maxLines = 30) {
    auto lines = split(out, L'\n');
    int total = 0;
    for (auto& l : lines) if (!trim(l).empty()) ++total;
    int skip = total > maxLines ? total - maxLines : 0;
    for (auto& l : lines) {
        std::wstring t = trim(l);
        if (t.empty()) continue;
        if (skip > 0) { --skip; continue; }
        log.info(L"  " + t);
    }
}
// Write-ahead step wrapper for centre mutations (audit: log before mutation).
int step5(const std::wstring& id, const std::wstring& title,
          const std::wstring& target, Journal* j, const std::wstring& journalKind,
          const std::function<int()>& fn, const LogFn& log) {
    runLogStepStart(id, title, target);
    if (j && !journalKind.empty()) {
        JournalEntry e; e.kind = journalKind; e.a = id; e.b = target;
        e.c = L"intent"; j->add(e); j->flush();
    }
    ULONGLONG t0 = GetTickCount64();
    int rc = fn();
    runLogStepDone(id, rc == 0, GetTickCount64() - t0,
                   rc == 0 ? L"ok" : format(L"rc=%d", rc));
    if (rc != 0) log.warn(title + format(L": rc=%d", rc));
    return rc;
}
bool regDword5(HKEY root, const std::wstring& path, const std::wstring& name,
               DWORD& v) {
    HKEY hk = nullptr;
    if (RegOpenKeyExW(root, path.c_str(), 0, KEY_READ, &hk) != ERROR_SUCCESS)
        return false;
    DWORD type = 0, sz = sizeof(v);
    LONG rc = RegQueryValueExW(hk, name.c_str(), nullptr, &type,
                               (BYTE*)&v, &sz);
    RegCloseKey(hk);
    return rc == ERROR_SUCCESS && type == REG_DWORD;
}
std::wstring regStr5(HKEY root, const std::wstring& path,
                     const std::wstring& name) {
    HKEY hk = nullptr;
    if (RegOpenKeyExW(root, path.c_str(), 0, KEY_READ, &hk) != ERROR_SUCCESS)
        return L"";
    wchar_t buf[1024] = {0}; DWORD sz = sizeof(buf), type = 0;
    LONG rc = RegQueryValueExW(hk, name.c_str(), nullptr, &type,
                               (BYTE*)buf, &sz);
    RegCloseKey(hk);
    return rc == ERROR_SUCCESS ? std::wstring(buf) : L"";
}
bool regSetDword5(HKEY root, const std::wstring& path, const std::wstring& name,
                  DWORD v, Journal* j, const std::wstring& id) {
    DWORD old = 0; bool had = regDword5(root, path, name, old);
    if (j) {
        JournalEntry e; e.kind = L"reg";
        e.a = (root == HKEY_LOCAL_MACHINE ? L"HKLM\\" : L"HKCU\\") + path;
        e.b = name; e.c = had ? std::to_wstring(old) : L"(absent)";
        e.d = id; j->add(e); j->flush();
    }
    HKEY hk = nullptr;
    if (RegCreateKeyExW(root, path.c_str(), 0, nullptr, 0, KEY_WRITE, nullptr,
                        &hk, nullptr) != ERROR_SUCCESS)
        return false;
    LONG rc = RegSetValueExW(hk, name.c_str(), 0, REG_DWORD,
                             (const BYTE*)&v, sizeof(v));
    RegCloseKey(hk);
    return rc == ERROR_SUCCESS;
}
std::wstring company5(const std::wstring& path) {
    DWORD h = 0; DWORD sz = GetFileVersionInfoSizeW(path.c_str(), &h);
    if (!sz) return L"";
    std::vector<BYTE> buf(sz);
    if (!GetFileVersionInfoW(path.c_str(), 0, sz, buf.data())) return L"";
    struct Lang { WORD lang, cp; }* langs = nullptr; UINT len = 0;
    if (!VerQueryValueW(buf.data(), L"\\VarFileInfo\\Translation",
                        (void**)&langs, &len) || !len)
        return L"";
    wchar_t sub[128];
    swprintf(sub, 128, L"\\StringFileInfo\\%04x%04x\\CompanyName",
             langs[0].lang, langs[0].cp);
    wchar_t* val = nullptr;
    if (!VerQueryValueW(buf.data(), sub, (void**)&val, &len) || !val) return L"";
    return val;
}
ULONGLONG dirSize5(const std::wstring& dir, int depth = 0) {
    if (depth > 6 || cancelRequested()) return 0;
    ULONGLONG total = 0;
    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileW((dir + L"\\*").c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return 0;
    do {
        std::wstring n = fd.cFileName;
        if (n == L"." || n == L"..") continue;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) continue;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)
            total += dirSize5(dir + L"\\" + n, depth + 1);
        else
            total += ((ULONGLONG)fd.nFileSizeHigh << 32) | fd.nFileSizeLow;
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    return total;
}
bool writeText5(const std::wstring& path, const std::wstring& text) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr,
                           CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    int need = WideCharToMultiByte(CP_UTF8, 0, text.data(), (int)text.size(),
                                   nullptr, 0, nullptr, nullptr);
    std::string b(need > 0 ? need : 0, 0);
    if (need > 0)
        WideCharToMultiByte(CP_UTF8, 0, text.data(), (int)text.size(),
                            b.data(), need, nullptr, nullptr);
    DWORD wrote = 0;
    bool ok = WriteFile(h, b.data(), (DWORD)b.size(), &wrote, nullptr) != FALSE;
    FlushFileBuffers(h);
    CloseHandle(h);
    return ok;
}
std::wstring readText5(const std::wstring& path) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return L"";
    std::string bytes; char tmp[8192]; DWORD got = 0;
    while (ReadFile(h, tmp, sizeof(tmp), &got, nullptr) && got)
        bytes.append(tmp, got);
    CloseHandle(h);
    if (bytes.size() >= 2 && (unsigned char)bytes[0] == 0xFF &&
        (unsigned char)bytes[1] == 0xFE)
        return std::wstring((const wchar_t*)(bytes.data() + 2),
                            (bytes.size() - 2) / sizeof(wchar_t));
    int need = MultiByteToWideChar(CP_UTF8, 0, bytes.data(),
                                   (int)bytes.size(), nullptr, 0);
    std::wstring out(need > 0 ? need : 0, 0);
    if (need > 0)
        MultiByteToWideChar(CP_UTF8, 0, bytes.data(), (int)bytes.size(),
                            out.data(), need);
    return out;
}
std::wstring dismExe5() {
    std::wstring p = nativeSystemDir() + L"\\dism.exe";
    return fileExists(p) ? p : L"";
}
} // namespace

// ---- purge-disabled GUI data + deferred queue ------------------------------
std::vector<CentreRow> scanPurgeDisabled(bool includeMicrosoft, const LogFn& log) {
    std::vector<CentreRow> rows;
    HKEY hk = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services",
                      0, KEY_READ, &hk) != ERROR_SUCCESS) {
        log.warn(L"purge-disabled: cannot enumerate services");
        return rows;
    }
    std::vector<std::wstring> names;
    wchar_t nm[512]; DWORD idx = 0, nl = 512;
    while (RegEnumKeyExW(hk, idx++, nm, &nl, nullptr, nullptr, nullptr,
                         nullptr) == ERROR_SUCCESS) {
        names.push_back(nm); nl = 512;
    }
    RegCloseKey(hk);
    wchar_t winDir[MAX_PATH] = {0};
    GetWindowsDirectoryW(winDir, MAX_PATH);
    for (const auto& n : names) {
        std::wstring key = L"SYSTEM\\CurrentControlSet\\Services\\" + n;
        DWORD start = 0, type = 0;
        if (!regDword5(HKEY_LOCAL_MACHINE, key, L"Start", start) || start != 4)
            continue;
        regDword5(HKEY_LOCAL_MACHINE, key, L"Type", type);
        bool isDriver = (type == 1 || type == 2);
        std::wstring image = regStr5(HKEY_LOCAL_MACHINE, key, L"ImagePath");
        std::wstring display = regStr5(HKEY_LOCAL_MACHINE, key, L"DisplayName");
        bool excluded = isBootCriticalService(n);
        std::wstring comp = image.empty() ? L"" : company5(image);
        bool ms = lower(comp).find(L"microsoft") != std::wstring::npos ||
                  lower(image).find(lower(winDir)) != std::wstring::npos;
        CentreRow r = row5(
            n, isDriver ? L"driver/filter" : L"service", n,
            excluded ? L"EXCLUDED boot-critical"
                     : ms ? L"Microsoft (unticked)" : L"disabled",
            (display.empty() ? n : display) + L"  image=" +
                (image.empty() ? L"(none)" : image) +
                L"  removal: two-phase post-boot, quarantine kept",
            !excluded);
        r.checked = !excluded && (!ms || includeMicrosoft);
        rows.push_back(r);
    }
    std::sort(rows.begin(), rows.end(),
              [](const CentreRow& a, const CentreRow& b) { return a.id < b.id; });
    log.info(format(L"purge-disabled: %d disabled record(s); tick, then Stage. "
                    L"Boot-critical excluded, Microsoft unticked by default.",
                    (int)rows.size()));
    return rows;
}
int stagePurgeDisabledIds(const std::vector<std::wstring>& names, Journal* j,
                          const LogFn& log) {
    if (names.empty()) { log.warn(L"purge-disabled: nothing ticked"); return 2; }
    Journal local; std::wstring jpath;
    if (!j) {
        std::wstring jdir = dataDir() + L"\\journal"; ensureDir(jdir);
        jpath = newJournalPath(jdir);
        if (!local.open(jpath)) { log.err(L"cannot create journal"); return 2; }
        j = &local;
    } else {
        jpath = j->path();
    }
    int staged = 0, failed = 0;
    for (const auto& n : names) {
        if (isBootCriticalService(n)) {
            log.warn(L"purge-disabled: " + n + L" is boot-critical, refused");
            ++failed; continue;
        }
        Action a; a.id = L"purge-disabled." + lower(n);
        a.kind = K_REGKEY; a.tier = TIER_RED; a.boot = BOOT_RISKY;
        a.regPath = L"HKLM\\SYSTEM\\CurrentControlSet\\Services\\" + n;
        std::wstring status;
        int rc = step5(a.id, L"Stage purge-disabled " + n, a.regPath, nullptr,
                       L"", [&]() {
                           return stageDeferred(a, *j, jpath, status) ? 0 : 3;
                       }, log);
        log.info(L"purge-disabled: " + n + L" - " + status);
        rc == 0 ? ++staged : ++failed;
    }
    if (j == &local) local.close();
    log.info(format(L"purge-disabled: %d staged two-phase, %d failed. Reboot "
                    L"to finish; undo staging: Deferred queue > Cancel.",
                    staged, failed));
    return failed ? 3 : 0;
}
std::vector<CentreRow> scanDeferredQueue(const LogFn& log) {
    std::vector<CentreRow> rows;
    for (const auto& e : deferredEntries()) {
        rows.push_back(row5(e.actionId, e.kind, e.target,
                            L"phase 1 done (disabled) - removes post-boot",
                            L"staged " + e.stamp + L"  " + e.detail +
                                L"  journal=" + e.journalPath));
    }
    if (rows.empty())
        rows.push_back(row5(L"", L"queue", L"(empty)", L"nothing staged",
                            L"Stage driver/filter removal from Drivers, "
                            L"Purge-disabled, or a red preset.", false));
    log.info(format(L"deferred queue: %d item(s) awaiting reboot verification",
                    (int)deferredEntries().size()));
    return rows;
}

// ---- install.wim offline servicing -----------------------------------------
std::vector<CentreRow> scanWimCentre(const std::wstring& wimPath, const LogFn& log) {
    std::vector<CentreRow> rows;
    std::wstring dism = dismExe5();
    if (dism.empty()) {
        rows.push_back(row5(L"", L"DISM", L"not found", L"unavailable",
                            L"dism.exe missing (Wine/minimal image). WIM "
                            L"servicing needs real Windows DISM.", false));
        log.warn(L"wim: dism.exe not found - honestly unavailable here");
        return rows;
    }
    if (wimPath.empty() || !fileExists(wimPath)) {
        rows.push_back(row5(L"", L"WIM", wimPath.empty() ? L"(no path)" : wimPath,
                            L"not found",
                            L"Pass --wim list PATH\\install.wim (or .esd).", false));
        return rows;
    }
    std::wstring out;
    int rc = runCap5(q5(dism) + L" /English /Get-WimInfo /WimFile:" + q5(wimPath),
                     out, log, L"DISM Get-WimInfo");
    std::wstring index, name, size;
    auto flush = [&]() {
        if (!index.empty())
            rows.push_back(row5(L"wim:" + index, L"index " + index, name, size,
                                wimPath));
        index.clear(); name.clear(); size.clear();
    };
    for (auto& raw : split(out, L'\n')) {
        std::wstring t = trim(raw);
        if (t.rfind(L"Index :", 0) == 0) { flush(); index = trim(t.substr(7)); }
        else if (t.rfind(L"Name :", 0) == 0) name = trim(t.substr(6));
        else if (t.rfind(L"Size :", 0) == 0) size = trim(t.substr(6));
    }
    flush();
    if (rows.empty()) {
        logOut5(out, log);
        rows.push_back(row5(L"", L"WIM", wimPath, format(L"DISM rc=%d", rc),
                            L"No indexes parsed - see log.", false));
    }
    return rows;
}
int wimCentreAction(const Manifest& m, const std::wstring& mode,
                    const std::vector<std::wstring>& args, bool dryRun,
                    bool assumeYes, Journal* j, const LogFn& log) {
    std::wstring dism = dismExe5();
    if (mode == L"list") {
        if (args.empty()) { log.err(L"--wim list needs install.wim path"); return 2; }
        for (const auto& r : scanWimCentre(args[0], log))
            log.info(format(L"  [%-10s] %-34s %-24s %s", r.c1.c_str(),
                            r.c2.c_str(), r.c3.c_str(), r.c4.c_str()));
        return dism.empty() ? 3 : 0;
    }
    if (dism.empty()) {
        log.err(L"wim: dism.exe not found on this system (Wine/minimal) - "
                L"mount/apply/unmount/export need real Windows DISM; nothing done");
        return 3;
    }
    auto dismRun = [&](const std::wstring& label, const std::wstring& cmd) {
        if (dryRun) { log.info(L"wim dry-run: " + cmd); return 0; }
        return step5(L"wim." + mode, label, cmd, j, L"run", [&]() {
            std::wstring out;
            int rc = runCap5(cmd, out, log, label);
            logOut5(out, log);
            return rc == 0 ? 0 : 3;
        }, log);
    };
    if (mode == L"mount") {
        if (args.size() < 3) { log.err(L"--wim mount WIM INDEX DIR"); return 2; }
        if (!dryRun) ensureDir(args[2]);
        return dismRun(L"DISM mount image",
                       q5(dism) + L" /English /Mount-Wim /WimFile:" + q5(args[0]) +
                           L" /Index:" + args[1] + L" /MountDir:" + q5(args[2]));
    }
    if (mode == L"unmount") {
        if (args.size() < 2 || (lower(args[1]) != L"commit" &&
                                lower(args[1]) != L"discard")) {
            log.err(L"--wim unmount DIR commit|discard (explicit, no default)");
            return 2;
        }
        if (!dryRun && !assumeYes) {
            log.err(L"wim unmount needs --yes (commit writes the image; "
                    L"discard throws changes away)");
            return 2;
        }
        return dismRun(L"DISM unmount image",
                       q5(dism) + L" /English /Unmount-Wim /MountDir:" +
                           q5(args[0]) +
                           (lower(args[1]) == L"commit" ? L" /Commit" : L" /Discard"));
    }
    if (mode == L"export") {
        if (args.size() < 3) { log.err(L"--wim export WIM INDEX OUT.wim"); return 2; }
        return dismRun(L"DISM export image",
                       q5(dism) + L" /English /Export-Image /SourceImageFile:" +
                           q5(args[0]) + L" /SourceIndex:" + args[1] +
                           L" /DestinationImageFile:" + q5(args[2]) +
                           L" /Compress:max /CheckIntegrity");
    }
    if (mode == L"apply") {
        if (args.empty()) {
            log.err(L"--wim apply MOUNTDIR [group-or-action ids...] [--dry-run]");
            return 2;
        }
        std::set<std::wstring> want;
        for (size_t i = 1; i < args.size(); ++i) want.insert(lower(args[i]));
        std::vector<const Action*> sel;
        for (const auto& a : m.actions) {
            if (!a.usable()) continue;
            if (want.empty() ? a.defaultOn
                             : want.count(lower(a.group)) ||
                                   want.count(lower(a.id)))
                sel.push_back(&a);
        }
        if (sel.empty()) { log.err(L"wim apply: nothing selected"); return 2; }
        log.info(format(L"wim apply: %d action(s) into mounted image %s via "
                        L"offline engine (%s)", (int)sel.size(), args[0].c_str(),
                        dryRun ? L"dry-run" : L"apply"));
        return offlineApply(m, sel, args[0], dryRun, assumeYes, j, log);
    }
    log.err(L"--wim takes list|mount|apply|unmount|export");
    return 2;
}

// ---- driver store ------------------------------------------------------------
struct DrvPkg {
    std::wstring published, original, provider, version, date, signer;
};
std::vector<DrvPkg> parseDriverStore(const LogFn& log) {
    std::vector<DrvPkg> pkgs;
    std::wstring pnputil = nativeSystemDir() + L"\\pnputil.exe";
    if (!fileExists(pnputil)) {
        log.warn(L"driverstore: pnputil.exe not found (Wine/minimal)");
        return pkgs;
    }
    std::wstring out;
    int rc = runCap5(q5(pnputil) + L" /enum-drivers", out, log,
                     L"pnputil enum-drivers");
    DrvPkg cur; bool have = false;
    auto flush = [&]() { if (have && !cur.published.empty()) pkgs.push_back(cur);
                          cur = DrvPkg{}; have = false; };
    for (auto& raw : split(out, L'\n')) {
        std::wstring t = trim(raw);
        auto after = [&](const wchar_t* key) -> std::wstring {
            size_t p = t.find(L':');
            if (p == std::wstring::npos) return L"";
            if (lower(trim(t.substr(0, p))) == lower(key))
                return trim(t.substr(p + 1));
            return L"";
        };
        std::wstring v;
        if (!(v = after(L"Published Name")).empty()) {
            flush(); cur.published = v; have = true;
        } else if (!(v = after(L"Original Name")).empty()) cur.original = v;
        else if (!(v = after(L"Provider Name")).empty()) cur.provider = v;
        else if (!(v = after(L"Driver Version")).empty()) {
            cur.version = v;
            size_t sp = v.find(L' ');
            if (sp != std::wstring::npos) {
                cur.date = v.substr(0, sp);
                cur.version = trim(v.substr(sp + 1));
            }
        } else if (!(v = after(L"Signer Name")).empty()) cur.signer = v;
    }
    flush();
    if (pkgs.empty() && rc != 0) logOut5(out, log, 15);
    return pkgs;
}
std::vector<CentreRow> scanDriverStore(const LogFn& log) {
    std::vector<CentreRow> rows;
    auto pkgs = parseDriverStore(log);
    std::map<std::wstring, int> counts;
    for (const auto& p : pkgs) counts[lower(p.original)]++;
    for (const auto& p : pkgs) {
        int dup = counts[lower(p.original)];
        CentreRow r = row5(p.published, p.published,
                           p.original + (dup > 1 ? format(L"  (%d versions)", dup)
                                                  : L""),
                           p.version + L"  " + p.date,
                           p.provider + L"  signer=" +
                               (p.signer.empty() ? L"?" : p.signer) +
                               (dup > 1 ? L"  older duplicates are delete-old "
                                          L"candidates (tick manually)"
                                        : L""));
        r.checked = false;  // never pre-tick driver-store deletion
        rows.push_back(r);
    }
    if (rows.empty())
        rows.push_back(row5(L"", L"driver store", L"(none parsed)", L"",
                            L"pnputil unavailable or empty store.", false));
    log.info(format(L"driverstore: %d package(s)", (int)pkgs.size()));
    return rows;
}
int driverStoreAction(const std::wstring& mode,
                      const std::vector<std::wstring>& args, bool dryRun,
                      bool assumeYes, Journal* j, const LogFn& log) {
    std::wstring pnputil = nativeSystemDir() + L"\\pnputil.exe";
    if (!fileExists(pnputil)) {
        log.err(L"driverstore: pnputil.exe not found - nothing done");
        return 3;
    }
    if (mode == L"export") {
        if (args.empty()) { log.err(L"--driverstore export DIR"); return 2; }
        if (dryRun) {
            log.info(L"driverstore dry-run: pnputil /export-driver * " + args[0]);
            return 0;
        }
        ensureDir(args[0]);
        return step5(L"driverstore.export", L"Export driver store", args[0], j,
                     L"run", [&]() {
                         std::wstring out;
                         int rc = runCap5(q5(pnputil) + L" /export-driver * " +
                                              q5(args[0]),
                                          out, log, L"pnputil export-driver");
                         logOut5(out, log);
                         return rc == 0 ? 0 : 3;
                     }, log);
    }
    if (mode == L"delete-old") {
        if (args.empty()) {
            log.err(L"--driverstore delete-old oemXX.inf [...] (tick in GUI or "
                    L"name packages; scan first)");
            return 2;
        }
        if (!dryRun && !assumeYes) {
            log.err(L"driverstore delete-old needs --yes. Packages in use are "
                    L"refused by pnputil (no /force is ever passed). Export "
                    L"first: --driverstore export DIR");
            return 2;
        }
        int failed = 0;
        for (const auto& inf : args) {
            std::wstring low = lower(inf);
            if (low.rfind(L"oem", 0) != 0 ||
                low.find(L".inf") == std::wstring::npos) {
                log.warn(L"driverstore: refusing non-oem package name " + inf);
                ++failed; continue;
            }
            if (dryRun) {
                log.info(L"driverstore dry-run: pnputil /delete-driver " + inf +
                         L" /uninstall");
                continue;
            }
            int rc = step5(L"driverstore.delete." + low,
                           L"Delete driver package " + inf, inf, j, L"run",
                           [&]() {
                               std::wstring out;
                               int r = runCap5(q5(pnputil) +
                                                   L" /delete-driver " +
                                                   q5(inf) + L" /uninstall",
                                               out, log,
                                               L"pnputil delete-driver");
                               logOut5(out, log, 10);
                               return r == 0 ? 0 : 3;
                           }, log);
            if (rc) ++failed;
        }
        return failed ? 3 : 0;
    }
    log.err(L"--driverstore takes list|export|delete-old");
    return 2;
}

// ---- component store ---------------------------------------------------------
std::vector<CentreRow> scanComponentStore(const LogFn& log) {
    std::vector<CentreRow> rows;
    wchar_t winDir[MAX_PATH] = {0};
    GetWindowsDirectoryW(winDir, MAX_PATH);
    std::wstring winsxs = std::wstring(winDir) + L"\\WinSxS";
    ULONGLONG sz = dirSize5(winsxs);
    rows.push_back(row5(L"component:analyze", L"WinSxS", winsxs,
                        fmtBytes(sz),
                        L"Tick + Run = DISM /AnalyzeComponentStore "
                        L"(read-only report)."));
    rows.push_back(row5(L"component:cleanup", L"cleanup", L"StartComponentCleanup",
                        L"gated --yes",
                        L"Removes superseded components; usually safe, "
                        L"can take a while."));
    rows.push_back(row5(L"component:resetbase", L"RED resetbase",
                        L"StartComponentCleanup /ResetBase", L"gated --yes",
                        L"RED: makes installed updates uninstallable. "
                        L"Only when you will never roll back."));
    log.info(L"component store: WinSxS " + fmtBytes(sz) +
             L" (hardlinks make this an over-estimate)");
    return rows;
}
int componentStoreAction(const std::wstring& mode, bool dryRun, bool assumeYes,
                         Journal* j, const LogFn& log) {
    std::wstring dism = dismExe5();
    if (dism.empty()) {
        log.err(L"component: dism.exe not found - nothing done");
        return 3;
    }
    std::wstring args;
    if (mode == L"analyze") args = L" /Online /Cleanup-Image /AnalyzeComponentStore";
    else if (mode == L"cleanup") args = L" /Online /Cleanup-Image /StartComponentCleanup";
    else if (mode == L"resetbase")
        args = L" /Online /Cleanup-Image /StartComponentCleanup /ResetBase";
    else { log.err(L"--component takes analyze|cleanup|resetbase"); return 2; }
    if (mode != L"analyze" && !dryRun && !assumeYes) {
        log.err(L"component " + mode + L" needs --yes" +
                (mode == L"resetbase"
                     ? L" (RED: updates become uninstallable)"
                     : L""));
        return 2;
    }
    if (dryRun) { log.info(L"component dry-run: dism" + args); return 0; }
    return step5(L"component." + mode, L"DISM component " + mode, args, j,
                 L"run", [&]() {
                     std::wstring out;
                     int rc = runCap5(q5(dism) + L" /English" + args, out, log,
                                      L"DISM component " + mode);
                     logOut5(out, log, 40);
                     return rc == 0 ? 0 : 3;
                 }, log);
}

// ---- user accounts -----------------------------------------------------------
std::vector<CentreRow> scanAccounts(const LogFn& log) {
    std::vector<CentreRow> rows;
    LPUSER_INFO_1 users = nullptr;
    DWORD read = 0, total = 0, resume = 0;
    NET_API_STATUS st = NetUserEnum(nullptr, 1, FILTER_NORMAL_ACCOUNT,
                                    (LPBYTE*)&users, MAX_PREFERRED_LENGTH,
                                    &read, &total, &resume);
    if (st == NERR_Success || st == ERROR_MORE_DATA) {
        for (DWORD i = 0; i < read; ++i) {
            std::wstring name = users[i].usri1_name ? users[i].usri1_name : L"";
            bool disabled = (users[i].usri1_flags & UF_ACCOUNTDISABLE) != 0;
            bool noExpire = (users[i].usri1_flags & UF_DONT_EXPIRE_PASSWD) != 0;
            std::wstring priv = users[i].usri1_priv == USER_PRIV_ADMIN
                                    ? L"administrator"
                                    : users[i].usri1_priv == USER_PRIV_USER
                                          ? L"user" : L"guest";
            rows.push_back(row5(L"user:" + name, L"user", name,
                                disabled ? L"disabled" : L"enabled",
                                priv + L"  password " +
                                    (noExpire ? L"never expires"
                                              : L"expires per policy") +
                                    L"  comment=" +
                                    (users[i].usri1_comment
                                         ? users[i].usri1_comment : L"")));
        }
        if (users) NetApiBufferFree(users);
    } else {
        log.warn(format(L"accounts: NetUserEnum failed (%lu) - Wine/minimal?",
                        (unsigned long)st));
    }
    LPLOCALGROUP_INFO_1 groups = nullptr;
    read = 0; total = 0; DWORD_PTR resumePtr = 0;
    st = NetLocalGroupEnum(nullptr, 1, (LPBYTE*)&groups,
                           MAX_PREFERRED_LENGTH, &read, &total, &resumePtr);
    if (st == NERR_Success || st == ERROR_MORE_DATA) {
        for (DWORD i = 0; i < read; ++i) {
            std::wstring name = groups[i].lgrpi1_name
                                    ? groups[i].lgrpi1_name : L"";
            rows.push_back(row5(L"group:" + name, L"group", name, L"local",
                                groups[i].lgrpi1_comment
                                    ? groups[i].lgrpi1_comment : L"",
                                false));
        }
        if (groups) NetApiBufferFree(groups);
    }
    DWORD consent = 5, secure = 1;
    regDword5(HKEY_LOCAL_MACHINE,
              L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System",
              L"ConsentPromptBehaviorAdmin", consent);
    regDword5(HKEY_LOCAL_MACHINE,
              L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System",
              L"PromptOnSecureDesktop", secure);
    int uac = consent == 0 ? 0 : consent == 5 && secure ? 3
              : consent == 5 ? 2 : consent == 2 && secure ? 4 : 1;
    rows.push_back(row5(L"uac", L"UAC", L"level " + std::to_wstring(uac),
                        L"0=never notify .. 4=always (secure desktop)",
                        format(L"ConsentPromptBehaviorAdmin=%lu "
                               L"PromptOnSecureDesktop=%lu",
                               consent, secure)));
    std::wstring winlogon =
        L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon";
    std::wstring autoAdmin = regStr5(HKEY_LOCAL_MACHINE, winlogon,
                                     L"AutoAdminLogon");
    std::wstring defaultUser = regStr5(HKEY_LOCAL_MACHINE, winlogon,
                                       L"DefaultUserName");
    rows.push_back(row5(L"autologon", L"autologon",
                        autoAdmin == L"1" ? L"ON for " + defaultUser : L"off",
                        L"password never read/stored by AtlasKit",
                        L"Use --accounts autologon-off to disable. Enabling "
                        L"autologon is left to netplwiz (password entry).",
                        autoAdmin == L"1"));
    if (rows.empty())
        rows.push_back(row5(L"", L"accounts", L"(none)", L"",
                            L"NetUserEnum unavailable here.", false));
    return rows;
}
int accountsAction(const std::wstring& mode, const std::wstring& arg,
                   bool dryRun, bool assumeYes, Journal* j, const LogFn& log) {
    if (mode == L"enable" || mode == L"disable") {
        if (arg.empty()) { log.err(L"--accounts enable|disable NAME"); return 2; }
        if (lower(arg) == L"administrator" && mode == L"disable" &&
            !assumeYes) {
            log.err(L"disabling built-in Administrator needs --yes "
                    L"(make sure another admin account works first)");
            return 2;
        }
        if (dryRun) {
            log.info(L"accounts dry-run: net user " + arg + L" /active:" +
                     (mode == L"enable" ? L"yes" : L"no"));
            return 0;
        }
        return step5(L"accounts." + mode + L"." + lower(arg),
                     L"Account " + mode + L" " + arg, arg, j, L"run", [&]() {
                         std::wstring out;
                         int rc = runCap5(
                             tool5(L"net.exe") + L" user " + q5(arg) +
                                 L" /active:" +
                                 (mode == L"enable" ? L"yes" : L"no"),
                             out, log, L"net user");
                         logOut5(out, log, 10);
                         return rc == 0 ? 0 : 3;
                     }, log);
    }
    if (mode == L"uac") {
        int lvl = arg.empty() ? -1 : _wtoi(arg.c_str());
        if (lvl < 0 || lvl > 4) {
            log.err(L"--accounts uac 0..4 (0 never notify, 3 default, "
                    L"4 always on secure desktop)");
            return 2;
        }
        DWORD consent = lvl == 0 ? 0 : lvl == 4 ? 2 : 5;
        DWORD secure = (lvl == 0 || lvl == 2) ? 0 : 1;
        DWORD lua = lvl == 0 ? 0 : 1;
        if (dryRun) {
            log.info(format(L"accounts dry-run: UAC level %d -> consent=%lu "
                            L"secureDesktop=%lu EnableLUA=%lu (reboot for "
                            L"EnableLUA change)", lvl, consent, secure, lua));
            return 0;
        }
        return step5(L"accounts.uac", L"Set UAC level", arg, j, L"", [&]() {
            std::wstring pol =
                L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System";
            bool ok = regSetDword5(HKEY_LOCAL_MACHINE, pol,
                                   L"ConsentPromptBehaviorAdmin", consent, j,
                                   L"accounts.uac");
            ok = regSetDword5(HKEY_LOCAL_MACHINE, pol,
                              L"PromptOnSecureDesktop", secure, j,
                              L"accounts.uac") && ok;
            ok = regSetDword5(HKEY_LOCAL_MACHINE, pol, L"EnableLUA", lua, j,
                              L"accounts.uac") && ok;
            if (lvl == 0)
                log.warn(L"UAC level 0: no elevation prompts - red-tier "
                         L"tradeoff, reboot to fully apply");
            return ok ? 0 : 3;
        }, log);
    }
    if (mode == L"autologon-off") {
        if (dryRun) { log.info(L"accounts dry-run: AutoAdminLogon=0"); return 0; }
        return step5(L"accounts.autologon-off", L"Disable autologon", L"", j,
                     L"", [&]() {
                         std::wstring wl = L"SOFTWARE\\Microsoft\\Windows NT\\"
                                           L"CurrentVersion\\Winlogon";
                         HKEY hk = nullptr;
                         if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, wl.c_str(), 0,
                                           KEY_WRITE, &hk) != ERROR_SUCCESS)
                             return 3;
                         if (j) {
                             JournalEntry e; e.kind = L"reg";
                             e.a = L"HKLM\\" + wl; e.b = L"AutoAdminLogon";
                             e.c = regStr5(HKEY_LOCAL_MACHINE, wl,
                                           L"AutoAdminLogon");
                             e.d = L"accounts.autologon-off";
                             j->add(e); j->flush();
                         }
                         LONG rc = RegSetValueExW(
                             hk, L"AutoAdminLogon", 0, REG_SZ,
                             (const BYTE*)L"0", 2 * sizeof(wchar_t));
                         RegDeleteValueW(hk, L"DefaultPassword");
                         RegCloseKey(hk);
                         log.info(L"autologon off; stored DefaultPassword "
                                  L"value removed (value never read)");
                         return rc == ERROR_SUCCESS ? 0 : 3;
                     }, log);
    }
    log.err(L"--accounts takes list|enable|disable|uac|autologon-off");
    return 2;
}

// ---- language / keyboard -------------------------------------------------------
std::vector<CentreRow> scanLanguage(const LogFn& log) {
    std::vector<CentreRow> rows;
    HKL layouts[32] = {0};
    int n = GetKeyboardLayoutList(32, layouts);
    for (int i = 0; i < n; ++i) {
        wchar_t klid[16] = {0};
        swprintf(klid, 16, L"%08X", (unsigned)(ULONG_PTR)layouts[i] & 0xFFFF);
        wchar_t name[256] = {0};
        LCID lcid = (LCID)((ULONG_PTR)layouts[i] & 0xFFFF);
        GetLocaleInfoW(lcid, LOCALE_SLANGUAGE, name, 256);
        rows.push_back(row5(std::wstring(L"layout:") + klid, L"keyboard",
                            klid, name,
                            i == 0 ? L"first/active layout" : L"installed"));
    }
    wchar_t locale[128] = {0};
    GetLocaleInfoW(LOCALE_USER_DEFAULT, LOCALE_SNAME, locale, 128);
    wchar_t dateFmt[128] = {0}, timeFmt[128] = {0};
    GetLocaleInfoW(LOCALE_USER_DEFAULT, LOCALE_SSHORTDATE, dateFmt, 128);
    GetLocaleInfoW(LOCALE_USER_DEFAULT, LOCALE_STIMEFORMAT, timeFmt, 128);
    rows.push_back(row5(L"locale", L"locale", locale,
                        std::wstring(dateFmt) + L"  " + timeFmt,
                        L"User regional format. Change: --language locale "
                        L"en-CA (etc.)", false));
    DWORD numlock = 0;
    regDword5(HKEY_CURRENT_USER, L"Control Panel\\Keyboard",
              L"InitialKeyboardIndicators", numlock);
    rows.push_back(row5(L"numlock", L"NumLock at sign-in",
                        (numlock & 2) ? L"on" : L"off/remembered",
                        format(L"InitialKeyboardIndicators=%lu", numlock),
                        L"Scancode remaps: --language remap 3A 01 "
                        L"(CapsLock->Esc), remap-clear to undo.", false));
    if (n == 0)
        log.warn(L"language: no keyboard layouts reported (Wine?)");
    return rows;
}
int languageAction(const std::wstring& mode,
                   const std::vector<std::wstring>& args, bool dryRun,
                   Journal* j, const LogFn& log) {
    if (mode == L"add-layout" || mode == L"remove-layout") {
        if (args.empty()) {
            log.err(L"--language add-layout|remove-layout KLID (e.g. 00000409)");
            return 2;
        }
        std::wstring klid = args[0];
        while (klid.size() < 8) klid = L"0" + klid;
        std::wstring preload = L"Keyboard Layout\\Preload";
        if (dryRun) {
            log.info(L"language dry-run: " + mode + L" " + klid +
                     L" in HKCU\\" + preload);
            return 0;
        }
        return step5(L"language." + mode, L"Keyboard layout " + mode, klid, j,
                     L"", [&]() {
                         HKEY hk = nullptr;
                         if (RegCreateKeyExW(HKEY_CURRENT_USER,
                                             preload.c_str(), 0, nullptr, 0,
                                             KEY_ALL_ACCESS, nullptr, &hk,
                                             nullptr) != ERROR_SUCCESS)
                             return 3;
                         std::vector<std::wstring> cur;
                         for (int i = 1; i < 32; ++i) {
                             wchar_t buf[64] = {0}; DWORD sz = sizeof(buf);
                             if (RegQueryValueExW(
                                     hk, std::to_wstring(i).c_str(), nullptr,
                                     nullptr, (BYTE*)buf, &sz) == ERROR_SUCCESS)
                                 cur.push_back(buf);
                         }
                         if (j) {
                             JournalEntry e; e.kind = L"reg";
                             e.a = L"HKCU\\" + preload; e.b = L"(preload list)";
                             for (auto& c : cur) e.c += c + L",";
                             e.d = L"language." + mode;
                             j->add(e); j->flush();
                         }
                         if (mode == L"add-layout") {
                             if (std::find(cur.begin(), cur.end(), klid) ==
                                 cur.end())
                                 cur.push_back(klid);
                         } else {
                             cur.erase(std::remove(cur.begin(), cur.end(),
                                                   klid),
                                       cur.end());
                             if (cur.empty()) cur.push_back(L"00000409");
                         }
                         for (int i = 1; i < 32; ++i)
                             RegDeleteValueW(hk, std::to_wstring(i).c_str());
                         for (size_t i = 0; i < cur.size(); ++i)
                             RegSetValueExW(
                                 hk, std::to_wstring(i + 1).c_str(), 0, REG_SZ,
                                 (const BYTE*)cur[i].c_str(),
                                 (DWORD)(cur[i].size() + 1) *
                                     sizeof(wchar_t));
                         RegCloseKey(hk);
                         log.info(L"language: layouts now " +
                                  std::to_wstring(cur.size()) +
                                  L" (sign out/in to fully apply)");
                         return 0;
                     }, log);
    }
    if (mode == L"locale") {
        if (args.empty()) { log.err(L"--language locale NAME (en-CA)"); return 2; }
        if (dryRun) {
            log.info(L"language dry-run: Set-WinUserLanguageList/locale " +
                     args[0]);
            return 0;
        }
        return step5(L"language.locale", L"Set locale", args[0], j, L"run",
                     [&]() {
                         std::wstring out;
                         int rc = runCap5(
                             tool5(L"powershell.exe") +
                                 L" -NoProfile -Command \"Set-Culture " +
                                 q5(args[0]) + L"\"",
                             out, log, L"Set-Culture");
                         logOut5(out, log, 10);
                         return rc == 0 ? 0 : 3;
                     }, log);
    }
    if (mode == L"remap" || mode == L"remap-clear") {
        std::wstring path = L"SYSTEM\\CurrentControlSet\\Control\\Keyboard Layout";
        if (dryRun) {
            log.info(L"language dry-run: Scancode Map " +
                     (mode == L"remap-clear"
                          ? std::wstring(L"cleared")
                          : (args.size() > 1 ? args[0] + L" -> " + args[1]
                                             : L"?")) +
                     L" (reboot to apply)");
            return 0;
        }
        return step5(L"language." + mode, L"Scancode Map " + mode, path, j,
                     L"", [&]() {
                         HKEY hk = nullptr;
                         if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, path.c_str(),
                                           0, KEY_ALL_ACCESS, &hk) !=
                             ERROR_SUCCESS)
                             return 3;
                         if (j) {
                             JournalEntry e; e.kind = L"reg";
                             e.a = L"HKLM\\" + path; e.b = L"Scancode Map";
                             e.c = L"(binary; see deferred report)";
                             e.d = L"language." + mode;
                             j->add(e); j->flush();
                         }
                         LONG rc;
                         if (mode == L"remap-clear") {
                             rc = RegDeleteValueW(hk, L"Scancode Map");
                             if (rc == ERROR_FILE_NOT_FOUND) rc = ERROR_SUCCESS;
                         } else {
                             if (args.size() < 2) {
                                 RegCloseKey(hk);
                                 log.err(L"--language remap FROMHEX TOHEX "
                                         L"(3A 01 = CapsLock->Esc)");
                                 return 2;
                             }
                             DWORD from = wcstoul(args[0].c_str(), nullptr, 16);
                             DWORD to = wcstoul(args[1].c_str(), nullptr, 16);
                             // Header(8) + count(4) + mapping(4) + term(4)
                             BYTE map[20] = {0};
                             DWORD count = 2;
                             memcpy(map + 8, &count, 4);
                             WORD toW = (WORD)to, fromW = (WORD)from;
                             memcpy(map + 12, &toW, 2);
                             memcpy(map + 14, &fromW, 2);
                             rc = RegSetValueExW(hk, L"Scancode Map", 0,
                                                 REG_BINARY, map, sizeof(map));
                         }
                         RegCloseKey(hk);
                         log.info(L"language: Scancode Map updated - reboot "
                                  L"to apply; remap-clear + reboot undoes");
                         return rc == ERROR_SUCCESS ? 0 : 3;
                     }, log);
    }
    log.err(L"--language takes list|add-layout|remove-layout|locale|remap|"
            L"remap-clear");
    return 2;
}

// ---- event log viewer ----------------------------------------------------------
std::vector<CentreRow> scanEventLog(const std::wstring& channel,
                                    const LogFn& log) {
    std::vector<CentreRow> rows;
    if (channel.empty()) {
        EVT_HANDLE h = EvtOpenChannelEnum(nullptr, 0);
        if (!h) {
            log.warn(L"eventlog: channel enumeration unavailable (Wine?)");
            rows.push_back(row5(L"", L"channels", L"(unavailable)", L"",
                                L"EvtOpenChannelEnum failed here.", false));
            return rows;
        }
        wchar_t buf[512]; DWORD used = 0;
        int count = 0;
        while (EvtNextChannelPath(h, 512, buf, &used)) {
            rows.push_back(row5(std::wstring(L"channel:") + buf, L"channel",
                                buf, L"", L"Tick + Export, or --eventlog "
                                           L"CHANNEL for recent errors"));
            if (++count > 400) break;
        }
        EvtClose(h);
        log.info(format(L"eventlog: %d channel(s)", count));
        return rows;
    }
    // Recent errors/warnings (levels 1-3) in one channel, newest first.
    EVT_HANDLE q = EvtQuery(nullptr, channel.c_str(),
                            L"*[System[(Level=1 or Level=2 or Level=3)]]",
                            EvtQueryChannelPath | EvtQueryReverseDirection);
    if (!q) {
        log.warn(L"eventlog: query failed for " + channel +
                 L" (channel missing or Wine)");
        rows.push_back(row5(L"", L"channel", channel, L"query failed", L"",
                            false));
        return rows;
    }
    EVT_HANDLE evts[50];
    DWORD got = 0;
    if (EvtNext(q, 50, evts, 3000, 0, &got)) {
        for (DWORD i = 0; i < got; ++i) {
            DWORD need = 0;
            EvtRender(nullptr, evts[i], EvtRenderEventXml, 0, nullptr, &need,
                      nullptr);
            std::vector<wchar_t> xml(need / sizeof(wchar_t) + 1, 0);
            DWORD used = 0;
            std::wstring provider, eventId, level, when;
            if (need && EvtRender(nullptr, evts[i], EvtRenderEventXml, need,
                                  xml.data(), &used, nullptr)) {
                std::wstring x = xml.data();
                auto grab = [&](const wchar_t* tag) {
                    std::wstring open = std::wstring(L"<") + tag;
                    size_t p = x.find(open);
                    if (p == std::wstring::npos) return std::wstring();
                    size_t gt = x.find(L'>', p);
                    size_t lt = x.find(L'<', gt);
                    if (gt == std::wstring::npos || lt == std::wstring::npos)
                        return std::wstring();
                    return x.substr(gt + 1, lt - gt - 1);
                };
                eventId = grab(L"EventID");
                level = grab(L"Level");
                size_t pp = x.find(L"Provider Name='");
                if (pp != std::wstring::npos) {
                    size_t e = x.find(L'\'', pp + 15);
                    provider = x.substr(pp + 15, e - pp - 15);
                }
                size_t tp = x.find(L"SystemTime='");
                if (tp != std::wstring::npos) {
                    size_t e = x.find(L'\'', tp + 12);
                    when = x.substr(tp + 12, e - tp - 12);
                }
            }
            rows.push_back(row5(channel + L":" + eventId, L"level " + level,
                                provider + L"  event " + eventId, when,
                                channel, false));
            EvtClose(evts[i]);
        }
    }
    EvtClose(q);
    if (rows.empty())
        rows.push_back(row5(L"", L"channel", channel, L"no errors/warnings",
                            L"Clean recent history.", false));
    return rows;
}
int eventLogAction(const std::wstring& mode,
                   const std::vector<std::wstring>& args, bool dryRun,
                   bool assumeYes, Journal* j, const LogFn& log) {
    std::wstring wevt = nativeSystemDir() + L"\\wevtutil.exe";
    if (!fileExists(wevt)) {
        log.err(L"eventlog: wevtutil.exe not found - nothing done");
        return 3;
    }
    if (mode == L"export") {
        if (args.size() < 2) {
            log.err(L"--eventlog export CHANNEL FILE.evtx");
            return 2;
        }
        if (dryRun) {
            log.info(L"eventlog dry-run: wevtutil epl " + args[0] + L" " +
                     args[1]);
            return 0;
        }
        return step5(L"eventlog.export", L"Export event channel", args[0], j,
                     L"run", [&]() {
                         std::wstring out;
                         int rc = runCap5(q5(wevt) + L" epl " + q5(args[0]) +
                                              L" " + q5(args[1]),
                                          out, log, L"wevtutil export");
                         logOut5(out, log, 10);
                         return rc == 0 ? 0 : 3;
                     }, log);
    }
    if (mode == L"clear") {
        if (args.empty()) { log.err(L"--eventlog clear CHANNEL"); return 2; }
        if (!dryRun && !assumeYes) {
            log.err(L"eventlog clear needs --yes (history is destroyed; "
                    L"export first)");
            return 2;
        }
        if (dryRun) {
            log.info(L"eventlog dry-run: wevtutil cl " + args[0]);
            return 0;
        }
        return step5(L"eventlog.clear", L"Clear event channel", args[0], j,
                     L"run", [&]() {
                         std::wstring out;
                         int rc = runCap5(q5(wevt) + L" cl " + q5(args[0]),
                                          out, log, L"wevtutil clear");
                         logOut5(out, log, 10);
                         return rc == 0 ? 0 : 3;
                     }, log);
    }
    log.err(L"--eventlog takes list|CHANNEL|export|clear");
    return 2;
}

// ---- unattended answer file ----------------------------------------------------
bool writeUnattended(const std::wstring& path,
                     const std::vector<const Action*>& sel, bool includeRed,
                     bool restorePoint, const std::wstring& rebootPolicy,
                     const LogFn& log) {
    std::wstring text =
        L"# AtlasKit unattended answer file (.akunattend) - key=value, "
        L"# comments.\n"
        L"# Run: AtlasKit --unattended THISFILE [--dry-run] [--yes]\n"
        L"# Exit codes: 0 ok, 2 usage/refused, 3 some actions failed.\n"
        L"version=1\n";
    text += std::wstring(L"include-red=") + (includeRed ? L"on" : L"off") + L"\n";
    text += std::wstring(L"restore-point=") + (restorePoint ? L"on" : L"off") +
            L"\n";
    text += L"log=on\n";
    text += L"reboot=" +
            (rebootPolicy.empty() ? std::wstring(L"never") : rebootPolicy) +
            L"  # never|if-needed|always (AtlasKit never reboots without "
            L"--yes)\n";
    for (const Action* a : sel)
        text += L"action=" + a->id + L"  # " + a->title + L"\n";
    bool ok = writeText5(path, text);
    log.info(format(L"unattended: wrote %d action(s) to %s (%s)",
                    (int)sel.size(), path.c_str(), ok ? L"ok" : L"FAILED"));
    return ok;
}
int runUnattended(const Manifest& m, const std::wstring& path, bool dryRun,
                  bool assumeYes, const LogFn& log) {
    std::wstring text = readText5(path);
    if (text.empty()) {
        log.err(L"unattended: cannot read " + path);
        return 2;
    }
    bool includeRed = false, restorePoint = true, logOn = true;
    std::wstring reboot = L"never";
    std::vector<std::wstring> ids;
    for (auto& raw : split(text, L'\n')) {
        std::wstring line = trim(raw);
        size_t hash = line.find(L'#');
        if (hash != std::wstring::npos) line = trim(line.substr(0, hash));
        size_t eq = line.find(L'=');
        if (eq == std::wstring::npos) continue;
        std::wstring key = lower(trim(line.substr(0, eq)));
        std::wstring val = trim(line.substr(eq + 1));
        if (key == L"action") ids.push_back(val);
        else if (key == L"include-red") includeRed = lower(val) == L"on";
        else if (key == L"restore-point") restorePoint = lower(val) == L"on";
        else if (key == L"log") logOn = lower(val) != L"off";
        else if (key == L"reboot") reboot = lower(val);
    }
    std::vector<const Action*> sel;
    int unknown = 0, redHeld = 0;
    for (const auto& id : ids) {
        const Action* hit = nullptr;
        for (const auto& a : m.actions)
            if (a.usable() && lower(a.id) == lower(id)) { hit = &a; break; }
        if (!hit) { ++unknown; log.warn(L"unattended: unknown action " + id); }
        else if (hit->tier == TIER_RED && !includeRed) {
            ++redHeld;
            log.warn(L"unattended: red action held (include-red=off): " + id);
        } else sel.push_back(hit);
    }
    log.info(format(L"unattended: %d selected, %d unknown, %d red held, "
                    L"restore-point=%s reboot=%s (%s)",
                    (int)sel.size(), unknown, redHeld,
                    restorePoint ? L"on" : L"off", reboot.c_str(),
                    dryRun ? L"dry-run" : L"apply"));
    if (sel.empty()) return 2;
    if (!dryRun && !assumeYes) {
        log.err(L"unattended apply needs --yes (or --dry-run to preview)");
        return 2;
    }
    if (!dryRun && !isAdmin()) {
        log.err(L"unattended apply needs administrator rights");
        return 2;
    }
    int risky = orderRiskyLast(sel);
    Engine e(log);
    std::wstring jdir = dataDir() + L"\\journal"; ensureDir(jdir);
    std::wstring jpath = dryRun ? L"" : newJournalPath(jdir);
    Journal j;
    if (!dryRun && !j.open(jpath)) {
        log.err(L"unattended: cannot create journal");
        return 2;
    }
    VerboseRun run;
    RunLogOptions lo = runLogOptions();
    lo.logFile = logOn ? 1 : lo.logFile;  // risky runs force log in runner
    lo.context = L"unattended " + path;
    setRunLogOptions(lo);
    run.beginEx(false, (int)sel.size(), log, jdir, L"unattended " + path,
                jpath, sel, risky > 0, L"answer file: " + path);
    if (restorePoint && !dryRun) {
        runLogStepStart(L"unattended.restore-point", L"Restore point", L"");
        bool ok = e.createRestorePoint(L"AtlasKit unattended");
        runLogStepDone(L"unattended.restore-point", ok, 0,
                       ok ? L"ok" : L"failed");
        if (!ok && risky > 0) {
            log.err(L"unattended: restore point failed and selection has "
                    L"BSOD-risky actions - stopping before applying");
            run.summary(0, 1, 0, false);
            j.close();
            return 3;
        }
    }
    int applied = 0, failed = 0;
    bool stage2CheckpointDone = false;
    bool checkpointDone = false;
    for (size_t i = 0; i < sel.size(); ++i) {
        if (cancelRequested()) break;
        const Action* a = sel[i];
        if (!stage2CheckpointDone && (deferClass(*a) != DEFER_LIVE || bsodRiskyAction(*a))) {
            run.checkpoint(format(L"Stage 1 complete (%d non-BSOD live action(s) applied) - "
                                  L"staging post-reboot Stage 2 batch", applied));
            stage2CheckpointDone = true;
        }
        if (risky > 0 && !checkpointDone && bsodRiskyAction(*a)) {
            run.checkpoint(L"post-reboot/driver-adjacent Stage 2 batch starts "
                           L"(staged two-phase where applicable)");
            checkpointDone = true;
        }
        run.actionStart(*a, (int)i);
        ULONGLONG t0 = GetTickCount64();
        std::wstring status;
        bool ok;
        if (dryRun) {
            status = e.preview(*a);
            log.info(L"  " + a->id + L": " + status);
            ok = true;
        } else {
            ok = applyOrStageDeferred(e, *a, j, jpath, status);
        }
        run.actionDone(*a, ok, GetTickCount64() - t0, status);
        ok ? ++applied : ++failed;
        yieldBetweenActions();
    }
    run.summary(applied, failed, 0, cancelRequested());
    if (!dryRun) {
        j.close();
        dropEmptyJournal(jpath);
        log.info(L"unattended: journal " + jpath);
    }
    int pending = (int)deferredEntries().size();
    if (pending > 0)
        log.info(format(L"unattended: %d deferred item(s) staged - reboot "
                        L"finishes removal (policy=%s; AtlasKit does not "
                        L"reboot for you)", pending, reboot.c_str()));
    return failed ? 3 : 0;
}

// ---- weekly maintenance scheduler ----------------------------------------------
const wchar_t* kMaintTask = L"AtlasKit Maintenance";
std::vector<CentreRow> scanMaintenance(const LogFn& log) {
    std::vector<CentreRow> rows;
    std::wstring out;
    int rc = runCap5(tool5(L"schtasks.exe") + L" /query /tn " +
                         q5(kMaintTask) + L" /fo LIST",
                     out, log, L"schtasks query maintenance");
    bool exists = rc == 0;
    rows.push_back(row5(L"maintenance", L"weekly maintenance",
                        exists ? L"installed" : L"not installed",
                        L"cleanup scan + drift + update check + deferred verify",
                        exists ? trim(out).substr(0, 300)
                               : L"Opt-in: --maintenance on [HH:MM]"));
    return rows;
}
int maintenanceRunNow(const LogFn& log) {
    // What the weekly task runs: read-only scans + deferred verification,
    // everything logged. No mutations, no installs, no reboots.
    log.info(L"maintenance: cleanup scan (report only)");
    auto cleanup = scanCleanupCentre(log);
    ULONGLONG total = 0;
    for (const auto& r : cleanup) total += r.bytes;
    log.info(L"maintenance: reclaimable " + fmtBytes(total) +
             L" (nothing deleted)");
    log.info(L"maintenance: deferred queue verification");
    int pending = verifyDeferredAfterReboot(log, false);
    log.info(format(L"maintenance: %d deferred item(s) pending", pending));
    log.info(L"maintenance: update check (report only)");
    UpdateInfo info = checkForUpdate(log);
    if (info.reachable)
        log.info(L"maintenance: latest " + info.latestTag +
                 (info.newer ? L" (newer available)" : L" (up to date)"));
    else
        log.info(L"maintenance: update check offline: " + info.error);
    log.info(L"maintenance: drift snapshot is in drift.log via --snapshot "
             L"(task runs it; see --drift-check)");
    return 0;
}
int maintenanceAction(const std::wstring& mode, const std::wstring& arg,
                      bool dryRun, Journal* j, const LogFn& log) {
    if (mode.empty() || mode == L"status") {
        for (const auto& r : scanMaintenance(log))
            log.info(format(L"  [%-18s] %-20s %s", r.c1.c_str(),
                            r.c2.c_str(), r.c3.c_str()));
        return 0;
    }
    if (mode == L"run-now") return maintenanceRunNow(log);
    if (mode == L"off") {
        if (dryRun) {
            log.info(L"maintenance dry-run: schtasks /delete /tn " +
                     std::wstring(kMaintTask));
            return 0;
        }
        return step5(L"maintenance.off", L"Remove maintenance task",
                     kMaintTask, j, L"run", [&]() {
                         std::wstring out;
                         int rc = runCap5(tool5(L"schtasks.exe") +
                                              L" /delete /f /tn " +
                                              q5(kMaintTask),
                                          out, log, L"schtasks delete");
                         logOut5(out, log, 5);
                         return rc == 0 ? 0 : 3;
                     }, log);
    }
    if (mode == L"on") {
        std::wstring time = arg.empty() ? L"09:00" : arg;
        wchar_t exe[MAX_PATH] = {0};
        GetModuleFileNameW(nullptr, exe, MAX_PATH);
        std::wstring cmd = tool5(L"schtasks.exe") + L" /create /f /tn " +
                           q5(kMaintTask) + L" /sc WEEKLY /d SUN /st " +
                           time + L" /rl HIGHEST /tr " +
                           q5(std::wstring(L"\"") + exe +
                              L"\" --maintenance run-now --log");
        if (dryRun) { log.info(L"maintenance dry-run: " + cmd); return 0; }
        return step5(L"maintenance.on", L"Install weekly maintenance task",
                     kMaintTask, j, L"run", [&]() {
                         std::wstring out;
                         int rc = runCap5(cmd, out, log, L"schtasks create");
                         logOut5(out, log, 10);
                         if (rc == 0)
                             log.info(L"maintenance: weekly Sunday " + time +
                                      L" (scans + verify only, logged, "
                                      L"nothing deleted/installed)");
                         return rc == 0 ? 0 : 3;
                     }, log);
    }
    log.err(L"--maintenance takes on [HH:MM]|off|status|run-now");
    return 2;
}


// ---- latency centre --------------------------------------------------------------
// Honest scope: this reads configuration state only. Real DPC/ISR latency
// needs xperf/WPR or LatencyMon traces; when those are absent we say so
// instead of inventing microseconds. Suggestions map to existing manifest
// actions (gaming/ancels/io/elevate) so apply inherits journal, write-ahead
// log, risky-last and two-phase driver staging.
namespace {
struct LatSug {
    std::wstring id, title, state, gain, risk, change;
    std::vector<std::wstring> actions;
    bool suggested = false;
    int rank = 50;
};
DWORD latDword(HKEY root, const wchar_t* path, const wchar_t* name,
               DWORD fallback) {
    DWORD v = 0;
    return regDword5(root, path, name, v) ? v : fallback;
}
int countMsiDevices() {
    // Count PCI devices with MSISupported=1 (GPU/NIC/storage class hint).
    int count = 0, seen = 0;
    HKEY pci = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Enum\\PCI",
                      0, KEY_READ, &pci) != ERROR_SUCCESS)
        return -1;
    wchar_t dev[512]; DWORD di = 0, dl = 512;
    while (RegEnumKeyExW(pci, di++, dev, &dl, nullptr, nullptr, nullptr,
                         nullptr) == ERROR_SUCCESS && seen < 300) {
        dl = 512;
        HKEY dh = nullptr;
        if (RegOpenKeyExW(pci, dev, 0, KEY_READ, &dh) != ERROR_SUCCESS)
            continue;
        wchar_t inst[512]; DWORD ii = 0, il = 512;
        while (RegEnumKeyExW(dh, ii++, inst, &il, nullptr, nullptr, nullptr,
                             nullptr) == ERROR_SUCCESS && seen < 300) {
            il = 512; ++seen;
            std::wstring p = std::wstring(L"SYSTEM\\CurrentControlSet\\Enum\\PCI\\") +
                             dev + L"\\" + inst +
                             L"\\Device Parameters\\Interrupt Management\\"
                             L"MessageSignaledInterruptProperties";
            DWORD v = 0;
            if (regDword5(HKEY_LOCAL_MACHINE, p, L"MSISupported", v) && v == 1)
                ++count;
        }
        RegCloseKey(dh);
    }
    RegCloseKey(pci);
    return count;
}
std::vector<LatSug> latencySuggestions(const Manifest& m, const LogFn& log) {
    std::vector<LatSug> out;
    auto has = [&](const std::wstring& id) {
        for (const auto& a : m.actions)
            if (lower(a.id) == lower(id)) return true;
        return false;
    };
    auto add = [&](LatSug s) {
        std::vector<std::wstring> keep;
        for (auto& id : s.actions) if (has(id)) keep.push_back(id);
        s.actions = keep;
        out.push_back(s);
    };
    DWORD hags = latDword(HKEY_LOCAL_MACHINE,
                          L"SYSTEM\\CurrentControlSet\\Control\\GraphicsDrivers",
                          L"HwSchMode", 1);
    add({L"hags", L"Hardware GPU scheduling (HAGS)",
         hags == 2 ? L"on (HwSchMode=2)" : L"off/default",
         L"medium: frame pacing on modern GPUs", L"low; reboot",
         L"HwSchMode=2 via anc.latency.hags (gaming profile cross-link)",
         {L"anc.latency.hags"}, hags != 2, 10});
    DWORD dvr = latDword(HKEY_CURRENT_USER, L"System\\GameConfigStore",
                         L"GameDVR_Enabled", 1);
    add({L"gamebar-dvr", L"Game Bar / DVR capture off",
         dvr ? L"capture enabled" : L"capture off",
         L"medium: removes background encode/overlay", L"low",
         L"GameDVR_Enabled=0 + capture actions (elevate/gaming-capture)",
         {L"elev.disable-gamebar.135", L"gaming.capture.historical",
          L"gaming.capture.audio", L"gaming.capture.cursor"},
         dvr != 0, 12});
    DWORD fse = latDword(HKEY_CURRENT_USER, L"System\\GameConfigStore",
                         L"GameDVR_FSEBehaviorMode", 0);
    add({L"fso", L"Fullscreen optimizations off (global)",
         fse == 2 ? L"off (FSEBehaviorMode=2)" : L"on/default",
         L"small-medium: exclusive fullscreen path", L"low; some games prefer FSO",
         L"GameDVR_FSEBehaviorMode=2 via elevate FSE actions",
         {L"elev.gamedvr.152", L"elev.gamedvr.153"}, fse != 2, 20});
    std::wstring mouseSpeed = regStr5(HKEY_CURRENT_USER, L"Control Panel\\Mouse",
                                      L"MouseSpeed");
    add({L"mouse-accel", L"Mouse acceleration off (1:1 aim)",
         mouseSpeed == L"0" ? L"off" : L"on/default (" + mouseSpeed + L")",
         L"medium for aim consistency; polling rate is mouse/driver-side",
         L"low; desktop feel changes",
         L"MouseSpeed/Thresholds=0 + linear curves (anc.input + gaming.input)",
         {L"anc.input.mouseaccel", L"anc.input.mousethresh1",
          L"anc.input.mousethresh2", L"gaming.input.smoothx",
          L"gaming.input.smoothy"},
         mouseSpeed != L"0", 15});
    DWORD throttle = latDword(
        HKEY_LOCAL_MACHINE,
        L"SYSTEM\\CurrentControlSet\\Control\\Power\\PowerThrottling",
        L"PowerThrottlingOff", 0);
    add({L"power-throttling", L"Power throttling off",
         throttle ? L"off" : L"on/default",
         L"small-medium on laptops/hybrid CPUs", L"amber: battery/heat",
         L"PowerThrottlingOff=1 via anc.latency.throttleoff",
         {L"anc.latency.throttleoff"}, throttle == 0, 25});
    add({L"core-parking", L"Core parking min cores 100% (current plan)",
         L"plan-dependent (powercfg)",
         L"small: wake latency on parked cores", L"amber: idle power/heat",
         L"CPMINCORES=100 AC/DC + boost (gaming.power.*)",
         {L"gaming.power.parking.ac", L"gaming.power.parking.dc",
          L"gaming.power.boost.ac"},
         true, 30});
    DWORD timerReq = latDword(
        HKEY_LOCAL_MACHINE,
        L"SYSTEM\\CurrentControlSet\\Control\\Session Manager\\kernel",
        L"GlobalTimerResolutionRequests", 0);
    add({L"timer-resolution", L"Global timer resolution requests",
         timerReq ? L"on" : L"off/default",
         L"small: sleep granularity for games/audio", L"amber: power/heat, reboot",
         L"GlobalTimerResolutionRequests=1 via gaming.timer.global. "
         L"Note: per-process timer tools still win; no fake 0.5ms claim.",
         {L"gaming.timer.global"}, timerReq == 0, 35});
    DWORD resp = latDword(
        HKEY_LOCAL_MACHINE,
        L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Multimedia\\SystemProfile",
        L"SystemResponsiveness", 20);
    add({L"mmcss", L"MMCSS responsiveness + Games profile",
         format(L"SystemResponsiveness=%lu", resp),
         L"small: foreground CPU share", L"low-amber: background tasks slower",
         L"SystemResponsiveness + Games priority (anc.latency.* + gaming.mmcss.*)",
         {L"anc.latency.responsiveness", L"anc.latency.games.priority",
          L"anc.latency.games.category", L"gaming.mmcss.games.clockrate"},
         resp > 10, 28});
    add({L"nagle", L"Nagle / delayed ACK (per adapter)",
         L"per-interface TcpAckFrequency/TCPNoDelay",
         L"small for online games; none for downloads",
         L"amber: more small packets",
         L"Existing per-interface actions + gaming.net.tcpdelackticks=0",
         {L"gaming.net.tcpdelackticks"}, true, 40});
    int msi = countMsiDevices();
    add({L"msi-mode", L"MSI interrupt mode (GPU/NIC/storage)",
         msi < 0 ? L"unknown (registry unreadable)"
                 : format(L"%d PCI device(s) MSISupported=1", msi),
         L"small-medium DPC sharing reduction",
         L"amber/red: driver-class, two-phase reboot staging only",
         L"io.msi.storage + DirectIO MSI suite; never live-switched",
         {L"io.msi.storage"}, msi == 0, 32});
    DWORD sysmain = latDword(
        HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\SysMain",
        L"Start", 2);
    DWORD wsearch = latDword(
        HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\WSearch",
        L"Start", 2);
    add({L"sysmain-search", L"SysMain + Search indexing load",
         format(L"SysMain Start=%lu, WSearch Start=%lu", sysmain, wsearch),
         L"small-medium on HDD / busy SSD: background IO",
         L"amber: slower search/app launch",
         L"Disable via io/directio service actions (reboot-deferred)",
         {L"io.svc.readyboost"}, sysmain != 4 || wsearch != 4, 22});
    DWORD rtOff = latDword(
        HKEY_LOCAL_MACHINE,
        L"SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Real-Time Protection",
        L"DisableRealtimeMonitoring", 0);
    add({L"defender-scan", L"Defender real-time scanning state",
         rtOff ? L"disabled by policy" : L"enabled/default",
         L"medium IO/CPU when scanning game folders",
         L"RED: malware protection loss - suggestion only, never pre-ticked",
         L"Prefer folder exclusions in Windows Security; full off is "
         L"defender.rt.realtime (red, explicit)",
         {L"defender.rt.realtime"}, false, 45});
    MEMORYSTATUSEX mem{}; mem.dwLength = sizeof(mem);
    GlobalMemoryStatusEx(&mem);
    add({L"ram-pressure", L"RAM pressure / pagefile",
         format(L"%lu%% used, %llu MB free", mem.dwMemoryLoad,
                (unsigned long long)(mem.ullAvailPhys / 1048576)),
         mem.dwMemoryLoad > 85 ? L"large if paging during play"
                               : L"none needed now",
         L"info: close background apps / more RAM beats tweaks",
         L"No tweak applied; check startup load + background apps centres",
         {}, mem.dwMemoryLoad > 85, 8});
    // Startup load count (HKCU+HKLM Run).
    int startup = 0;
    for (HKEY root : {HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE}) {
        HKEY hk = nullptr;
        if (RegOpenKeyExW(root,
                          L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
                          0, KEY_READ, &hk) == ERROR_SUCCESS) {
            DWORD vals = 0;
            RegQueryInfoKeyW(hk, nullptr, nullptr, nullptr, nullptr, nullptr,
                             nullptr, &vals, nullptr, nullptr, nullptr,
                             nullptr);
            startup += (int)vals;
            RegCloseKey(hk);
        }
    }
    add({L"startup-load", L"Startup / background load",
         format(L"%d Run-key entries (HKCU+HKLM)", startup),
         startup > 12 ? L"medium: boot + background CPU/IO"
                      : L"small",
         L"low: use Startup manager, reversible",
         L"Open Startup/Autoruns centre; nothing auto-disabled here",
         {}, startup > 12, 18});
    add({L"bcd-timers", L"Dynamic tick / HPET / platform clock (BCD)",
         L"see bcdedit /enum (next-boot effect)",
         L"disputed/small; measure before/after",
         L"amber/red: boot store, BitLocker recovery-key risk, next boot",
         L"anc.kernel.bcd.* actions, labelled next-boot, never silent",
         {L"anc.kernel.bcd.dynamictick", L"anc.kernel.bcd.platformtick"},
         false, 48});
    add({L"dpc-drivers", L"DPC-heavy driver hints",
         L"no xperf/LatencyMon trace available to AtlasKit",
         L"unknown until measured",
         L"info only",
         L"Honest: run LatencyMon/WPR, then check Drivers centre + "
         L"Event log (System) for storport/ndis/dxgkrnl warnings; "
         L"AtlasKit does not invent DPC numbers",
         {}, false, 50});
    std::sort(out.begin(), out.end(), [](const LatSug& a, const LatSug& b) {
        if (a.suggested != b.suggested) return a.suggested > b.suggested;
        return a.rank < b.rank;
    });
    log.info(L"latency: configuration-state scan only - no DPC/ISR "
             L"measurement (needs xperf/WPR or LatencyMon trace)");
    return out;
}
} // namespace
std::vector<CentreRow> scanLatency(const Manifest& m, const LogFn& log) {
    std::vector<CentreRow> rows;
    for (const auto& s : latencySuggestions(m, log)) {
        CentreRow r = row5(
            L"latency:" + s.id,
            s.suggested ? L"SUGGESTED" : L"ok/info",
            s.title, s.state,
            L"gain: " + s.gain + L" | risk: " + s.risk + L" | change: " +
                s.change +
                (s.actions.empty()
                     ? L""
                     : L" | actions: " + std::to_wstring(s.actions.size())),
            !s.actions.empty());
        r.checked = s.suggested && !s.actions.empty() &&
                    s.id != L"defender-scan" && s.id != L"bcd-timers";
        rows.push_back(r);
    }
    return rows;
}
int latencyAction(const Manifest& m, const std::wstring& mode,
                  const std::vector<std::wstring>& args, bool dryRun,
                  bool assumeYes, Journal* j, const LogFn& log) {
    auto sugs = latencySuggestions(m, log);
    if (mode.empty() || mode == L"scan" || mode == L"suggest") {
        for (const auto& r : scanLatency(m, log))
            log.info(format(L"  [%s] [%-10s] %-38s %-28s %s",
                            r.checked ? L"x" : L" ", r.c1.c_str(),
                            r.c2.c_str(), r.c3.c_str(), r.c4.c_str()));
        log.info(L"latency: apply ticked/suggested with --latency apply "
                 L"[id...] [--dry-run] [--yes]; export with --latency "
                 L"export FILE.html");
        return 0;
    }
    if (mode == L"export") {
        if (args.empty()) { log.err(L"--latency export FILE"); return 2; }
        bool html = iEndsWith(args[0], L".html");
        std::wstring text;
        if (html)
            text = L"<!DOCTYPE html><html><head><meta charset=utf-8>"
                   L"<title>AtlasKit latency report</title></head><body>"
                   L"<h1>AtlasKit latency report</h1><p>Configuration-state "
                   L"scan only; no DPC/ISR measurement (needs xperf/WPR or "
                   L"LatencyMon).</p><table border=1 cellspacing=0 "
                   L"cellpadding=6><tr><th>Suggestion</th><th>State</th>"
                   L"<th>Gain</th><th>Risk</th><th>Exact change</th></tr>";
        else
            text = L"AtlasKit latency report\nConfiguration-state scan "
                   L"only; no DPC/ISR measurement (needs xperf/WPR or "
                   L"LatencyMon).\n\n";
        for (const auto& s : sugs) {
            if (html)
                text += L"<tr><td>" + s.title + L"</td><td>" + s.state +
                        L"</td><td>" + s.gain + L"</td><td>" + s.risk +
                        L"</td><td>" + s.change + L"</td></tr>";
            else
                text += (s.suggested ? L"[SUGGESTED] " : L"[ok/info] ") +
                        s.title + L"\n  state: " + s.state +
                        L"\n  gain: " + s.gain + L"\n  risk: " + s.risk +
                        L"\n  change: " + s.change + L"\n";
        }
        if (html) text += L"</table></body></html>";
        if (dryRun) {
            log.info(L"latency dry-run: would write report to " + args[0]);
            return 0;
        }
        bool ok = writeText5(args[0], text);
        log.info(L"latency: report " + args[0] + (ok ? L" written" : L" FAILED"));
        return ok ? 0 : 3;
    }
    if (mode == L"apply") {
        std::set<std::wstring> want;
        for (auto& a : args) {
            std::wstring id = lower(a);
            if (id.rfind(L"latency:", 0) == 0) id = id.substr(8);
            want.insert(id);
        }
        std::vector<const Action*> sel;
        std::set<std::wstring> seen;
        for (const auto& s : sugs) {
            bool take = want.empty()
                            ? (s.suggested && s.id != L"defender-scan" &&
                               s.id != L"bcd-timers")
                            : want.count(s.id) > 0;
            if (!take) continue;
            if (s.actions.empty()) {
                log.info(L"latency: " + s.id +
                         L" is info-only, nothing to apply");
                continue;
            }
            for (const auto& id : s.actions) {
                if (seen.count(lower(id))) continue;
                seen.insert(lower(id));
                for (const auto& a : m.actions)
                    if (lower(a.id) == lower(id) && a.usable()) {
                        sel.push_back(&a);
                        break;
                    }
            }
        }
        if (sel.empty()) {
            log.err(L"latency apply: nothing selected/suggested");
            return 2;
        }
        log.info(format(L"latency apply: %d manifest action(s) (%s); "
                        L"driver/MSI staged two-phase, BCD next-boot "
                        L"labelled", (int)sel.size(),
                        dryRun ? L"dry-run" : L"apply"));
        if (!dryRun && !assumeYes) {
            log.err(L"latency apply needs --yes (or --dry-run)");
            return 2;
        }
        int risky = orderRiskyLast(sel);
        (void)risky;
        Engine e(log);
        Journal local; std::wstring jpath;
        Journal* jp = j;
        if (!dryRun && !jp) {
            std::wstring jdir = dataDir() + L"\\journal"; ensureDir(jdir);
            jpath = newJournalPath(jdir);
            if (!local.open(jpath)) {
                log.err(L"latency: cannot create journal");
                return 2;
            }
            jp = &local;
        } else if (jp) {
            jpath = jp->path();
        }
        int applied = 0, failed = 0;
        for (const Action* a : sel) {
            runLogStepStart(a->id, a->title, actionTarget(*a));
            ULONGLONG t0 = GetTickCount64();
            std::wstring status;
            bool ok;
            if (dryRun) {
                status = e.preview(*a);
                log.info(L"  " + a->id + L": " + status);
                ok = true;
            } else {
                ok = applyOrStageDeferred(e, *a, *jp, jpath, status);
            }
            runLogStepDone(a->id, ok, GetTickCount64() - t0, status);
            ok ? ++applied : ++failed;
            yieldBetweenActions();
        }
        if (jp == &local) {
            local.close();
            dropEmptyJournal(jpath);
            log.info(L"latency: journal " + jpath);
        }
        log.info(format(L"latency apply: %d applied/staged, %d failed",
                        applied, failed));
        return failed ? 3 : 0;
    }
    log.err(L"--latency takes scan|suggest|apply [id...]|export FILE");
    return 2;
}

} // namespace ak
