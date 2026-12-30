// See deferred.h. Clean-room; no third-party code/text/assets.
#include "deferred.h"
#include "runner.h"
#include <cstdio>
#include <ctime>
#include <io.h>
#include <psapi.h>
#include <set>
#include <map>

namespace ak {
namespace {

// Full path under System32: never resolve schtasks/fltmc through PATH (a
// planted schtasks.exe earlier in PATH would run as the caller/SYSTEM).
std::wstring sysTool(const wchar_t* name) {
    wchar_t dir[MAX_PATH] = {0};
    UINT n = GetSystemDirectoryW(dir, MAX_PATH);
    if (n == 0 || n >= MAX_PATH) return name;
    return std::wstring(dir, n) + L"\\" + name;
}
// CommandLineToArgvW quoting: quote when needed, double backslashes that
// precede a quote or the closing quote. No shell is involved anywhere in
// this file, so &, |, ^, % in a value cannot become a second command; this
// stops a value breaking out of its own argument (custom-profile injection).
std::wstring quoteArg(const std::wstring& arg) {
    if (!arg.empty() && arg.find_first_of(L" \t\"") == std::wstring::npos)
        return arg;
    std::wstring out = L"\"";
    size_t slashes = 0;
    for (wchar_t c : arg) {
        if (c == L'\\') { ++slashes; continue; }
        if (c == L'"') out.append(slashes * 2 + 1, L'\\');
        else out.append(slashes, L'\\');
        slashes = 0;
        out += c;
    }
    out.append(slashes * 2, L'\\');
    out += L'"';
    return out;
}
// Service names come from profiles (incl. custom ones) and from the state
// file: reject anything that could walk the registry tree or break quoting.
bool validServiceName(const std::wstring& name) {
    if (name.empty() || name.size() > 256) return false;
    if (name == L"." || name == L"..") return false;
    for (wchar_t c : name) {
        if (c < 0x20 || c == L'\\' || c == L'/' || c == L'"' || c == L'\'')
            return false;
    }
    return true;
}
int runCapture(const std::wstring& cmdline, std::wstring& out) {
    out.clear();
    std::wstring cmd = cmdline;
    SECURITY_ATTRIBUTES sa{sizeof(sa), nullptr, TRUE};
    HANDLE rd = nullptr, wr = nullptr;
    if (!CreatePipe(&rd, &wr, &sa, 0)) return -1;
    SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);
    STARTUPINFOW si{}; si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
    si.hStdOutput = wr; si.hStdError = wr; si.wShowWindow = SW_HIDE;
    PROCESS_INFORMATION pi{};
    BOOL started = CreateProcessW(nullptr, &cmd[0], nullptr, nullptr, TRUE,
                                  CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi);
    CloseHandle(wr);
    if (!started) { CloseHandle(rd); return -1; }
    // Outputs here are small (schtasks/fltmc); wait first, then drain. The
    // old version never captured at all, so the fltmc loaded-check and every
    // schtasks error message silently read an empty string.
    DWORD wait = WaitForSingleObject(pi.hProcess, 60000);
    if (wait != WAIT_OBJECT_0) TerminateProcess(pi.hProcess, 1);
    std::string raw;
    char buf[4096]; DWORD got = 0, avail = 0;
    while (PeekNamedPipe(rd, nullptr, 0, nullptr, &avail, nullptr) && avail > 0 &&
           ReadFile(rd, buf, sizeof(buf), &got, nullptr) && got > 0)
        raw.append(buf, got);
    CloseHandle(rd);
    DWORD rc = 1;
    GetExitCodeProcess(pi.hProcess, &rc);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    int n = MultiByteToWideChar(CP_ACP, 0, raw.c_str(), (int)raw.size(), nullptr, 0);
    if (n > 0) {
        out.resize((size_t)n);
        MultiByteToWideChar(CP_ACP, 0, raw.c_str(), (int)raw.size(), &out[0], n);
    }
    return wait == WAIT_OBJECT_0 ? (int)rc : -1;
}
bool ci(const std::wstring& hay, const wchar_t* needle) {
    return lower(hay).find(lower(needle)) != std::wstring::npos;
}

// Service names that are kernel drivers / minifilters / filter-adjacent:
// touching these live is the 0x7E class. Shared spirit with bsodRiskyAction.
const wchar_t* kFilterSvc[] = {
    L"wdfilter", L"wdboot", L"wdnisdrv", L"wdnis", L"windefend", L"sense",
    L"mssecflt", L"mssecwfp", L"securityhealthservice", L"bfe", L"mpssvc",
    L"mpsdrv", L"eventlog", L"wfp", L"ucpd", L"cldflt", L"bindflt",
    L"wcifs", L"wof", L"fileinfo", L"storqosflt", L"luafv", L"npsvctrig",
    L"trkwks", L"tdx", L"netbt", L"lltdio", L"rspndr", L"gpuenergydrv",
    L"rdyboost", L"usbstor", L"storahci", L"stornvme",
};
bool isFilterSvc(const std::wstring& name) {
    std::wstring n = lower(name);
    for (const wchar_t* s : kFilterSvc) if (n == s) return true;
    return false;
}
// Extract <name> from ...\Services\<name>[\...]
std::wstring serviceFromPath(const std::wstring& path) {
    std::wstring p = lower(path);
    const std::wstring marker = L"\\services\\";
    size_t at = p.find(marker);
    if (at == std::wstring::npos) return L"";
    std::wstring rest = path.substr(at + marker.size());
    size_t slash = rest.find(L'\\');
    return slash == std::wstring::npos ? rest : rest.substr(0, slash);
}
std::wstring svcKey(const std::wstring& name) {
    return L"HKLM\\SYSTEM\\CurrentControlSet\\Services\\" + name;
}
DWORD startValue(const std::wstring& s, bool& ok) {
    ok = true;
    if (s == L"disabled") return 4;
    if (s == L"manual") return 3;
    if (s == L"auto") return 2;
    if (s == L"system") return 1;
    if (s == L"boot") return 0;
    ok = false;
    return 4;
}
const wchar_t* startNameOf(DWORD v) {
    switch (v) {
    case 0: return L"boot"; case 1: return L"system"; case 2: return L"auto";
    case 3: return L"manual"; case 4: return L"disabled"; default: return L"?";
    }
}
bool readDword(const std::wstring& fullPath, const std::wstring& value, DWORD& out) {
    bool present = false;
    std::wstring s = regReadString(fullPath, value, present);
    if (!present) return false;
    out = (DWORD)wcstoul(s.c_str(), nullptr, 0);
    return true;
}
long long bootEpochSeconds() {
    FILETIME ft; GetSystemTimeAsFileTime(&ft);
    ULARGE_INTEGER u; u.LowPart = ft.dwLowDateTime; u.HighPart = ft.dwHighDateTime;
    long long nowSec = (long long)(u.QuadPart / 10000000ULL) - 11644473600LL;
    return nowSec - (long long)(GetTickCount64() / 1000);
}
std::wstring oneLine(std::wstring s) {
    for (auto& c : s) if (c == L'\n' || c == L'\r' || c == L'\t') c = L' ';
    return s;
}
void flushStateFile(FILE* f) {
    fflush(f);
    _commit(_fileno(f));  // FlushFileBuffers equivalent: survive BSOD/power loss
}
void writeEntryLine(FILE* f, const DeferredEntry& e) {
    fwprintf(f, L"%ls\t%ls\t%ls\t%ls\t%ls\t%ls\t%lld\n", oneLine(e.stamp).c_str(),
             oneLine(e.actionId).c_str(), oneLine(e.kind).c_str(),
             oneLine(e.target).c_str(), oneLine(e.detail).c_str(),
             oneLine(e.journalPath).c_str(), e.bootEpoch);
}
bool appendState(const DeferredEntry& e);
// Batch append (directory contents): one open, deduped against what is
// already staged and within the batch, flushed once. Returns count added,
// or -1 on open failure.
int appendStates(const std::vector<DeferredEntry>& batch) {
    std::set<std::wstring> seen;
    for (const auto& e : deferredEntries())
        seen.insert(lower(e.kind) + L"\t" + lower(e.target) + L"\t" + lower(e.actionId));
    ensureDir(dataDir());
    FILE* f = _wfopen(deferredStatePath().c_str(), L"a, ccs=UTF-8");
    if (!f) return -1;
    int added = 0;
    for (const auto& e : batch) {
        std::wstring key = lower(e.kind) + L"\t" + lower(e.target) + L"\t" + lower(e.actionId);
        if (seen.count(key)) continue;
        seen.insert(key);
        writeEntryLine(f, e);
        ++added;
    }
    flushStateFile(f);
    fclose(f);
    return added;
}
bool appendState(const DeferredEntry& e) {
    // Re-applying the same preset before reboot must not stack duplicates.
    for (const auto& old : deferredEntries())
        if (lower(old.kind) == lower(e.kind) && lower(old.target) == lower(e.target) &&
            lower(old.actionId) == lower(e.actionId))
            return true;
    ensureDir(dataDir());
    FILE* f = _wfopen(deferredStatePath().c_str(), L"a, ccs=UTF-8");
    if (!f) return false;
    writeEntryLine(f, e);
    flushStateFile(f);
    fclose(f);
    return true;
}
void writeState(const std::vector<DeferredEntry>& entries) {
    if (entries.empty()) { DeleteFileW(deferredStatePath().c_str()); return; }
    FILE* f = _wfopen(deferredStatePath().c_str(), L"w, ccs=UTF-8");
    if (!f) return;
    for (const auto& e : entries) writeEntryLine(f, e);
    flushStateFile(f);
    fclose(f);
}
std::wstring cleanupScriptPath() { return dataDir() + L"\\deferred-cleanup.cmd"; }
void appendDeferredReport(const std::wstring& line);
const wchar_t* kCleanupTask = L"AtlasKit-DeferredCleanup";
static const Manifest* g_deferredManifest = nullptr;

// Phase-2 task: post-boot, delayed, SYSTEM. Runs AtlasKit itself
// (--deferred run-now) so not-loaded verification + quarantine + logging
// happen in code, not in a batch script (no key-name escaping surface).
// Recreated on every staging, so a deleted task self-heals.
bool cleanupTaskExists() {
    std::wstring out;
    std::wstring cmd = quoteArg(sysTool(L"schtasks.exe")) + L" /query /tn " +
                       quoteArg(kCleanupTask);
    return runCapture(cmd, out) == 0;
}
bool ensurePhase2Task(std::wstring& status) {
    wchar_t exeBuf[MAX_PATH] = {0};
    DWORD n = GetModuleFileNameW(nullptr, exeBuf, MAX_PATH);
    if (n == 0 || n >= MAX_PATH) { status = L"cannot resolve own exe path"; return false; }
    std::wstring exe(exeBuf, n);
    // Task Scheduler expands %VAR% in the action; a literal %...% in the exe
    // path would be rewritten. The 8.3 short path has no spaces and (almost
    // never) no %, so prefer it when it is clean; otherwise quote properly.
    wchar_t shortBuf[MAX_PATH] = {0};
    DWORD sn = GetShortPathNameW(exe.c_str(), shortBuf, MAX_PATH);
    if (sn > 0 && sn < MAX_PATH &&
        std::wstring(shortBuf, sn).find(L'%') == std::wstring::npos)
        exe.assign(shortBuf, sn);
    else if (exe.find(L'%') != std::wstring::npos) {
        status = L"exe path contains % (Task Scheduler would expand it): " + exe;
        return false;
    }
    // /tr value is one argument whose content is itself a quoted command:
    // quoteArg the inner command, then quoteArg that whole string for
    // schtasks' own command-line parsing. No profile-controlled text (ids,
    // keys, paths) ever enters this command - only our exe + fixed flags.
    std::wstring inner = quoteArg(exe) + L" --deferred run-now";
    std::wstring base = quoteArg(sysTool(L"schtasks.exe")) + L" /create /tn " +
                        quoteArg(kCleanupTask) + L" /sc ONSTART ";
    std::wstring tail = L" /ru SYSTEM /rl HIGHEST /tr " + quoteArg(inner) + L" /f";
    std::wstring out;
    int rc = runCapture(base + L"/delay 0002:00" + tail, out);
    if (rc != 0) {
        // Older schtasks without /delay: plain ONSTART still post-boot.
        rc = runCapture(base + tail, out);
    }
    if (rc != 0) { status = L"schtasks create failed: " + trim(out); return false; }
    return true;
}
// Recreate the phase-2 task if it was deleted after staging (called on
// launch/list/verify, not only at staging time). No-op when nothing needs
// phase 2 or the task is still there.
void ensurePhase2TaskIfNeeded(const std::vector<DeferredEntry>& entries) {
    bool need = false;
    for (const auto& e : entries)
        if (e.kind.rfind(L"remove-", 0) == 0 || e.kind == L"start-service" ||
            e.kind == L"stage2-action") need = true;
    if (!need || cleanupTaskExists()) return;
    std::wstring st;
    if (ensurePhase2Task(st))
        appendDeferredReport(L"phase-2 task was missing - recreated");
    else
        appendDeferredReport(L"phase-2 task missing and recreate failed: " + st);
}
void removeCleanupTask() {
    std::wstring out;
    runCapture(quoteArg(sysTool(L"schtasks.exe")) + L" /delete /tn " +
                   quoteArg(kCleanupTask) + L" /f",
               out);
    DeleteFileW(cleanupScriptPath().c_str());
}
std::wstring driverImagePath(const std::wstring& svcName) {
    bool present = false;
    std::wstring img = regReadString(svcKey(svcName), L"ImagePath", present);
    if (!present || img.empty()) return L"";
    img = expandEnv(img);
    if (ci(img, L"\\systemroot\\")) {
        wchar_t root[MAX_PATH] = {0};
        GetWindowsDirectoryW(root, MAX_PATH);
        size_t at = lower(img).find(L"\\systemroot\\");
        img = std::wstring(root) + img.substr(at + 11);
    }
    if (startsWith(lower(img), L"system32\\")) {
        wchar_t root[MAX_PATH] = {0};
        GetWindowsDirectoryW(root, MAX_PATH);
        img = std::wstring(root) + L"\\" + img;
    }
    size_t sp = img.find(L" -");  // strip arguments
    if (sp != std::wstring::npos) img = img.substr(0, sp);
    return trim(img);
}


// ---- 1.26.0/1.28.0/1.32.1 audit fixes: classify by TARGET, boot-critical & 0x7E denylist ----
const wchar_t* kBootCritical[] = {
    L"disk", L"partmgr", L"volmgr", L"volmgrx", L"volsnap", L"storport",
    L"storahci", L"stornvme", L"pci", L"acpi", L"clfs", L"ksecdd", L"cng",
    L"wdboot", L"wdfilter", L"wdnisdrv", L"mssecflt", L"mssecwfp",
    L"elam", L"mountmgr", L"fvevol",
    L"wof", L"wcifs", L"bindflt", L"cldflt", L"luafv", L"storqosflt",
    L"ntfs", L"fastfat", L"exfat", L"refs", L"mup", L"dfsc", L"csc",
    L"tdx", L"tcpip", L"netio", L"fwpkclnt", L"wfplwfs", L"vmbus",
    L"intelppm", L"amdkmpfd", L"processor", L"pdc", L"msisadrv",
    // 1.32.1: 0x7E kernel/ACPI/Pluton/Hyper-V/filter drivers never safe to disable
    L"prm", L"acpipagr", L"acpipmi", L"acpitime", L"bam", L"dam", L"wmiacpi",
    L"umbus", L"storflt", L"bttflt", L"ndisvirtualbus", L"vid", L"hvservice",
    L"vpci", L"sgrmagent", L"hsp", L"plutonheci", L"plutonhsp2", L"wtd",
    L"msseccore", L"amdfendr", L"intelpmt", L"rdyboost", L"mpsdrv", L"netbt",
    L"ndu", L"telemetry", L"gpuenergydrv",
};
bool bootCriticalName(const std::wstring& name) {
    std::wstring n = lower(name);
    for (const wchar_t* s : kBootCritical) if (n == s) return true;
    return false;
}
bool serviceKeyExists(const std::wstring& name) {
    HKEY hk = nullptr;
    std::wstring sub = L"SYSTEM\\CurrentControlSet\\Services\\" + name;
    bool ok = RegOpenKeyExW(HKEY_LOCAL_MACHINE, sub.c_str(), 0, KEY_READ, &hk) == ERROR_SUCCESS;
    if (hk) RegCloseKey(hk);
    return ok;
}
// Type 1 = kernel driver, 2 = file-system driver (target-based, not group).
bool isDriverServiceTarget(const std::wstring& name) {
    if (isFilterSvc(name)) return true;
    DWORD t = 0;
    if (readDword(svcKey(name), L"Type", t) && (t == 1 || t == 2)) return true;
    return false;
}
bool exactServiceKeyPath(const std::wstring& path, std::wstring& svc) {
    svc = serviceFromPath(path);
    if (svc.empty()) return false;
    std::wstring p = lower(path);
    std::wstring suffix = L"\\services\\" + lower(svc);
    return p.size() >= suffix.size() &&
           p.compare(p.size() - suffix.size(), suffix.size(), suffix) == 0;
}
enum LoadedState { LOADED_NO = 0, LOADED_YES = 1, LOADED_UNKNOWN = 2 };
// Tri-state: phase 2 must abort on UNKNOWN, not read a failed query as
// "not loaded" (the old bool did exactly that, and its fltmc output was
// never captured, so that check was dead code).
LoadedState serviceLoadedState(const std::wstring& name) {
    if (!validServiceName(name)) return LOADED_UNKNOWN;
    bool scmKnown = false, scmAbsent = false;
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (scm) {
        SC_HANDLE svc = OpenServiceW(scm, name.c_str(), SERVICE_QUERY_STATUS);
        if (svc) {
            SERVICE_STATUS st{};
            if (QueryServiceStatus(svc, &st)) {
                scmKnown = true;
                if (st.dwCurrentState == SERVICE_RUNNING ||
                    st.dwCurrentState == SERVICE_START_PENDING ||
                    st.dwCurrentState == SERVICE_STOP_PENDING ||
                    st.dwCurrentState == SERVICE_PAUSED ||
                    st.dwCurrentState == SERVICE_PAUSE_PENDING ||
                    st.dwCurrentState == SERVICE_CONTINUE_PENDING) {
                    CloseServiceHandle(svc);
                    CloseServiceHandle(scm);
                    return LOADED_YES;
                }
            }
            CloseServiceHandle(svc);
        } else if (GetLastError() == ERROR_SERVICE_DOES_NOT_EXIST) {
            scmKnown = true;
            scmAbsent = true;
        }
        CloseServiceHandle(scm);
    }
    // Loaded kernel image by exact base name (<name>.sys): catches a driver
    // still resident after its service record was disabled/deleted.
    bool enumOk = false;
    {
        DWORD cbNeeded = 0;
        std::vector<LPVOID> addrs(1024);
        if (EnumDeviceDrivers(addrs.data(), (DWORD)(addrs.size() * sizeof(LPVOID)),
                              &cbNeeded)) {
            size_t count = cbNeeded / sizeof(LPVOID);
            if (count > addrs.size()) {
                addrs.resize(count);
                if (!EnumDeviceDrivers(addrs.data(), cbNeeded, &cbNeeded)) count = 0;
                else enumOk = true;
            } else enumOk = true;
            std::wstring want = lower(name) + L".sys";
            for (size_t i = 0; i < count; ++i) {
                wchar_t base[256] = {0};
                if (GetDeviceDriverBaseNameW(addrs[i], base, 256) == 0) continue;
                if (lower(base) == want || lower(base) == lower(name))
                    return LOADED_YES;
            }
        }
    }
    // Minifilter list, first column exact match (substring matched "wof"
    // inside unrelated names and vice versa).
    std::wstring out;
    if (runCapture(quoteArg(sysTool(L"fltmc.exe")) + L" filters", out) == 0) {
        for (const auto& line : split(out, L'\n')) {
            std::wstring t = trim(line);
            size_t sp = t.find_first_of(L" \t");
            std::wstring first = sp == std::wstring::npos ? t : t.substr(0, sp);
            if (lower(first) == lower(name)) return LOADED_YES;
        }
    }
    (void)scmAbsent;
    // "Not loaded" needs both witnesses: SCM says stopped/absent AND the
    // kernel image list has no <name>.sys. Either one failing = UNKNOWN.
    if (scmKnown && enumOk) return LOADED_NO;
    return LOADED_UNKNOWN;
}
std::wstring quarantineDir() { return dataDir() + L"\\quarantine"; }
bool quarantineCopy(const std::wstring& path, std::wstring& kept) {
    if (!fileExists(path)) { kept.clear(); return true; }
    ensureDir(quarantineDir());
    std::wstring base = path;
    size_t slash = base.find_last_of(L"\\/");
    if (slash != std::wstring::npos) base = base.substr(slash + 1);
    kept = quarantineDir() + L"\\" + nowStamp() + L"-" + base;
    return CopyFileW(path.c_str(), kept.c_str(), FALSE) != FALSE;
}
bool deleteTreePath(const std::wstring& path) {
    DWORD attr = GetFileAttributesW(path.c_str());
    if (attr == INVALID_FILE_ATTRIBUTES) return true;  // already gone
    if (attr & FILE_ATTRIBUTE_REPARSE_POINT) {
        // Junction/symlink: remove the link only, never recurse into target.
        SetFileAttributesW(path.c_str(), FILE_ATTRIBUTE_NORMAL);
        return RemoveDirectoryW(path.c_str()) != FALSE ||
               DeleteFileW(path.c_str()) != FALSE ||
               GetFileAttributesW(path.c_str()) == INVALID_FILE_ATTRIBUTES;
    }
    if (!(attr & FILE_ATTRIBUTE_DIRECTORY)) {
        SetFileAttributesW(path.c_str(), FILE_ATTRIBUTE_NORMAL);
        if (DeleteFileW(path.c_str()) != FALSE) return true;
        if (GetLastError() == ERROR_ACCESS_DENIED) {
            std::wstring aclSt;
            if (grantAdminFileAccess(path, aclSt)) {
                SetFileAttributesW(path.c_str(), FILE_ATTRIBUTE_NORMAL);
                return DeleteFileW(path.c_str()) != FALSE ||
                       GetFileAttributesW(path.c_str()) == INVALID_FILE_ATTRIBUTES;
            }
        }
        return false;
    }
    bool ok = true;
    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileW((path + L"\\*").c_str(), &fd);
    if (h != INVALID_HANDLE_VALUE) {
        do {
            std::wstring n = fd.cFileName;
            if (n == L"." || n == L"..") continue;
            if (!deleteTreePath(path + L"\\" + n)) ok = false;
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    } else if (GetLastError() != ERROR_FILE_NOT_FOUND &&
               GetLastError() != ERROR_PATH_NOT_FOUND) {
        ok = false;  // could not enumerate: do not claim the tree is gone
    }
    SetFileAttributesW(path.c_str(), FILE_ATTRIBUTE_NORMAL);
    if (RemoveDirectoryW(path.c_str()) != FALSE) return ok;
    if (GetLastError() == ERROR_ACCESS_DENIED) {
        std::wstring aclSt;
        if (grantAdminFileAccess(path, aclSt)) {
            SetFileAttributesW(path.c_str(), FILE_ATTRIBUTE_NORMAL);
            return RemoveDirectoryW(path.c_str()) != FALSE && ok;
        }
    }
    return false;
}
// Collect a directory tree deepest-first (children before parents, root
// last) for staging: phase 2 then deletes exactly what was queued, in an
// order where every directory is empty when its turn comes. Reparse points
// are queued as leaves. Returns false when enumeration was incomplete
// (access denied / too deep / too many), so the caller can fall back to a
// phase-2-expanded entry instead of queueing a partial tree.
bool collectTreeDeepestFirst(const std::wstring& root,
                             std::vector<std::wstring>& out, int depth = 0) {
    if (depth > 64 || out.size() > 50000) return false;
    DWORD attr = GetFileAttributesW(root.c_str());
    if (attr == INVALID_FILE_ATTRIBUTES) return true;
    if ((attr & FILE_ATTRIBUTE_REPARSE_POINT) ||
        !(attr & FILE_ATTRIBUTE_DIRECTORY)) {
        out.push_back(root);
        return true;
    }
    bool complete = true;
    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileW((root + L"\\*").c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) {
        DWORD e = GetLastError();
        if (e != ERROR_FILE_NOT_FOUND && e != ERROR_PATH_NOT_FOUND &&
            e != ERROR_NO_MORE_FILES)
            complete = false;
    } else {
        do {
            std::wstring n = fd.cFileName;
            if (n == L"." || n == L"..") continue;
            if (!collectTreeDeepestFirst(root + L"\\" + n, out, depth + 1))
                complete = false;
            if (out.size() > 50000) { complete = false; break; }
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }
    out.push_back(root);
    return complete;
}
bool quarantineWanted(const std::wstring& path, bool always) {
    if (always) return true;
    std::wstring p = lower(path);
    for (const wchar_t* ext : {L".sys", L".exe", L".dll", L".ocx", L".cpl", L".efi"})
        if (iEndsWith(p, ext)) return true;
    return false;
}
// Parse "key=value" tokens recorded in a deferred entry's detail field.
bool detailField(const std::wstring& detail, const wchar_t* key, std::wstring& value) {
    std::wstring marker = std::wstring(key) + L"=";
    size_t at = detail.find(marker);
    if (at == std::wstring::npos) return false;
    size_t from = at + marker.size();
    size_t to = detail.find(L' ', from);
    value = detail.substr(from, to == std::wstring::npos ? std::wstring::npos : to - from);
    return !value.empty();
}
int detailAttempts(const std::wstring& detail) {
    std::wstring v;
    return detailField(detail, L"attempts", v) ? _wtoi(v.c_str()) : 0;
}
// Was this entry staged before the current boot started? The old test
// (thisBoot > stagedBoot + 120) never turned true when staging happened in
// the first ~2 minutes of a boot followed by a quick reboot, because both
// boot epochs are fixed constants - phase 2 then never ran. Compare the
// staging wall-clock stamp against this boot's start instead.
bool stagedBeforeThisBoot(const DeferredEntry& e) {
    long long thisBoot = bootEpochSeconds();
    int y = 0, mo = 0, d = 0, hh = 0, mi = 0, ss = 0;
    if (swscanf(e.stamp.c_str(), L"%4d%2d%2d-%2d%2d%2d", &y, &mo, &d, &hh, &mi, &ss) == 6) {
        std::tm tm{};
        tm.tm_year = y - 1900; tm.tm_mon = mo - 1; tm.tm_mday = d;
        tm.tm_hour = hh; tm.tm_min = mi; tm.tm_sec = ss; tm.tm_isdst = -1;
        std::time_t staged = std::mktime(&tm);
        if (staged > 0) return thisBoot > (long long)staged + 5;
    }
    return thisBoot > e.bootEpoch + 120;
}
bool deleteServiceKeyTree(const std::wstring& name) {
    std::wstring sub = L"SYSTEM\\CurrentControlSet\\Services\\" + name;
    LONG r = RegDeleteTreeW(HKEY_LOCAL_MACHINE, sub.c_str());
    if (r == ERROR_ACCESS_DENIED) {
        std::wstring aclSt;
        if (grantAdminRegAccessTree(L"HKLM", sub, aclSt))
            r = RegDeleteTreeW(HKEY_LOCAL_MACHINE, sub.c_str());
    }
    return r == ERROR_SUCCESS || !serviceKeyExists(name);
}
void appendDeferredReport(const std::wstring& line) {
    ensureDir(dataDir());
    FILE* f = _wfopen((dataDir() + L"\\deferred-report.txt").c_str(), L"a, ccs=UTF-8");
    if (!f) return;
    fwprintf(f, L"%ls %ls\n", nowStamp().c_str(), oneLine(line).c_str());
    flushStateFile(f);
    fclose(f);
}

} // namespace

void setDeferredManifest(const Manifest* m) { g_deferredManifest = m; }

bool isBootCriticalService(const std::wstring& name) { return bootCriticalName(name); }
bool isDriverOrFilterService(const std::wstring& name) {
    return validServiceName(name) && isDriverServiceTarget(name);
}

std::wstring deferredStatePath() { return dataDir() + L"\\deferred.tsv"; }

DeferClass deferClass(const Action& a, std::wstring* effect) {
    auto set = [&](const std::wstring& s) { if (effect) *effect = s; };
    // Commands that poke live drivers/servicing cannot be staged safely.
    if (a.kind == K_RUN) {
        std::wstring c = lower(a.cmd);
        if (c.find(L"fltmc") != std::wstring::npos ||
            c.find(L"sc.exe config") != std::wstring::npos ||
            c.find(L"sc config") != std::wstring::npos ||
            c.find(L"sc.exe stop") != std::wstring::npos ||
            c.find(L"sc stop") != std::wstring::npos ||
            c.find(L"sc.exe delete") != std::wstring::npos ||
            c.find(L"sc delete") != std::wstring::npos ||
            c.find(L"disable-pnpdevice") != std::wstring::npos ||
            c.find(L"dmaremappingcompatible") != std::wstring::npos ||
            c.find(L"deletejournal") != std::wstring::npos ||
            c.find(L"disable-netadapterbinding") != std::wstring::npos ||
            (c.find(L"netsh") != std::wstring::npos && c.find(L"reset") != std::wstring::npos) ||
            c.find(L"netsh wfp") != std::wstring::npos ||
            c.find(L"wevtutil") != std::wstring::npos ||
            c.find(L"vssadmin") != std::wstring::npos ||
            (c.find(L"pnputil") != std::wstring::npos && c.find(L"delete-driver") != std::wstring::npos) ||
            (c.find(L"taskkill") != std::wstring::npos && (c.find(L"msmpeng") != std::wstring::npos || c.find(L"nissrv") != std::wstring::npos || c.find(L"smartscreen") != std::wstring::npos)) ||
            c.find(L"mmagent") != std::wstring::npos ||
            c.find(L"disable-memorycompression") != std::wstring::npos) {
            set(L"cannot defer: live driver/memory command - needs its own explicit confirmation");
            return DEFER_CANNOT;
        }
        if (c.find(L"msisupported") != std::wstring::npos) {
            set(L"storage MSI interrupt mode staged in registry - takes effect at next boot, running driver untouched until then");
            return DEFER_REBOOT;
        }
        if (c.find(L"bcdedit") != std::wstring::npos ||
            c.find(L"dism") != std::wstring::npos) {
            set(L"boot-store/servicing change - takes effect at next boot");
            return DEFER_REBOOT;
        }
        return DEFER_LIVE;
    }
    if (a.kind == K_PROC) {
        std::wstring p = lower(a.procName);
        if (p.find(L"msmpeng") != std::wstring::npos || p.find(L"nissrv") != std::wstring::npos ||
            p.find(L"securityhealth") != std::wstring::npos || p.find(L"smartscreen") != std::wstring::npos ||
            p.find(L"windefend") != std::wstring::npos) {
            set(L"cannot defer: killing a running security process live - needs its own explicit confirmation");
            return DEFER_CANNOT;
        }
        return DEFER_LIVE;
    }
    if (a.kind == K_SVC &&
        (isDriverServiceTarget(a.svcName) || ci(a.group, L"defender") || ci(a.group, L"dr.") ||
         ci(a.group, L"wrp") || ci(a.group, L"wfp") || ci(a.group, L"firewall") ||
         ci(a.group, L"noscan-defender"))) {
        set(format(L"service %s start=%s staged in registry; the running "
                   L"driver/filter is NOT stopped now and keeps running until "
                   L"reboot, then does not load",
                   a.svcName.c_str(),
                   a.svcStart.empty() ? L"disabled" : a.svcStart.c_str()));
        return DEFER_REBOOT;
    }
    if (a.kind == K_REG || a.kind == K_REGKEY) {
        std::wstring svc;
        bool exactKey = exactServiceKeyPath(a.regPath, svc);
        if (!exactKey) svc = serviceFromPath(a.regPath);
        bool isKeyDel = (a.kind == K_REGKEY) &&
            (lower(a.regType) == L"delete" || lower(a.regData) == L"delete");
        // Classify by TARGET: only an exact service-key DELETION (never a key
        // create or subkey like EventLog\Application\Edge) is two-phase
        // removal; Start writes defer for driver/filter targets (Type 1/2 or list).
        if (a.kind == K_REGKEY && exactKey && isKeyDel) {
            set(format(L"two-phase removal of %s: phase 1 now sets Start=Disabled only "
                       L"(disabled now, removed after next boot once confirmed not loaded); "
                       L"phase 2 post-boot verifies not loaded, then deletes key + file "
                       L"(quarantined copy kept). Nothing is deleted live or at boot.",
                       svc.c_str()));
            return DEFER_REBOOT;
        }
        if (!svc.empty() && a.kind == K_REG && lower(a.regValue) == L"start" &&
            isDriverServiceTarget(svc)) {
            set(format(L"%s\\Start staged in registry; takes effect at next "
                       L"boot, running driver untouched until then",
                       svc.c_str()));
            return DEFER_REBOOT;
        }
        if (ci(a.regPath, L"hypervisorenforcedcodeintegrity") ||
            ci(a.regValue, L"hypervisorenforcedcodeintegrity") ||
            ci(a.regPath, L"deviceguard") || ci(a.regPath, L"\\control\\ci\\") ||
            ci(a.id, L"hvci") || ci(a.id, L"core-isolation") || ci(a.id, L"disablevbs")) {
            set(L"HVCI/VBS/code-integrity policy change - takes effect at next boot");
            return DEFER_REBOOT;
        }
        if (ci(a.regPath, L"memory management") &&
            (lower(a.regValue) == L"disablepagingexecutive" ||
             ci(a.regValue, L"paging"))) {
            set(L"kernel memory value - only takes effect at next boot");
            return DEFER_REBOOT;
        }
        if (ci(a.regPath, L"wmi\\autologger") || ci(a.regPath, L"winevt\\channels") ||
            (ci(a.regPath, L"eventlog") && !(a.kind == K_REGKEY && !isKeyDel))) {
            set(L"ETW/EventLog change staged; fully effective after reboot");
            return DEFER_REBOOT;
        }
        return DEFER_LIVE;
    }
    if ((a.kind == K_FILE || a.kind == K_DIR) &&
        (ci(a.filePath, L".sys") || ci(a.filePath, L"\\drivers\\") ||
         ci(a.filePath, L"windows defender") || ci(a.filePath, L"smartscreen") ||
         ci(a.group, L"defender") || ci(a.group, L"dr.") || ci(a.id, L"ucpd"))) {
        set(format(L"two-phase file removal %s: kept now, removed post-boot by %s "
                   L"only after not-loaded verification (quarantined copy kept); "
                   L"NOT queued in PendingFileRenameOperations",
                   a.filePath.c_str(), kCleanupTask));
        return DEFER_REBOOT;
    }
    if (a.kind == K_FEATURE) {
        set(L"optional-feature servicing - may require reboot to finish");
        return DEFER_REBOOT;
    }
    if (iStartsWith(a.id, L"bcd.") || iStartsWith(a.id, L"bitlocker.")) {
        set(L"boot configuration - takes effect at next boot");
        return DEFER_REBOOT;
    }
    return DEFER_LIVE;
}

int deferredCount(const std::vector<const Action*>& sel) {
    int n = 0;
    for (const Action* a : sel) if (deferClass(*a) == DEFER_REBOOT) ++n;
    return n;
}
int cannotDeferCount(const std::vector<const Action*>& sel) {
    int n = 0;
    for (const Action* a : sel) if (deferClass(*a) == DEFER_CANNOT) ++n;
    return n;
}

std::wstring deferredPlanText(const std::vector<const Action*>& sel) {
    std::wstring out;
    int n = 0, bootRisky = 0;
    for (const Action* a : sel) {
        if (a->boot == BOOT_RISKY) ++bootRisky;
        std::wstring effect;
        if (deferClass(*a, &effect) != DEFER_REBOOT) continue;
        ++n;
        if (n <= 14) {
            // Staging refuses these outright; the plan must not promise them.
            if ((a->kind == K_FILE || a->kind == K_DIR) &&
                pathBootCritical(expandEnv(a->filePath)))
                effect = L"REFUSED: boot-critical path - will not be staged or deleted";
            else if (a->kind == K_SVC && bootCriticalName(a->svcName))
                effect = L"REFUSED: boot-critical service - will not be staged or touched";
            out += format(L"  - %s: %s\n", a->id.c_str(), effect.c_str());
        }
    }
    // Preset selection arbitrates with winreOk assumed (elevate_feat/cli
    // selectPreset paths), which must not read as "WinRE-safe": the apply
    // loop rechecks reagentc and skips boot=risky when WinRE is missing.
    std::wstring winre;
    if (bootRisky > 0)
        winre = format(L"BOOT-RISKY (%d): these need Windows RE present. Preset "
                       L"selection does NOT prove WinRE; the apply loop rechecks "
                       L"and skips boot=risky actions if WinRE is unavailable.\n",
                       bootRisky);
    if (n == 0) return winre;
    std::wstring head = format(
        L"REBOOT-DEFERRED (%d): filter/driver work is staged, NOT done live. "
        L"Nothing running is stopped or unloaded now; a reboot is required "
        L"to finish these:\n", n);
    if (n > 14) out += format(L"  ...and %d more (full list in the log)\n", n - 14);
    return winre + head + out;
}

namespace {
// Shared Start-staging core. want: 0..4, or -1 = remove the Start value.
// Journals the old value BEFORE the registry write (Journal::add flushes),
// and records want=/prev= in the deferred detail so verify/cancel do not
// have to guess from prose or depend on the journal still existing.
bool stageStartCore(const std::wstring& svc, int want, bool allowBootCritical,
                    Journal* j, const std::wstring& actionId,
                    DeferredEntry& e, std::wstring& status) {
    if (!validServiceName(svc)) {
        status = L"REFUSED: invalid service name '" + svc + L"' - not staged";
        return false;
    }
    if (!allowBootCritical && bootCriticalName(svc)) {
        status = L"REFUSED: " + svc + L" is boot-critical (denylist) - not staged, not touched";
        runLogNote(L"DEFERRED-REBOOT REFUSED boot-critical " + svc);
        return false;
    }
    if (!serviceKeyExists(svc)) {
        status = L"REFUSED: service " + svc + L" does not exist - no phantom key created";
        return false;
    }
    DWORD old = 0;
    bool had = readDword(svcKey(svc), L"Start", old);
    if (!allowBootCritical && want == 4 && had && (old == 0 || old == 1)) {
        status = format(L"REFUSED: %s is %s-start (BSOD guard) - not staged, not touched",
                        svc.c_str(), startNameOf(old));
        runLogNote(L"DEFERRED-REBOOT REFUSED boot/system-start " + svc);
        return false;
    }
    std::wstring st;
    bool wrote = want < 0
        ? regWrite(svcKey(svc), L"Start", L"delete", L"", nullptr, st)
        : regWrite(svcKey(svc), L"Start", L"dword", std::to_wstring(want), nullptr, st);
    if (wrote && j) {
        j->add({L"deferred", svc, had ? std::to_wstring(old) : L"absent",
                want < 0 ? L"absent" : std::to_wstring(want), actionId});
        j->flush();
    }
    e.kind = L"svc-start";
    e.target = svc;
    e.detail = format(L"Start %s -> %s at next boot (was %s) want=%s prev=%s",
                      svc.c_str(), want < 0 ? L"absent" : startNameOf((DWORD)want),
                      had ? startNameOf(old) : L"absent",
                      want < 0 ? L"absent" : std::to_wstring(want).c_str(),
                      had ? std::to_wstring(old).c_str() : L"absent");
    if (!wrote) status = L"stage Start failed: " + st;
    return wrote;
}
} // namespace

bool stageServiceReenableForReboot(const std::wstring& name,
                                   const std::wstring& startName,
                                   bool startAfterReboot,
                                   const std::wstring& journalPath,
                                   std::wstring& status) {
    int want = -1;
    if (lower(startName) != L"absent") {
        bool parsed = false;
        DWORD v = startValue(lower(startName), parsed);
        if (!parsed) { status = L"bad start type: " + startName; return false; }
        want = (int)v;
    }
    runLogCheckpoint(L"DEFERRED-REBOOT staging re-enable " + name +
                     L" start=" + startName +
                     (startAfterReboot ? L" (started post-boot, NOT live)" : L""));
    DeferredEntry e;
    e.stamp = nowStamp();
    e.actionId = L"undo.reenable." + lower(name);
    e.journalPath = journalPath;
    e.bootEpoch = bootEpochSeconds();
    // Restoring a boot-critical driver's original Start is the safe
    // direction; the denylist blocks disabling/removing, not putting back.
    if (!stageStartCore(name, want, true, nullptr, e.actionId, e, status))
        return false;
    if (!appendState(e)) { status = L"cannot write deferred state"; return false; }
    if (startAfterReboot && want != 4) {
        DeferredEntry s = e;
        s.kind = L"start-service";
        s.target = name;
        s.detail = L"phase2 post-boot: start service after verifying restored "
                   L"Start (undo re-enable, never started live)";
        std::wstring st;
        if (!ensurePhase2Task(st)) {
            status = L"Start staged for reboot but phase-2 task failed: " + st +
                     L" (service will load per its Start type; start it manually "
                     L"after reboot if it is manual-start)";
            return false;
        }
        appendState(s);
    }
    status = format(L"DEFERRED-REBOOT re-enable: %s Start=%s staged; NOT started "
                    L"live%s", name.c_str(), startName.c_str(),
                    startAfterReboot && want != 4
                        ? L"; phase-2 task starts it after next boot"
                        : L"; takes effect at next boot");
    runLogNote(L"DEFERRED-REBOOT " + status);
    return true;
}

bool stageDeferred(const Action& a, Journal& j, const std::wstring& journalPath,
                   std::wstring& status) {
    std::wstring effect;
    deferClass(a, &effect);
    // Journal-before-mutation: intent entry + flush, then staging writes;
    // completion entry after. Undo ignores intent/done kinds.
    j.add({L"intent", a.id, L"deferred", effect, L""});
    j.flush();
    // Write-ahead: the DEFERRED-REBOOT line is flushed before staging writes.
    runLogCheckpoint(L"DEFERRED-REBOOT staging " + a.id + L": " + effect);
    DeferredEntry e;
    e.stamp = nowStamp();
    e.actionId = a.id;
    e.journalPath = journalPath;
    e.bootEpoch = bootEpochSeconds();
    bool ok = true;
    bool stateWritten = false;

    auto stageStart = [&](const std::wstring& svc, DWORD want) -> bool {
        return stageStartCore(svc, (int)want, false, &j, a.id, e, status);
    };
    auto blockedByLiveFilter = [](const std::wstring& st) -> bool {
        return st.find(L"0x000000B7") != std::wstring::npos ||
               ci(st, L"key still present after deletion");
    };

    std::wstring exactSvc;
    bool isKeyDel = (a.kind == K_REGKEY) &&
        (lower(a.regType) == L"delete" || lower(a.regData) == L"delete");

    if (a.kind == K_SVC) {
        bool parsed = false;
        DWORD want = startValue(a.svcStart.empty() ? L"disabled" : a.svcStart, parsed);
        if (!parsed) {
            status = L"bad start type: " + a.svcStart;
            ok = false;
        } else if (want == 4 && !bootCriticalName(a.svcName) && !serviceKeyExists(a.svcName)) {
            status = L"absent (n/a) - service " + a.svcName + L" does not exist (no phantom key created)";
            ok = true;
            stateWritten = true;
        } else {
            ok = stageStart(a.svcName, want);
            if (!ok && blockedByLiveFilter(status) && !bootCriticalName(a.svcName)) {
                std::wstring st2;
                if (stageActionForReboot(a, j, journalPath, L"live filter blocked Start write (0xB7)", st2)) {
                    status = st2;
                    return true;
                }
            }
            if (ok)
                status = format(L"DEFERRED-REBOOT: %s start=%s staged; running driver "
                                L"left alone until reboot", a.svcName.c_str(),
                                startNameOf(want));
        }
    } else if (a.kind == K_REGKEY && isKeyDel && exactServiceKeyPath(a.regPath, exactSvc)) {
        // Two-phase removal: phase 1 = Start=Disabled only. No pending-delete,
        // no boot-time key deletion. Phase 2 post-boot verifies not loaded.
        if (bootCriticalName(exactSvc)) {
            status = L"REFUSED: " + exactSvc + L" is boot-critical (denylist) - not staged, not touched";
            runLogNote(L"DEFERRED-REBOOT REFUSED boot-critical " + exactSvc);
            ok = false;
        } else if (!serviceKeyExists(exactSvc)) {
            status = L"absent (n/a) - service " + exactSvc + L" does not exist (no phantom key created)";
            ok = true;
            stateWritten = true;
        } else {
            std::wstring svcDetail;
            ok = stageStart(exactSvc, 4);
            svcDetail = e.detail;
            if (!ok && blockedByLiveFilter(status)) {
                std::wstring st2;
                if (stageActionForReboot(a, j, journalPath, L"live filter blocked Start write (0xB7)", st2)) {
                    status = st2;
                    return true;
                }
            }
            if (ok) {
                std::wstring st;
                if (!ensurePhase2Task(st)) {
                    status = L"disabled staged but phase-2 task failed: " + st +
                             L" (run --deferred run-now after reboot)";
                    ok = false;
                    // Keep the svc-start entry so verify/cancel still see it.
                    appendState(e);
                    stateWritten = true;
                } else {
                    e.kind = L"remove-service";
                    e.target = exactSvc;
                    // Carry want=/prev= so cancel can restore Start without the journal.
                    e.detail = L"phase1 done: Start=Disabled; phase2 post-boot verifies "
                               L"not loaded, then deletes key + file (quarantine kept) " +
                               svcDetail.substr(svcDetail.find(L"want="));
                    j.add({L"deferred-key", a.regPath, L"", L"", a.id});
                    j.flush();
                }
            }
            if (ok)
                status = format(L"DEFERRED two-phase: %s disabled now; removed after "
                                L"next boot once confirmed not loaded. Nothing deleted "
                                L"live or at boot.", exactSvc.c_str());
        }
    } else if (a.kind == K_REGKEY) {
        // Non-service-root regkey (key create or subkey delete): execute via
        // execReg, never misclassify as remove-service of the parent service.
        std::wstring st;
        ok = execReg(a, j, st);
        if (!ok && blockedByLiveFilter(st)) {
            std::wstring st2;
            if (stageActionForReboot(a, j, journalPath, L"running component held/recreated key", st2)) {
                status = st2;
                return true;
            }
        }
        stateWritten = true;
        status = ok ? (st.empty() ? L"key applied" : st) : st;
    } else if (a.kind == K_REG) {
        std::wstring svc = serviceFromPath(a.regPath);
        if (!svc.empty() && lower(a.regValue) == L"start") {
            // A Services\<svc>\Start write must go through the same
            // boot-critical/exists guards as a svc action, not around them.
            if (lower(a.regType) == L"delete") {
                ok = stageStartCore(svc, -1, false, &j, a.id, e, status);
            } else {
                wchar_t* end = nullptr;
                long v = wcstol(a.regData.c_str(), &end, 0);
                if (!end || *end != 0 || v < 0 || v > 4) {
                    status = L"bad Start value: " + a.regData;
                    ok = false;
                } else ok = stageStart(svc, (DWORD)v);
            }
            if (ok) status = L"DEFERRED-REBOOT: " + effect;
        } else {
            // Registry staging write itself is the deferral (next-boot effect).
            // Record the expected value so verify-after-reboot can actually
            // check it instead of claiming success unconditionally.
            std::wstring st;
            ok = regWrite(a.regPath, a.regValue, a.regType, a.regData, &j, st);
            e.kind = L"reg";
            e.target = a.regPath + L"\\" + a.regValue;
            e.detail = effect + L" expecttype=" + oneLine(a.regType) +
                       L" expect=" + oneLine(a.regData);
            status = ok ? L"DEFERRED-REBOOT: " + effect : L"stage failed: " + st;
        }
    } else if (a.kind == K_FILE || a.kind == K_DIR) {
        std::wstring path = expandEnv(a.filePath);
        DWORD attr = GetFileAttributesW(path.c_str());
        if (attr == INVALID_FILE_ATTRIBUTES) {
            status = L"absent (n/a) - nothing to defer";
            e.kind = L"remove-file";
            e.target = path;
            e.detail = L"already absent";
            appendState(e);
            j.add({L"done", a.id, L"ok", status, L""});
            return true;
        }
        // Same guards as the live delete path (execFileAction): staging must
        // not become a way around the boot-critical / allow-list policy.
        if (pathBootCritical(path)) {
            status = L"REFUSED: boot-critical path - not staged, not deleted: " + path;
            runLogNote(L"DEFERRED-REBOOT REFUSED boot-critical path " + path);
            j.add({L"done", a.id, L"fail", status, L""});
            return false;
        }
        std::wstring why;
        if (!pathAllowedForDelete(path, why)) {
            status = L"REFUSED: " + why + L" (" + path + L")";
            runLogNote(L"DEFERRED-REBOOT REFUSED allow-list " + path);
            j.add({L"done", a.id, L"fail", status, L""});
            return false;
        }
        std::wstring st;
        ok = ensurePhase2Task(st);
        if (!ok) {
            status = L"phase-2 task failed: " + st;
        } else if ((attr & FILE_ATTRIBUTE_DIRECTORY) &&
                   !(attr & FILE_ATTRIBUTE_REPARSE_POINT)) {
            // Directory: queue contents deepest-first (files, then their
            // folders, root last) so phase 2 deletes exactly what was
            // queued, each directory empty when its turn comes. Files added
            // after staging are NOT queued and keep the root non-empty,
            // which phase 2 reports instead of deleting unqueued data.
            std::vector<std::wstring> tree;
            bool complete = collectTreeDeepestFirst(path, tree);
            j.add({L"deferred-file", path, L"", L"", a.id});
            j.flush();
            if (complete) {
                std::vector<DeferredEntry> batch;
                for (const auto& item : tree) {
                    DWORD ia = GetFileAttributesW(item.c_str());
                    DeferredEntry be = e;
                    be.target = item;
                    be.kind = (ia != INVALID_FILE_ATTRIBUTES &&
                               (ia & FILE_ATTRIBUTE_DIRECTORY) &&
                               !(ia & FILE_ATTRIBUTE_REPARSE_POINT))
                                  ? L"remove-dir"
                                  : L"remove-file";
                    be.detail = L"phase1 done: kept now; queued from directory " +
                                path + L"; phase2 post-boot deletes deepest-first "
                                L"(quarantine for driver/executable files)";
                    batch.push_back(be);
                }
                int added = appendStates(batch);
                if (added < 0) {
                    status = L"cannot write deferred state";
                    ok = false;
                } else {
                    stateWritten = true;
                    status = format(L"DEFERRED two-phase directory: %d item(s) queued "
                                    L"deepest-first under %s; kept now, removed "
                                    L"post-boot after not-loaded verification",
                                    (int)batch.size(), path.c_str());
                }
            } else {
                // Enumeration incomplete now (access/depth/count): queue the
                // root with expand=phase2; phase 2 (SYSTEM) expands the tree
                // deepest-first at deletion time.
                e.kind = L"remove-dir";
                e.target = path;
                e.detail = L"phase1 done: kept now; expand=phase2 (staging "
                           L"enumeration incomplete); phase2 expands contents "
                           L"deepest-first, verifies not loaded, then deletes";
                status = L"DEFERRED two-phase directory (phase-2 expansion): " + path;
            }
        } else {
            j.add({L"deferred-file", path, L"", L"", a.id});
            j.flush();
            e.kind = (attr & FILE_ATTRIBUTE_DIRECTORY) ? L"remove-dir" : L"remove-file";
            e.target = path;
            e.detail = L"phase1 done: kept now; phase2 post-boot verifies not loaded, "
                       L"then deletes (quarantine kept)";
            status = L"DEFERRED two-phase file: kept now, removed post-boot "
                     L"after not-loaded verification: " + path;
        }
    } else {
        // BCD/HVCI/feature/ETW class: the write itself only takes effect at
        // reboot. Caller executes normally but lists it as deferred; here we
        // only record state. (Apply loops handle this branch themselves.)
        e.kind = L"next-boot";
        e.target = a.id;
        e.detail = effect;
        status = L"DEFERRED-REBOOT: " + effect;
    }
    if (ok && !stateWritten) appendState(e);
    j.add({L"done", a.id, ok ? L"ok" : L"fail", status, L""});
    j.flush();
    runLogNote(L"DEFERRED-REBOOT " + a.id + L" " + status);
    return ok;
}

std::vector<DeferredEntry> deferredEntries() {
    std::vector<DeferredEntry> out;
    FILE* f = _wfopen(deferredStatePath().c_str(), L"r, ccs=UTF-8");
    if (!f) return out;
    wchar_t buf[16384];  // long queued paths must not truncate into a lost entry
    while (fgetws(buf, 16384, f)) {
        std::wstring line = trim(buf);
        if (line.empty()) continue;
        auto parts = split(line, L'\t');
        if (parts.size() < 7) continue;
        DeferredEntry e;
        e.stamp = parts[0]; e.actionId = parts[1]; e.kind = parts[2];
        e.target = parts[3]; e.detail = parts[4]; e.journalPath = parts[5];
        e.bootEpoch = _wtoi64(parts[6].c_str());
        out.push_back(e);
    }
    fclose(f);
    return out;
}

namespace {
// Phase 2: only delete when verified NOT loaded. Returns entries kept.
std::vector<DeferredEntry> phase2(const std::vector<DeferredEntry>& entries,
                                  const LogFn& log, bool force) {
    std::vector<DeferredEntry> keep;
    std::map<std::wstring, LoadedState> loadedCache;
    auto loaded = [&](const std::wstring& svc) -> LoadedState {
        auto it = loadedCache.find(lower(svc));
        if (it != loadedCache.end()) return it->second;
        LoadedState s = serviceLoadedState(svc);
        loadedCache[lower(svc)] = s;
        return s;
    };
    // Bounded retries, counted once per boot (phase2 runs on every launch;
    // five launches in one boot must not exhaust the budget).
    auto bumpAttempts = [&](DeferredEntry& e) -> bool {
        long long thisBoot = bootEpochSeconds();
        std::wstring lastBoot;
        bool sameBoot = detailField(e.detail, L"lastboot", lastBoot) &&
                        _wtoi64(lastBoot.c_str()) == thisBoot;
        int attempts = detailAttempts(e.detail);
        if (!sameBoot) ++attempts;
        std::wstring d = e.detail;
        for (const wchar_t* tok : {L" attempts=", L" lastboot="}) {
            size_t at = d.rfind(tok);
            if (at != std::wstring::npos) d = d.substr(0, at);
        }
        e.detail = d + L" attempts=" + std::to_wstring(attempts) +
                   L" lastboot=" + std::to_wstring(thisBoot);
        return attempts < 5;
    };
    auto stemOf = [](const std::wstring& path) {
        std::wstring base = path;
        size_t sl = base.find_last_of(L"\\/");
        if (sl != std::wstring::npos) base = base.substr(sl + 1);
        size_t dot = base.find_last_of(L'.');
        return dot == std::wstring::npos ? base : base.substr(0, dot);
    };
    // A remove-service image legitimately lives in System32\drivers, so the
    // full pathBootCritical guard cannot apply to it; these locations can
    // never be a removable driver binary, whatever the registry says.
    auto imageDeletable = [](const std::wstring& img) {
        std::wstring p = lower(img);
        for (const wchar_t* bad : {L"\\windows\\system32\\config", L"\\winsxs",
                                   L"\\driverstore", L"\\windows\\system32\\winload",
                                   L"\\windows\\system32\\ntoskrnl", L"\\windows\\system32\\hal"})
            if (p.find(bad) != std::wstring::npos) return false;
        return true;
    };

    for (auto e : entries) {
        bool afterReboot = stagedBeforeThisBoot(e);
        if (e.kind == L"remove-service" || e.kind == L"remove-file" ||
            e.kind == L"remove-dir") {
            if (!force && !afterReboot) { keep.push_back(e); continue; }
            bool isDirTarget = e.kind == L"remove-dir" ||
                (e.kind == L"remove-file" &&
                 (GetFileAttributesW(e.target.c_str()) & FILE_ATTRIBUTE_DIRECTORY) &&
                 GetFileAttributesW(e.target.c_str()) != INVALID_FILE_ATTRIBUTES);
            // Re-check guards at deletion time: a state file staged by an
            // older build (or edited) must not delete boot-critical paths.
            if (e.kind != L"remove-service" && pathBootCritical(e.target)) {
                log.err(L"deferred phase2 REFUSED boot-critical path: " + e.target);
                appendDeferredReport(L"REFUSED boot-critical path " + e.target);
                continue;  // drop staging, never delete
            }
            std::wstring svc = e.kind == L"remove-service" ? e.target : L"";
            if (e.kind == L"remove-service" && !validServiceName(svc)) {
                log.err(L"deferred phase2 REFUSED invalid service name: " + svc);
                continue;
            }
            if (!svc.empty() && (bootCriticalName(svc) || lower(svc) == L"eventlog")) {
                log.err(L"deferred phase2 REFUSED boot-critical/protected: " + svc);
                appendDeferredReport(L"REFUSED boot-critical " + svc);
                continue;  // drop staging, never remove
            }
            if (e.kind == L"remove-service" && !serviceKeyExists(svc) &&
                loaded(svc) != LOADED_YES) {
                log.info(L"deferred phase2: " + svc + L" service key already absent - cleared");
                appendDeferredReport(L"REMOVED-ALREADY " + svc);
                continue;
            }
            // Loaded check: the service itself, a lone .sys file, or every
            // .sys inside an expanded directory tree.
            std::vector<std::wstring> tree;
            bool expand = isDirTarget &&
                (e.kind == L"remove-file" ||  // legacy: whole tree was queued
                 e.detail.find(L"expand=phase2") != std::wstring::npos);
            if (expand) collectTreeDeepestFirst(e.target, tree);
            std::vector<std::wstring> checkSvcs;
            if (!svc.empty()) checkSvcs.push_back(svc);
            else if (expand) {
                for (const auto& item : tree)
                    if (iEndsWith(lower(item), L".sys")) checkSvcs.push_back(stemOf(item));
            } else if (iEndsWith(lower(e.target), L".sys")) {
                checkSvcs.push_back(stemOf(e.target));
            }
            LoadedState worst = LOADED_NO;
            std::wstring worstSvc;
            for (const auto& s : checkSvcs) {
                if (bootCriticalName(s)) { worst = LOADED_YES; worstSvc = s; break; }
                LoadedState st = loaded(s);
                if (st == LOADED_YES) { worst = st; worstSvc = s; break; }
                if (st == LOADED_UNKNOWN) { worst = st; worstSvc = s; }
            }
            if (worst != LOADED_NO) {
                bool keepIt = bumpAttempts(e);
                log.warn(L"deferred phase2: " + worstSvc +
                         (worst == LOADED_YES
                              ? L" STILL LOADED - removal aborted, kept staged"
                              : L" loaded-state UNKNOWN - removal aborted, kept staged") +
                         L" (attempt " + std::to_wstring(detailAttempts(e.detail)) + L")");
                appendDeferredReport(std::wstring(worst == LOADED_YES
                                                      ? L"ABORT still-loaded "
                                                      : L"ABORT loaded-unknown ") +
                                     worstSvc);
                if (keepIt) keep.push_back(e);
                else log.err(L"deferred phase2: giving up after 5 boots for " + e.target +
                             L" - left disabled/staged in place, investigate manually "
                             L"(--deferred list)");
                continue;
            }
            // Verified not loaded: quarantine, then delete.
            bool ok = true;
            std::wstring kept;
            if (expand) {
                for (const auto& item : tree) {  // deepest-first
                    DWORD ia = GetFileAttributesW(item.c_str());
                    if (ia == INVALID_FILE_ATTRIBUTES) continue;
                    if (!(ia & FILE_ATTRIBUTE_DIRECTORY) &&
                        quarantineWanted(item, false)) {
                        std::wstring q;
                        if (!quarantineCopy(item, q)) {
                            log.warn(L"deferred phase2: quarantine failed for " + item +
                                     L" - not deleting it");
                            ok = false;
                            continue;
                        }
                        if (kept.empty()) kept = q;
                    }
                    if (!deleteTreePath(item)) ok = false;
                }
            } else if (e.kind == L"remove-dir") {
                // Queued directory: contents were queued as their own
                // entries ahead of this one. Non-empty now = unqueued files
                // arrived after staging; report, do not delete them.
                DWORD ia = GetFileAttributesW(e.target.c_str());
                if (ia != INVALID_FILE_ATTRIBUTES) {
                    SetFileAttributesW(e.target.c_str(), FILE_ATTRIBUTE_NORMAL);
                    if (!RemoveDirectoryW(e.target.c_str()) &&
                        !DeleteFileW(e.target.c_str())) {
                        log.warn(L"deferred phase2: directory not empty (unqueued "
                                 L"contents?) or locked, kept staged: " + e.target);
                        ok = false;
                    }
                }
            } else {
                std::wstring img = e.kind == L"remove-service"
                                       ? driverImagePath(svc)
                                       : e.target;
                if (!img.empty() && fileExists(img)) {
                    DWORD ia = GetFileAttributesW(img.c_str());
                    bool queuedContent =
                        e.detail.find(L"queued from directory") != std::wstring::npos;
                    if (!(ia & FILE_ATTRIBUTE_DIRECTORY) &&
                        quarantineWanted(img, !queuedContent) &&
                        !quarantineCopy(img, kept)) {
                        log.warn(L"deferred phase2: quarantine copy failed for " + img +
                                 L" - not deleting");
                        keep.push_back(e);
                        continue;
                    }
                    bool shared = false;
                    if (e.kind == L"remove-service") {
                        HKEY hk = nullptr;
                        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
                            L"SYSTEM\\CurrentControlSet\\Services", 0, KEY_READ, &hk) == ERROR_SUCCESS) {
                            wchar_t name[512]; DWORD idx = 0, nl = 512;
                            while (RegEnumKeyExW(hk, idx++, name, &nl, nullptr, nullptr, nullptr, nullptr) == ERROR_SUCCESS) {
                                nl = 512;
                                if (lower(name) == lower(svc)) continue;
                                if (lower(driverImagePath(name)) == lower(img)) { shared = true; break; }
                            }
                            RegCloseKey(hk);
                        }
                    }
                    if (shared) log.info(L"deferred phase2: shared binary kept: " + img);
                    else if (e.kind == L"remove-service" && !imageDeletable(img)) {
                        log.warn(L"deferred phase2: image in protected location, "
                                 L"file kept (key still removed): " + img);
                    } else if (!deleteTreePath(img)) ok = false;
                }
            }
            if (e.kind == L"remove-service" && !deleteServiceKeyTree(svc)) ok = false;
            if (ok) {
                log.info(L"deferred phase2 removed (verified not loaded): " + e.target +
                         (kept.empty() ? L"" : L" quarantine=" + kept));
                appendDeferredReport(L"REMOVED " + e.target + L" quarantine=" + kept);
            } else {
                log.warn(L"deferred phase2 delete incomplete, kept staged: " + e.target);
                keep.push_back(e);
            }
            continue;
        }
        if (e.kind == L"start-service") {
            // Undo re-enable: start only post-boot, never live, even on
            // run-now before the reboot.
            if (!afterReboot) {
                if (force)
                    log.info(L"deferred start-service " + e.target +
                             L": awaiting reboot (not started live)");
                keep.push_back(e);
                continue;
            }
            if (!validServiceName(e.target) || bootCriticalName(e.target)) {
                // Boot-critical restore of Start already happened; starting
                // it from here is refused, it loads per its Start type.
                log.warn(L"deferred start-service refused (boot-critical/invalid): " +
                         e.target + L" - it loads per its restored Start type");
                continue;
            }
            DWORD startVal = 0;
            bool hadStart = readDword(svcKey(e.target), L"Start", startVal);
            bool ok = false;
            std::wstring why;
            if (!serviceKeyExists(e.target)) why = L"service record gone";
            else if (hadStart && startVal == 4) why = L"Start is disabled again";
            else {
                SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
                SC_HANDLE hsvc = scm ? OpenServiceW(scm, e.target.c_str(),
                                                    SERVICE_START | SERVICE_QUERY_STATUS)
                                     : nullptr;
                if (!hsvc) why = L"OpenService failed: " + strerr(GetLastError());
                else {
                    SERVICE_STATUS st{};
                    if (QueryServiceStatus(hsvc, &st) &&
                        (st.dwCurrentState == SERVICE_RUNNING ||
                         st.dwCurrentState == SERVICE_START_PENDING)) {
                        ok = true;
                    } else if (StartServiceW(hsvc, 0, nullptr) ||
                               GetLastError() == ERROR_SERVICE_ALREADY_RUNNING) {
                        for (int i = 0; i < 20 && !ok; ++i) {
                            Sleep(500);
                            if (QueryServiceStatus(hsvc, &st) &&
                                (st.dwCurrentState == SERVICE_RUNNING ||
                                 st.dwCurrentState == SERVICE_START_PENDING))
                                ok = true;
                        }
                        if (!ok) why = L"start requested but not running yet";
                    } else why = L"StartService failed: " + strerr(GetLastError());
                    CloseServiceHandle(hsvc);
                }
                if (scm) CloseServiceHandle(scm);
            }
            if (ok) {
                log.info(L"deferred phase2 started (post-boot re-enable): " + e.target);
                appendDeferredReport(L"STARTED " + e.target);
            } else {
                bool keepIt = bumpAttempts(e);
                log.warn(L"deferred start-service " + e.target + L" failed: " + why +
                         (keepIt ? L" (kept, retry next boot)" : L" (giving up)"));
                if (keepIt) keep.push_back(e);
            }
            continue;
        }
        if (e.kind == L"stage2-action") {
            if (!force && !afterReboot) { keep.push_back(e); continue; }
            const Action* act = nullptr;
            if (g_deferredManifest) {
                for (const auto& ma : g_deferredManifest->actions) {
                    if (lower(ma.id) == lower(e.target)) { act = &ma; break; }
                }
            }
            if (!act) {
                log.warn(L"deferred stage2-action: action '" + e.target +
                         L"' no longer in manifest (removed as BSOD/obsolete) - cleared");
                appendDeferredReport(L"STAGE2-DROPPED " + e.target);
                continue;
            }
            if (act->boot == BOOT_NEVER ||
                (act->kind == K_SVC && bootCriticalName(act->svcName)) ||
                ((act->kind == K_FILE || act->kind == K_DIR) &&
                 pathBootCritical(expandEnv(act->filePath)))) {
                log.err(L"deferred stage2-action REFUSED boot-critical: " + act->id);
                appendDeferredReport(L"STAGE2-REFUSED " + act->id);
                continue;
            }
            std::wstring jdir = dataDir() + L"\\journal";
            ensureDir(jdir);
            std::wstring jpath = newJournalPath(jdir, L"stage2-");
            Journal sj;
            bool jOpen = sj.open(jpath);
            Engine eng(log);
            std::wstring st;
            bool ok = false;
            if (deferClass(*act) == DEFER_REBOOT &&
                (act->kind == K_SVC || act->kind == K_REG || act->kind == K_REGKEY ||
                 act->kind == K_FILE || act->kind == K_DIR)) {
                ok = stageDeferred(*act, sj, jpath, st);
            } else {
                ok = eng.apply(*act, sj, st);
            }
            if (jOpen) { sj.close(); dropEmptyJournal(jpath); }
            if (ok) {
                log.info(L"deferred stage2 completed: " + act->id +
                         (st.empty() ? L"" : L" - " + st));
                appendDeferredReport(L"STAGE2-DONE " + act->id);
            } else {
                bool keepIt = bumpAttempts(e);
                log.warn(L"deferred stage2 " + act->id + L" failed: " + st +
                         (keepIt ? L" (kept, retry next boot)" : L" (giving up after 5 boots)"));
                appendDeferredReport(L"STAGE2-FAIL " + act->id + L" " + st);
                if (keepIt) keep.push_back(e);
            }
            continue;
        }
        // svc-start / reg / next-boot / legacy kinds: verify after reboot.
        // run-now before reboot does not clear these: the reboot is the point.
        if (!afterReboot) { keep.push_back(e); continue; }
        if (e.kind == L"svc-start") {
            std::wstring wantTok;
            int want = -2;  // -2 unknown, -1 absent, 0..4 Start value
            if (detailField(e.detail, L"want", wantTok))
                want = wantTok == L"absent" ? -1 : _wtoi(wantTok.c_str());
            else {  // legacy detail prose: "Start X -> manual at next boot (was ...)"
                size_t arrow = e.detail.find(L" -> ");
                if (arrow != std::wstring::npos) {
                    std::wstring rest = e.detail.substr(arrow + 4);
                    size_t sp = rest.find(L' ');
                    bool parsed = false;
                    DWORD v = startValue(lower(rest.substr(0, sp)), parsed);
                    if (parsed) want = (int)v;
                }
            }
            DWORD v = 0;
            bool had = readDword(svcKey(e.target), L"Start", v);
            bool exists = serviceKeyExists(e.target);
            bool ok = false;
            std::wstring got = !exists ? L"service absent"
                                       : had ? startNameOf(v) : L"Start absent";
            if (want == -2) {
                log.warn(L"deferred UNVERIFIED (legacy entry, no expected Start "
                         L"recorded): " + e.target + L" Start=" + got);
                continue;  // cleared, but never claimed as verified
            }
            if (!exists) ok = (want == 4 || want == -1);  // gone = cannot load
            else if (want == -1) ok = !had;
            else ok = had && (int)v == want;
            if (ok && want == 4 && exists && isDriverServiceTarget(e.target)) {
                // Start=disabled but still resident = not finished.
                LoadedState st = loaded(e.target);
                if (st != LOADED_NO) {
                    ok = false;
                    got += st == LOADED_YES ? L" but STILL LOADED"
                                            : L" but loaded-state UNKNOWN";
                }
            }
            if (ok) {
                log.info(format(L"deferred verified: %s Start=%s OK", e.target.c_str(),
                                got.c_str()));
            } else {
                bool keepIt = bumpAttempts(e);
                log.warn(format(L"deferred verify MISMATCH: %s Start=%s want=%s %s",
                                e.target.c_str(), got.c_str(),
                                want == -1 ? L"absent" : startNameOf((DWORD)want),
                                keepIt ? L"(kept, recheck next boot)"
                                       : L"(giving up after 5 boots)"));
                appendDeferredReport(L"VERIFY-MISMATCH " + e.target + L" got=" + got);
                if (keepIt) keep.push_back(e);
            }
        } else if (e.kind == L"reg") {
            std::wstring expectType, expect;
            bool hasExpect = detailField(e.detail, L"expecttype", expectType);
            size_t at = e.detail.find(L" expect=");
            if (at != std::wstring::npos) {
                expect = e.detail.substr(at + 8);
                size_t cut = expect.rfind(L" attempts=");
                if (cut != std::wstring::npos) expect = expect.substr(0, cut);
            }
            else hasExpect = false;
            size_t slash = e.target.find_last_of(L'\\');
            if (!hasExpect || slash == std::wstring::npos) {
                log.warn(L"deferred UNVERIFIED (legacy entry, no expected value "
                         L"recorded): " + e.target);
                continue;
            }
            std::wstring path = e.target.substr(0, slash);
            std::wstring value = e.target.substr(slash + 1);
            bool present = false;
            std::wstring got = regReadString(path, value, present);
            bool ok = false;
            if (lower(expectType) == L"delete") ok = !present;
            else if (present) {
                auto stripHex = [](std::wstring s) {
                    s = trim(s);
                    if (iStartsWith(s, L"hex:")) s = s.substr(4);
                    return s;
                };
                if (lower(stripHex(got)) == lower(stripHex(expect))) ok = true;
                else {
                    wchar_t* e1 = nullptr; wchar_t* e2 = nullptr;
                    unsigned long long g = _wcstoui64(got.c_str(), &e1, 0);
                    unsigned long long w = _wcstoui64(expect.c_str(), &e2, 0);
                    ok = e1 && *e1 == 0 && e2 && *e2 == 0 && g == w;
                }
            }
            if (ok) {
                log.info(L"deferred verified: " + e.target + L" = " + got + L" OK");
            } else {
                bool keepIt = bumpAttempts(e);
                log.warn(L"deferred verify MISMATCH: " + e.target + L" got=" +
                         (present ? got : std::wstring(L"(absent)")) + L" want=" + expect +
                         (keepIt ? L" (kept, recheck next boot)"
                                 : L" (giving up after 5 boots)"));
                appendDeferredReport(L"VERIFY-MISMATCH " + e.target);
                if (keepIt) keep.push_back(e);
            }
        } else if (e.kind == L"pending-delete" || e.kind == L"key-delete") {
            // Legacy 1.24.1 entries: report state, clear if done.
            bool gone = e.kind == L"pending-delete" ? !fileExists(e.target)
                        : !serviceKeyExists(serviceFromPath(e.target));
            log.info(L"deferred legacy " + e.kind + L" " + e.target + (gone ? L" done" : L" STILL PRESENT (kept)"));
            if (!gone) keep.push_back(e);
        } else if (e.kind == L"next-boot") {
            // BCD/DISM/feature effects have no generic readback here; say so
            // instead of claiming verification that never happened.
            log.info(L"deferred next-boot effect assumed after reboot (not "
                     L"independently verified): " + e.actionId + L" - " + e.detail);
        } else {
            log.warn(L"deferred unknown entry kind '" + e.kind + L"' kept: " + e.target);
            keep.push_back(e);
        }
    }
    writeState(keep);
    bool anyPhase2 = false;
    for (const auto& e : keep)
        if (e.kind.rfind(L"remove-", 0) == 0 || e.kind == L"start-service" ||
            e.kind == L"stage2-action")
            anyPhase2 = true;
    if (anyPhase2) ensurePhase2TaskIfNeeded(keep);  // recreate if deleted
    else removeCleanupTask();
    return keep;
}
} // namespace

int runDeferredCommand(const std::wstring& mode, const LogFn& log) {
    auto entries = deferredEntries();
    if (mode == L"list" || mode.empty()) {
        if (entries.empty()) { log.info(L"deferred: nothing staged for reboot"); return 0; }
        ensurePhase2TaskIfNeeded(entries);  // recreate if deleted after staging
        log.info(format(L"Reboot pending: %d deferred change(s). Two-phase items: "
                        L"disabled/staged now, removed post-boot only after "
                        L"not-loaded verification.", (int)entries.size()));
        for (const auto& e : entries) {
            bool after = stagedBeforeThisBoot(e);
            std::wstring phase = (e.kind.rfind(L"remove-", 0) == 0 ||
                                  e.kind == L"start-service" ||
                                  e.kind == L"stage2-action")
                ? (after ? L"stage2 due (run-now or next launch)" : L"stage1 done, awaiting reboot")
                : (after ? L"verify due" : L"awaiting reboot");
            log.info(format(L"  [%s] %s (%s, %s) %s", e.stamp.c_str(), e.actionId.c_str(),
                            e.kind.c_str(), phase.c_str(), e.detail.c_str()));
        }
        log.info(L"cancel before reboot: --deferred cancel; phase 2 now: --deferred run-now");
        return 0;
    }
    if (mode == L"run-now") {
        if (entries.empty()) { log.info(L"deferred run-now: nothing staged"); return 0; }
        auto keep = phase2(entries, log, true);
        log.info(format(L"deferred run-now: %d item(s) remain staged", (int)keep.size()));
        return keep.empty() ? 0 : 3;
    }
    if (mode == L"cancel") {
        if (entries.empty()) { log.info(L"deferred cancel: nothing staged"); return 0; }
        // Cancel restores Start values in the registry only: nothing is
        // started live, a re-enabled driver/filter loads at next boot (or
        // on demand for manual-start), exactly mirroring the disable.
        int restored = 0, failed = 0;
        std::set<std::wstring> restoredSvc;
        std::vector<DeferredEntry> keep;
        auto restoreStart = [&](const std::wstring& svc,
                                const std::wstring& prev) -> bool {
            if (!validServiceName(svc)) return false;
            if (restoredSvc.count(lower(svc))) return true;  // earliest prev wins
            if (!serviceKeyExists(svc)) {
                log.warn(L"deferred cancel: " + svc +
                         L" service record already gone - Start not restored");
                restoredSvc.insert(lower(svc));
                return true;
            }
            std::wstring st;
            bool ok = prev == L"absent"
                ? regWrite(svcKey(svc), L"Start", L"delete", L"", nullptr, st)
                : regWrite(svcKey(svc), L"Start", L"dword", prev, nullptr, st);
            if (ok) {
                restoredSvc.insert(lower(svc));
                log.info(L"deferred cancel: " + svc + L" Start restored to " + prev +
                         L" (registry only, NOT started live; takes effect at "
                         L"next boot)");
            }
            return ok;
        };
        for (const auto& e : entries) {
            if (e.kind == L"svc-start" || e.kind == L"remove-service") {
                std::wstring prev;
                if (detailField(e.detail, L"prev", prev)) {
                    if (restoreStart(e.target, prev)) ++restored;
                    else { ++failed; keep.push_back(e); }
                } else {
                    keep.push_back(e);  // legacy: journal fallback below
                }
            } else if (e.kind == L"start-service" || e.kind == L"remove-file" ||
                       e.kind == L"remove-dir" || e.kind == L"next-boot" ||
                       e.kind == L"reg" || e.kind == L"stage2-action") {
                ++restored;  // dropping the staging is the whole cancel
            } else {
                keep.push_back(e);
            }
        }
        std::set<std::wstring> journals;
        for (const auto& e : entries) if (!e.journalPath.empty()) journals.insert(e.journalPath);
        std::set<std::wstring> legacyDone;
        for (const auto& jp : journals) {
            std::vector<JournalEntry> jentries;
            if (!Journal::load(jp, jentries)) continue;
            for (const auto& je : jentries) {
                if (je.kind == L"deferred") {
                    if (restoredSvc.count(lower(je.a))) continue;
                    if (restoreStart(je.a, je.b)) { ++restored; legacyDone.insert(lower(je.a)); }
                    else ++failed;
                } else if (je.kind == L"delboot") {
                    std::wstring st;
                    if (cancelPendingDelete(je.a, st)) {
                        ++restored;
                        log.info(L"deferred cancel: pending-delete removed: " + je.a);
                    } else ++failed;
                }
            }
        }
        std::vector<DeferredEntry> finalKeep;
        for (const auto& e : keep) {
            if ((e.kind == L"svc-start" || e.kind == L"remove-service") &&
                legacyDone.count(lower(e.target)))
                continue;
            if (e.kind == L"pending-delete" || e.kind == L"key-delete") {
                ++restored;
                continue;
            }
            finalKeep.push_back(e);
        }
        writeState(finalKeep);
        bool anyPhase2 = false;
        for (const auto& e : finalKeep)
            if (e.kind.rfind(L"remove-", 0) == 0 || e.kind == L"start-service" ||
                e.kind == L"stage2-action")
                anyPhase2 = true;
        if (anyPhase2) ensurePhase2TaskIfNeeded(finalKeep);
        else removeCleanupTask();
        log.info(format(L"deferred cancel: %d staging item(s) undone, %d failed, "
                        L"%d kept staged; nothing was started live and nothing "
                        L"cancelled will be removed",
                        restored, failed, (int)finalKeep.size()));
        return (failed || !finalKeep.empty()) ? 3 : 0;
    }
    log.err(L"usage: --deferred list|cancel|run-now");
    return 2;
}

int verifyDeferredAfterReboot(const LogFn& log, bool quietIfNone) {
    auto entries = deferredEntries();
    if (entries.empty()) {
        if (!quietIfNone) log.info(L"deferred: nothing staged");
        return 0;
    }
    ensurePhase2TaskIfNeeded(entries);
    auto keep = phase2(entries, log, false);
    if (!keep.empty())
        log.info(format(L"Reboot pending: %d deferred change(s) staged - reboot "
                        L"to finish them (--deferred list)", (int)keep.size()));
    return (int)keep.size();
}

// ---- --purge-disabled -------------------------------------------------------
namespace {
std::wstring companyOf(const std::wstring& path) {
    DWORD h = 0; DWORD sz = GetFileVersionInfoSizeW(path.c_str(), &h);
    if (!sz) return L"";
    std::vector<BYTE> buf(sz);
    if (!GetFileVersionInfoW(path.c_str(), 0, sz, buf.data())) return L"";
    struct Lang { WORD lang, cp; } *langs = nullptr; UINT len = 0;
    if (!VerQueryValueW(buf.data(), L"\\VarFileInfo\\Translation", (void**)&langs, &len) || !len) return L"";
    wchar_t sub[128];
    swprintf(sub, 128, L"\\StringFileInfo\\%04x%04x\\CompanyName", langs[0].lang, langs[0].cp);
    wchar_t* val = nullptr;
    if (!VerQueryValueW(buf.data(), sub, (void**)&val, &len) || !val) return L"";
    return val;
}
} // namespace

int runPurgeDisabled(bool dryRun, bool yes, bool driversOnly, bool servicesOnly,
                     bool includeMicrosoft, const LogFn& log) {
    struct Row { std::wstring name, display, image; DWORD type = 0; bool ms = false, shared = false, excluded = false; };
    std::vector<Row> rows;
    std::map<std::wstring, int> imageUse;
    HKEY hk = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services",
                      0, KEY_READ, &hk) != ERROR_SUCCESS) {
        log.err(L"purge-disabled: cannot enumerate services");
        return 3;
    }
    std::vector<std::wstring> names;
    wchar_t nm[512]; DWORD idx = 0, nl = 512;
    while (RegEnumKeyExW(hk, idx++, nm, &nl, nullptr, nullptr, nullptr, nullptr) == ERROR_SUCCESS) {
        names.push_back(nm); nl = 512;
    }
    RegCloseKey(hk);
    for (const auto& n : names) {
        std::wstring img = driverImagePath(n);
        if (!img.empty()) imageUse[lower(img)]++;
    }
    wchar_t winDir[MAX_PATH] = {0}; GetWindowsDirectoryW(winDir, MAX_PATH);
    for (const auto& n : names) {
        DWORD start = 0, type = 0;
        if (!readDword(svcKey(n), L"Start", start) || start != 4) continue;
        readDword(svcKey(n), L"Type", type);
        bool isDriver = (type == 1 || type == 2);
        if (driversOnly && !isDriver) continue;
        if (servicesOnly && isDriver) continue;
        Row r; r.name = n; r.type = type; r.image = driverImagePath(n);
        bool present = false;
        r.display = regReadString(svcKey(n), L"DisplayName", present);
        r.excluded = bootCriticalName(n);
        r.shared = !r.image.empty() && imageUse[lower(r.image)] > 1;
        std::wstring comp = r.image.empty() ? L"" : companyOf(r.image);
        r.ms = ci(comp, L"microsoft") || (!r.image.empty() && ci(r.image, std::wstring(winDir).c_str()));
        rows.push_back(r);
    }
    log.info(format(L"purge-disabled preview: %d disabled service/driver record(s). "
                    L"Removal is two-phase: disabled already, key+file removed "
                    L"post-boot only after not-loaded verification, quarantine kept. "
                    L"Boot-critical excluded; Microsoft not pre-ticked; shared "
                    L"binaries kept.", (int)rows.size()));
    int ticked = 0;
    for (const auto& r : rows) {
        bool tick = !r.excluded && (!r.ms || includeMicrosoft);
        if (tick) ++ticked;
        log.info(format(L"  [%s] %-32s type=%lu %s%s%s image=%s",
                        r.excluded ? L"EXCLUDED boot-critical" : tick ? L"x" : L" ",
                        r.name.c_str(), r.type, r.display.c_str(),
                        r.ms ? L" [Microsoft]" : L"", r.shared ? L" [shared binary: file kept]" : L"",
                        r.image.empty() ? L"(none)" : r.image.c_str()));
    }
    if (dryRun || !yes) {
        log.info(format(L"purge-disabled dry-run: %d item(s) would be staged for "
                        L"two-phase removal. Re-run with --purge-disabled --yes "
                        L"to stage (add --include-microsoft to tick Microsoft items).", ticked));
        return 0;
    }
    std::wstring jdir = dataDir() + L"\\journal"; ensureDir(jdir);
    std::wstring jpath = newJournalPath(jdir);
    Journal j; j.open(jpath);
    int staged = 0, failed = 0;
    for (const auto& r : rows) {
        if (r.excluded || (r.ms && !includeMicrosoft)) continue;
        Action a; a.id = L"purge-disabled." + lower(r.name);
        a.kind = K_REGKEY; a.tier = TIER_RED; a.boot = BOOT_RISKY;
        a.regPath = svcKey(r.name);
        std::wstring status;
        runLogStepStart(a.id, L"Purge disabled " + r.name, r.image);
        ULONGLONG t0 = GetTickCount64();
        bool ok = stageDeferred(a, j, jpath, status);
        runLogStepDone(a.id, ok, GetTickCount64() - t0, status);
        log.info(L"purge-disabled: " + r.name + L" - " + status);
        ok ? ++staged : ++failed;
    }
    j.close();
    log.info(format(L"purge-disabled: %d staged for two-phase removal, %d failed. "
                    L"Reboot to finish; journal %s; undo staging: --deferred cancel",
                    staged, failed, jpath.c_str()));
    return failed ? 3 : 0;
}

bool stageActionForReboot(const Action& a, Journal& j,
                          const std::wstring& journalPath,
                          const std::wstring& reason,
                          std::wstring& status) {
    if (a.boot == BOOT_NEVER) {
        status = L"REFUSED: boot=never - not queued for stage2";
        return false;
    }
    if (a.kind == K_SVC && bootCriticalName(a.svcName)) {
        status = L"REFUSED: " + a.svcName + L" is boot-critical - not queued for stage2";
        return false;
    }
    if ((a.kind == K_FILE || a.kind == K_DIR) && pathBootCritical(expandEnv(a.filePath))) {
        status = L"REFUSED: boot-critical path - not queued for stage2";
        return false;
    }
    std::wstring st;
    if (!ensurePhase2Task(st)) {
        status = L"stage2 task failed: " + st;
        return false;
    }
    DeferredEntry e;
    e.stamp = nowStamp();
    e.actionId = a.id;
    e.kind = L"stage2-action";
    e.target = a.id;
    e.detail = L"stage1 done: queued for post-reboot stage2 completion (" + oneLine(reason) + L")";
    e.journalPath = journalPath;
    e.bootEpoch = bootEpochSeconds();
    if (!appendState(e)) {
        status = L"cannot write stage2 deferred state";
        return false;
    }
    status = L"DEFERRED stage2: queued to finish after reboot (" + oneLine(reason) + L")";
    j.add({L"done", a.id, L"ok", status, L""});
    j.flush();
    runLogNote(L"DEFERRED-STAGE2 " + a.id + L" " + status);
    return true;
}

bool applyOrStageDeferred(Engine& e, const Action& a, Journal& j,
                          const std::wstring& journalPath, std::wstring& status) {
    if (deferClass(a) == DEFER_REBOOT) {
        if (a.kind == K_SVC || a.kind == K_REG || a.kind == K_REGKEY ||
            a.kind == K_FILE || a.kind == K_DIR)
            return stageDeferred(a, j, journalPath, status);
        bool ok = e.apply(a, j, status);
        if (ok) {
            std::wstring st2;
            stageDeferred(a, j, journalPath, st2);
            status = st2 + (status.empty() ? L"" : L" (" + status + L")");
        }
        return ok;
    }
    bool ok = e.apply(a, j, status);
    if (!ok && (ci(status, L"key still present after deletion") ||
                status.find(L"0x000000B7") != std::wstring::npos)) {
        std::wstring st2;
        if (stageActionForReboot(a, j, journalPath, L"blocked by running component in stage1", st2)) {
            status = st2;
            return true;
        }
    }
    return ok;
}

} // namespace ak
