// See optimize.h. Clean-room from public category descriptions only.
#include "optimize.h"
#include "runner.h"
#include "elevate_feat.h"
#include <algorithm>
#include <map>
#include <set>
#include <bcrypt.h>

namespace ak {
namespace {

// Run a hidden child, capture combined output (ANSI/OEM widened), honour cancel by
// terminating the child if the user cancels mid-wait. Returns exit code or -1.
int runCapture(const std::wstring& cmdline, std::wstring& out, const LogFn& log,
               const wchar_t* waitingWhat) {
    SECURITY_ATTRIBUTES sa{sizeof(sa), nullptr, TRUE};
    HANDLE rd = nullptr, wr = nullptr;
    if (!CreatePipe(&rd, &wr, &sa, 0)) return -1;
    SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdOutput = wr;
    si.hStdError = wr;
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
            char chunk[4096];
            DWORD got = 0;
            if (ReadFile(rd, chunk, sizeof(chunk), &got, nullptr) && got)
                raw.append(chunk, got);
            continue;
        }
        DWORD wait = WaitForSingleObject(pi.hProcess, 250);
        if (wait == WAIT_OBJECT_0) {
            char chunk[4096];
            DWORD got = 0;
            while (ReadFile(rd, chunk, sizeof(chunk), &got, nullptr) && got)
                raw.append(chunk, got);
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
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    CloseHandle(rd);
    int n = MultiByteToWideChar(CP_OEMCP, 0, raw.data(), (int)raw.size(), nullptr, 0);
    out.assign(n > 0 ? n : 0, L'\0');
    if (n > 0) MultiByteToWideChar(CP_OEMCP, 0, raw.data(), (int)raw.size(), &out[0], n);
    return (int)code;
}

void logLines(const std::wstring& text, const LogFn& log, int maxLines = 40) {
    int shown = 0;
    for (const auto& line : split(text, L'\n')) {
        std::wstring t = trim(line);
        if (t.empty()) continue;
        if (++shown > maxLines) { log.info(L"  ... (output truncated)"); break; }
        log.info(L"  " + t);
    }
}

std::wstring tool(const wchar_t* name) {
    std::wstring path = resolveTool(name);
    if (path.empty()) path = nativeSystemDir() + L"\\" + name; // error names the path
    return L"\"" + path + L"\"";
}

bool isSystemProtected(const std::wstring& path) {
    std::wstring p = lower(expandEnv(path));
    wchar_t win[MAX_PATH] = {0};
    GetWindowsDirectoryW(win, MAX_PATH);
    std::wstring w = lower(win);
    if (!w.empty() && startsWith(p, w)) return true;
    return p.find(L"\\program files") != std::wstring::npos ||
           p.find(L"\\programdata\\microsoft") != std::wstring::npos ||
           p.find(L"\\system volume information") != std::wstring::npos;
}

// Recursive size/file count, junction-safe (never follows reparse points).
void measureTree(const std::wstring& dir, ULONGLONG& bytes, int& files, int depth = 0) {
    if (depth > 24 || cancelRequested()) return;
    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileW((dir + L"\\*").c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        std::wstring name = fd.cFileName;
        if (name == L"." || name == L"..") continue;
        std::wstring full = dir + L"\\" + name;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) continue;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            measureTree(full, bytes, files, depth + 1);
        } else {
            ++files;
            bytes += ((ULONGLONG)fd.nFileSizeHigh << 32) | fd.nFileSizeLow;
        }
    } while (FindNextFileW(h, &fd));
    FindClose(h);
}

// Delete contents (not the root folder), junction-safe. Returns files deleted.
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
        std::wstring full = dir + L"\\" + name;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) continue;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            subdirs.push_back(full);
        } else {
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

std::wstring fmtMB(ULONGLONG bytes) {
    return format(L"%.1f MB", bytes / (1024.0 * 1024.0));
}

} // namespace

int compactOs(const std::wstring& mode, bool dryRun, const LogFn& log) {
    lowerThreadPriority();
    std::wstring m = lower(mode);
    if (m == L"status" || m.empty()) {
        std::wstring out;
        int rc = runCapture(tool(L"compact.exe") + L" /CompactOS:query", out, log,
                            L"compact.exe querying CompactOS state");
        log.info(L"compactos: CompactOS state (compact.exe /CompactOS:query):");
        logLines(out, log);
        // Also report the backing registry value so scripts have a stable line.
        bool present = false;
        std::wstring v = regReadString(
            L"HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Memory Management",
            L"CompactMode", present);
        log.info(format(L"compactos: registry CompactMode=%s", present ? v.c_str() : L"(not set)"));
        return rc == 0 ? 0 : 3;
    }
    if (m != L"on" && m != L"off") {
        log.err(L"compactos: mode must be status | on | off");
        return 2;
    }
    std::wstring cmd = tool(L"compact.exe") + (m == L"on" ? L" /CompactOS:always"
                                                          : L" /CompactOS:never");
    if (dryRun) {
        log.info(L"compactos: dry-run, would run: " + cmd +
                 L"  (compresses/decompresses system files; can take a long time, "
                 L"runs below-normal priority, Cancel terminates compact.exe)");
        return 0;
    }
    if (!isAdmin()) { log.err(L"compactos: needs administrator rights"); return 2; }
    log.info(L"compactos: running " + cmd + L" - this can take a long time; the window "
             L"stays responsive and Cancel stops compact.exe");
    std::wstring out;
    int rc = runCapture(cmd, out, log, L"compact.exe compressing system files");
    logLines(out, log);
    log.info(format(L"compactos: %s (exit %d)", cancelRequested() ? L"cancelled"
                    : (rc == 0 ? L"done" : L"failed"), rc));
    return cancelRequested() ? 3 : (rc == 0 ? 0 : 3);
}

int wuStorageCleanup(bool dryRun, const LogFn& log) {
    lowerThreadPriority();
    wchar_t win[MAX_PATH] = {0};
    GetWindowsDirectoryW(win, MAX_PATH);
    std::vector<std::pair<std::wstring, std::wstring>> targets = {
        {L"Windows Update download cache",
         std::wstring(win) + L"\\SoftwareDistribution\\Download"},
        {L"Delivery Optimization cache",
         std::wstring(win) + L"\\ServiceProfiles\\NetworkService\\AppData\\Local\\"
                            L"Microsoft\\Windows\\DeliveryOptimization\\Cache"},
    };
    ULONGLONG totalBytes = 0;
    int totalFiles = 0;
    for (const auto& t : targets) {
        ULONGLONG bytes = 0;
        int files = 0;
        measureTree(t.second, bytes, files);
        totalBytes += bytes;
        totalFiles += files;
        log.info(format(L"wu-cleanup: %s: %d file(s), %s (%s)", t.first.c_str(), files,
                        fmtMB(bytes).c_str(), t.second.c_str()));
    }
    if (dryRun) {
        log.info(format(L"wu-cleanup: dry-run - would delete %d cache file(s), freeing %s. "
                        L"Cache folders and pending installs outside the download cache "
                        L"are never touched.", totalFiles, fmtMB(totalBytes).c_str()));
        return 0;
    }
    if (!isAdmin()) { log.err(L"wu-cleanup: needs administrator rights"); return 2; }
    int deleted = 0;
    ULONGLONG freed = 0;
    for (const auto& t : targets) {
        if (cancelRequested()) break;
        deleted += deleteTreeContents(t.second, freed);
        log.info(format(L"wu-cleanup: %s cleaned", t.first.c_str()));
    }
    log.info(format(L"wu-cleanup: deleted %d file(s), freed %s%s", deleted,
                    fmtMB(freed).c_str(),
                    cancelRequested() ? L" (cancelled - partial)" : L""));
    return 0;
}

struct DriverPkg {
    std::wstring published;  // oem42.inf
    std::wstring original;   // e.g. nv_dispi.inf
    std::wstring provider;
    std::wstring version;    // sortable date+version string as printed
    std::wstring className;
};

static std::vector<DriverPkg> enumDriverPkgs(const LogFn& log) {
    std::wstring out;
    runCapture(tool(L"pnputil.exe") + L" /enum-drivers", out, log,
               L"pnputil enumerating driver packages");
    std::vector<DriverPkg> pkgs;
    DriverPkg cur;
    bool inBlock = false;
    auto flush = [&]() {
        if (inBlock && !cur.published.empty()) pkgs.push_back(cur);
        cur = DriverPkg{};
        inBlock = false;
    };
    for (const auto& raw : split(out, L'\n')) {
        std::wstring line = trim(raw);
        size_t colon = line.find(L':');
        if (line.empty()) { flush(); continue; }
        if (colon == std::wstring::npos) continue;
        std::wstring key = lower(trim(line.substr(0, colon)));
        std::wstring val = trim(line.substr(colon + 1));
        if (key.find(L"published") != std::wstring::npos) { flush(); cur.published = val; inBlock = true; }
        else if (key.find(L"original") != std::wstring::npos) cur.original = val;
        else if (key.find(L"provider") != std::wstring::npos) cur.provider = val;
        else if (key.find(L"version") != std::wstring::npos) cur.version = val;
        else if (key.find(L"class") != std::wstring::npos && cur.className.empty())
            cur.className = val;
    }
    flush();
    return pkgs;
}

int duplicateDrivers(bool dryRun, bool assumeYes, const LogFn& log) {
    lowerThreadPriority();
    auto pkgs = enumDriverPkgs(log);
    log.info(format(L"dup-drivers: %d published driver package(s) in the driver store",
                    (int)pkgs.size()));
    std::map<std::wstring, std::vector<DriverPkg>> byOriginal;
    for (const auto& p : pkgs)
        if (!p.original.empty()) byOriginal[lower(p.original)].push_back(p);
    std::vector<DriverPkg> superseded;
    for (auto& kv : byOriginal) {
        auto& v = kv.second;
        if (v.size() < 2) continue;
        std::sort(v.begin(), v.end(),
                  [](const DriverPkg& a, const DriverPkg& b) { return a.version < b.version; });
        log.info(format(L"dup-drivers: %s has %d version(s):", kv.first.c_str(), (int)v.size()));
        for (size_t i = 0; i < v.size(); ++i) {
            bool newest = i + 1 == v.size();
            log.info(format(L"  %s  version %s  class %s  %s", v[i].published.c_str(),
                            v[i].version.c_str(), v[i].className.c_str(),
                            newest ? L"[newest - kept]" : L"[superseded]"));
            if (!newest) superseded.push_back(v[i]);
        }
    }
    if (superseded.empty()) {
        log.info(L"dup-drivers: no superseded duplicate driver packages found");
        return 0;
    }
    // Boot-critical classes are never deleted, even when superseded.
    static const wchar_t* kKeepClasses[] = {L"scsiadapter", L"hdc", L"system", L"volume",
                                            L"volumesnapshot", L"diskdrive", L"computer"};
    std::vector<DriverPkg> deletable;
    for (const auto& p : superseded) {
        bool keep = false;
        for (const wchar_t* kc : kKeepClasses)
            if (lower(p.className) == kc) keep = true;
        if (keep)
            log.warn(L"dup-drivers: keeping superseded " + p.published +
                     L" (boot-critical class " + p.className + L")");
        else
            deletable.push_back(p);
    }
    if (dryRun || !assumeYes) {
        log.info(format(L"dup-drivers: report only - %d superseded package(s) could be "
                        L"deleted with --apply --yes (pnputil /delete-driver <oem>.inf). "
                        L"Nothing was deleted.", (int)deletable.size()));
        return 0;
    }
    if (!isAdmin()) { log.err(L"dup-drivers: needs administrator rights"); return 2; }
    int gone = 0, failed = 0;
    for (const auto& p : deletable) {
        if (cancelRequested()) break;
        std::wstring out;
        int rc = runCapture(tool(L"pnputil.exe") + L" /delete-driver " + p.published, out,
                            log, L"pnputil deleting a superseded driver package");
        if (rc == 0) { ++gone; log.info(L"dup-drivers: deleted " + p.published); }
        else { ++failed; log.warn(L"dup-drivers: could not delete " + p.published); logLines(out, log, 6); }
        yieldBetweenActions();
    }
    log.info(format(L"dup-drivers: deleted=%d failed=%d%s", gone, failed,
                    cancelRequested() ? L" (cancelled - partial)" : L""));
    return failed ? 3 : 0;
}

int driverExport(const std::wstring& dir, const LogFn& log) {
    lowerThreadPriority();
    if (dir.empty()) { log.err(L"driver-export: destination directory required"); return 2; }
    ensureDir(dir);
    std::wstring out;
    log.info(L"driver-export: exporting all third-party drivers to " + dir);
    int rc = runCapture(tool(L"pnputil.exe") + L" /export-driver * \"" + dir + L"\"", out,
                        log, L"pnputil exporting drivers");
    logLines(out, log);
    log.info(format(L"driver-export: %s (exit %d)", rc == 0 ? L"done" : L"failed", rc));
    return rc == 0 ? 0 : 3;
}

int driverImport(const std::wstring& dir, bool dryRun, const LogFn& log) {
    lowerThreadPriority();
    if (dir.empty()) { log.err(L"driver-import: source directory required"); return 2; }
    std::wstring cmd = tool(L"pnputil.exe") + L" /add-driver \"" + dir + L"\\*.inf\" /subdirs";
    if (dryRun) {
        log.info(L"driver-import: dry-run, would run: " + cmd);
        return 0;
    }
    if (!isAdmin()) { log.err(L"driver-import: needs administrator rights"); return 2; }
    std::wstring out;
    int rc = runCapture(cmd, out, log, L"pnputil importing drivers");
    logLines(out, log);
    log.info(format(L"driver-import: %s (exit %d)", rc == 0 ? L"done" : L"failed", rc));
    return rc == 0 ? 0 : 3;
}

// ---- duplicate files ----
struct FileCand { std::wstring path; ULONGLONG size = 0; };

static void collectFiles(const std::wstring& dir, std::vector<FileCand>& out, int depth = 0) {
    if (depth > 32 || cancelRequested()) return;
    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileW((dir + L"\\*").c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        std::wstring name = fd.cFileName;
        if (name == L"." || name == L"..") continue;
        std::wstring full = dir + L"\\" + name;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) continue;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) collectFiles(full, out, depth + 1);
        else {
            ULONGLONG sz = ((ULONGLONG)fd.nFileSizeHigh << 32) | fd.nFileSizeLow;
            if (sz > 0) out.push_back({full, sz});
        }
    } while (FindNextFileW(h, &fd));
    FindClose(h);
}

static bool sha256File(const std::wstring& path, std::wstring& hexOut) {
    HANDLE f = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                           OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (f == INVALID_HANDLE_VALUE) return false;
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    bool ok = false;
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) >= 0 &&
        BCryptCreateHash(alg, &hash, nullptr, 0, nullptr, 0, 0) >= 0) {
        std::vector<BYTE> buf(1 << 20);
        DWORD got = 0;
        ok = true;
        while (ReadFile(f, buf.data(), (DWORD)buf.size(), &got, nullptr) && got) {
            if (BCryptHashData(hash, buf.data(), got, 0) < 0) { ok = false; break; }
            if (cancelRequested()) { ok = false; break; }
        }
        if (ok) {
            BYTE digest[32];
            ok = BCryptFinishHash(hash, digest, sizeof(digest), 0) >= 0;
            if (ok) {
                hexOut.clear();
                for (BYTE b : digest) hexOut += format(L"%02x", b);
            }
        }
    }
    if (hash) BCryptDestroyHash(hash);
    if (alg) BCryptCloseAlgorithmProvider(alg, 0);
    CloseHandle(f);
    return ok;
}

int duplicateFiles(const std::wstring& root, bool replaceWithHardlinks, bool assumeYes,
                   const LogFn& log) {
    lowerThreadPriority();
    if (root.empty()) { log.err(L"dup-files: folder required (--dup-files DIR)"); return 2; }
    if (replaceWithHardlinks && isSystemProtected(root)) {
        log.err(L"dup-files: refusing hardlink replacement inside a system-protected "
                L"path: " + root);
        return 2;
    }
    std::vector<FileCand> files;
    collectFiles(root, files);
    log.info(format(L"dup-files: scanned %d file(s) under %s", (int)files.size(),
                    root.c_str()));
    std::map<ULONGLONG, std::vector<FileCand>> bySize;
    for (const auto& f : files) bySize[f.size].push_back(f);
    std::map<std::wstring, std::vector<FileCand>> byHash;
    int hashed = 0;
    for (auto& kv : bySize) {
        if (kv.second.size() < 2 || cancelRequested()) continue;
        for (const auto& f : kv.second) {
            std::wstring hex;
            if (sha256File(f.path, hex)) byHash[hex].push_back(f);
            if ((++hashed & 31) == 0) yieldBetweenActions();
        }
    }
    int groups = 0, dupes = 0;
    ULONGLONG reclaimable = 0;
    for (auto& kv : byHash) {
        if (kv.second.size() < 2) continue;
        ++groups;
        dupes += (int)kv.second.size() - 1;
        reclaimable += kv.second[0].size * (kv.second.size() - 1);
        log.info(format(L"dup-files: %d identical copies, %s each (sha256 %s...):",
                        (int)kv.second.size(), fmtMB(kv.second[0].size).c_str(),
                        kv.first.substr(0, 16).c_str()));
        for (size_t i = 0; i < kv.second.size(); ++i)
            log.info(format(L"  %s %s", i == 0 ? L"[keep]" : L"[dupe]",
                            kv.second[i].path.c_str()));
    }
    log.info(format(L"dup-files: %d duplicate group(s), %d extra cop%s, %s reclaimable%s",
                    groups, dupes, dupes == 1 ? L"y" : L"ies", fmtMB(reclaimable).c_str(),
                    cancelRequested() ? L" (scan cancelled - partial)" : L""));
    if (!replaceWithHardlinks) {
        log.info(L"dup-files: report only. Re-run with --hardlink-dupes --yes to replace "
                 L"extra copies with hardlinks to the kept copy (same volume only).");
        return 0;
    }
    if (!assumeYes) {
        log.warn(L"dup-files: hardlink replacement needs --yes as well; nothing changed");
        return 2;
    }
    int linked = 0, failed = 0, skipped = 0;
    for (auto& kv : byHash) {
        if (kv.second.size() < 2 || cancelRequested()) continue;
        const std::wstring& keep = kv.second[0].path;
        for (size_t i = 1; i < kv.second.size(); ++i) {
            const std::wstring& dupe = kv.second[i].path;
            if (isSystemProtected(dupe) || lower(keep.substr(0, 2)) != lower(dupe.substr(0, 2))) {
                ++skipped;
                log.warn(L"dup-files: skipped (protected or different volume): " + dupe);
                continue;
            }
            std::wstring backup = dupe + L".atlaskit-dupe-bak";
            if (!MoveFileExW(dupe.c_str(), backup.c_str(), MOVEFILE_REPLACE_EXISTING)) {
                ++failed;
                continue;
            }
            if (CreateHardLinkW(dupe.c_str(), keep.c_str(), nullptr)) {
                DeleteFileW(backup.c_str());
                ++linked;
                log.info(L"dup-files: hardlinked " + dupe + L" -> " + keep);
            } else {
                MoveFileExW(backup.c_str(), dupe.c_str(), MOVEFILE_REPLACE_EXISTING);
                ++failed;
                log.warn(L"dup-files: hardlink failed, original restored: " + dupe);
            }
            yieldBetweenActions();
        }
    }
    log.info(format(L"dup-files: hardlinked=%d failed=%d skipped=%d%s", linked, failed,
                    skipped, cancelRequested() ? L" (cancelled - partial)" : L""));
    return failed ? 3 : 0;
}

ULONGLONG standbyListMB() {
    // SYSTEM_MEMORY_LIST_INFORMATION via NtQuerySystemInformation(80).
    struct MemListInfo {
        ULONG_PTR ZeroPageCount, FreePageCount, ModifiedPageCount, ModifiedNoWritePageCount,
            BadPageCount;
        ULONG_PTR PageCountByPriority[8];
        ULONG_PTR RepurposedPagesByPriority[8];
        ULONG_PTR ModifiedPageCountPageFile;
    } info{};
    using NtQueryFn = LONG(WINAPI*)(int, PVOID, ULONG, PULONG);
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    auto fn = ntdll ? (NtQueryFn)(void*)GetProcAddress(ntdll, "NtQuerySystemInformation") : nullptr;
    if (!fn || fn(80, &info, sizeof(info), nullptr) < 0) return 0;
    SYSTEM_INFO si{};
    GetSystemInfo(&si);
    ULONGLONG pages = 0;
    for (int i = 0; i < 8; ++i) pages += info.PageCountByPriority[i];
    return pages * si.dwPageSize / (1024ULL * 1024ULL);
}

int ramTrim(ULONGLONG ceilingMB, int watchSecs, bool dryRun, const LogFn& log) {
    lowerThreadPriority();
    ULONGLONG start = GetTickCount64();
    int trims = 0;
    for (;;) {
        ULONGLONG standby = standbyListMB();
        MEMORYSTATUSEX ms{};
        ms.dwLength = sizeof(ms);
        GlobalMemoryStatusEx(&ms);
        log.info(format(L"ram-trim: standby list %llu MB, free %llu MB, ceiling %s",
                        standby, (ULONGLONG)(ms.ullAvailPhys / (1024ULL * 1024ULL)),
                        ceilingMB ? format(L"%llu MB", ceilingMB).c_str() : L"(always trim)"));
        if (ceilingMB == 0 || standby > ceilingMB) {
            if (dryRun) {
                log.info(L"ram-trim: dry-run - would purge the standby list now");
            } else {
                ULONGLONG freed = 0;
                std::wstring st;
                if (clearStandbyMemory(freed, st)) { ++trims; log.info(L"ram-trim: " + st); }
                else { log.err(L"ram-trim: " + st); return 3; }
            }
        } else {
            log.info(L"ram-trim: standby is under the ceiling - nothing to do");
        }
        if (watchSecs <= 0 || cancelRequested()) break;
        if ((GetTickCount64() - start) / 1000 >= (ULONGLONG)watchSecs) break;
        for (int i = 0; i < 50 && !cancelRequested(); ++i) Sleep(100); // 5 s, cancel-aware
    }
    log.info(format(L"ram-trim: done, %d trim(s)%s", trims,
                    cancelRequested() ? L" (cancelled)" : L""));
    return 0;
}

std::vector<const Action*> servicePreset(const Manifest& m, const std::wstring& name,
                                         std::wstring& desc) {
    std::wstring n = lower(name);
    // Usage-character presets (Win10Tweaker Services category, clean-room): each is
    // a name list resolved against the manifest's existing svc actions, so targets
    // are never duplicated and journalling/undo come for free.
    static const wchar_t* kGaming[] = {
        L"DiagTrack", L"dmwappushservice", L"SysMain", L"WSearch", L"Fax", L"RetailDemo",
        L"WalletService", L"PhoneSvc", L"MapsBroker", L"lfsvc", L"XblGameSave",
        L"XboxNetApiSvc", L"XboxGipSvc", L"WMPNetworkSvc", L"RemoteRegistry",
        L"AJRouter", L"NetTcpPortSharing", L"QWAVE", L"WerSvc", L"wisvc", L"WwanSvc",
        L"SensorService", L"SEMgrSvc", L"icssvc", L"SharedAccess", L"SNMPTRAP",
        L"tzautoupdate", L"WebClient", L"Wecsvc", L"SessionEnv", L"UmRdpService",
        L"TermService", L"AppVClient", L"DialogBlockingService", L"UevAgentService",
    };
    static const wchar_t* kOffice[] = {
        L"DiagTrack", L"dmwappushservice", L"RetailDemo", L"WalletService", L"PhoneSvc",
        L"MapsBroker", L"lfsvc", L"XblGameSave", L"XboxNetApiSvc", L"XboxGipSvc",
        L"WMPNetworkSvc", L"RemoteRegistry", L"AJRouter", L"wisvc", L"SensorService",
        L"SEMgrSvc", L"SNMPTRAP", L"tzautoupdate", L"DialogBlockingService",
    };
    static const wchar_t* kDev[] = {
        L"DiagTrack", L"dmwappushservice", L"RetailDemo", L"WalletService", L"PhoneSvc",
        L"MapsBroker", L"lfsvc", L"XblGameSave", L"XboxNetApiSvc", L"XboxGipSvc",
        L"WMPNetworkSvc", L"AJRouter", L"wisvc", L"SensorService", L"SEMgrSvc",
        L"SNMPTRAP", L"tzautoupdate", L"DialogBlockingService", L"Fax", L"WerSvc",
    };
    const wchar_t* const* list = nullptr;
    size_t count = 0;
    if (n == L"gaming") {
        list = kGaming; count = sizeof(kGaming) / sizeof(kGaming[0]);
        desc = L"gaming: telemetry, search/indexing, Xbox, print-fax, sensors, remote "
               L"desktop/registry and other services a gaming PC does not need";
    } else if (n == L"office") {
        list = kOffice; count = sizeof(kOffice) / sizeof(kOffice[0]);
        desc = L"office: telemetry, Xbox, retail/phone/wallet/maps and other consumer "
               L"services; printing, search and remote desktop stay";
    } else if (n == L"dev") {
        list = kDev; count = sizeof(kDev) / sizeof(kDev[0]);
        desc = L"dev: telemetry, Xbox, retail/phone/wallet/maps, fax and sensors off; "
               L"search, Hyper-V/WSL, printing, Bluetooth and remote desktop stay";
    } else if (n == L"maximum") {
        desc = L"maximum: every manifest service action that disables a service "
               L"(red tier still needs --include-red)";
    } else {
        desc.clear();
        return {};
    }
    std::set<std::wstring> want;
    for (size_t i = 0; i < count; ++i) want.insert(lower(list[i]));
    std::vector<const Action*> out;
    std::set<std::wstring> seenSvc;
    for (const auto& a : m.actions) {
        if (!a.usable() || a.kind != K_SVC) continue;
        if (lower(a.svcStart) != L"disabled") continue;
        if (n != L"maximum" && !want.count(lower(a.svcName))) continue;
        if (!seenSvc.insert(lower(a.svcName)).second) continue; // one writer per service
        out.push_back(&a);
    }
    return out;
}

int gpeditHome(bool dryRun, const LogFn& log) {
    lowerThreadPriority();
    bool present = false;
    std::wstring edition = regReadString(
        L"HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", L"EditionID", present);
    log.info(L"gpedit-home: Windows edition: " + (present ? edition : std::wstring(L"unknown")));
    wchar_t win[MAX_PATH] = {0};
    GetWindowsDirectoryW(win, MAX_PATH);
    std::wstring pkgDir = std::wstring(win) + L"\\servicing\\Packages";
    std::vector<std::wstring> mums;
    for (const wchar_t* pat : {L"Microsoft-Windows-GroupPolicy-ClientTools-Package*.mum",
                               L"Microsoft-Windows-GroupPolicy-ClientExtensions-Package*.mum"}) {
        WIN32_FIND_DATAW fd{};
        HANDLE h = FindFirstFileW((pkgDir + L"\\" + pat).c_str(), &fd);
        if (h == INVALID_HANDLE_VALUE) continue;
        do {
            // Skip language packs: the neutral package is the one DISM needs first.
            std::wstring name = fd.cFileName;
            if (lower(name).find(L"~31bf3856ad364e35~") != std::wstring::npos)
                mums.push_back(pkgDir + L"\\" + name);
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }
    std::sort(mums.begin(), mums.end());
    mums.erase(std::unique(mums.begin(), mums.end()), mums.end());
    if (mums.empty()) {
        log.warn(L"gpedit-home: no GroupPolicy ClientTools/ClientExtensions packages "
                 L"found in " + pkgDir + L" - this edition may already ship gpedit.msc, "
                 L"or the inbox packages were removed by component cleanup");
        return 3;
    }
    for (const auto& mum : mums) log.info(L"gpedit-home: inbox package: " + mum);
    if (dryRun) {
        log.info(format(L"gpedit-home: dry-run - would DISM /Add-Package %d package(s) to "
                        L"enable gpedit.msc on this edition. Nothing changed.",
                        (int)mums.size()));
        return 0;
    }
    if (!isAdmin()) { log.err(L"gpedit-home: needs administrator rights"); return 2; }
    int ok = 0, failed = 0;
    for (const auto& mum : mums) {
        if (cancelRequested()) break;
        std::wstring out;
        int rc = runCapture(tool(L"dism.exe") + L" /Online /NoRestart /Add-Package:\"" +
                                mum + L"\"",
                            out, log, L"DISM adding the Group Policy package");
        logLines(out, log, 12);
        if (rc == 0) ++ok; else ++failed;
    }
    log.info(format(L"gpedit-home: added=%d failed=%d%s - gpedit.msc should now launch",
                    ok, failed, cancelRequested() ? L" (cancelled - partial)" : L""));
    return failed ? 3 : 0;
}

} // namespace ak
