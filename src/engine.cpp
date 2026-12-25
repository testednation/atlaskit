#include "atlas.h"
#include "engine.h"
#include "deferred.h"
#include "runner.h"
#include "winold.h"
#include <fstream>
#include <cstring>

namespace ak {

// ---------- journal ----------

bool Journal::open(const std::wstring& path) {
    path_ = path;
    ensureDir(path.substr(0, path.find_last_of(L'\\')));
    h_ = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL,
                     nullptr);
    if (h_ == INVALID_HANDLE_VALUE) return false;
    const char* hdr = "# atlas-kit journal v1 (tab separated: kind, a, b, c, d)\n";
    DWORD w = 0;
    WriteFile(h_, hdr, (DWORD)strlen(hdr), &w, nullptr);
    return true;
}

static void writeUtf8Line(HANDLE h, const std::wstring& line) {
    int n = WideCharToMultiByte(CP_UTF8, 0, line.c_str(), (int)line.size(), nullptr, 0, nullptr, nullptr);
    std::string s((size_t)n, '\0');
    WideCharToMultiByte(CP_UTF8, 0, line.c_str(), (int)line.size(), &s[0], n, nullptr, nullptr);
    DWORD w = 0;
    WriteFile(h, s.data(), (DWORD)s.size(), &w, nullptr);
}

void Journal::add(const JournalEntry& e) {
    if (h_ == INVALID_HANDLE_VALUE) return;
    auto clean = [](std::wstring v) {
        for (auto& c : v) if (c == L'\t' || c == L'\n' || c == L'\r') c = L' ';
        return v;
    };
    writeUtf8Line(h_, clean(e.kind) + L"\t" + clean(e.a) + L"\t" + clean(e.b) + L"\t" + clean(e.c) +
                          L"\t" + clean(e.d) + L"\n");
    FlushFileBuffers(h_);
}

void Journal::flush() { if (h_ != INVALID_HANDLE_VALUE) FlushFileBuffers(h_); }
void Journal::close() {
    if (h_ != INVALID_HANDLE_VALUE) { CloseHandle(h_); h_ = INVALID_HANDLE_VALUE; }
}

bool Journal::load(const std::wstring& path, std::vector<JournalEntry>& out) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER sz{};
    GetFileSizeEx(h, &sz);
    std::string buf((size_t)sz.QuadPart, '\0');
    DWORD got = 0;
    ReadFile(h, buf.data(), (DWORD)buf.size(), &got, nullptr);
    CloseHandle(h);
    buf.resize(got);

    int n = MultiByteToWideChar(CP_UTF8, 0, buf.c_str(), (int)buf.size(), nullptr, 0);
    std::wstring w((size_t)n, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, buf.c_str(), (int)buf.size(), &w[0], n);

    size_t pos = 0;
    while (pos < w.size()) {
        size_t nl = w.find(L'\n', pos);
        if (nl == std::wstring::npos) nl = w.size();
        std::wstring line = w.substr(pos, nl - pos);
        pos = nl + 1;
        if (line.empty() || line[0] == L'#') continue;
        auto f = split(line, L'\t');
        if (f.size() >= 4) out.push_back({f[0], f[1], f[2], f[3], f.size() > 4 ? f[4] : L""});
    }
    return true;
}

// CommandLineToArgvW quoting for the few undo paths that shell out to
// schtasks/reg: journal fields are file-controlled, so a quote in a task
// name or path must not break out of its argument (no shell is involved,
// so metacharacters cannot become a second command either).
static std::wstring quoteArg(const std::wstring& arg) {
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
static bool validSvcName(const std::wstring& name) {
    if (name.empty() || name.size() > 256 || name == L"." || name == L"..")
        return false;
    for (wchar_t c : name)
        if (c < 0x20 || c == L'\\' || c == L'/' || c == L'"' || c == L'\'')
            return false;
    return true;
}
// <name> from HKLM\SYSTEM\CurrentControlSet\Services\<name> (exact key only)
static std::wstring serviceKeyName(const std::wstring& regPath) {
    std::wstring p = lower(regPath);
    const std::wstring marker = L"\\services\\";
    size_t at = p.find(marker);
    if (at == std::wstring::npos) return L"";
    std::wstring rest = regPath.substr(at + marker.size());
    return rest.find(L'\\') == std::wstring::npos ? rest : L"";
}

// Kinds that undo can put back. `run`, `task`, `appx` and `proc` are recorded for the audit
// trail only, so a journal made of nothing else has nothing to restore.
static bool restorableKind(const std::wstring& kind) {
    return kind == L"reg" || kind == L"svc" || kind == L"svcdel" ||
           kind == L"taskstate" || kind == L"taskdel" || kind == L"filemove" ||
           kind == L"regorphan" ||
           kind == L"file" || kind == L"dir" || kind == L"power" || kind == L"hosts" ||
           kind == L"ifeo" || kind == L"delboot" || kind == L"deferred" ||
           kind == L"deferred-key" ||
           kind == L"winold_file" || kind == L"winold_dir" || kind == L"winold_svc";
}

static bool journalHasRestorable(const std::wstring& path) {
    std::vector<JournalEntry> entries;
    if (!Journal::load(path, entries)) return false;
    for (const auto& e : entries)
        if (restorableKind(e.kind)) return true;
    return false;
}

// After a journal has been fully replayed, rename it out of the way: prefix "undo-" is what
// latestPath() skips, so the record survives for the audit trail but --undo steps back one
// run every time instead of replaying the newest forever.
static void retireJournal(const std::wstring& path) {
    if (path.empty()) return;
    std::wstring dir, name;
    size_t slash = path.find_last_of(L"\\/");
    if (slash == std::wstring::npos) {
        name = path;
    } else {
        dir = path.substr(0, slash + 1);
        name = path.substr(slash + 1);
    }
    if (name.compare(0, 5, L"undo-") == 0) return;
    std::wstring target = dir + L"undo-" + name;
    for (int i = 2; fileExists(target) && i < 1000; ++i)
        target = dir + L"undo-" + std::to_wstring(i) + L"-" + name;
    if (!MoveFileW(path.c_str(), target.c_str()))
        (void)0; // nothing to report: the undo itself already succeeded
}

std::wstring Journal::latestPath() {
    std::wstring dir = dataDir() + L"\\journal";
    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileW((dir + L"\\*.tsv").c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return L"";
    // "Undo last run" means the last run that actually changed something: pass over
    // journals whose entries are all irreversible (a re-run of an already-applied group,
    // for instance) instead of reporting "restored=0" and leaving the change in place.
    //
    // Ordering is by write time, not by name. Two runs inside the same second get
    // "<stamp>-2.tsv" from newJournalPath, and '-' sorts before '.', so comparing names made
    // the OLDER of the two look newer - --undo then undid the wrong run.
    struct Entry { ULARGE_INTEGER when; std::wstring name; };
    bool haveBest = false, haveFallback = false;
    Entry best{}, fallback{};
    do {
        std::wstring name = fd.cFileName;
        std::wstring full = dir + L"\\" + name;
        // A journal written by an undo run (undo-*.tsv) records the values it put back.
        // Following it would toggle the same change back on, so it is never "the last run".
        if (name.compare(0, 5, L"undo-") == 0) continue;
        ULARGE_INTEGER when{};
        when.LowPart = fd.ftLastWriteTime.dwLowDateTime;
        when.HighPart = fd.ftLastWriteTime.dwHighDateTime;
        auto newer = [&](const Entry& e) {
            return !haveBest || when.QuadPart > e.when.QuadPart ||
                   (when.QuadPart == e.when.QuadPart && name > e.name);
        };
        if (newer(fallback)) { fallback = {when, name}; haveFallback = true; }
        if (!journalHasRestorable(full)) continue;
        if (newer(best)) { best = {when, name}; haveBest = true; }
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    std::wstring chosen = haveBest ? best.name : (haveFallback ? fallback.name : L"");
    if (chosen.empty()) return L"";
    return dir + L"\\" + chosen;
}

// ---------- engine ----------

bool isAdmin() {
    HANDLE tok = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) return false;
    TOKEN_ELEVATION el{};
    DWORD sz = sizeof(el);
    BOOL ok = GetTokenInformation(tok, TokenElevation, &el, sz, &sz);
    CloseHandle(tok);
    return ok && el.TokenIsElevated;
}

std::wstring Engine::preview(const Action& a) {
    bool link = false;   // K_DIR that names a junction/symlink: undo cannot put a link back
    std::wstring body = [&]() -> std::wstring {
    switch (a.kind) {
    case K_REG: {
        bool present = false;
        std::wstring old = regReadString(a.regPath, a.regValue, present);
        std::wstring target = a.regType == L"delete" ? L"(delete)" : a.regType + L"=" + a.regData;
        return format(L"%s\\%s\n    now: %s\n    new: %s", a.regPath.c_str(), a.regValue.c_str(),
                      present ? old.c_str() : L"(absent)", target.c_str());
    }
    case K_REGKEY:
        // The profile may spell deletion in data= or in type= (the converted .reg files use
        // type=delete); preview has to read both or a deletion shows up as "create".
        return format(L"%s (key)\n    new: %s", a.regPath.c_str(),
                      (lower(a.regData) == L"delete" || lower(a.regType) == L"delete")
                          ? L"delete subtree"
                          : L"create");
    case K_SVC:
        return format(L"service %s\n    start: -> %s\n    state: -> %s", a.svcName.c_str(),
                      a.svcStart.empty() ? L"(unchanged)" : a.svcStart.c_str(),
                      a.svcState.empty() ? L"(unchanged)" : a.svcState.c_str());
    case K_TASK: return format(L"delete scheduled task %s", a.taskPath.c_str());
    case K_APPX: {
        std::wstring pats;
        for (const auto& p : a.appxMatch) pats += p + L" ";
        return format(L"uninstall appx matching: %s", pats.c_str());
    }
    case K_APPX_PROV: return format(L"remove provisioned appx: %s",
                                   a.appxMatch.empty() ? L"(none)" : a.appxMatch[0].c_str());
    case K_FILE: return format(L"delete file %s", a.filePath.c_str());
    case K_DIR: {
        // Say how much disappears: the folder comes back on undo, its contents do not.
        std::wstring path = expandEnv(a.filePath);
        DWORD attrs = GetFileAttributesW(path.c_str());
        if (attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_REPARSE_POINT)) {
            link = true;
            return format(L"delete dir %s\n    it is a junction/symlink: only the link goes, its "
                          L"target is not touched",
                          a.filePath.c_str());
        }
        int entries = 0;
        WIN32_FIND_DATAW fd{};
        HANDLE h = FindFirstFileW((path + L"\\*").c_str(), &fd);
        if (h != INVALID_HANDLE_VALUE) {
            do {
                if (wcscmp(fd.cFileName, L".") && wcscmp(fd.cFileName, L"..")) ++entries;
            } while (FindNextFileW(h, &fd));
            FindClose(h);
        }
        return format(L"delete dir %s\n    %d top-level entr%s go with it (undo can only recreate "
                      L"the empty folder)",
                      a.filePath.c_str(), entries, entries == 1 ? L"y" : L"ies");
    }
    case K_POWER: return format(L"activate power scheme %s", a.powerScheme.c_str());
    case K_PROC: return format(L"terminate process %s", a.procName.c_str());
    case K_RUN: {
        size_t sp = a.cmd.find(L' ');
        std::wstring tool = sp == std::wstring::npos ? a.cmd : a.cmd.substr(0, sp);
        std::wstring where = resolveTool(tool);
        if (where.empty())
            return format(L"run: %s\n    tool missing on this PC — this action will refuse to start",
                          a.cmd.c_str());
        return format(L"run: %s\n    tool: %s", a.cmd.c_str(), where.c_str());
    }
    case K_FEATURE: return format(L"disable Windows feature %s", a.taskPath.c_str());
    case K_HOSTS: {
        int already = 0;
        for (const auto& h : a.hosts)
            if (hostsHasEntry(h)) ++already;
        std::wstring ip = trim(a.hostIp).empty() ? L"0.0.0.0" : trim(a.hostIp);
        return format(L"%s\n    block %d hostname(s) -> %s (already blocked: %d)",
                      hostsFilePath().c_str(), (int)a.hosts.size(), ip.c_str(), already);
    }
    case K_IFEO: {
        std::wstring image = trim(a.procName);
        size_t slash = image.find_last_of(L'\\');
        if (slash != std::wstring::npos) image = image.substr(slash + 1);
        if (!image.empty() && !iEndsWith(image, L".exe")) image += L".exe";
        bool present = false;
        std::wstring old = regReadString(ifeoKeyPath(image), L"Debugger", present);
        std::wstring dbg = trim(a.regData);
        bool clear = lower(dbg) == L"off" || lower(dbg) == L"delete" || lower(dbg) == L"none";
        if (!clear && dbg.empty()) dbg = L"systray.exe";
        return format(L"%s\n    now: Debugger=%s\n    new: %s", ifeoKeyPath(image).c_str(),
                      present ? old.c_str() : L"(absent)",
                      clear ? L"Debugger removed (app starts again)"
                            : (L"Debugger=" + dbg + L" (app can never start)").c_str());
    }
    case K_RESTORE:
        return (lower(a.regData) == L"on" || lower(a.regData) == L"0")
                   ? L"re-enable System Restore (policies DisableSR/DisableConfig -> 0)"
                   : L"disable System Restore (policies DisableSR/DisableConfig -> 1)\n"
                     L"    existing restore points are kept";
    default: return L"(unknown action)";
    }
    }();
    if (!isUndoable(a))
        body += (a.kind == K_DIR && !link)
                    ? L"\n    ! PARTLY undoable - undo recreates the empty folder, not what was inside it"
                    : L"\n    ! NOT undoable - this is logged and cannot be put back by --undo";
    return body;
}

// HKCU resolves to the impersonated account's hive, so per-user values are written with
// the caller's own token and the impersonation is resumed afterwards.
static bool isHkcuAction(const Action& a) {
    return (a.kind == K_REG || a.kind == K_REGKEY) && iStartsWith(a.regPath, L"HKCU\\");
}

bool Engine::apply(const Action& a, Journal& j, std::wstring& status) {
    status.clear();
    if (a.boot == BOOT_NEVER) {
        status = L"REFUSED: boot=never (can prevent Windows from booting)";
        return false;
    }
    if ((a.kind == K_REG || a.kind == K_REGKEY || a.kind == K_SVC || a.kind == K_FEATURE ||
         a.kind == K_RESTORE || a.kind == K_IFEO || a.kind == K_HOSTS) && !isAdmin()) {
        status = L"REFUSED: administrator rights required";
        return false;
    }
    bool suspended = isHkcuAction(a) && impersonatingTrustedInstaller();
    if (suspended) suspendTrustedInstaller();

    // Journal-before-mutation: an intent entry (action, target, cheap old
    // snapshot where one exists) is written and flushed BEFORE the executor
    // touches anything, and a completion entry after. Several executors
    // journal their restore data only after mutating (regWrite does), so a
    // BSOD mid-action previously left no journal trace of what was in
    // flight; now the intent at least names it. Additive kinds: undo
    // ignores intent/done, latestPath's restorable check ignores them.
    {
        std::wstring snapshot;
        if (a.kind == K_REG) {
            bool present = false;
            std::wstring old = regReadString(a.regPath, a.regValue, present);
            snapshot = present ? L"was=" + old : L"was=absent";
        } else if (a.kind == K_SVC) {
            std::wstring start, state;
            if (queryService(a.svcName, start, state))
                snapshot = L"was=start:" + start + L",state:" + state;
        }
        j.add({L"intent", a.id, actionTarget(a), snapshot, L""});
        j.flush();
    }

    bool ok = false;
    switch (a.kind) {
    case K_REG:
    case K_REGKEY: ok = execReg(a, j, status); break;
    case K_SVC: ok = execSvc(a, j, status); break;
    case K_TASK: ok = execTask(a, j, status); break;
    case K_APPX: ok = execAppx(a, j, status); break;
    case K_APPX_PROV: ok = execAppxProv(a, j, status); break;
    case K_FILE:
    case K_DIR: ok = execFileAction(a, j, status); break;
    case K_POWER: ok = execPower(a, j, status); break;
    case K_PROC: ok = execProc(a, j, status); break;
    case K_RUN: ok = execRun(a, j, status); break;
    case K_FEATURE: ok = execFeature(a, j, status); break;
    case K_RESTORE: ok = execRestore(a, j, status); break;
    case K_IFEO: ok = execIfeo(a, j, status); break;
    case K_HOSTS: ok = execHosts(a, j, status); break;
    default: status = L"unsupported action kind"; break;
    }
    j.add({L"done", a.id, ok ? L"ok" : L"fail", status, L""});
    j.flush();
    if (suspended) resumeTrustedInstaller();
    return ok;
}

bool Engine::verify(const Action& a, std::wstring& status) {
    if (a.verify.empty()) {
        status = L"(no check)";
        return true;
    }
    // verify=svc:<start|state> - start types are auto/manual/disabled, states are
    // running/stopped/absent. A service action without a service name cannot be verified.
    if (iStartsWith(a.verify, L"svc:")) {
        std::wstring want = lower(trim(a.verify.substr(4)));
        if (a.svcName.empty()) {
            status = L"svc: check on an action without svc=";
            return false;
        }
        std::wstring start, state;
        if (!queryService(a.svcName, start, state)) {
            status = format(L"service '%s' not present (%s)", a.svcName.c_str(), state.c_str());
            return false;
        }
        bool isStartType = (want == L"auto" || want == L"manual" || want == L"disabled");
        const std::wstring& got = isStartType ? start : state;
        status = format(L"%s=%s (want %s)", isStartType ? L"start" : L"state", got.c_str(),
                        want.c_str());
        if (got == want) {
            status = format(L"ok (%s %s)", isStartType ? L"start" : L"state", got.c_str());
            return true;
        }
        return false;
    }
    if (iStartsWith(a.verify, L"hosts:")) {
        std::wstring want = a.verify.substr(6);
        bool present = hostsHasEntry(want);
        status = present ? L"ok (blocked)" : L"not blocked";
        return present;
    }
    if (iStartsWith(a.verify, L"read:")) {
        std::wstring want = a.verify.substr(5);
        std::wstring readPath = a.regPath, readValue = a.regValue;
        if (a.kind == K_IFEO) {
            std::wstring image = trim(a.procName);
            size_t slash = image.find_last_of(L'\\');
            if (slash != std::wstring::npos) image = image.substr(slash + 1);
            if (!image.empty() && !iEndsWith(image, L".exe")) image += L".exe";
            readPath = ifeoKeyPath(image);
            readValue = L"Debugger";
        }
        bool present = false;
        std::wstring got;
        bool suspended = isHkcuAction(a) && impersonatingTrustedInstaller();
        if (suspended) suspendTrustedInstaller();
        got = regReadString(readPath, readValue, present);
        if (suspended) resumeTrustedInstaller();
        if (!present) {
            status = L"not set";
            return false;
        }
        // Binary values read back as "hex:..." while the profile writes them bare, so the
        // prefix is not a difference - strip it from both sides before comparing.
        auto stripHex = [](std::wstring s) {
            s = trim(s);
            if (iStartsWith(s, L"hex:")) s = s.substr(4);
            return s;
        };
        if (lower(stripHex(want)) == lower(stripHex(got))) {
            status = L"ok (" + got + L")";
            return true;
        }
        // numeric compare (0x10 == 16), but only when both sides are really numbers
        wchar_t* e1 = nullptr;
        wchar_t* e2 = nullptr;
        unsigned long long g = _wcstoui64(got.c_str(), &e1, 0);
        unsigned long long w = _wcstoui64(want.c_str(), &e2, 0);
        if (e1 && *e1 == 0 && e2 && *e2 == 0 && g == w) {
            status = L"ok (" + got + L")";
            return true;
        }
        status = L"mismatch: got " + got + L", want " + want;
        return false;
    }
    // An unrecognised check must never read as "holds": that is how a machine looks clean
    // while the profile's own expectation was never evaluated.
    status = L"unknown check '" + a.verify + L"' (nothing compared)";
    return false;
}

typedef struct _AK_RESTOREPOINTINFO {
    DWORD dwEventType;
    DWORD dwRestorePtType;
    INT64 llSequenceNumber;
    WCHAR szDescription[MAX_PATH];
} AK_RESTOREPOINTINFO;

typedef struct _AK_STATEMGRSTATUS {
    DWORD nStatus;
    INT64 llSequenceNumber;
} AK_STATEMGRSTATUS;

typedef BOOL(WINAPI* PFN_SRSetRestorePointW)(AK_RESTOREPOINTINFO*, AK_STATEMGRSTATUS*);

bool Engine::createRestorePoint(const std::wstring& desc) {
    HMODULE lib = LoadLibraryW(L"srclient.dll");
    if (!lib) {
        log_.warn(L"srclient.dll unavailable — no restore point created");
        return false;
    }
    auto fn = (PFN_SRSetRestorePointW)(void*)GetProcAddress(lib, "SRSetRestorePointW");
    if (!fn) {
        FreeLibrary(lib);
        log_.warn(L"SRSetRestorePointW missing — no restore point created");
        return false;
    }
    AK_RESTOREPOINTINFO rpi{};
    rpi.dwEventType = 100;      // BEGIN_SYSTEM_CHANGE
    rpi.dwRestorePtType = 0;    // APPLICATION_INSTALL
    wcsncpy(rpi.szDescription, desc.c_str(), MAX_PATH - 1);
    AK_STATEMGRSTATUS st{};
    BOOL ok = fn(&rpi, &st);
    FreeLibrary(lib);
    if (ok)
        log_.info(format(L"restore point created (sequence %lld)", (long long)st.llSequenceNumber));
    else
        log_.warn(format(L"restore point failed (status 0x%08lX) — System Restore may be off",
                         (unsigned long)st.nStatus));
    return ok != FALSE;
}

bool Engine::winReAvailable(std::wstring& detail) {
    SECURITY_ATTRIBUTES sa{sizeof(sa), nullptr, TRUE};
    HANDLE rd = nullptr, wr = nullptr;
    if (!CreatePipe(&rd, &wr, &sa, 0)) return false;
    SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
    si.hStdOutput = wr;
    si.hStdError = wr;
    si.wShowWindow = SW_HIDE;
    PROCESS_INFORMATION pi{};
    wchar_t cmd[] = L"reagentc.exe /info";
    bool started = CreateProcessW(nullptr, cmd, nullptr, nullptr, TRUE, CREATE_NO_WINDOW, nullptr,
                                  nullptr, &si, &pi) != FALSE;
    CloseHandle(wr);
    std::string raw;
    if (started) {
        char buf[1024];
        DWORD got = 0;
        while (ReadFile(rd, buf, sizeof(buf), &got, nullptr) && got > 0) raw.append(buf, got);
        WaitForSingleObject(pi.hProcess, 10000);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    CloseHandle(rd);
    detail.clear();
    for (char c : raw) detail.push_back((wchar_t)(unsigned char)c);
    return detail.find(L"Enabled") != std::wstring::npos;
}

void Engine::scanDisabledServices(std::vector<DisabledService>& out) {
    std::wstring status;
    if (!listDisabledServices(out, status)) log_.err(status);
}

bool Engine::deleteDisabledServices(Journal& j, const CleanupOptions& opt, CleanupStats& stats,
                                   ProgressFn progress) {
    return removeDisabledServices(j, opt, stats, log_, progress);
}

bool Engine::undo(const std::wstring& journalPath, int& restored, int& failed, int& irreversible) {
    restored = failed = irreversible = 0;
    std::vector<JournalEntry> entries;
    if (!Journal::load(journalPath, entries)) {
        log_.err(L"cannot read journal: " + journalPath);
        return false;
    }
    bool cancelled = false;
    for (auto it = entries.rbegin(); it != entries.rend(); ++it) {
        if (cancelRequested()) {
            cancelled = true;
            log_.warn(L"undo: cancelled - journal NOT retired, run --undo again to finish");
            break;
        }
        yieldBetweenActions();
        const JournalEntry& e = *it;
        std::wstring st;
        if (e.kind == L"intent" || e.kind == L"done") {
            continue;  // journal-before-mutation bookkeeping, not a change
        } else if (e.kind == L"reg") {
            // Restoring a driver/filter Start value: stage the re-enable
            // for reboot (registry Start + phase-2 verification) instead
            // of a plain live registry write that bypasses the deferred
            // bookkeeping. Nothing is started live either way.
            std::wstring svc = lower(e.b) == L"start" ? serviceKeyName(e.a) : L"";
            if (!svc.empty() && isDriverOrFilterService(svc)) {
                std::wstring startName;
                if (e.c == L"ABSENT") startName = L"absent";
                else {
                    size_t bar = e.c.find(L'|');
                    std::wstring data = bar == std::wstring::npos ? e.c : e.c.substr(bar + 1);
                    long v = wcstol(data.c_str(), nullptr, 0);
                    const wchar_t* names[] = {L"boot", L"system", L"auto", L"manual", L"disabled"};
                    if (v >= 0 && v <= 4) startName = names[v];
                }
                if (!startName.empty() &&
                    stageServiceReenableForReboot(svc, startName, false, journalPath, st)) {
                    restored++;
                    log_.info(L"undo: " + st);
                    continue;
                }
                if (!startName.empty()) {
                    failed++;
                    log_.warn(L"undo: staging re-enable of " + svc + L" failed: " + st);
                    continue;
                }
            }
            if (e.c == L"ABSENT") {
                if (regWrite(e.a, e.b, L"delete", L"", nullptr, st)) restored++;
                else failed++;
            } else {
                size_t bar = e.c.find(L'|');
                std::wstring type = bar == std::wstring::npos ? L"sz" : e.c.substr(0, bar);
                std::wstring data = bar == std::wstring::npos ? e.c : e.c.substr(bar + 1);
                if (regWrite(e.a, e.b, type, data, nullptr, st)) restored++;
                else failed++;
            }
        } else if (e.kind == L"svc") {
            if (!validSvcName(e.a)) {
                failed++;
                log_.warn(L"undo: invalid service name in journal: " + e.a);
            } else if (isDriverOrFilterService(e.a)) {
                // Two-phase symmetric undo: a driver/filter that was
                // disabled is re-enabled by staging Start for reboot and
                // (if it was running) a post-boot start via the phase-2
                // task. execSvc would ChangeServiceConfig + StartService
                // live, i.e. load a filter driver into the running system
                // from the undo path - the mirror of the 0x7E class.
                if (e.b == L"?" || e.b.empty()) {
                    failed++;
                    log_.warn(L"undo: no recorded start type for driver/filter " +
                              e.a + L" - not re-enabled");
                } else if (stageServiceReenableForReboot(
                               e.a, e.b, e.c == L"running", journalPath, st)) {
                    restored++;
                    log_.info(L"undo: " + st);
                } else {
                    failed++;
                    log_.warn(L"undo: staging re-enable of " + e.a + L" failed: " + st);
                }
            } else {
                Action a;
                a.kind = K_SVC;
                a.svcName = e.a;
                a.svcStart = e.b;
                a.svcState = (e.c == L"running") ? L"running" : L"";
                Journal scratch;
                if (execSvc(a, scratch, st)) restored++;
                else failed++;
            }
        } else if (e.kind == L"hosts") {
            if (removeHostsEntry(e.b, e.c, st)) restored++;
            else {
                failed++;
                log_.warn(format(L"undo: hosts entry '%s' failed — %s", e.b.c_str(), st.c_str()));
            }
        } else if (e.kind == L"svcdel") {
            // undo of the cleanup pass: put the service back in its disabled state
            if (recreateService(e.a, e.b.empty() ? L"disabled" : e.b, e.c, e.d, st)) restored++;
            else failed++;
        } else if (e.kind == L"deferred") {
            // Reboot-staged service Start: put the old value back before the
            // reboot and it never takes effect. Registry only - restoring
            // Start does not start the driver/filter live.
            if (!validSvcName(e.a)) { failed++; continue; }
            std::wstring key = L"HKLM\\SYSTEM\\CurrentControlSet\\Services\\" + e.a;
            if (e.b == L"absent") {
                HKEY hk = nullptr;
                if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, key.substr(5).c_str(), 0,
                                  KEY_SET_VALUE, &hk) == ERROR_SUCCESS) {
                    RegDeleteValueW(hk, L"Start");
                    RegCloseKey(hk);
                    restored++;
                } else failed++;
            } else if (regWrite(key, L"Start", L"dword", e.b, nullptr, st)) restored++;
            else failed++;
        } else if (e.kind == L"deferred-key") {
            // Cancelling all staging removes the one-shot cleanup task and
            // pending-deletes; Start values are restored by the entries above.
            LogFn quiet;
            quiet.sink = [](int, const std::wstring&) {};
            runDeferredCommand(L"cancel", quiet);
            restored++;
        } else if (e.kind == L"delboot") {
            // The delete never happened yet: it only sits in the pending-rename queue.
            if (cancelPendingDelete(e.a, st)) restored++;
            else {
                irreversible++;
                log_.warn(format(L"cannot take '%s' out of the reboot delete queue — %s",
                                 e.a.c_str(), st.c_str()));
            }
        } else if (e.kind == L"kill") {
        } else if (e.kind == L"dir" && e.d == L"link") {
            // A removed junction/symlink is not restorable. Creating a plain folder at its path
            // would shadow the link's target, so say what happened instead of claiming a restore.
            irreversible++;
            log_.warn(format(L"cannot restore the link '%s' - recreate it with mklink if you need it "
                            L"(its target was never touched)",
                            e.a.c_str()));
        } else if (e.kind == L"dir") {
            // The tree itself can come back; whatever was inside it cannot, which is why the
            // action is flagged as only partly undoable wherever it is shown.
            if (CreateDirectoryW(e.a.c_str(), nullptr) || GetLastError() == ERROR_ALREADY_EXISTS)
                restored++;
            else {
                failed++;
                log_.warn(format(L"undo: could not recreate the folder '%s' — %s", e.a.c_str(),
                                strerr(GetLastError()).c_str()));
            }
        } else if (e.kind == L"power") {
            Action a;
            a.kind = K_POWER;
            a.powerScheme = e.a;
            Journal scratch;
            if (execPower(a, scratch, st)) restored++;
            else failed++;
        } else if (e.kind == L"taskstate") {
            // b = state to put back (enabled|disabled)
            std::wstring cmd = L"schtasks.exe /change /tn " + quoteArg(e.a) + L" " +
                               (e.b == L"enabled" ? L"/enable" : L"/disable");
            std::vector<wchar_t> buf(cmd.begin(), cmd.end());
            buf.push_back(0);
            STARTUPINFOW si{}; si.cb = sizeof(si); si.dwFlags = STARTF_USESHOWWINDOW;
            si.wShowWindow = SW_HIDE;
            PROCESS_INFORMATION pi{};
            if (CreateProcessW(nullptr, buf.data(), nullptr, nullptr, FALSE,
                               CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) {
                WaitForSingleObject(pi.hProcess, 30000);
                DWORD code = 1; GetExitCodeProcess(pi.hProcess, &code);
                CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
                if (code == 0) restored++; else failed++;
            } else failed++;
        } else if (e.kind == L"taskdel") {
            std::wstring cmd = L"schtasks.exe /delete /f /tn " + quoteArg(e.a);
            std::vector<wchar_t> buf(cmd.begin(), cmd.end());
            buf.push_back(0);
            STARTUPINFOW si{}; si.cb = sizeof(si); si.dwFlags = STARTF_USESHOWWINDOW;
            si.wShowWindow = SW_HIDE;
            PROCESS_INFORMATION pi{};
            if (CreateProcessW(nullptr, buf.data(), nullptr, nullptr, FALSE,
                               CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) {
                WaitForSingleObject(pi.hProcess, 30000);
                DWORD code = 1; GetExitCodeProcess(pi.hProcess, &code);
                CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
                if (code == 0) restored++; else failed++;
            } else failed++;
        } else if (e.kind == L"filemove") {
            // a = where it is now, b = where it came from
            if (MoveFileExW(e.a.c_str(), e.b.c_str(), MOVEFILE_COPY_ALLOWED)) restored++;
            else failed++;
        } else if (e.kind == L"regorphan") {
            // a = .reg backup exported before deletion; importing restores the keys.
            std::wstring cmd = L"reg.exe import " + quoteArg(e.a);
            std::vector<wchar_t> buf(cmd.begin(), cmd.end());
            buf.push_back(0);
            STARTUPINFOW si{}; si.cb = sizeof(si); si.dwFlags = STARTF_USESHOWWINDOW;
            si.wShowWindow = SW_HIDE;
            PROCESS_INFORMATION pi{};
            if (CreateProcessW(nullptr, buf.data(), nullptr, nullptr, FALSE,
                               CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) {
                WaitForSingleObject(pi.hProcess, 60000);
                DWORD code = 1; GetExitCodeProcess(pi.hProcess, &code);
                CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
                if (code == 0) restored++;
                else { failed++; log_.warn(L"undo: reg import failed for " + e.a); }
            } else failed++;
        } else if (e.kind == L"winold_file") {
            SetFileAttributesW(e.a.c_str(), FILE_ATTRIBUTE_NORMAL);
            if (DeleteFileW(e.a.c_str()) || GetLastError() == ERROR_FILE_NOT_FOUND ||
                GetLastError() == ERROR_PATH_NOT_FOUND)
                restored++;
            else {
                failed++;
                log_.warn(format(L"undo: could not remove migrated file '%s' - %s", e.a.c_str(),
                                 strerr(GetLastError()).c_str()));
            }
        } else if (e.kind == L"winold_dir") {
            if (RemoveDirectoryW(e.a.c_str()) || GetLastError() == ERROR_FILE_NOT_FOUND ||
                GetLastError() == ERROR_PATH_NOT_FOUND || GetLastError() == ERROR_DIR_NOT_EMPTY)
                restored++;
            else
                failed++;
        } else if (e.kind == L"winold_svc") {
            if (removeMigratedService(e.a, st)) restored++;
            else {
                failed++;
                log_.warn(format(L"undo: could not remove migrated service '%s' - %s", e.a.c_str(),
                                 st.c_str()));
            }
        } else {
            irreversible++;
            // A command or a removed object was only ever recorded for the audit trail.
            // Say what that means instead of pretending a restore was attempted.
            if (e.kind == L"run")
                log_.warn(format(L"not reverted: the command '%s' has no stored previous state "
                                L"(the action's why= names the manual way back)", e.a.c_str()));
            else if (e.kind == L"kill")
                log_.warn(format(L"not restarted: '%s' (pid %s) was closed to free a file — "
                                L"open it again yourself",
                                e.b.c_str(), e.a.c_str()));
            else
                log_.warn(format(L"cannot restore %s '%s' (reinstall/rebuild it from the source it "
                                L"came from)", e.kind.c_str(), e.a.c_str()));
        }
    }
    // A journal that was fully replayed is retired, otherwise the next --undo would pick the
    // same run again and never step back a second run. The "undo-" prefix is what
    // latestPath() already skips, so the record stays on disk without being replayed.
    if (failed == 0 && !cancelled) retireJournal(journalPath);
    return failed == 0 && !cancelled;
}

} // namespace ak




