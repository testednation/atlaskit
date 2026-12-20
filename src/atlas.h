// AtlasKit -- dependency-free Windows 11 tweaker (Win32 + C++17, MinGW-w64).
// Core types shared by every module.
#pragma once
#include <windows.h>
#include <string>
#include <vector>
#include <functional>

// One place for the version: build.ps1 reads AK_VERSION out of this file, puts it in the
// executable name and hands it to windres for the VERSIONINFO block.
#define AK_VERSION L"1.22.0"
#define AK_VERSION_RC 1,22,0,0
#define AK_VERSION_STR "1.22.0.0"
#define AK_VERSION_ANSI "1.22.0"

namespace ak {

enum Tier { TIER_GREEN = 0, TIER_AMBER, TIER_RED };
enum BootClass { BOOT_SAFE = 0, BOOT_RISKY, BOOT_NEVER };
enum Kind {
    K_REG = 0, K_REGKEY, K_SVC, K_TASK, K_APPX, K_APPX_PROV,
    K_FILE, K_DIR, K_POWER, K_PROC, K_RUN, K_FEATURE, K_RESTORE, K_IFEO, K_HOSTS, K_UNKNOWN
};

inline const wchar_t* tierName(Tier t) {
    switch (t) { case TIER_GREEN: return L"green"; case TIER_AMBER: return L"amber"; default: return L"red"; }
}
inline const wchar_t* bootName(BootClass b) {
    switch (b) { case BOOT_SAFE: return L"safe"; case BOOT_RISKY: return L"risky"; default: return L"never"; }
}
inline Tier parseTier(const std::wstring& s) {
    if (s == L"green") return TIER_GREEN;
    if (s == L"amber") return TIER_AMBER;
    return TIER_RED;
}
inline BootClass parseBoot(const std::wstring& s) {
    if (s == L"safe") return BOOT_SAFE;
    if (s == L"risky") return BOOT_RISKY;
    return BOOT_NEVER;
}
inline Kind parseKind(const std::wstring& s) {
    if (s == L"reg") return K_REG;
    if (s == L"regkey") return K_REGKEY;
    if (s == L"svc") return K_SVC;
    if (s == L"task") return K_TASK;
    if (s == L"appx") return K_APPX;
    if (s == L"appxprov") return K_APPX_PROV;
    if (s == L"file") return K_FILE;
    if (s == L"dir") return K_DIR;
    if (s == L"power") return K_POWER;
    if (s == L"proc") return K_PROC;
    if (s == L"run") return K_RUN;
    if (s == L"feature") return K_FEATURE;
    if (s == L"restore") return K_RESTORE;
    if (s == L"ifeo") return K_IFEO;
    if (s == L"hosts") return K_HOSTS;
    return K_UNKNOWN;
}

struct Action {
    std::wstring id, group, title, why;
    Kind kind = K_UNKNOWN;
    Tier tier = TIER_GREEN;
    BootClass boot = BOOT_SAFE;
    bool defaultOn = false;

    std::wstring regPath, regValue, regType, regData;   // K_REG / K_REGKEY
    std::wstring svcName, svcStart, svcState;           // K_SVC
    std::wstring taskPath;                              // K_TASK
    std::vector<std::wstring> hosts;                    // K_HOSTS: domains to map
    std::wstring hostIp;                                // K_HOSTS: target address
    // K_IFEO: procName = image name, regData = debugger value ("off" clears the entry)
    std::vector<std::wstring> appxMatch;                // K_APPX
    std::wstring filePath;                              // K_FILE / K_DIR
    std::wstring powerScheme;                           // K_POWER
    std::wstring procName;                              // K_PROC
    std::wstring cmd;                                   // K_RUN
    std::wstring verify;                                // e.g. "read:1"
    std::wstring dropped;                               // non-empty => importer rejected it

    bool usable() const { return kind != K_UNKNOWN && dropped.empty(); }
};

// Undo can put the old state back for these kinds. `run`, `task`, `appx`, `proc`, `file` and
// `dir` are recorded in the journal for the audit trail only - AtlasKit still runs them (with
// a warning in the preview, the confirm dialog and the log) because some tweaks only exist
// as a command, but undo must never claim it reverted one. A deleted file cannot come back at
// all; a deleted folder comes back empty.
inline bool isUndoable(const Action& a) {
    switch (a.kind) {
    // A deleted key is NOT undoable: the journal records that it went, not what was inside it,
    // so undo can only report it as irreversible. Claiming otherwise in the confirm dialog was
    // a lie the journal could not back up.
    case K_REG: case K_SVC: case K_POWER: case K_IFEO: case K_HOSTS:
    case K_RESTORE:
        return true;
    default:
        return false;
    }
}

// Exactly how a surface must describe the change: undoable, partly (a deleted folder comes back
// empty), or not at all. preview(), the confirm dialog and both logs read this, so a folder is
// never promised as reversible in one place and called "not undoable" in another. Pass link=true
// when the target was a junction/symlink: that cannot come back, unlike a plain folder.
inline const wchar_t* undoNote(const Action& a, bool link = false) {
    if (isUndoable(a)) return L"";
    return (a.kind == K_DIR && !link) ? L"partly undoable" : L"not undoable";
}

struct Group {
    std::wstring id, title, desc;
};

struct Manifest {
    std::vector<Group> groups;
    std::vector<Action> actions;
};

struct LogFn {
    std::function<void(int level, const std::wstring& msg)> sink;
    void info(const std::wstring& m) const { if (sink) sink(1, m); }
    void warn(const std::wstring& m) const { if (sink) sink(2, m); }
    void err(const std::wstring& m) const { if (sink) sink(3, m); }
};

std::wstring trim(const std::wstring& s);
std::wstring lower(std::wstring s);
bool startsWith(const std::wstring& s, const std::wstring& p);
bool iStartsWith(const std::wstring& s, const std::wstring& p);
std::vector<std::wstring> split(const std::wstring& s, wchar_t sep);
std::wstring format(const wchar_t* fmt, ...);
std::wstring strerr(DWORD err);
std::wstring exeDir();
std::wstring dataDir();          // %ProgramData%\AtlasKit
bool ensureDir(const std::wstring& path);
bool fileExists(const std::wstring& path);
bool iEndsWith(const std::wstring& s, const std::wstring& suffix);
std::wstring nowStamp();         // 20261116-221530
// A journal path that is guaranteed unused: the stamp has one-second resolution, and two
// runs inside the same second must not overwrite each other's entries.
std::wstring newJournalPath(const std::wstring& dir, const wchar_t* prefix = L"");
// True when the run journalled nothing (every action was a no-op or irreversible).
bool journalIsEmpty(const std::wstring& path);
// Drop such a journal so "undo last run" keeps pointing at the run that did change things.
bool dropEmptyJournal(const std::wstring& path);

// manifest.cpp
bool loadManifest(const std::wstring& path, Manifest& out, std::wstring& err);
bool loadEmbeddedManifest(Manifest& out, std::wstring& err);
std::vector<std::wstring> manifestSearchPaths();

// Persisted user preferences (one key=value file, no registry, no JSON).
std::wstring settingsPath();
std::wstring resolveTool(const std::wstring& name);
std::wstring nativeSystemDir();   // System32 even from a 32-bit build
std::wstring settingGet(const std::wstring& key, const std::wstring& fallback);
bool settingPut(const std::wstring& key, const std::wstring& value);

} // namespace ak




