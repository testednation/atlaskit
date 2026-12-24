// AtlasKit entry point. One binary: no args -> GUI, any args -> CLI.
#include "atlas.h"
#include "deferred.h"
#include "engine.h"
#include "runner.h"
#include <cstdio>
#include <cwchar>
#include <map>

namespace ak {
int runCli(int argc, wchar_t** argv, const Manifest& m, const LogFn& log);
int runGui(HINSTANCE inst, const Manifest& m, const LogFn* sharedLog);
}

static void consoleLog(int level, const std::wstring& msg) {
    const wchar_t* tag = level == 3 ? L"ERR " : level == 2 ? L"WARN" : L"INFO";
    fwprintf(stdout, L"[%s] %ls\n", tag, msg.c_str());
    fflush(stdout);
    ak::runLogMirror(level, msg);  // centres trail into the write-ahead log
}

// Merge an external manifest over the embedded one: same-id actions replace, new ones append.
static void mergeManifest(ak::Manifest& into, const ak::Manifest& from) {
    for (const auto& g : from.groups) {
        bool found = false;
        for (const auto& ex : into.groups)
            if (ak::lower(ex.id) == ak::lower(g.id)) { found = true; break; }
        if (!found) into.groups.push_back(g);
    }
    // Index once: per-action linear scan with lower() allocations made
    // external-profile startup quadratic (26 profiles x 2,820 actions).
    std::map<std::wstring, size_t> byId;
    for (size_t i = 0; i < into.actions.size(); ++i)
        byId[ak::lower(into.actions[i].id)] = i;
    for (const auto& a : from.actions) {
        auto it = byId.find(ak::lower(a.id));
        if (it != byId.end()) into.actions[it->second] = a;
        else {
            byId[ak::lower(a.id)] = into.actions.size();
            into.actions.push_back(a);
        }
    }
}

static void loadExternalProfiles(ak::Manifest& m, const ak::LogFn& log) {
    std::vector<std::wstring> dirs = ak::manifestSearchPaths();
    for (const auto& dir : dirs) {
        WIN32_FIND_DATAW fd{};
        HANDLE h = FindFirstFileW((dir + L"\\*.conf").c_str(), &fd);
        if (h == INVALID_HANDLE_VALUE) continue;
        do {
            std::wstring path = dir + L"\\" + fd.cFileName;
            ak::Manifest ext;
            std::wstring err;
            if (ak::loadManifest(path, ext, err)) {
                mergeManifest(m, ext);
                log.info(L"profile: " + path);
            } else {
                log.warn(L"profile failed (" + err + L"): " + path);
            }
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }
}

int wmain(int argc, wchar_t** argv) {
    bool jsonQuiet = false;
    for (int i = 1; i < argc; ++i)
        if (_wcsicmp(argv[i], L"--json") == 0) { jsonQuiet = true; break; }
    ak::LogFn log;
    log.sink = consoleLog;
    ak::LogFn bootLog;
    if (!jsonQuiet) bootLog.sink = consoleLog;

    ak::Manifest m;
    std::wstring err;
    if (ak::loadEmbeddedManifest(m, err)) {
        bootLog.info(ak::format(L"embedded manifest: %d groups, %d actions", (int)m.groups.size(),
                                (int)m.actions.size()));
    } else {
        bootLog.warn(L"embedded manifest unavailable (" + err + L") — relying on external profiles");
    }
    loadExternalProfiles(m, bootLog);

    if (m.actions.empty()) {
        log.err(L"no actions loaded; refusing to run");
        return 2;
    }
    ak::setDeferredManifest(&m);

    if (argc > 1) return ak::runCli(argc, argv, m, log);

    HWND con = GetConsoleWindow();
    if (con) FreeConsole();
    return ak::runGui(GetModuleHandleW(nullptr), m, &log);
}

