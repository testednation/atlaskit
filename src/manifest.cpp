// Manifest parser: a deliberate ~150-line line-oriented format (no YAML/JSON dependency).
//
//   [group ai]
//   title=AI & Copilot removal
//   desc=Policy-based; fully reversible.
//
//   [action ai.copilot.policy]
//   kind=reg
//   title=Disable the Windows Copilot policy
//   path=HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsCopilot
//   value=TurnOffWindowsCopilot
//   type=dword
//   data=1
//   tier=green
//   boot=safe
//   default=on
//   verify=read:1
#include "atlas.h"
#include <fstream>
#include <sstream>

namespace ak {

static bool readFileW(const std::wstring& path, std::string& out) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER size{};
    GetFileSizeEx(h, &size);
    out.resize((size_t)size.QuadPart);
    DWORD got = 0;
    BOOL ok = ReadFile(h, out.data(), (DWORD)out.size(), &got, nullptr);
    CloseHandle(h);
    if (!ok) return false;
    out.resize(got);
    return true;
}

static std::wstring utf8ToW(const std::string& s) {
    if (s.empty()) return L"";
    int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), nullptr, 0);
    std::wstring w((size_t)n, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), &w[0], n);
    return w;
}

static std::vector<std::wstring> linesOf(const std::wstring& text) {
    std::vector<std::wstring> lines;
    std::wstring cur;
    for (wchar_t c : text) {
        if (c == L'\n') { lines.push_back(trim(cur)); cur.clear(); }
        else if (c != L'\r') cur.push_back(c);
    }
    if (!trim(cur).empty()) lines.push_back(trim(cur));
    return lines;
}

bool loadManifest(const std::wstring& path, Manifest& out, std::wstring& err) {
    std::string raw;
    if (!readFileW(path, raw)) {
        err = L"cannot read " + path;
        return false;
    }
    std::string noBom = raw;
    if (noBom.size() >= 3 && (unsigned char)noBom[0] == 0xEF && (unsigned char)noBom[1] == 0xBB &&
        (unsigned char)noBom[2] == 0xBF)
        noBom = noBom.substr(3);
    std::wstring text = utf8ToW(noBom);

    Action cur;
    Group gcur;
    bool inAction = false, inGroup = false;
    int lineNo = 0;

    auto flush = [&]() {
        if (inAction) {
            if (cur.id.empty()) { inAction = false; return; }
            if (cur.title.empty()) cur.title = cur.id;
            if (cur.kind == K_UNKNOWN && cur.dropped.empty()) cur.dropped = L"unknown kind";
            out.actions.push_back(cur);
            cur = Action();
            inAction = false;
        }
        if (inGroup) {
            if (gcur.id.empty()) gcur.id = L"misc";
            if (gcur.title.empty()) gcur.title = gcur.id;
            out.groups.push_back(gcur);
            gcur = Group();
            inGroup = false;
        }
    };

    for (const std::wstring& line : linesOf(text)) {
        ++lineNo;
        if (line.empty() || line[0] == L'#') continue;

        if (line[0] == L'[' && line.back() == L']') {
            flush();
            std::wstring head = trim(line.substr(1, line.size() - 2));
            size_t sp = head.find(L' ');
            std::wstring kw = sp == std::wstring::npos ? head : head.substr(0, sp);
            std::wstring rest = sp == std::wstring::npos ? L"" : trim(head.substr(sp + 1));
            if (kw == L"group") {
                inGroup = true;
                gcur.id = rest;
            } else if (kw == L"action") {
                inAction = true;
                cur = Action();
                cur.id = rest;
            } else {
                err = format(L"line %d: unknown section '[%s]'", lineNo, head.c_str());
                return false;
            }
            continue;
        }

        size_t eq = line.find(L'=');
        if (eq == std::wstring::npos) continue;
        std::wstring key = lower(trim(line.substr(0, eq)));
        std::wstring val = trim(line.substr(eq + 1));

        if (inGroup) {
            if (key == L"title") gcur.title = val;
            else if (key == L"desc") gcur.desc = val;
            continue;
        }
        if (!inAction) continue;

        if (key == L"kind") cur.kind = parseKind(lower(val));
        else if (key == L"group") cur.group = val;
        else if (key == L"title") cur.title = val;
        else if (key == L"why") cur.why = val;
        else if (key == L"tier") cur.tier = parseTier(lower(val));
        else if (key == L"boot") cur.boot = parseBoot(lower(val));
        else if (key == L"default") cur.defaultOn = (lower(val) == L"on" || val == L"1");
        else if (key == L"path") { if (cur.kind == K_FILE || cur.kind == K_DIR) cur.filePath = val; else cur.regPath = val; }
        else if (key == L"value") cur.regValue = val;
        else if (key == L"type") cur.regType = lower(val);
        else if (key == L"data") cur.regData = val;
        else if (key == L"svc") cur.svcName = val;
        else if (key == L"start") cur.svcStart = lower(val);
        else if (key == L"state") cur.svcState = lower(val);
        else if (key == L"taskpath") cur.taskPath = val;
        else if (key == L"match") cur.appxMatch.push_back(val);
        else if (key == L"file") cur.filePath = val;
        else if (key == L"scheme") cur.powerScheme = val;
        else if (key == L"proc") cur.procName = val;
        else if (key == L"image") cur.procName = val;          // K_IFEO target image
        else if (key == L"debugger") cur.regData = val;         // K_IFEO stub (default systray.exe)
        else if (key == L"host") cur.hosts.push_back(val);      // K_HOSTS domain
        else if (key == L"ip") cur.hostIp = val;                // K_HOSTS address (default 0.0.0.0)
        else if (key == L"cmd") cur.cmd = val;
        else if (key == L"verify") cur.verify = val;
        else if (key == L"dropped") cur.dropped = val;
    }
    flush();

    // An action may reference a group that no profile declared; synthesise it so nothing is orphaned.
    for (const auto& a : out.actions) {
        if (a.group.empty()) continue;
        bool found = false;
        for (const auto& g : out.groups)
            if (g.id == a.group) { found = true; break; }
        if (!found) {
            Group g;
            g.id = a.group;
            g.title = a.group;
            out.groups.push_back(g);
        }
    }
    return true;
}

bool loadEmbeddedManifest(Manifest& out, std::wstring& err) {
    HRSRC res = FindResourceW(nullptr, L"PROFILEMANIFEST", MAKEINTRESOURCEW(10) /*RT_RCDATA*/);
    if (!res) {
        err = L"embedded manifest resource missing";
        return false;
    }
    HGLOBAL g = LoadResource(nullptr, res);
    DWORD size = SizeofResource(nullptr, res);
    if (!g || !size) {
        err = L"embedded manifest empty";
        return false;
    }
    const char* data = (const char*)LockResource(g);
    std::string noBom(data, size);
    std::wstring text = utf8ToW(noBom);

    // same grammar, parsed from memory: reuse the file parser via a temp copy. The name
    // carries the pid: two runs at the same time (the GUI and a --snapshot from the drift
    // task, or two CLI runs) used to share one file, and whichever finished first deleted it
    // while the other was still reading - "embedded manifest unavailable" on a good exe.
    wchar_t tmp[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    std::wstring tmpFile = std::wstring(tmp) +
                           format(L"atlas-kit-embedded-%lu.conf", (unsigned long)GetCurrentProcessId());
    HANDLE h = CreateFileW(tmpFile.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_TEMPORARY, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        err = L"cannot stage embedded manifest";
        return false;
    }
    DWORD wrote = 0;
    WriteFile(h, noBom.data(), (DWORD)noBom.size(), &wrote, nullptr);
    CloseHandle(h);
    bool ok = loadManifest(tmpFile, out, err);
    DeleteFileW(tmpFile.c_str());
    return ok;
}

std::vector<std::wstring> manifestSearchPaths() {
    std::vector<std::wstring> dirs;
    // Next to the exe (build\profiles is what the test suite uses) and the machine-wide
    // drop-in folder. The current directory is deliberately NOT searched: a scheduled task
    // runs with the working directory set to System32, and Windows ships its own
    // DiskSnapshot.conf there - 90 KB of pipe-separated text that the loader happily parsed
    // into "profile: .\DiskSnapshot.conf" on every run.
    dirs.push_back(exeDir() + L"\\profiles");
    dirs.push_back(dataDir() + L"\\profiles");
    return dirs;
}

} // namespace ak


