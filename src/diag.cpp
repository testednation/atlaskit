// --diagnose: name what is slow instead of guessing at tweaks.
//
// Every section reads something the machine already knows - the service database, the
// System event log, the manifest's own verify= checks - and prints only what is wrong.
// Nothing here changes state, so it is safe to run at any time, and it is the fastest way
// to answer "why is this box slow" before an apply.
#include "atlas.h"
#include "engine.h"
#include <tlhelp32.h>
#include <set>

namespace ak {

namespace {

struct Capture {
    std::string ansi;
    DWORD code = 1;
    bool ok = false;
};

// Run a command line and capture its combined output. ANSI on purpose: wevtutil writes text
// in the console code page, and the report only needs the words, not their encoding.
static Capture captureAnsi(const std::wstring& cmdline) {
    Capture c;
    std::vector<wchar_t> buf(cmdline.begin(), cmdline.end());
    buf.push_back(0);
    SECURITY_ATTRIBUTES sa{sizeof(sa), nullptr, TRUE};
    HANDLE rd = nullptr, wr = nullptr;
    if (!CreatePipe(&rd, &wr, &sa, 0)) return c;
    SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESHOWWINDOW | STARTF_USESTDHANDLES;
    si.wShowWindow = SW_HIDE;
    si.hStdOutput = wr;
    si.hStdError = wr;
    PROCESS_INFORMATION pi{};
    BOOL started = CreateProcessW(nullptr, buf.data(), nullptr, nullptr, TRUE, CREATE_NO_WINDOW,
                                  nullptr, nullptr, &si, &pi);
    CloseHandle(wr);
    if (!started) {
        CloseHandle(rd);
        return c;
    }
    char chunk[1024];
    DWORD got = 0;
    while (ReadFile(rd, chunk, sizeof(chunk), &got, nullptr) && got > 0)
        c.ansi.append(chunk, got);
    CloseHandle(rd);
    WaitForSingleObject(pi.hProcess, 90000);
    GetExitCodeProcess(pi.hProcess, &c.code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    c.ok = true;
    return c;
}

static std::wstring widen(const std::string& s) {
    if (s.empty()) return L"";
    int n = MultiByteToWideChar(CP_ACP, 0, s.c_str(), (int)s.size(), nullptr, 0);
    std::wstring out(n, L'\0');
    MultiByteToWideChar(CP_ACP, 0, s.c_str(), (int)s.size(), &out[0], n);
    return out;
}

// Event log query. The XPath is passed as one quoted argument.
static std::wstring queryLog(const std::wstring& channel, const std::wstring& xpath, int count) {
    std::wstring exe = resolveTool(L"wevtutil.exe");
    if (exe.empty()) exe = L"wevtutil.exe";
    std::wstring cmd = L"\"" + exe + L"\" qe " + channel + L" \"/q:" + xpath + L"\" /c:" +
                       std::to_wstring(count) + L" /rd:true /f:text";
    return widen(captureAnsi(cmd).ansi);
}

static std::vector<std::wstring> lines(const std::wstring& text) {
    std::vector<std::wstring> out;
    size_t i = 0;
    while (i < text.size()) {
        size_t e = text.find(L'\n', i);
        std::wstring line = text.substr(i, e == std::wstring::npos ? std::wstring::npos : e - i);
        line = trim(line);
        if (!line.empty()) out.push_back(line);
        if (e == std::wstring::npos) break;
        i = e + 1;
    }
    return out;
}

// The image path of a service, without quotes or arguments, expanded.
// Shared services run inside svchost and their ImagePath is an unquoted
// "C:\Windows\system32\svchost.exe -k group", so the path is everything up to the first
// space. Getting this wrong claimed 43 healthy services were missing their binary.
static std::wstring serviceImage(const std::wstring& cmdLine) {
    std::wstring p = trim(cmdLine);
    if (p.empty()) return L"";
    if (p[0] == L'"') {
        size_t end = p.find(L'"', 1);
        return expandEnv(p.substr(1, end == std::wstring::npos ? p.size() - 1 : end - 1));
    }
    // Unquoted paths may still contain spaces ("C:\Program Files\PrimoCache\primoccsvc.exe"),
    // so try the whole string first, then cut from the last space backwards until something
    // exists. A shared service ends at "svchost.exe -k <group>" and resolves on the way.
    std::wstring full = expandEnv(p);
    if (fileExists(full)) return full;
    for (size_t i = p.find_last_of(L' '); i != std::wstring::npos && i > 2;
         i = (i < 2 ? std::wstring::npos : p.find_last_of(L' ', i - 1))) {
        std::wstring cand = expandEnv(p.substr(0, i));
        if (fileExists(cand)) return cand;
        if (i < 2) break;
    }
    size_t sp = p.find_first_of(L' ');
    return expandEnv(sp == std::wstring::npos ? p : p.substr(0, sp));
}

static std::wstring between(const std::wstring& s, const std::wstring& a, const std::wstring& b) {
    size_t i = s.find(a);
    if (i == std::wstring::npos) return L"";
    i += a.size();
    size_t e = s.find(b, i);
    if (e == std::wstring::npos) return L"";
    return trim(s.substr(i, e - i));
}

} // namespace

int runDiagnose(const Manifest& m, const LogFn& log) {
    int findings = 0;

    // ---------------------------------------------------------------- system shape
    std::wstring build;
    {
        bool present = false;
        build = regReadString(L"HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion",
                              L"CurrentBuildNumber", present);
        if (!present) build.clear();
    }
    DWORD procs = 0;
    if (HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0); snap != INVALID_HANDLE_VALUE) {
        PROCESSENTRY32W pe{};
        pe.dwSize = sizeof(pe);
        if (Process32FirstW(snap, &pe))
            do {
                procs++;
            } while (Process32NextW(snap, &pe));
        CloseHandle(snap);
    }
    MEMORYSTATUSEX msx{};
    msx.dwLength = sizeof(msx);
    GlobalMemoryStatusEx(&msx);
    log.info(format(L"diagnose: %u processes, %llu MB RAM, %llu MB free, build %s",
                    procs, (unsigned long long)(msx.ullTotalPhys / (1024 * 1024)),
                    (unsigned long long)(msx.ullAvailPhys / (1024 * 1024)),
                    build.empty() ? L"?" : build.c_str()));

    // ---------------------------------------------------------------- services that cannot start
    struct Broken { std::wstring name, image; };
    std::vector<Broken> broken;
    int autoRunning = 0, autoTotal = 0;
    {
        SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr,
                                       SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE);
        if (scm) {
            DWORD needed = 0, count = 0, resume = 0;
            EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_STATE_ALL,
                                  nullptr, 0, &needed, &count, &resume, nullptr);
            std::vector<BYTE> buf(needed + 8192);
            if (EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_STATE_ALL,
                                      buf.data(), (DWORD)buf.size(), &needed, &count, &resume,
                                      nullptr)) {
                auto* arr = (ENUM_SERVICE_STATUS_PROCESSW*)buf.data();
                for (DWORD i = 0; i < count; ++i) {
                    std::wstring name = arr[i].lpServiceName;
                    std::wstring start, state;
                    if (!queryService(name, start, state)) continue;
                    if (start != L"auto") continue;
                    autoTotal++;
                    if (state == L"running") autoRunning++;
                    SC_HANDLE svc = OpenServiceW(scm, name.c_str(), SERVICE_QUERY_CONFIG);
                    if (!svc) continue;
                    DWORD n2 = 0;
                    QueryServiceConfigW(svc, nullptr, 0, &n2);
                    std::vector<BYTE> cfgBuf(n2 ? n2 : 4096);
                    auto* cfg = (QUERY_SERVICE_CONFIGW*)cfgBuf.data();
                    if (QueryServiceConfigW(svc, cfg, (DWORD)cfgBuf.size(), &n2) &&
                        cfg->lpBinaryPathName) {
                        std::wstring img = serviceImage(cfg->lpBinaryPathName);
                        if (!img.empty() && !fileExists(img)) broken.push_back({name, img});
                    }
                    CloseServiceHandle(svc);
                }
            }
            CloseServiceHandle(scm);
        }
    }
    log.info(format(L"diagnose: autostart services %d, running now %d", autoTotal, autoRunning));
    if (!broken.empty()) {
        findings += (int)broken.size();
        log.warn(format(L"diagnose: %d autostart service(s) point at a file that no longer exists "
                        L"- each costs a failed start at every boot",
                        (int)broken.size()));
        for (const auto& b : broken)
            log.warn(format(L"          %-28s -> %s", b.name.c_str(), b.image.c_str()));
    }

    // ---------------------------------------------------------------- service start failures
    {
        std::wstring text = queryLog(
            L"System", L"*[System[(EventID=7000 or EventID=7023 or EventID=7031 or EventID=7034)]]",
            60);
        std::set<std::wstring> seen;
        std::vector<std::wstring> rows;
        std::vector<std::wstring> all = lines(text);
        for (size_t i = 0; i < all.size(); ++i) {
            const std::wstring& line = all[i];
            std::wstring name;
            if (line.find(L" service failed to start") != std::wstring::npos)
                name = between(line, L"The ", L" service failed to start");
            else if (line.find(L" service terminated with") != std::wstring::npos)
                name = between(line, L"The ", L" service terminated with");
            else
                continue;
            if (name.empty() || seen.count(name)) continue;
            seen.insert(name);
            // wevtutil /f:text sometimes keeps the description on the event's line and
            // sometimes wraps the Win32 message onto the next one; take whichever has it.
            std::wstring why;
            size_t ep = line.find(L"error:");
            if (ep != std::wstring::npos) why = line.substr(ep + 6);
            if (trim(why).empty() && i + 1 < all.size() && all[i + 1].find(L"Event[") == std::wstring::npos)
                why = all[i + 1];
            if (why.size() > 90) why = why.substr(0, 90) + L"...";
            rows.push_back(format(L"          %-24s %s", name.c_str(), trim(why).c_str()));
        }
        if (!rows.empty()) {
            findings += (int)rows.size();
            log.warn(format(L"diagnose: %d service(s) failed to start recently (System log)",
                            (int)rows.size()));
            for (const auto& r : rows) log.warn(r);
        }
    }

    // ---------------------------------------------------------------- drivers
    {
        std::wstring text = queryLog(
            L"System",
            L"*[System[Provider[@Name='Microsoft-Windows-Kernel-PnP'] and EventID=219]]", 20);
        std::set<std::wstring> seen;
        std::vector<std::wstring> all = lines(text);
        for (size_t li = 0; li < all.size(); ++li) {
            const std::wstring& line = all[li];
            if (line.find(L"failed to load") == std::wstring::npos) continue;
            std::wstring drv = between(line, L"\\Driver\\", L" ");
            // The status code sits on a line of its own in the text rendering.
            std::wstring st;
            for (size_t j = li; j < all.size() && j < li + 4; ++j) {
                size_t sp2 = all[j].find(L"Status:");
                if (sp2 != std::wstring::npos) { st = trim(all[j].substr(sp2 + 7)); break; }
            }
            if (drv.empty() || seen.count(drv)) continue;
            seen.insert(drv);
            findings++;
            std::wstring hint;
            if (iStartsWith(lower(st), L"0xc0000428"))
                hint = L" - signature rejected (re-sign or reinstall the driver)";
            else if (iStartsWith(lower(st), L"0xc0000365"))
                hint = L" - it could not start (service or device dependency)";
            log.warn(format(L"diagnose: driver %s failed to load (%s)%s", drv.c_str(),
                            st.empty() ? L"no status" : st.c_str(), hint.c_str()));
        }
    }

    // ---------------------------------------------------------------- DCOM
    {
        std::wstring text = queryLog(L"System", L"*[System[(EventID=10010)]]", 40);
        int n = 0;
        for (const auto& line : lines(text))
            if (line.find(L"did not register with DCOM") != std::wstring::npos) n++;
        if (n > 0) {
            findings++;
            log.warn(format(L"diagnose: %d DCOM server(s) did not register in the recent log - "
                            L"that is the usual cause of a slow Explorer start or logon",
                            n));
        }
    }

    // ---------------------------------------------------------------- boot duration
    {
        std::wstring text = queryLog(L"Microsoft-Windows-Diagnostics-Performance/Operational",
                                     L"*[System[(EventID=100)]]", 3);
        bool any = false;
        for (const auto& line : lines(text))
            if (line.find(L"Boot Time") != std::wstring::npos) {
                log.info(L"diagnose: " + line);
                any = true;
            }
        if (!any)
            log.info(L"diagnose: no boot-duration events (the Diagnostics-Performance log is "
                     L"empty, or EventLog was not running at boot)");
    }

    // ---------------------------------------------------------------- manifest drift
    {
        Engine e(log);
        int hold = 0, mismatch = 0, unchecked = 0;
        std::vector<std::wstring> bad;
        for (const auto& a : m.actions) {
            if (!a.dropped.empty()) continue;
            if (a.verify.empty()) {
                unchecked++;
                continue;
            }
            std::wstring st;
            if (e.verify(a, st)) {
                hold++;
            } else {
                mismatch++;
                if (bad.size() < 10)
                    bad.push_back(format(L"          %-34s %s", a.id.c_str(), st.c_str()));
            }
        }
        log.info(format(L"diagnose: manifest checks %d hold, %d mismatch, %d without a check", hold,
                        mismatch, unchecked));
        for (const auto& b : bad) log.warn(b);
        if (mismatch > 0) {
            findings++;
            log.warn(L"diagnose: run --snapshot for the full list, then --apply --group <id> for "
                     L"the ones you want back");
        }
    }

    log.info(format(L"diagnose: %d finding(s)", findings));
    return findings;
}

} // namespace ak
