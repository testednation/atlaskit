// See centres4.h. Clean-room documented Windows behaviour only.
#include <winsock2.h>
#include <ws2tcpip.h>
#include "centres4.h"
#include "centres2.h"
#include "centres3.h"
#include "adv_features.h"
#include "optimize.h"
#include "runner.h"
#include <algorithm>
#include <cstdio>
#include <iphlpapi.h>
#include <shellapi.h>
#include <wbemidl.h>
#include <winioctl.h>

namespace ak {
namespace {

// ---------- shared helpers ----------
CentreRow row4(const std::wstring& id, const std::wstring& c1, const std::wstring& c2,
               const std::wstring& c3, const std::wstring& c4, bool actionable = true) {
    CentreRow r;
    r.id = id; r.c1 = c1; r.c2 = c2; r.c3 = c3; r.c4 = c4; r.actionable = actionable;
    r.detail = c4;
    return r;
}
std::wstring sys32(const std::wstring& exe) { return nativeSystemDir() + L"\\" + exe; }

// Run a hidden child, capture combined output, honour cancel, heartbeat log
// every ~10s so long health/bundle runs never look frozen.
int runCapture4(const std::wstring& cmdLine, std::wstring& out, const LogFn& log,
                const std::wstring& label, DWORD timeoutMs = 0) {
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
            log.info(format(L"%s: still running (%llu s elapsed, Cancel stops it)",
                            label.c_str(), (unsigned long long)((now - t0) / 1000)));
            runLogNote(L"heartbeat: " + label);
        }
        if (cancelRequested()) {
            TerminateProcess(pi.hProcess, 2);
            log.warn(label + L": cancelled by user");
            break;
        }
        if (timeoutMs && now - t0 > timeoutMs) {
            TerminateProcess(pi.hProcess, 3);
            log.warn(label + L": timed out");
            break;
        }
        if (wait == WAIT_OBJECT_0) {
            // Drain the rest.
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
        int need = MultiByteToWideChar(CP_OEMCP, 0, bytes.data(), (int)bytes.size(),
                                       nullptr, 0);
        if (need > 0) {
            out.resize(need);
            MultiByteToWideChar(CP_OEMCP, 0, bytes.data(), (int)bytes.size(),
                                out.data(), need);
        }
    }
    return (int)code;
}
void logTail(const std::wstring& out, const LogFn& log, int maxLines = 25) {
    auto lines = split(out, L'\n');
    int shown = 0;
    for (int i = (int)lines.size() - 1; i >= 0 && shown < maxLines; --i) {
        std::wstring t = trim(lines[i]);
        if (t.empty()) continue;
        ++shown;
    }
    int skip = 0;
    int total = 0;
    for (auto& l : lines) if (!trim(l).empty()) ++total;
    skip = total > maxLines ? total - maxLines : 0;
    for (auto& l : lines) {
        std::wstring t = trim(l);
        if (t.empty()) continue;
        if (skip > 0) { --skip; continue; }
        log.info(L"  " + t);
    }
}
bool writeTextFile4(const std::wstring& path, const std::wstring& text, bool utf8 = true) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    bool ok = true;
    if (utf8) {
        int need = WideCharToMultiByte(CP_UTF8, 0, text.data(), (int)text.size(),
                                       nullptr, 0, nullptr, nullptr);
        std::string b(need, 0);
        WideCharToMultiByte(CP_UTF8, 0, text.data(), (int)text.size(), b.data(),
                            need, nullptr, nullptr);
        DWORD wrote = 0;
        ok = WriteFile(h, b.data(), (DWORD)b.size(), &wrote, nullptr) != FALSE;
    } else {
        DWORD wrote = 0;
        ok = WriteFile(h, text.data(), (DWORD)(text.size() * sizeof(wchar_t)),
                       &wrote, nullptr) != FALSE;
    }
    FlushFileBuffers(h);
    CloseHandle(h);
    return ok;
}
std::wstring htmlEsc4(std::wstring s) {
    std::wstring o;
    for (wchar_t c : s) {
        if (c == L'&') o += L"&amp;";
        else if (c == L'<') o += L"&lt;";
        else if (c == L'>') o += L"&gt;";
        else o += c;
    }
    return o;
}
// Journalled registry write with write-ahead log step. dryRun only reports.
bool regStep(const std::wstring& id, const std::wstring& title,
             const std::wstring& path, const std::wstring& value,
             const std::wstring& type, const std::wstring& data, bool dryRun,
             Journal* j, const LogFn& log) {
    bool present = false;
    std::wstring old = regReadString(path, value, present);
    std::wstring desc = path + L"\\" + value + L": " +
                        (present ? old : std::wstring(L"(absent)")) + L" -> " +
                        (type == L"delete" ? std::wstring(L"(deleted)") : data);
    if (dryRun) { log.info(L"dry-run: would set " + desc); return true; }
    runLogStepStart(id, title, desc);
    ULONGLONG t0 = GetTickCount64();
    std::wstring st;
    bool ok = regWrite(path, value, type, data, j, st);
    log.info(title + L": " + (ok ? desc : st));
    runLogStepDone(id, ok, GetTickCount64() - t0, ok ? desc : st);
    return ok;
}
std::wstring regStr(const std::wstring& path, const std::wstring& value,
                    const std::wstring& fallback = L"") {
    bool present = false;
    std::wstring v = regReadString(path, value, present);
    return present ? v : fallback;
}
bool rebootPending() {
    bool p = false;
    regReadString(L"HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\"
                  L"WindowsUpdate\\Auto Update\\RebootRequired", L"", p);
    HKEY k = nullptr;
    bool a = RegOpenKeyExW(HKEY_LOCAL_MACHINE,
        L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WindowsUpdate\\Auto Update\\RebootRequired",
        0, KEY_READ, &k) == ERROR_SUCCESS;
    if (k) RegCloseKey(k);
    bool b = RegOpenKeyExW(HKEY_LOCAL_MACHINE,
        L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\RebootPending",
        0, KEY_READ, &k) == ERROR_SUCCESS;
    if (k) RegCloseKey(k);
    return a || b;
}
std::wstring sanitizeId(std::wstring s) {
    for (auto& c : s)
        if (!(iswalnum(c) || c == L'-' || c == L'_' || c == L'.')) c = L'_';
    return s;
}
} // namespace

// ================= Windows Update centre =====================================
namespace {
const wchar_t* kWuPolicy =
    L"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate";
const wchar_t* kWuUx =
    L"HKLM\\SOFTWARE\\Microsoft\\WindowsUpdate\\UX\\Settings";
const wchar_t* kDriverSearch =
    L"HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\DriverSearching";
} // namespace

std::vector<CentreRow> scanWuCentre(const LogFn& log) {
    std::vector<CentreRow> rows;
    std::wstring pauseEnd = regStr(kWuUx, L"PauseUpdatesExpiryTime");
    rows.push_back(row4(L"wu:pause", L"pause", L"Updates paused until",
                        pauseEnd.empty() ? L"not paused" : pauseEnd,
                        L"Pause 1-5 weeks, then updates resume automatically",
                        false));
    rows.push_back(row4(L"wu:lastcheck", L"status", L"Last successful check",
                        regStr(L"HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\"
                               L"WindowsUpdate\\Auto Update\\Results\\Detect",
                               L"LastSuccessTime", L"(unknown)"),
                        L"From Windows Update detection results", false));
    rows.push_back(row4(L"wu:lastinstall", L"status", L"Last successful install",
                        regStr(L"HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\"
                               L"WindowsUpdate\\Auto Update\\Results\\Install",
                               L"LastSuccessTime", L"(unknown)"),
                        L"From Windows Update install results", false));
    rows.push_back(row4(L"wu:reboot", L"status", L"Reboot pending",
                        rebootPending() ? L"YES - restart to finish updates"
                                        : L"no",
                        L"WindowsUpdate RebootRequired / CBS RebootPending keys",
                        false));
    rows.push_back(row4(L"wu:defer", L"policy", L"Feature-update deferral (days)",
                        regStr(kWuPolicy, L"DeferFeatureUpdatesPeriodInDays", L"0"),
                        L"Quality/security updates are not deferred by this"));
    rows.push_back(row4(L"wu:pin", L"policy", L"Target version pin",
                        regStr(kWuPolicy, L"TargetReleaseVersionInfo", L"(none)"),
                        L"Stay on one feature version (e.g. 23H2); clear to unpin"));
    rows.push_back(row4(L"wu:drivers", L"policy", L"Driver updates via Windows Update",
                        regStr(kDriverSearch, L"SearchOrderConfig", L"1") == L"0"
                            ? L"excluded" : L"included",
                        L"Exclude stops Windows replacing vendor drivers"));
    // Metered connections per network profile.
    const std::wstring profBase =
        L"HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\NetworkList\\Profiles";
    HKEY root = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
            L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\NetworkList\\Profiles",
            0, KEY_READ | KEY_WOW64_64KEY, &root) == ERROR_SUCCESS) {
        for (DWORD i = 0;; ++i) {
            wchar_t name[256]; DWORD len = 256;
            if (RegEnumKeyExW(root, i, name, &len, nullptr, nullptr, nullptr,
                              nullptr) != ERROR_SUCCESS) break;
            std::wstring key = profBase + L"\\" + name;
            std::wstring prof = regStr(key, L"ProfileName", name);
            std::wstring cost = regStr(key, L"Cost", L"0");
            rows.push_back(row4(L"wu:metered:" + std::wstring(name), L"metered",
                                prof, cost == L"2" ? L"metered" : L"unmetered",
                                L"Metered connections defer most update downloads"));
        }
        RegCloseKey(root);
    }
    log.info(format(L"wu: %d rows, reboot pending=%s", (int)rows.size(),
                    rebootPending() ? L"yes" : L"no"));
    return rows;
}

int wuCentreAction(const std::wstring& mode, const std::wstring& arg,
                   const std::wstring& arg2, bool dryRun, bool assumeYes,
                   Journal* j, const LogFn& log) {
    std::wstring m = lower(trim(mode));
    if (m == L"pause") {
        int weeks = _wtoi(arg.c_str());
        if (weeks < 1 || weeks > 5) {
            log.err(L"wu pause takes 1-5 weeks");
            return 2;
        }
        SYSTEMTIME st{}; GetSystemTime(&st);
        FILETIME ft{}; SystemTimeToFileTime(&st, &ft);
        ULARGE_INTEGER u{}; u.LowPart = ft.dwLowDateTime; u.HighPart = ft.dwHighDateTime;
        u.QuadPart += (ULONGLONG)weeks * 7 * 24 * 3600 * 10000000ULL;
        ft.dwLowDateTime = u.LowPart; ft.dwHighDateTime = u.HighPart;
        FileTimeToSystemTime(&ft, &st);
        std::wstring expiry = format(L"%04d-%02d-%02dT%02d:%02d:%02dZ",
            st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
        bool ok = true;
        ok &= regStep(L"wu.pause", L"Pause updates", kWuUx,
                      L"PauseFeatureUpdatesStartTime", L"sz",
                      format(L"%04d-%02d-%02dT00:00:00Z", st.wYear, st.wMonth, st.wDay),
                      dryRun, j, log);
        ok &= regStep(L"wu.pause", L"Pause updates", kWuUx,
                      L"PauseQualityUpdatesStartTime", L"sz",
                      format(L"%04d-%02d-%02dT00:00:00Z", st.wYear, st.wMonth, st.wDay),
                      dryRun, j, log);
        ok &= regStep(L"wu.pause", L"Pause updates", kWuUx,
                      L"PauseUpdatesExpiryTime", L"sz", expiry, dryRun, j, log);
        ok &= regStep(L"wu.pause", L"Pause updates", kWuUx,
                      L"PauseFeatureUpdatesEndTime", L"sz", expiry, dryRun, j, log);
        ok &= regStep(L"wu.pause", L"Pause updates", kWuUx,
                      L"PauseQualityUpdatesEndTime", L"sz", expiry, dryRun, j, log);
        log.info(L"wu: updates paused until " + expiry +
                 L" (security updates also pause - resume early if unsure)");
        return ok ? 0 : 3;
    }
    if (m == L"resume") {
        bool ok = true;
        for (const wchar_t* v : {L"PauseUpdatesExpiryTime",
                                 L"PauseFeatureUpdatesStartTime",
                                 L"PauseFeatureUpdatesEndTime",
                                 L"PauseQualityUpdatesStartTime",
                                 L"PauseQualityUpdatesEndTime"})
            ok &= regStep(L"wu.resume", L"Resume updates", kWuUx, v, L"delete",
                          L"", dryRun, j, log);
        return ok ? 0 : 3;
    }
    if (m == L"defer-feature") {
        int days = _wtoi(arg.c_str());
        if (days < 0 || days > 365) { log.err(L"defer-feature takes 0-365 days"); return 2; }
        bool ok = regStep(L"wu.defer", L"Defer feature updates", kWuPolicy,
                          L"DeferFeatureUpdates", L"dword", days ? L"1" : L"0",
                          dryRun, j, log);
        ok &= regStep(L"wu.defer", L"Defer feature updates", kWuPolicy,
                      L"DeferFeatureUpdatesPeriodInDays", L"dword",
                      std::to_wstring(days), dryRun, j, log);
        return ok ? 0 : 3;
    }
    if (m == L"pin") {
        if (trim(arg).empty() || lower(trim(arg)) == L"clear") {
            bool ok = regStep(L"wu.pin", L"Clear version pin", kWuPolicy,
                              L"TargetReleaseVersion", L"dword", L"0", dryRun, j, log);
            ok &= regStep(L"wu.pin", L"Clear version pin", kWuPolicy,
                          L"TargetReleaseVersionInfo", L"delete", L"", dryRun, j, log);
            return ok ? 0 : 3;
        }
        bool ok = regStep(L"wu.pin", L"Pin target version", kWuPolicy,
                          L"TargetReleaseVersion", L"dword", L"1", dryRun, j, log);
        ok &= regStep(L"wu.pin", L"Pin target version", kWuPolicy,
                      L"TargetReleaseVersionInfo", L"sz", trim(arg), dryRun, j, log);
        ok &= regStep(L"wu.pin", L"Pin target version", kWuPolicy,
                      L"ProductVersion", L"sz", L"Windows 11", dryRun, j, log);
        log.info(L"wu: pinned to " + trim(arg) +
                 L" - feature updates beyond it are not offered until unpinned");
        return ok ? 0 : 3;
    }
    if (m == L"drivers") {
        bool exclude = lower(trim(arg)) == L"exclude";
        if (!exclude && lower(trim(arg)) != L"include") {
            log.err(L"wu drivers takes exclude|include");
            return 2;
        }
        bool ok = regStep(L"wu.drivers", L"Driver updates", kDriverSearch,
                          L"SearchOrderConfig", L"dword", exclude ? L"0" : L"1",
                          dryRun, j, log);
        ok &= regStep(L"wu.drivers", L"Driver updates", kWuPolicy,
                      L"ExcludeWUDriversInQualityUpdate", L"dword",
                      exclude ? L"1" : L"0", dryRun, j, log);
        return ok ? 0 : 3;
    }
    if (m == L"metered") {
        bool on = lower(trim(arg2)) == L"on" || lower(trim(arg2)) == L"metered";
        const std::wstring profBase =
            L"HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\NetworkList\\Profiles";
        std::vector<std::wstring> keys;
        HKEY root = nullptr;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
                L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\NetworkList\\Profiles",
                0, KEY_READ | KEY_WOW64_64KEY, &root) == ERROR_SUCCESS) {
            for (DWORD i = 0;; ++i) {
                wchar_t name[256]; DWORD len = 256;
                if (RegEnumKeyExW(root, i, name, &len, nullptr, nullptr, nullptr,
                                  nullptr) != ERROR_SUCCESS) break;
                std::wstring key = profBase + L"\\" + name;
                if (trim(arg).empty() || lower(trim(arg)) == L"all" ||
                    lower(std::wstring(name)) == lower(trim(arg)) ||
                    lower(regStr(key, L"ProfileName")) == lower(trim(arg)))
                    keys.push_back(key);
            }
            RegCloseKey(root);
        }
        if (keys.empty()) { log.err(L"wu metered: no matching network profile"); return 2; }
        bool ok = true;
        for (auto& key : keys)
            ok &= regStep(L"wu.metered", L"Metered connection", key, L"Cost",
                          L"dword", on ? L"2" : L"0", dryRun, j, log);
        return ok ? 0 : 3;
    }
    if (m == L"cleanup") return wuStorageCleanup(dryRun, log);
    log.err(L"wu takes pause|resume|defer-feature|pin|drivers|metered|cleanup");
    (void)assumeYes;
    return 2;
}

// ================= Power centre ==============================================
namespace {
struct PowerPlan { std::wstring guid, name; bool active = false; };
std::vector<PowerPlan> listPowerPlans(const LogFn& log) {
    std::vector<PowerPlan> out;
    std::wstring text;
    if (runCapture4(sys32(L"powercfg.exe") + L" /list", text, log, L"powercfg") != 0)
        return out;
    for (auto& line : split(text, L'\n')) {
        size_t g = line.find(L": ");
        if (g == std::wstring::npos) continue;
        std::wstring rest = trim(line.substr(g + 2));
        if (rest.size() < 36) continue;
        PowerPlan p;
        p.guid = rest.substr(0, 36);
        size_t lp = rest.find(L'('), rp = rest.rfind(L')');
        if (lp != std::wstring::npos && rp > lp) p.name = rest.substr(lp + 1, rp - lp - 1);
        p.active = line.find(L'*') != std::wstring::npos;
        out.push_back(p);
    }
    return out;
}
bool powerCmd(const std::wstring& id, const std::wstring& title,
              const std::wstring& args, bool dryRun, Journal* j, const LogFn& log,
              const std::wstring& journalOldScheme = L"") {
    std::wstring cmd = sys32(L"powercfg.exe") + L" " + args;
    if (dryRun) { log.info(L"dry-run: would run " + cmd); return true; }
    runLogStepStart(id, title, cmd);
    ULONGLONG t0 = GetTickCount64();
    std::wstring out;
    int rc = runCapture4(cmd, out, log, title);
    logTail(out, log, 10);
    bool ok = rc == 0;
    if (ok && j && !journalOldScheme.empty())
        j->add({L"power", journalOldScheme, L"", L"", L"power-centre"});
    else if (j)
        j->add({L"run", cmd, L"", L"", L"power-centre (not auto-undoable)"});
    log.info(title + (ok ? L": done" : L": FAILED"));
    runLogStepDone(id, ok, GetTickCount64() - t0, cmd);
    return ok;
}
std::wstring activeSchemeGuid(const LogFn& log) {
    for (auto& p : listPowerPlans(log)) if (p.active) return p.guid;
    return L"";
}
} // namespace

std::vector<CentreRow> scanPowerCentre(const LogFn& log) {
    std::vector<CentreRow> rows;
    for (auto& p : listPowerPlans(log))
        rows.push_back(row4(L"power:plan:" + p.guid, L"plan",
                            p.name.empty() ? p.guid : p.name,
                            p.active ? L"ACTIVE" : L"", p.guid));
    if (rows.empty())
        rows.push_back(row4(L"power:none", L"plan", L"(powercfg unavailable)", L"",
                            L"powercfg /list returned nothing on this system", false));
    std::wstring hib = regStr(L"HKLM\\SYSTEM\\CurrentControlSet\\Control\\Power",
                              L"HibernateEnabled", L"?");
    rows.push_back(row4(L"power:hibernate", L"hibernation", L"Hibernation",
                        hib == L"1" ? L"on" : hib == L"0" ? L"off" : L"unknown",
                        L"Hiberfil reserves disk space; off removes the file"));
    std::wstring fast = regStr(L"HKLM\\SYSTEM\\CurrentControlSet\\Control\\"
                               L"Session Manager\\Power", L"HiberbootEnabled", L"?");
    rows.push_back(row4(L"power:faststartup", L"boot", L"Fast startup",
                        fast == L"1" ? L"on" : fast == L"0" ? L"off" : L"unknown",
                        L"Off = full shutdown; can fix driver/dual-boot issues"));
    std::wstring out;
    if (runCapture4(sys32(L"powercfg.exe") + L" /query SCHEME_CURRENT SUB_SLEEP STANDBYIDLE",
                    out, log, L"powercfg") == 0) {
        std::wstring ac, dc;
        for (auto& line : split(out, L'\n')) {
            std::wstring t = trim(line);
            if (iStartsWith(t, L"Current AC Power Setting Index:"))
                ac = trim(t.substr(t.find(L':') + 1));
            if (iStartsWith(t, L"Current DC Power Setting Index:"))
                dc = trim(t.substr(t.find(L':') + 1));
        }
        auto mins = [](const std::wstring& hex) {
            long v = wcstol(hex.c_str(), nullptr, 0);
            return v == 0 ? std::wstring(L"never")
                          : std::to_wstring(v / 60) + L" min";
        };
        if (!ac.empty())
            rows.push_back(row4(L"power:sleep", L"timeouts", L"Sleep timeout",
                                L"AC " + mins(ac) + L" / DC " + mins(dc),
                                L"Minutes of idle before sleep (0 = never)"));
    }
    log.info(format(L"power: %d rows", (int)rows.size()));
    return rows;
}

int powerCentreAction(const std::wstring& mode, const std::wstring& arg,
                      bool dryRun, bool assumeYes, Journal* j, const LogFn& log) {
    std::wstring m = lower(trim(mode));
    std::wstring old = activeSchemeGuid(log);
    if (m == L"activate") {
        if (trim(arg).empty()) { log.err(L"power activate needs a plan GUID"); return 2; }
        return powerCmd(L"power.activate", L"Activate power plan",
                        L"/setactive " + trim(arg), dryRun, j, log, old) ? 0 : 3;
    }
    if (m == L"duplicate") {
        std::wstring src = trim(arg).empty() ? old : trim(arg);
        return powerCmd(L"power.duplicate", L"Duplicate power plan",
                        L"/duplicatescheme " + src, dryRun, j, log) ? 0 : 3;
    }
    if (m == L"delete") {
        if (trim(arg).empty()) { log.err(L"power delete needs a plan GUID"); return 2; }
        if (!dryRun && !assumeYes) {
            log.err(L"power delete is permanent; re-run with --yes");
            return 3;
        }
        return powerCmd(L"power.delete", L"Delete power plan",
                        L"/delete " + trim(arg), dryRun, j, log) ? 0 : 3;
    }
    if (m == L"ultimate") {
        bool ok = powerCmd(L"power.ultimate", L"Unlock Ultimate Performance",
            L"/duplicatescheme e9a42b02-d5df-448d-aa00-03f14749eb61",
            dryRun, j, log);
        log.info(L"power: Ultimate Performance plan unlocked (activate it from the list)");
        return ok ? 0 : 3;
    }
    if (m == L"hibernate") {
        bool on = lower(trim(arg)) == L"on";
        return powerCmd(L"power.hibernate", L"Hibernation",
                        std::wstring(L"/hibernate ") + (on ? L"on" : L"off"),
                        dryRun, j, log) ? 0 : 3;
    }
    if (m == L"hibernate-size") {
        int pct = _wtoi(arg.c_str());
        if (pct < 40 || pct > 100) { log.err(L"hibernate-size takes 40-100 (percent of RAM)"); return 2; }
        return powerCmd(L"power.hibernate-size", L"Hibernation file size",
                        L"/hibernate /size " + std::to_wstring(pct),
                        dryRun, j, log) ? 0 : 3;
    }
    if (m == L"fast-startup") {
        bool on = lower(trim(arg)) == L"on";
        return regStep(L"power.faststartup", L"Fast startup",
                       L"HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Power",
                       L"HiberbootEnabled", L"dword", on ? L"1" : L"0",
                       dryRun, j, log) ? 0 : 3;
    }
    if (m == L"sleep-ac" || m == L"sleep-dc" || m == L"display-ac" || m == L"display-dc") {
        int mins = _wtoi(arg.c_str());
        if (mins < 0) { log.err(L"timeout takes minutes (0 = never)"); return 2; }
        std::wstring what = m.rfind(L"sleep", 0) == 0 ? L"standby-timeout" : L"monitor-timeout";
        std::wstring side = m.size() > 3 && m.substr(m.size() - 2) == L"ac" ? L"ac" : L"dc";
        return powerCmd(L"power.timeout", L"Power timeout",
                        L"/change " + what + L"-" + side + L" " + std::to_wstring(mins),
                        dryRun, j, log, old) ? 0 : 3;
    }
    if (m == L"usb-suspend") {
        bool on = lower(trim(arg)) == L"on";
        std::wstring v = on ? L"1" : L"0";
        bool ok = powerCmd(L"power.usb", L"USB selective suspend",
            L"/setacvalueindex SCHEME_CURRENT 2a737441-1930-4402-8d77-b2bebba308a3 "
            L"48e6b7a6-50f5-4782-a5d4-53bb8f07e226 " + v, dryRun, j, log, old);
        ok &= powerCmd(L"power.usb", L"USB selective suspend",
            L"/setdcvalueindex SCHEME_CURRENT 2a737441-1930-4402-8d77-b2bebba308a3 "
            L"48e6b7a6-50f5-4782-a5d4-53bb8f07e226 " + v, dryRun, j, log, old);
        ok &= powerCmd(L"power.usb", L"Apply power scheme", L"/setactive SCHEME_CURRENT",
                       dryRun, j, log, old);
        return ok ? 0 : 3;
    }
    if (m == L"pcie-aspm") {
        std::wstring a = lower(trim(arg));
        std::wstring v = a == L"off" ? L"0" : a == L"moderate" ? L"1" :
                         a == L"max" ? L"2" : L"";
        if (v.empty()) { log.err(L"pcie-aspm takes off|moderate|max"); return 2; }
        bool ok = powerCmd(L"power.pcie", L"PCIe link state (ASPM)",
            L"/setacvalueindex SCHEME_CURRENT 501a4d13-42af-4429-9fd1-a8218c268e20 "
            L"ee12f906-d277-404b-b6da-e5fa1a576df5 " + v, dryRun, j, log, old);
        ok &= powerCmd(L"power.pcie", L"PCIe link state (ASPM)",
            L"/setdcvalueindex SCHEME_CURRENT 501a4d13-42af-4429-9fd1-a8218c268e20 "
            L"ee12f906-d277-404b-b6da-e5fa1a576df5 " + v, dryRun, j, log, old);
        ok &= powerCmd(L"power.pcie", L"Apply power scheme", L"/setactive SCHEME_CURRENT",
                       dryRun, j, log, old);
        return ok ? 0 : 3;
    }
    if (m == L"cpu-min" || m == L"cpu-max") {
        int pct = _wtoi(arg.c_str());
        if (pct < 0 || pct > 100) { log.err(L"cpu-min/cpu-max take 0-100 percent"); return 2; }
        std::wstring setting = m == L"cpu-min"
            ? L"893dee8e-2bef-41e0-89c6-b55d0929964c"
            : L"bc5038f7-23e0-4960-96da-33abaf5935ec";
        bool ok = powerCmd(L"power.cpu", L"Processor state",
            L"/setacvalueindex SCHEME_CURRENT 54533251-82be-4824-96c1-47b60b740e00 " +
            setting + L" " + std::to_wstring(pct), dryRun, j, log, old);
        ok &= powerCmd(L"power.cpu", L"Processor state",
            L"/setdcvalueindex SCHEME_CURRENT 54533251-82be-4824-96c1-47b60b740e00 " +
            setting + L" " + std::to_wstring(pct), dryRun, j, log, old);
        ok &= powerCmd(L"power.cpu", L"Apply power scheme", L"/setactive SCHEME_CURRENT",
                       dryRun, j, log, old);
        return ok ? 0 : 3;
    }
    log.err(L"power takes activate|duplicate|delete|ultimate|hibernate|"
            L"hibernate-size|fast-startup|sleep-ac|sleep-dc|display-ac|display-dc|"
            L"usb-suspend|pcie-aspm|cpu-min|cpu-max");
    return 2;
}

// ================= Network centre ============================================
namespace {
struct Adapter4 {
    std::wstring name, desc, guid, ipv4, gateway, dns, speed;
    bool up = false;
};
std::vector<Adapter4> listAdapters4() {
    std::vector<Adapter4> out;
    ULONG size = 15000;
    std::vector<BYTE> buf(size);
    PIP_ADAPTER_ADDRESSES addrs = (PIP_ADAPTER_ADDRESSES)buf.data();
    ULONG rc = GetAdaptersAddresses(AF_INET,
        GAA_FLAG_INCLUDE_GATEWAYS | GAA_FLAG_INCLUDE_PREFIX, nullptr, addrs, &size);
    if (rc == ERROR_BUFFER_OVERFLOW) {
        buf.assign(size, 0);
        addrs = (PIP_ADAPTER_ADDRESSES)buf.data();
        rc = GetAdaptersAddresses(AF_INET,
            GAA_FLAG_INCLUDE_GATEWAYS | GAA_FLAG_INCLUDE_PREFIX, nullptr, addrs, &size);
    }
    if (rc != NO_ERROR) return out;
    auto ipStr = [](SOCKADDR* sa) {
        if (!sa || sa->sa_family != AF_INET) return std::wstring();
        auto* in = (sockaddr_in*)sa;
        BYTE* b = (BYTE*)&in->sin_addr;
        return format(L"%d.%d.%d.%d", b[0], b[1], b[2], b[3]);
    };
    for (auto* a = addrs; a; a = a->Next) {
        if (a->IfType == IF_TYPE_SOFTWARE_LOOPBACK) continue;
        Adapter4 ad;
        ad.name = a->FriendlyName ? a->FriendlyName : L"";
        ad.desc = a->Description ? a->Description : L"";
        ad.guid = a->AdapterName ? std::wstring(a->AdapterName,
                    a->AdapterName + strlen(a->AdapterName)) : L"";
        ad.up = a->OperStatus == IfOperStatusUp;
        for (auto* u = a->FirstUnicastAddress; u; u = u->Next) {
            std::wstring ip = ipStr(u->Address.lpSockaddr);
            if (!ip.empty()) { ad.ipv4 = ip; break; }
        }
        for (auto* g = a->FirstGatewayAddress; g; g = g->Next) {
            std::wstring ip = ipStr(g->Address.lpSockaddr);
            if (!ip.empty()) { ad.gateway = ip; break; }
        }
        for (auto* d = a->FirstDnsServerAddress; d; d = d->Next) {
            std::wstring ip = ipStr(d->Address.lpSockaddr);
            if (!ip.empty()) ad.dns += (ad.dns.empty() ? L"" : L", ") + ip;
        }
        if (a->TransmitLinkSpeed)
            ad.speed = std::to_wstring(a->TransmitLinkSpeed / 1000000) + L" Mbps";
        out.push_back(ad);
    }
    return out;
}
} // namespace

std::vector<CentreRow> scanNetworkCentre(const LogFn& log) {
    std::vector<CentreRow> rows;
    for (auto& a : listAdapters4()) {
        rows.push_back(row4(L"net:adapter:" + a.guid, a.up ? L"up" : L"down",
                            a.name,
                            a.ipv4.empty() ? L"no IPv4" : a.ipv4,
                            a.desc + L" :: gateway " +
                            (a.gateway.empty() ? L"-" : a.gateway) + L" :: DNS " +
                            (a.dns.empty() ? L"DHCP/none" : a.dns) +
                            (a.speed.empty() ? L"" : L" :: " + a.speed)));
    }
    if (rows.empty())
        rows.push_back(row4(L"net:none", L"adapter", L"(none found)", L"",
                            L"GetAdaptersAddresses returned no adapters", false));
    log.info(format(L"network: %d adapters", (int)rows.size()));
    return rows;
}

int networkCentreAction(const std::wstring& mode, const std::wstring& arg,
                        const std::wstring& arg2, bool dryRun, bool assumeYes,
                        Journal* j, const LogFn& log) {
    std::wstring m = lower(trim(mode));
    if (m == L"dns") {
        // Reuse the audited DNS configurator (journalled via run log there).
        std::wstring preset = lower(trim(arg));
        if (preset.empty()) preset = L"cloudflare";
        if (dryRun) {
            log.info(L"dry-run: would set DNS preset '" + preset + L"'" +
                     (arg2.empty() ? L" on all adapters" : L" on " + arg2) +
                     L" (cloudflare 1.1.1.1, google 8.8.8.8, quad9 9.9.9.9, "
                     L"adguard 94.140.14.14, dhcp = automatic)");
            return 0;
        }
        runLogStepStart(L"network.dns", L"Set DNS preset " + preset, arg2);
        ULONGLONG t0 = GetTickCount64();
        bool ok = configureNetworkDns(preset, arg2, false, log);
        if (j) j->add({L"run", L"dns preset " + preset + L" adapter " + arg2,
                       L"", L"", L"network-centre (re-run with dhcp to revert)"});
        runLogStepDone(L"network.dns", ok, GetTickCount64() - t0, preset);
        return ok ? 0 : 3;
    }
    if (m == L"flush") {
        if (dryRun) { log.info(L"dry-run: would run ipconfig /flushdns"); return 0; }
        runLogStepStart(L"network.flush", L"Flush DNS cache", L"ipconfig /flushdns");
        std::wstring out;
        int rc = runCapture4(sys32(L"ipconfig.exe") + L" /flushdns", out, log,
                             L"flushdns");
        logTail(out, log, 5);
        runLogStepDone(L"network.flush", rc == 0, 0, L"ipconfig /flushdns");
        return rc == 0 ? 0 : 3;
    }
    if (m == L"winsock-reset" || m == L"tcpip-reset") {
        // Cannot be deferred: netsh resets take effect at reboot but rewrite
        // live catalog/config now. Separate explicit confirmation required.
        std::wstring cmd = sys32(L"netsh.exe") +
            (m == L"winsock-reset" ? L" winsock reset" : L" int ip reset");
        log.warn(L"network: " + cmd + L" rewrites the live network catalog/config; "
                 L"a reboot is required to finish and some VPN/filter software "
                 L"may need reinstalling. This cannot be reboot-deferred.");
        if (dryRun) { log.info(L"dry-run: would run " + cmd); return 0; }
        if (!assumeYes) {
            log.err(L"network reset needs explicit --yes (cannot-defer confirmation)");
            return 3;
        }
        runLogStepStart(L"network." + m, L"Network reset", cmd);
        ULONGLONG t0 = GetTickCount64();
        std::wstring out;
        int rc = runCapture4(cmd, out, log, m);
        logTail(out, log, 15);
        if (j) j->add({L"run", cmd, L"", L"", L"network-centre (reboot required)"});
        runLogStepDone(L"network." + m, rc == 0, GetTickCount64() - t0, cmd);
        if (rc == 0) log.info(L"network: reset done - REBOOT to finish");
        return rc == 0 ? 0 : 3;
    }
    if (m == L"ping" || m == L"trace") {
        std::wstring host = trim(arg);
        if (host.empty()) host = L"1.1.1.1";
        // Host is passed to ping/tracert: allow only hostname/IP characters.
        for (wchar_t c : host)
            if (!(iswalnum(c) || c == L'.' || c == L'-' || c == L':')) {
                log.err(L"network: invalid host");
                return 2;
            }
        std::wstring cmd = sys32(m == L"ping" ? L"ping.exe" : L"tracert.exe") +
                           (m == L"ping" ? L" -n 4 " : L" -d -w 1000 ") + host;
        std::wstring out;
        int rc = runCapture4(cmd, out, log, m + L" " + host, 120000);
        logTail(out, log, 40);
        return rc == 0 ? 0 : 3;
    }
    log.err(L"network takes dns|flush|winsock-reset|tcpip-reset|ping|trace");
    return 2;
}

// ================= Health centre =============================================
namespace {
std::vector<CentreRow> diskHealthRows() {
    std::vector<CentreRow> rows;
    wchar_t drives[256] = {0};
    DWORD n = GetLogicalDriveStringsW(256, drives);
    for (wchar_t* p = drives; n && *p; p += wcslen(p) + 1) {
        if (GetDriveTypeW(p) != DRIVE_FIXED) continue;
        ULARGE_INTEGER freeB{}, totalB{};
        std::wstring vol = p;
        std::wstring info = L"unknown";
        if (GetDiskFreeSpaceExW(p, &freeB, &totalB, nullptr) && totalB.QuadPart) {
            int pctFree = (int)(freeB.QuadPart * 100 / totalB.QuadPart);
            info = fmtBytes(freeB.QuadPart) + L" free of " +
                   fmtBytes(totalB.QuadPart) + L" (" + std::to_wstring(pctFree) +
                   L"% free)";
            if (pctFree < 10) info += L" - LOW SPACE";
        }
        rows.push_back(row4(L"health:disk:" + vol, L"disk", vol, info,
                            L"Fixed volume free space", false));
    }
    // SMART predict-failure via storage property query on PhysicalDrive0..7.
    for (int i = 0; i < 8; ++i) {
        std::wstring dev = L"\\\\.\\PhysicalDrive" + std::to_wstring(i);
        HANDLE h = CreateFileW(dev.c_str(), 0,
                               FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                               OPEN_EXISTING, 0, nullptr);
        if (h == INVALID_HANDLE_VALUE) continue;
        STORAGE_PROPERTY_QUERY q{};
        q.PropertyId = StorageDeviceProperty;
        q.QueryType = PropertyStandardQuery;
        BYTE buf[1024] = {0};
        DWORD got = 0;
        std::wstring model;
        if (DeviceIoControl(h, IOCTL_STORAGE_QUERY_PROPERTY, &q, sizeof(q),
                            buf, sizeof(buf), &got, nullptr)) {
            auto* desc = (STORAGE_DEVICE_DESCRIPTOR*)buf;
            if (desc->ProductIdOffset && desc->ProductIdOffset < got)
                model = std::wstring((char*)buf + desc->ProductIdOffset,
                                     (char*)buf + desc->ProductIdOffset +
                                     strlen((char*)buf + desc->ProductIdOffset));
        }
        STORAGE_PREDICT_FAILURE pf{};
        DWORD got2 = 0;
        std::wstring smart = L"SMART unknown";
        if (DeviceIoControl(h, IOCTL_STORAGE_PREDICT_FAILURE, nullptr, 0,
                            &pf, sizeof(pf), &got2, nullptr))
            smart = pf.PredictFailure ? L"SMART: FAILURE PREDICTED - back up now"
                                      : L"SMART: no failure predicted";
        CloseHandle(h);
        rows.push_back(row4(L"health:smart:" + std::to_wstring(i), L"smart",
                            L"PhysicalDrive" + std::to_wstring(i), smart,
                            model.empty() ? L"(model unreadable)" : model, false));
    }
    return rows;
}
int healthCmd(const std::wstring& id, const std::wstring& title,
              const std::wstring& cmd, bool dryRun, Journal* j, const LogFn& log) {
    if (dryRun) { log.info(L"dry-run: would run " + cmd); return 0; }
    runLogStepStart(id, title, cmd);
    ULONGLONG t0 = GetTickCount64();
    std::wstring out;
    int rc = runCapture4(cmd, out, log, title);
    logTail(out, log, 30);
    if (j) j->add({L"run", cmd, L"", L"", L"health-centre"});
    bool ok = rc == 0;
    log.info(format(L"%s: %s (exit %d)", title.c_str(),
                    ok ? L"done" : L"finished with findings/errors", rc));
    runLogStepDone(id, ok, GetTickCount64() - t0, cmd);
    return ok ? 0 : 3;
}
} // namespace

std::vector<CentreRow> scanHealthCentre(const LogFn& log) {
    std::vector<CentreRow> rows;
    rows.push_back(row4(L"health:sfc", L"repair", L"SFC /scannow", L"",
                        L"Verify + repair protected system files (10-30 min)"));
    rows.push_back(row4(L"health:dism-check", L"repair", L"DISM checkhealth", L"",
                        L"Quick component-store corruption check"));
    rows.push_back(row4(L"health:dism-scan", L"repair", L"DISM scanhealth", L"",
                        L"Deep component-store scan (several minutes)"));
    rows.push_back(row4(L"health:dism-restore", L"repair", L"DISM restorehealth", L"",
                        L"Repair component store (may use Windows Update)"));
    rows.push_back(row4(L"health:component-cleanup", L"cleanup",
                        L"Component cleanup", L"",
                        L"DISM StartComponentCleanup - superseded components"));
    rows.push_back(row4(L"health:chkdsk", L"disk", L"chkdsk scan / schedule", L"",
                        L"Online scan; /f fix is scheduled for next reboot"));
    rows.push_back(row4(L"health:memdiag", L"memory",
                        L"Windows Memory Diagnostic", L"",
                        L"Schedules RAM test at next reboot"));
    rows.push_back(row4(L"health:reboot", L"status", L"Reboot pending",
                        rebootPending() ? L"YES" : L"no",
                        L"Servicing/Windows Update reboot flags", false));
    for (auto& r : diskHealthRows()) rows.push_back(r);
    // Reliability summary: recent bugchecks from the crash centre scan.
    int crashes = 0;
    for (auto& r : scanCrashes(log))
        if (r.c1 == L"bugcheck") ++crashes;
    rows.push_back(row4(L"health:reliability", L"reliability",
                        L"Bugchecks in event log", std::to_wstring(crashes),
                        L"See Crash centre for stop codes + log correlation", false));
    log.info(format(L"health: %d rows", (int)rows.size()));
    return rows;
}

int healthCentreAction(const std::wstring& mode, const std::wstring& arg,
                       bool dryRun, bool assumeYes, Journal* j, const LogFn& log) {
    std::wstring m = lower(trim(mode));
    std::wstring dism = sys32(L"dism.exe") + L" /Online /Cleanup-Image ";
    if (m == L"sfc")
        return healthCmd(L"health.sfc", L"SFC scan",
                         sys32(L"sfc.exe") + L" /scannow", dryRun, j, log);
    if (m == L"dism-check")
        return healthCmd(L"health.dism", L"DISM checkhealth",
                         dism + L"/CheckHealth", dryRun, j, log);
    if (m == L"dism-scan")
        return healthCmd(L"health.dism", L"DISM scanhealth",
                         dism + L"/ScanHealth", dryRun, j, log);
    if (m == L"dism-restore") {
        if (!dryRun && !assumeYes) {
            log.err(L"dism-restore changes the component store; re-run with --yes");
            return 3;
        }
        return healthCmd(L"health.dism", L"DISM restorehealth",
                         dism + L"/RestoreHealth", dryRun, j, log);
    }
    if (m == L"component-cleanup")
        return healthCmd(L"health.cleanup", L"Component cleanup",
                         dism + L"/StartComponentCleanup", dryRun, j, log);
    if (m == L"chkdsk") {
        std::wstring drive = trim(arg);
        if (drive.empty()) drive = L"C:";
        if (drive.size() == 1) drive += L":";
        // Online scan first; fix scheduling is explicit.
        int rc = healthCmd(L"health.chkdsk", L"chkdsk scan",
                           sys32(L"chkdsk.exe") + L" " + drive + L" /scan",
                           dryRun, j, log);
        if (assumeYes && !dryRun) {
            log.info(L"health: scheduling chkdsk /f for " + drive +
                     L" at next reboot (autochk)");
            rc = healthCmd(L"health.chkdsk", L"Schedule chkdsk /f",
                           sys32(L"chkntfs.exe") + L" /c " + drive, false, j, log);
        } else if (!dryRun) {
            log.info(L"health: scan only - re-run with --yes to also schedule "
                     L"chkdsk /f at next reboot");
        }
        return rc;
    }
    if (m == L"memdiag") {
        if (dryRun) {
            log.info(L"dry-run: would schedule Windows Memory Diagnostic "
                     L"(mdsched.exe) for next reboot");
            return 0;
        }
        if (!assumeYes) {
            log.err(L"memdiag schedules a reboot-time RAM test; re-run with --yes");
            return 3;
        }
        return healthCmd(L"health.memdiag", L"Schedule memory diagnostic",
                         sys32(L"mdsched.exe"), false, j, log);
    }
    log.err(L"health takes sfc|dism-check|dism-scan|dism-restore|"
            L"component-cleanup|chkdsk|memdiag");
    return 2;
}

bool exportHealthReport(const std::wstring& path, const LogFn& log) {
    auto rows = scanHealthCentre(log);
    std::wstring h = L"<!DOCTYPE html><html><head><meta charset=\"utf-8\">"
        L"<title>AtlasKit health report</title><style>"
        L"body{font-family:Segoe UI,system-ui,sans-serif;margin:2em}"
        L"table{border-collapse:collapse}td,th{border:1px solid #888;"
        L"padding:4px 10px;text-align:left}</style></head><body>"
        L"<h1>AtlasKit health report</h1><p>Generated " + nowStamp() +
        L" - read-only scan, nothing was changed.</p><table>"
        L"<tr><th>Area</th><th>Item</th><th>State</th><th>Detail</th></tr>";
    for (auto& r : rows)
        h += L"<tr><td>" + htmlEsc4(r.c1) + L"</td><td>" + htmlEsc4(r.c2) +
             L"</td><td>" + htmlEsc4(r.c3) + L"</td><td>" + htmlEsc4(r.c4) +
             L"</td></tr>";
    h += L"</table></body></html>";
    bool ok = writeTextFile4(path, h);
    log.info(std::wstring(L"health report: ") + (ok ? path : L"FAILED to write " + path));
    return ok;
}

// ================= App bundles (winget) ======================================
namespace {
struct BundleApp { const wchar_t* id; const wchar_t* name; };
struct Bundle { const wchar_t* id; const wchar_t* name; std::vector<BundleApp> apps; };
const std::vector<Bundle>& bundles4() {
    static const std::vector<Bundle> b = {
        {L"browsers", L"Browsers", {{L"Mozilla.Firefox", L"Firefox"},
            {L"Google.Chrome", L"Chrome"}, {L"Brave.Brave", L"Brave"}}},
        {L"dev", L"Development", {{L"Microsoft.VisualStudioCode", L"VS Code"},
            {L"Git.Git", L"Git"}, {L"Python.Python.3.12", L"Python 3.12"},
            {L"OpenJS.NodeJS.LTS", L"Node.js LTS"},
            {L"Microsoft.WindowsTerminal", L"Windows Terminal"}}},
        {L"media", L"Media", {{L"VideoLAN.VLC", L"VLC"},
            {L"OBSProject.OBSStudio", L"OBS Studio"},
            {L"Spotify.Spotify", L"Spotify"}}},
        {L"utilities", L"Utilities", {{L"7zip.7zip", L"7-Zip"},
            {L"Notepad++.Notepad++", L"Notepad++"},
            {L"Microsoft.PowerToys", L"PowerToys"},
            {L"voidtools.Everything", L"Everything"},
            {L"ShareX.ShareX", L"ShareX"},
            {L"KeePassXCTeam.KeePassXC", L"KeePassXC"}}},
        {L"gaming", L"Gaming", {{L"Valve.Steam", L"Steam"},
            {L"Discord.Discord", L"Discord"}}},
        {L"sysinfo", L"System info", {{L"REALiX.HWiNFO", L"HWiNFO"},
            {L"WinDirStat.WinDirStat", L"WinDirStat"}}},
    };
    return b;
}
} // namespace

bool wingetAvailable(std::wstring& pathOut) {
    pathOut = resolveTool(L"winget.exe");
    if (!pathOut.empty() && fileExists(pathOut)) return true;
    wchar_t buf[MAX_PATH] = {0};
    if (SearchPathW(nullptr, L"winget.exe", nullptr, MAX_PATH, buf, nullptr)) {
        pathOut = buf;
        return true;
    }
    std::wstring local;
    wchar_t la[MAX_PATH] = {0};
    if (GetEnvironmentVariableW(L"LOCALAPPDATA", la, MAX_PATH))
        local = std::wstring(la) + L"\\Microsoft\\WindowsApps\\winget.exe";
    if (!local.empty() && fileExists(local)) { pathOut = local; return true; }
    pathOut.clear();
    return false;
}

std::vector<CentreRow> scanBundlesCentre(const LogFn& log) {
    std::vector<CentreRow> rows;
    std::wstring wg;
    bool have = wingetAvailable(wg);
    rows.push_back(row4(L"bundles:winget", L"winget",
                        have ? L"winget found" : L"winget NOT found",
                        have ? wg : L"install App Installer from the Microsoft Store",
                        L"Bundles install through winget; nothing is downloaded "
                        L"by AtlasKit itself", false));
    for (auto& b : bundles4()) {
        std::wstring list;
        for (auto& a : b.apps) list += (list.empty() ? L"" : L", ") + std::wstring(a.name);
        rows.push_back(row4(std::wstring(L"bundle:") + b.id, L"bundle", b.name,
                            std::to_wstring(b.apps.size()) + L" apps", list));
        for (auto& a : b.apps)
            rows.push_back(row4(std::wstring(L"app:") + a.id, b.id, a.name,
                                a.id, L"winget id"));
    }
    log.info(format(L"bundles: %d bundles, winget=%s", (int)bundles4().size(),
                    have ? L"yes" : L"no"));
    return rows;
}

int bundlesCentreAction(const std::wstring& mode, const std::wstring& arg,
                        bool dryRun, bool assumeYes, Journal* j, const LogFn& log) {
    std::wstring m = lower(trim(mode));
    if (m != L"install" && m != L"uninstall") {
        log.err(L"bundles takes install|uninstall BUNDLE-or-winget-id");
        return 2;
    }
    std::vector<BundleApp> apps;
    std::wstring want = lower(trim(arg));
    for (auto& b : bundles4())
        if (want == b.id) apps = b.apps;
    if (apps.empty()) {
        for (auto& b : bundles4())
            for (auto& a : b.apps)
                if (want == lower(a.id)) apps.push_back(a);
    }
    if (apps.empty()) {
        log.err(L"bundles: unknown bundle/app '" + arg +
                L"' (browsers|dev|media|utilities|gaming|sysinfo or a winget id)");
        return 2;
    }
    std::wstring wg;
    bool have = wingetAvailable(wg);
    log.info(format(L"bundles: %s %d app(s)%s", m.c_str(), (int)apps.size(),
                    dryRun ? L" (dry-run)" : L""));
    for (auto& a : apps)
        log.info(format(L"  %-28s %s", a.id, a.name));
    if (dryRun) return 0;
    if (!have) {
        log.err(L"bundles: winget not found. Install 'App Installer' from the "
                L"Microsoft Store (or https://aka.ms/getwinget), then re-run. "
                L"Nothing was installed.");
        return 3;
    }
    if (!assumeYes) {
        log.err(L"bundles: re-run with --yes to " + m + L" (dry-run list above)");
        return 3;
    }
    int failed = 0;
    for (auto& a : apps) {
        if (cancelRequested()) break;
        std::wstring cmd = L"\"" + wg + L"\" " + m + L" --id " + a.id +
            L" -e --accept-package-agreements --accept-source-agreements "
            L"--disable-interactivity";
        runLogStepStart(std::wstring(L"bundles.") + a.id,
                        m + L" " + a.name, cmd);
        ULONGLONG t0 = GetTickCount64();
        std::wstring out;
        int rc = runCapture4(cmd, out, log, m + L" " + a.name);
        logTail(out, log, 8);
        bool ok = rc == 0;
        if (j) j->add({L"run", cmd, L"", L"", L"bundles-centre"});
        log.info(std::wstring(a.name) + (ok ? L": done" : L": FAILED"));
        runLogStepDone(std::wstring(L"bundles.") + a.id, ok,
                       GetTickCount64() - t0, cmd);
        if (!ok) ++failed;
    }
    return failed ? 3 : 0;
}

// ================= Context-menu verb builder =================================
namespace {
std::wstring verbScopeKey(const std::wstring& scope) {
    if (scope == L"files") return L"HKCU\\Software\\Classes\\*\\shell";
    if (scope == L"folders") return L"HKCU\\Software\\Classes\\Directory\\shell";
    if (scope == L"background")
        return L"HKCU\\Software\\Classes\\Directory\\Background\\shell";
    if (scope == L"drives") return L"HKCU\\Software\\Classes\\Drive\\shell";
    return L"";
}
const wchar_t* kVerbScopes[] = {L"files", L"folders", L"background", L"drives"};
std::vector<std::wstring> regSubKeys4(const std::wstring& full) {
    std::vector<std::wstring> out;
    size_t bs = full.find(L'\\');
    std::wstring rn = lower(full.substr(0, bs)), sub = full.substr(bs + 1);
    HKEY root = rn == L"hkcu" ? HKEY_CURRENT_USER : HKEY_LOCAL_MACHINE;
    HKEY k = nullptr;
    if (RegOpenKeyExW(root, sub.c_str(), 0, KEY_READ | KEY_WOW64_64KEY, &k) !=
        ERROR_SUCCESS)
        return out;
    for (DWORD i = 0;; ++i) {
        wchar_t name[512]; DWORD len = 512;
        if (RegEnumKeyExW(k, i, name, &len, nullptr, nullptr, nullptr, nullptr) !=
            ERROR_SUCCESS)
            break;
        out.push_back(name);
    }
    RegCloseKey(k);
    return out;
}
bool deleteRegTree4(const std::wstring& full, std::wstring& status) {
    size_t bs = full.find(L'\\');
    std::wstring rn = lower(full.substr(0, bs)), sub = full.substr(bs + 1);
    HKEY root = rn == L"hkcu" ? HKEY_CURRENT_USER : HKEY_LOCAL_MACHINE;
    LSTATUS rc = RegDeleteTreeW(root, sub.c_str());
    if (rc != ERROR_SUCCESS) {
        status = L"delete failed: " + strerr(rc);
        return false;
    }
    status = L"deleted " + full;
    return true;
}
} // namespace

std::vector<CentreRow> scanVerbsCentre(const LogFn& log) {
    std::vector<CentreRow> rows;
    for (auto scope : kVerbScopes) {
        std::wstring base = verbScopeKey(scope);
        for (auto& verb : regSubKeys4(base)) {
            std::wstring key = base + L"\\" + verb;
            // Only AtlasKit-created verbs are listed as own/manageable.
            bool present = false;
            regReadString(key, L"AtlasKitVerb", present);
            if (!present) continue;
            std::wstring label = regStr(key, L"", verb);
            std::wstring cmd = regStr(key + L"\\command", L"");
            bool admin = false;
            regReadString(key, L"HasLUAShield", admin);
            rows.push_back(row4(std::wstring(L"verb:") + scope + L":" + verb,
                                scope, label,
                                admin ? L"admin" : L"", cmd));
        }
    }
    if (rows.empty())
        rows.push_back(row4(L"verb:none", L"verb", L"(no AtlasKit verbs yet)", L"",
                            L"Create one: --verb add \"Name\" \"command\" files|"
                            L"folders|background|drives [icon] [admin]", false));
    log.info(format(L"verbs: %d AtlasKit verb(s)", (int)rows.size()));
    return rows;
}

int verbCentreAction(const std::wstring& mode,
                     const std::vector<std::wstring>& args, bool dryRun,
                     Journal* j, const LogFn& log) {
    std::wstring m = lower(trim(mode));
    if (m == L"list") {
        for (auto& r : scanVerbsCentre(log))
            log.info(format(L"  [%-12s] %-34s %-10s %s", r.c1.c_str(), r.c2.c_str(),
                            r.c3.c_str(), r.c4.c_str()));
        return 0;
    }
    if (m == L"delete") {
        if (args.empty()) { log.err(L"verb delete needs verb:<scope>:<name> id"); return 2; }
        std::wstring id = trim(args[0]);
        if (iStartsWith(id, L"verb:")) id = id.substr(5);
        size_t colon = id.find(L':');
        if (colon == std::wstring::npos) { log.err(L"verb id must be scope:name"); return 2; }
        std::wstring scope = lower(id.substr(0, colon));
        std::wstring verb = id.substr(colon + 1);
        std::wstring base = verbScopeKey(scope);
        if (base.empty()) { log.err(L"verb scope: files|folders|background|drives"); return 2; }
        std::wstring key = base + L"\\" + verb;
        bool present = false;
        regReadString(key, L"AtlasKitVerb", present);
        if (!present) {
            log.err(L"verb: refusing to delete a verb AtlasKit did not create: " + key);
            return 3;
        }
        if (dryRun) { log.info(L"dry-run: would delete " + key); return 0; }
        runLogStepStart(L"verb.delete", L"Delete verb " + verb, key);
        std::wstring st;
        bool ok = deleteRegTree4(key, st);
        if (j) j->add({L"run", L"delete verb " + key, L"", L"", L"verb-builder"});
        log.info(L"verb: " + st);
        runLogStepDone(L"verb.delete", ok, 0, st);
        return ok ? 0 : 3;
    }
    if (m == L"add" || m == L"preview") {
        if (args.size() < 3) {
            log.err(L"verb add needs: \"Name\" \"command\" scope [icon] [admin]");
            return 2;
        }
        std::wstring name = trim(args[0]);
        std::wstring cmd = trim(args[1]);
        std::wstring scope = lower(trim(args[2]));
        std::wstring icon = args.size() > 3 ? trim(args[3]) : L"";
        bool admin = args.size() > 4 && lower(trim(args[4])) == L"admin";
        if (icon == L"-") icon.clear();
        std::wstring base = verbScopeKey(scope);
        if (name.empty() || cmd.empty() || base.empty()) {
            log.err(L"verb: name/command required, scope files|folders|background|drives");
            return 2;
        }
        std::wstring verb = sanitizeId(name);
        std::wstring key = base + L"\\" + verb;
        log.info(L"verb diff preview:");
        log.info(L"  " + key + L"\\(default) = \"" + name + L"\"");
        if (!icon.empty()) log.info(L"  " + key + L"\\Icon = \"" + icon + L"\"");
        if (admin) log.info(L"  " + key + L"\\HasLUAShield = \"\" (UAC shield)");
        log.info(L"  " + key + L"\\command\\(default) = \"" + cmd + L"\"");
        log.info(L"  scope=" + scope + L" (per-user HKCU, no admin needed to create)");
        if (dryRun || m == L"preview") return 0;
        bool ok = true;
        ok &= regStep(L"verb.add", L"Create verb " + name, key, L"", L"sz", name,
                      false, j, log);
        ok &= regStep(L"verb.add", L"Create verb " + name, key, L"AtlasKitVerb",
                      L"sz", L"1", false, j, log);
        if (!icon.empty())
            ok &= regStep(L"verb.add", L"Create verb " + name, key, L"Icon", L"sz",
                          icon, false, j, log);
        if (admin)
            ok &= regStep(L"verb.add", L"Create verb " + name, key, L"HasLUAShield",
                          L"sz", L"", false, j, log);
        ok &= regStep(L"verb.add", L"Create verb " + name, key + L"\\command", L"",
                      L"sz", cmd, false, j, log);
        log.info(L"verb: created '" + name + L"' for " + scope +
                 L" (right-click to test; delete via --verb delete verb:" +
                 scope + L":" + verb + L")");
        return ok ? 0 : 3;
    }
    log.err(L"verb takes list|add|preview|delete");
    return 2;
}

// ================= WMI permanent event consumers =============================
namespace {
struct WmiBinding {
    std::wstring consumer, filter, consumerClass, filterName, query;
};
std::wstring bstrToW(BSTR b) { return b ? std::wstring(b, SysStringLen(b)) : L""; }
std::wstring variantStr(VARIANT& v) {
    if (v.vt == VT_BSTR) return bstrToW(v.bstrVal);
    if (v.vt == VT_BOOL) return v.boolVal ? L"TRUE" : L"FALSE";
    if (v.vt == VT_I4) return std::to_wstring(v.lVal);
    if (v.vt == VT_UI4) return std::to_wstring(v.ulVal);
    return L"";
}
// Connect ROOT\subscription; caller CoUninitialize when hrInit==S_OK/S_FALSE.
IWbemServices* wmiConnect(HRESULT& hrInit, std::wstring& err) {
    hrInit = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    IWbemLocator* loc = nullptr;
    HRESULT hr = CoCreateInstance(CLSID_WbemLocator, nullptr, CLSCTX_INPROC_SERVER,
                                  IID_IWbemLocator, (void**)&loc);
    if (FAILED(hr) || !loc) { err = L"WMI locator unavailable"; return nullptr; }
    BSTR ns = SysAllocString(L"ROOT\\subscription");
    IWbemServices* svc = nullptr;
    hr = loc->ConnectServer(ns, nullptr, nullptr, nullptr, 0, nullptr, nullptr,
                            &svc);
    SysFreeString(ns);
    loc->Release();
    if (FAILED(hr) || !svc) {
        err = format(L"cannot connect ROOT\\subscription (0x%08lx)", hr);
        return nullptr;
    }
    CoSetProxyBlanket(svc, RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE, nullptr,
                      RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE,
                      nullptr, EOAC_NONE);
    return svc;
}
std::vector<std::wstring> wmiQueryNames(IWbemServices* svc, const wchar_t* wql,
                                        const wchar_t* prop) {
    std::vector<std::wstring> out;
    IEnumWbemClassObject* en = nullptr;
    BSTR lang = SysAllocString(L"WQL");
    BSTR q = SysAllocString(wql);
    HRESULT hr = svc->ExecQuery(lang, q,
        WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, nullptr, &en);
    SysFreeString(lang); SysFreeString(q);
    if (FAILED(hr) || !en) return out;
    for (;;) {
        IWbemClassObject* obj = nullptr;
        ULONG got = 0;
        if (en->Next(5000, 1, &obj, &got) != WBEM_S_NO_ERROR || !got) break;
        VARIANT v; VariantInit(&v);
        if (SUCCEEDED(obj->Get(prop, 0, &v, nullptr, nullptr)))
            out.push_back(variantStr(v));
        VariantClear(&v);
        obj->Release();
        if (cancelRequested()) break;
    }
    en->Release();
    return out;
}
// Property dump of one WMI object as a MOF instance (string/bool/int props).
std::wstring wmiObjectMof(IWbemServices* svc, const std::wstring& relPath) {
    BSTR path = SysAllocString(relPath.c_str());
    IWbemClassObject* obj = nullptr;
    HRESULT hr = svc->GetObject(path, 0, nullptr, &obj, nullptr);
    SysFreeString(path);
    if (FAILED(hr) || !obj) return L"";
    VARIANT cls; VariantInit(&cls);
    obj->Get(L"__CLASS", 0, &cls, nullptr, nullptr);
    std::wstring className = variantStr(cls);
    VariantClear(&cls);
    std::wstring mof = L"instance of " + className + L"\n{\n";
    obj->BeginEnumeration(WBEM_FLAG_NONSYSTEM_ONLY);
    for (;;) {
        BSTR name = nullptr;
        VARIANT v; VariantInit(&v);
        if (obj->Next(0, &name, &v, nullptr, nullptr) != WBEM_S_NO_ERROR) break;
        std::wstring prop = bstrToW(name);
        if (v.vt == VT_BSTR) {
            std::wstring s = bstrToW(v.bstrVal);
            std::wstring esc;
            for (wchar_t c : s) {
                if (c == L'\\') esc += L"\\\\";
                else if (c == L'"') esc += L"\\\"";
                else esc += c;
            }
            mof += L"    " + prop + L" = \"" + esc + L"\";\n";
        } else if (v.vt == VT_BOOL || v.vt == VT_I4 || v.vt == VT_UI4) {
            mof += L"    " + prop + L" = " + variantStr(v) + L";\n";
        }
        VariantClear(&v);
        SysFreeString(name);
    }
    obj->EndEnumeration();
    obj->Release();
    mof += L"};\n";
    return mof;
}
std::vector<WmiBinding> listWmiBindings(IWbemServices* svc) {
    std::vector<WmiBinding> out;
    for (auto& consumer : wmiQueryNames(svc,
             L"SELECT Consumer FROM __FilterToConsumerBinding", L"Consumer")) {
        // handled below in one pass instead
        (void)consumer;
        break;
    }
    IEnumWbemClassObject* en = nullptr;
    BSTR lang = SysAllocString(L"WQL");
    BSTR q = SysAllocString(
        L"SELECT Consumer, Filter FROM __FilterToConsumerBinding");
    HRESULT hr = svc->ExecQuery(lang, q,
        WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, nullptr, &en);
    SysFreeString(lang); SysFreeString(q);
    if (FAILED(hr) || !en) return out;
    for (;;) {
        IWbemClassObject* obj = nullptr;
        ULONG got = 0;
        if (en->Next(5000, 1, &obj, &got) != WBEM_S_NO_ERROR || !got) break;
        WmiBinding b;
        VARIANT v; VariantInit(&v);
        if (SUCCEEDED(obj->Get(L"Consumer", 0, &v, nullptr, nullptr)))
            b.consumer = variantStr(v);
        VariantClear(&v);
        VariantInit(&v);
        if (SUCCEEDED(obj->Get(L"Filter", 0, &v, nullptr, nullptr)))
            b.filter = variantStr(v);
        VariantClear(&v);
        obj->Release();
        size_t dot = b.consumer.find(L'.');
        b.consumerClass = dot == std::wstring::npos ? b.consumer
                                                    : b.consumer.substr(0, dot);
        out.push_back(b);
        if (cancelRequested()) break;
    }
    en->Release();
    return out;
}
std::wstring wmiDisabledDir() {
    std::wstring d = dataDir() + L"\\wmi-disabled";
    ensureDir(d);
    return d;
}
} // namespace

std::vector<CentreRow> scanWmiAutoruns(const LogFn& log) {
    std::vector<CentreRow> rows;
    HRESULT hrInit = S_OK;
    std::wstring err;
    IWbemServices* svc = wmiConnect(hrInit, err);
    if (!svc) {
        rows.push_back(row4(L"wmi|unavailable|", L"wmi",
                            L"permanent event consumers", L"unavailable",
                            err + L" (needs admin/WMI service)", false));
        if (hrInit == S_OK || hrInit == S_FALSE) CoUninitialize();
        return rows;
    }
    for (auto& b : listWmiBindings(svc)) {
        std::wstring id = L"wmi|binding|" + b.consumer + L"||" + b.filter;
        rows.push_back(row4(id, L"wmi", b.consumerClass, L"enabled",
                            L"Consumer=" + b.consumer + L" Filter=" + b.filter));
    }
    // Disabled bindings recorded by AtlasKit (backup .mof waiting to restore).
    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileW((wmiDisabledDir() + L"\\*.mof").c_str(), &fd);
    if (h != INVALID_HANDLE_VALUE) {
        do {
            std::wstring name = fd.cFileName;
            rows.push_back(row4(L"wmi|disabled|" + name, L"wmi", name, L"disabled",
                                L"Backup: " + wmiDisabledDir() + L"\\" + name +
                                L" (enable re-compiles it with mofcomp)"));
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }
    if (rows.empty())
        rows.push_back(row4(L"wmi|none|", L"wmi", L"(no permanent event consumers)",
                            L"", L"ROOT\\subscription has no bindings", false));
    svc->Release();
    if (hrInit == S_OK || hrInit == S_FALSE) CoUninitialize();
    log.info(format(L"autoruns wmi: %d row(s)", (int)rows.size()));
    return rows;
}

int setWmiAutorun(const std::wstring& id, bool enable, bool dryRun,
                  Journal* j, const LogFn& log) {
    // id: wmi|binding|<consumer>||<filter>  or  wmi|disabled|<file>.mof
    if (enable) {
        std::wstring file;
        size_t p = id.find(L"|disabled|");
        if (p != std::wstring::npos) file = id.substr(p + 10);
        if (file.empty()) {
            log.err(L"wmi enable needs a disabled backup row id");
            return 2;
        }
        std::wstring mof = wmiDisabledDir() + L"\\" + file;
        std::wstring cmd = sys32(L"wbem\\mofcomp.exe") + L" \"" + mof + L"\"";
        if (dryRun) { log.info(L"dry-run: would run " + cmd); return 0; }
        runLogStepStart(L"autoruns.wmi", L"Restore WMI binding", mof);
        std::wstring out;
        int rc = runCapture4(cmd, out, log, L"mofcomp");
        logTail(out, log, 10);
        bool ok = rc == 0;
        if (ok) {
            std::wstring done = mof + L".restored";
            MoveFileExW(mof.c_str(), done.c_str(), MOVEFILE_REPLACE_EXISTING);
            if (j) j->add({L"run", cmd, L"", L"", L"wmi-autoruns"});
        }
        log.info(std::wstring(L"wmi: restore ") + (ok ? L"done" : L"FAILED"));
        runLogStepDone(L"autoruns.wmi", ok, 0, mof);
        return ok ? 0 : 3;
    }
    size_t p = id.find(L"|binding|");
    size_t sep = id.find(L"||");
    if (p == std::wstring::npos || sep == std::wstring::npos) {
        log.err(L"wmi disable needs a binding row id");
        return 2;
    }
    std::wstring consumer = id.substr(p + 9, sep - (p + 9));
    std::wstring filter = id.substr(sep + 2);
    if (dryRun) {
        log.info(L"dry-run: would export .mof backup, then delete binding "
                 L"Consumer=" + consumer + L" Filter=" + filter +
                 L" (consumer/filter objects stay; binding removal disables it)");
        return 0;
    }
    HRESULT hrInit = S_OK;
    std::wstring err;
    IWbemServices* svc = wmiConnect(hrInit, err);
    if (!svc) { log.err(L"wmi: " + err); return 3; }
    runLogStepStart(L"autoruns.wmi", L"Disable WMI binding", consumer);
    // Backup FIRST: filter + consumer + binding as restorable MOF.
    std::wstring mof = L"#pragma namespace(\"\\\\\\\\.\\\\ROOT\\\\subscription\")\n";
    mof += wmiObjectMof(svc, filter);
    mof += wmiObjectMof(svc, consumer);
    std::wstring escC, escF;
    for (wchar_t c : consumer) { if (c == L'\\') escC += L"\\\\"; else if (c == L'"') escC += L"\\\""; else escC += c; }
    for (wchar_t c : filter) { if (c == L'\\') escF += L"\\\\"; else if (c == L'"') escF += L"\\\""; else escF += c; }
    mof += L"instance of __FilterToConsumerBinding\n{\n    Consumer = \"" + escC +
           L"\";\n    Filter = \"" + escF + L"\";\n};\n";
    std::wstring backup = wmiDisabledDir() + L"\\wmi-" + nowStamp() + L"-" +
                          sanitizeId(consumer.substr(0, 40)) + L".mof";
    bool backed = writeTextFile4(backup, mof);
    bool ok = false;
    std::wstring status;
    if (!backed) {
        status = L"backup export failed - binding NOT deleted";
    } else {
        std::wstring rel = L"__FilterToConsumerBinding.Consumer=\"" + escC +
                           L"\",Filter=\"" + escF + L"\"";
        BSTR path = SysAllocString(rel.c_str());
        HRESULT hr = svc->DeleteInstance(path, 0, nullptr, nullptr);
        SysFreeString(path);
        ok = SUCCEEDED(hr);
        status = ok ? L"disabled binding; backup " + backup
                    : format(L"delete failed 0x%08lx; backup kept at %s", hr,
                             backup.c_str());
        if (ok && j)
            j->add({L"run", L"wmi disable " + consumer, backup, L"",
                    L"wmi-autoruns (enable restores backup)"});
    }
    log.info(L"wmi: " + status);
    runLogStepDone(L"autoruns.wmi", ok, 0, status);
    svc->Release();
    if (hrInit == S_OK || hrInit == S_FALSE) CoUninitialize();
    return ok ? 0 : 3;
}

// ================= Browser helpers ===========================================
namespace {
const wchar_t* kBrowserKeys[] = {
    L"HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Browser Helper Objects",
    L"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Browser Helper Objects",
    L"HKLM\\SOFTWARE\\Microsoft\\Internet Explorer\\Extensions",
    L"HKCU\\Software\\Microsoft\\Internet Explorer\\Extensions",
};
bool splitRoot4(const std::wstring& full, HKEY& root, std::wstring& sub) {
    size_t bs = full.find(L'\\');
    std::wstring rn = lower(full.substr(0, bs));
    sub = bs == std::wstring::npos ? L"" : full.substr(bs + 1);
    if (rn == L"hklm") root = HKEY_LOCAL_MACHINE;
    else if (rn == L"hkcu") root = HKEY_CURRENT_USER;
    else return false;
    return true;
}
} // namespace

std::vector<CentreRow> scanBrowserAutoruns(const LogFn& log) {
    std::vector<CentreRow> rows;
    for (auto key : kBrowserKeys) {
        for (auto& sub : regSubKeys4(key)) {
            bool disabled = lower(sub) == L"atlaskitdisabled";
            std::wstring base = std::wstring(key) + (disabled ? L"\\AtlasKitDisabled" : L"");
            if (disabled) {
                for (auto& inner : regSubKeys4(base)) {
                    std::wstring full = base + L"\\" + inner;
                    std::wstring label = regStr(full, L"", inner);
                    rows.push_back(row4(L"browser|" + full + L"|" + inner,
                                        L"browser", inner, L"disabled",
                                        label + L" :: " + full));
                }
                continue;
            }
            std::wstring full = std::wstring(key) + L"\\" + sub;
            std::wstring label = regStr(full, L"");
            if (label.empty()) label = regStr(full, L"ButtonText", sub);
            // CLSID -> InprocServer32 path for missing-file flag.
            std::wstring dll = regStr(L"HKLM\\SOFTWARE\\Classes\\CLSID\\" + sub +
                                      L"\\InprocServer32", L"");
            std::wstring state = L"enabled";
            if (!dll.empty() && !fileExists(expandEnv(dll)))
                state = L"enabled (missing file)";
            rows.push_back(row4(L"browser|" + full + L"|" + sub, L"browser", sub,
                                state, label + (dll.empty() ? L"" : L" :: " + dll)));
        }
    }
    if (rows.empty())
        rows.push_back(row4(L"browser|none|", L"browser", L"(none found)", L"",
                            L"No BHO/IE extension entries registered", false));
    log.info(format(L"autoruns browser: %d row(s)", (int)rows.size()));
    return rows;
}

int setBrowserAutorun(const std::wstring& id, bool enable, bool dryRun,
                      Journal* j, const LogFn& log) {
    // id: browser|<full key>|<clsid-or-name>
    size_t a = id.find(L'|');
    size_t b = id.rfind(L'|');
    if (a == std::wstring::npos || b == a) { log.err(L"browser: bad id"); return 2; }
    std::wstring full = id.substr(a + 1, b - a - 1);
    std::wstring name = id.substr(b + 1);
    HKEY root = nullptr;
    std::wstring sub;
    if (!splitRoot4(full, root, sub)) { log.err(L"browser: bad key"); return 2; }
    std::wstring parentSub = sub.substr(0, sub.size() - name.size() - 1);
    std::wstring destSub;
    if (enable) {
        // full = ...\AtlasKitDisabled\<name> -> ...\<name>
        std::wstring marker = L"\\AtlasKitDisabled";
        size_t p = parentSub.rfind(marker);
        if (p == std::wstring::npos) { log.err(L"browser: entry is not disabled"); return 3; }
        destSub = parentSub.substr(0, p) + L"\\" + name;
    } else {
        destSub = parentSub + L"\\AtlasKitDisabled\\" + name;
    }
    if (dryRun) {
        log.info(L"dry-run: would export .reg backup, then rename " + full +
                 L" -> " + destSub);
        return 0;
    }
    runLogStepStart(L"autoruns.browser",
                    (enable ? L"Enable " : L"Disable ") + name, full);
    // .reg backup first.
    ensureDir(dataDir() + L"\\browser-backup");
    std::wstring backup = dataDir() + L"\\browser-backup\\" + sanitizeId(name) +
                          L"-" + nowStamp() + L".reg";
    std::wstring regKey = (root == HKEY_LOCAL_MACHINE ? L"HKEY_LOCAL_MACHINE\\"
                                                      : L"HKEY_CURRENT_USER\\") + sub;
    std::wstring out;
    runCapture4(sys32(L"reg.exe") + L" export \"" + regKey + L"\" \"" + backup +
                L"\" /y", out, log, L"reg export");
    // Ensure destination parent exists, then rename.
    HKEY parent = nullptr;
    std::wstring destParent = destSub.substr(0, destSub.size() - name.size() - 1);
    RegCreateKeyExW(root, destParent.c_str(), 0, nullptr, 0,
                    KEY_WRITE | KEY_WOW64_64KEY, nullptr, &parent, nullptr);
    if (parent) RegCloseKey(parent);
    LSTATUS rc = RegRenameKey(root, sub.c_str(), destSub.c_str());
    bool ok = rc == ERROR_SUCCESS;
    std::wstring status = ok ? (enable ? L"enabled " : L"disabled ") + name +
                                L" (backup " + backup + L")"
                              : L"rename failed: " + strerr(rc);
    if (ok && j)
        j->add({L"run", L"browser " + std::wstring(enable ? L"enable " : L"disable ") +
                full, backup, L"", L"browser-autoruns"});
    log.info(L"browser: " + status);
    runLogStepDone(L"autoruns.browser", ok, 0, status);
    return ok ? 0 : 3;
}

// ================= Offline autoruns ==========================================
namespace {
struct OfflineHive {
    std::wstring mount;   // AKOFF_SOFT / AKOFF_SYS under HKLM
    std::wstring file;    // hive file in image
    bool loaded = false;
};
bool loadOfflineHive(OfflineHive& h, const LogFn& log) {
    // SeRestorePrivilege is needed for RegLoadKey; best-effort enable.
    HANDLE tok = nullptr;
    if (OpenProcessToken(GetCurrentProcess(),
                         TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tok)) {
        for (const wchar_t* priv : {SE_RESTORE_NAME, SE_BACKUP_NAME}) {
            LUID luid{};
            if (LookupPrivilegeValueW(nullptr, priv, &luid)) {
                TOKEN_PRIVILEGES tp{};
                tp.PrivilegeCount = 1;
                tp.Privileges[0].Luid = luid;
                tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
                AdjustTokenPrivileges(tok, FALSE, &tp, sizeof(tp), nullptr, nullptr);
            }
        }
        CloseHandle(tok);
    }
    RegUnLoadKeyW(HKEY_LOCAL_MACHINE, h.mount.c_str());  // stale mount cleanup
    LSTATUS rc = RegLoadKeyW(HKEY_LOCAL_MACHINE, h.mount.c_str(), h.file.c_str());
    h.loaded = rc == ERROR_SUCCESS;
    if (!h.loaded)
        log.warn(L"offline-autoruns: cannot load hive " + h.file + L" (" +
                 strerr(rc) + L") - needs admin; report may be partial");
    return h.loaded;
}
void unloadOfflineHive(OfflineHive& h) {
    if (h.loaded) RegUnLoadKeyW(HKEY_LOCAL_MACHINE, h.mount.c_str());
    h.loaded = false;
}
std::vector<std::pair<std::wstring, std::wstring>> offlineRegVals(
        const std::wstring& sub) {
    std::vector<std::pair<std::wstring, std::wstring>> out;
    HKEY k = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, sub.c_str(), 0,
                      KEY_READ | KEY_WOW64_64KEY, &k) != ERROR_SUCCESS)
        return out;
    for (DWORD i = 0;; ++i) {
        wchar_t name[1024]; DWORD nlen = 1024, type = 0, dlen = 0;
        if (RegEnumValueW(k, i, name, &nlen, nullptr, &type, nullptr, &dlen) !=
            ERROR_SUCCESS)
            break;
        std::vector<BYTE> data(dlen ? dlen : 1, 0);
        DWORD got = dlen;
        RegQueryValueExW(k, name, nullptr, &type, data.data(), &got);
        std::wstring val;
        if (type == REG_DWORD && got >= 4) {
            DWORD d = 0; memcpy(&d, data.data(), 4); val = std::to_wstring(d);
        } else if (type == REG_SZ || type == REG_EXPAND_SZ) {
            val.assign((const wchar_t*)data.data(), got / sizeof(wchar_t));
            while (!val.empty() && val.back() == L'\0') val.pop_back();
        }
        out.push_back({name, val});
    }
    RegCloseKey(k);
    return out;
}
std::vector<std::wstring> offlineRegKeys(const std::wstring& sub) {
    std::vector<std::wstring> out;
    HKEY k = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, sub.c_str(), 0,
                      KEY_READ | KEY_WOW64_64KEY, &k) != ERROR_SUCCESS)
        return out;
    for (DWORD i = 0;; ++i) {
        wchar_t name[512]; DWORD len = 512;
        if (RegEnumKeyExW(k, i, name, &len, nullptr, nullptr, nullptr, nullptr) !=
            ERROR_SUCCESS)
            break;
        out.push_back(name);
    }
    RegCloseKey(k);
    return out;
}
std::wstring offlineWinDir(const std::wstring& imageDir) {
    std::wstring d = trim(imageDir);
    while (!d.empty() && (d.back() == L'\\' || d.back() == L'/')) d.pop_back();
    if (fileExists(d + L"\\Windows\\System32\\config\\SOFTWARE"))
        return d + L"\\Windows";
    if (fileExists(d + L"\\System32\\config\\SOFTWARE")) return d;
    return L"";
}
void scanOfflineTasks(const std::wstring& winDir, std::vector<CentreRow>& rows,
                      const std::wstring& rel) {
    std::wstring dir = winDir + L"\\System32\\Tasks" + rel;
    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileW((dir + L"\\*").c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        std::wstring name = fd.cFileName;
        if (name == L"." || name == L"..") continue;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            scanOfflineTasks(winDir, rows, rel + L"\\" + name);
        } else {
            bool disabled = iEndsWith(name, L".AtlasKitDisabled");
            rows.push_back(row4(L"offline|task|" + rel + L"\\" + name,
                                L"offline-task", rel + L"\\" + name,
                                disabled ? L"disabled" : L"enabled",
                                dir + L"\\" + name));
        }
        if (cancelRequested()) break;
    } while (FindNextFileW(h, &fd));
    FindClose(h);
}
} // namespace

std::vector<CentreRow> scanOfflineAutoruns(const std::wstring& imageDir,
                                           const LogFn& log) {
    std::vector<CentreRow> rows;
    std::wstring winDir = offlineWinDir(imageDir);
    if (winDir.empty()) {
        rows.push_back(row4(L"offline|invalid|", L"offline", imageDir,
                            L"not a Windows image",
                            L"No Windows\\System32\\config\\SOFTWARE found", false));
        log.err(L"offline-autoruns: " + imageDir + L" is not a mounted Windows image");
        return rows;
    }
    OfflineHive soft{L"AKOFF_SOFT", winDir + L"\\System32\\config\\SOFTWARE", false};
    OfflineHive sys{L"AKOFF_SYS", winDir + L"\\System32\\config\\SYSTEM", false};
    if (loadOfflineHive(soft, log)) {
        for (const wchar_t* runKey : {
                 L"Microsoft\\Windows\\CurrentVersion\\Run",
                 L"Microsoft\\Windows\\CurrentVersion\\RunOnce",
                 L"WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run"}) {
            std::wstring sub = soft.mount + L"\\" + runKey;
            for (auto& v : offlineRegVals(sub))
                rows.push_back(row4(std::wstring(L"offline|run|") + runKey + L"|" + v.first,
                                    L"offline-run", v.first, L"enabled", v.second));
            for (auto& v : offlineRegVals(sub + L"\\AutorunsDisabled"))
                rows.push_back(row4(std::wstring(L"offline|run|") + runKey +
                                    L"\\AutorunsDisabled|" + v.first,
                                    L"offline-run", v.first, L"disabled", v.second));
        }
        unloadOfflineHive(soft);
    }
    if (loadOfflineHive(sys, log)) {
        // CurrentControlSet may be a link; enumerate ControlSet001 services.
        std::wstring base = sys.mount + L"\\ControlSet001\\Services";
        for (auto& svc : offlineRegKeys(base)) {
            std::wstring key = base + L"\\" + svc;
            std::wstring start, type, image;
            for (auto& v : offlineRegVals(key)) {
                if (lower(v.first) == L"start") start = v.second;
                if (lower(v.first) == L"type") type = v.second;
                if (lower(v.first) == L"imagepath") image = v.second;
            }
            long t = wcstol(type.c_str(), nullptr, 10);
            bool driver = (t & 0x3) != 0;  // SERVICE_KERNEL/FILE_SYSTEM_DRIVER
            if (!driver && start != L"2") continue;  // auto services + all drivers
            std::wstring startName = start == L"0" ? L"boot" : start == L"1" ? L"system" :
                                     start == L"2" ? L"auto" : start == L"3" ? L"manual" :
                                     start == L"4" ? L"disabled" : start;
            rows.push_back(row4(L"offline|svc|" + svc,
                                driver ? L"offline-driver" : L"offline-service",
                                svc, startName, image));
            if (cancelRequested()) break;
        }
        unloadOfflineHive(sys);
    }
    scanOfflineTasks(winDir, rows, L"");
    log.info(format(L"offline-autoruns: %d entries in %s", (int)rows.size(),
                    winDir.c_str()));
    return rows;
}

int setOfflineAutorun(const std::wstring& imageDir, const std::wstring& id,
                      bool enable, bool dryRun, Journal* j, const LogFn& log) {
    std::wstring winDir = offlineWinDir(imageDir);
    if (winDir.empty()) { log.err(L"offline-autoruns: not a Windows image"); return 2; }
    // id forms: offline|task|<relpath> | offline|svc|<name> |
    //           offline|run|<runkey>|<value>
    auto parts = split(id, L'|');
    if (parts.size() < 3 || parts[0] != L"offline") {
        log.err(L"offline-autoruns: bad id " + id);
        return 2;
    }
    std::wstring kind = parts[1];
    if (dryRun) {
        log.info(L"dry-run: would " + std::wstring(enable ? L"enable " : L"disable ") +
                 id + L" in image " + winDir +
                 L" (hive files backed up first; service/driver start staged "
                 L"in the offline hive = takes effect when the image boots, "
                 L"never live)");
        return 0;
    }
    // Backup hive files before any write.
    std::wstring backupDir = dataDir() + L"\\offline-backup-" + nowStamp();
    ensureDir(backupDir);
    for (const wchar_t* hive : {L"SOFTWARE", L"SYSTEM"}) {
        std::wstring src = winDir + L"\\System32\\config\\" + hive;
        CopyFileW(src.c_str(), (backupDir + L"\\" + hive).c_str(), FALSE);
    }
    log.info(L"offline-autoruns: hive backup in " + backupDir);
    runLogStepStart(L"offline.autoruns",
                    (enable ? L"Enable " : L"Disable ") + id, winDir);
    bool ok = false;
    std::wstring status;
    if (kind == L"task") {
        std::wstring rel;
        for (size_t i = 2; i < parts.size(); ++i)
            rel += (i > 2 ? L"|" : L"") + parts[i];
        std::wstring src = winDir + L"\\System32\\Tasks" + rel;
        std::wstring dst = enable
            ? src.substr(0, src.size() - std::wstring(L".AtlasKitDisabled").size())
            : src + L".AtlasKitDisabled";
        if (enable && !iEndsWith(src, L".AtlasKitDisabled")) {
            status = L"task is not disabled";
        } else if (MoveFileExW(src.c_str(), dst.c_str(), MOVEFILE_COPY_ALLOWED)) {
            ok = true;
            status = L"moved " + src + L" -> " + dst;
            if (j) j->add({L"filemove", dst, src, L"", L"offline-autoruns"});
        } else {
            status = L"move failed: " + strerr(GetLastError());
        }
    } else if (kind == L"svc") {
        OfflineHive sys{L"AKOFF_SYS", winDir + L"\\System32\\config\\SYSTEM", false};
        if (!loadOfflineHive(sys, log)) {
            status = L"cannot load SYSTEM hive (admin required)";
        } else {
            std::wstring key = sys.mount + L"\\ControlSet001\\Services\\" + parts[2];
            DWORD start = enable ? 3 : 4;  // manual / disabled, staged in hive
            HKEY k = nullptr;
            if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, key.c_str(), 0,
                              KEY_WRITE | KEY_WOW64_64KEY, &k) == ERROR_SUCCESS) {
                ok = RegSetValueExW(k, L"Start", 0, REG_DWORD, (BYTE*)&start,
                                    sizeof(start)) == ERROR_SUCCESS;
                RegCloseKey(k);
            }
            status = ok ? parts[2] + L" Start=" + std::to_wstring(start) +
                          L" staged in offline SYSTEM hive (next boot of image)"
                        : L"write failed";
            if (ok && j)
                j->add({L"run", L"offline svc " + parts[2], backupDir, L"",
                        L"offline-autoruns"});
            unloadOfflineHive(sys);
        }
    } else if (kind == L"run" && parts.size() >= 4) {
        OfflineHive soft{L"AKOFF_SOFT", winDir + L"\\System32\\config\\SOFTWARE", false};
        if (!loadOfflineHive(soft, log)) {
            status = L"cannot load SOFTWARE hive (admin required)";
        } else {
            std::wstring runKey = parts[2];
            std::wstring value = parts[3];
            bool inDisabled = runKey.find(L"AutorunsDisabled") != std::wstring::npos;
            std::wstring parent = inDisabled
                ? runKey.substr(0, runKey.size() -
                                std::wstring(L"\\AutorunsDisabled").size())
                : runKey;
            std::wstring from = soft.mount + L"\\" +
                (enable ? parent + L"\\AutorunsDisabled" : parent);
            std::wstring to = soft.mount + L"\\" +
                (enable ? parent : parent + L"\\AutorunsDisabled");
            std::wstring data;
            for (auto& v : offlineRegVals(from))
                if (lower(v.first) == lower(value)) data = v.second;
            HKEY kf = nullptr, kt = nullptr;
            if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, to.c_str(), 0, nullptr, 0,
                                KEY_WRITE | KEY_WOW64_64KEY, nullptr, &kt,
                                nullptr) == ERROR_SUCCESS &&
                RegOpenKeyExW(HKEY_LOCAL_MACHINE, from.c_str(), 0,
                              KEY_WRITE | KEY_WOW64_64KEY, &kf) == ERROR_SUCCESS) {
                ok = RegSetValueExW(kt, value.c_str(), 0, REG_SZ,
                        (BYTE*)data.c_str(),
                        (DWORD)((data.size() + 1) * sizeof(wchar_t))) == ERROR_SUCCESS &&
                     RegDeleteValueW(kf, value.c_str()) == ERROR_SUCCESS;
            }
            if (kf) RegCloseKey(kf);
            if (kt) RegCloseKey(kt);
            status = ok ? value + (enable ? L" restored to Run" : L" moved to AutorunsDisabled") +
                          L" in offline SOFTWARE hive"
                        : L"move failed";
            if (ok && j)
                j->add({L"run", L"offline run " + value, backupDir, L"",
                        L"offline-autoruns"});
            unloadOfflineHive(soft);
        }
    } else {
        status = L"unknown offline id kind: " + kind;
    }
    log.info(L"offline-autoruns: " + status);
    runLogStepDone(L"offline.autoruns", ok, 0, status);
    return ok ? 0 : 3;
}

} // namespace ak
