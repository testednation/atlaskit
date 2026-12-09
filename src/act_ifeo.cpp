// IFEO-based disabling: an Image File Execution Options "Debugger" value makes Windows
// launch *another* program instead of the target, which is the supported-by-Windows way
// to keep a component from ever starting (no file deletion, no ownership changes).
//
//   HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\<image>
//     Debugger = systray.exe
//
// Tie the debugger to a harmless stub (systray.exe) so the launch fails quietly instead
// of handing the image to a real debugger. `data=off` removes the value again, which is
// also what undo replays.
#include "atlas.h"
#include "engine.h"

namespace ak {

static const wchar_t* kIfeoRoot =
    L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\";

// Images whose hijack breaks sign-in, the shell or the boot chain. Refused in code.
static const wchar_t* kIfeoNever[] = {
    L"winlogon.exe", L"csrss.exe", L"wininit.exe", L"services.exe", L"lsass.exe", L"smss.exe",
    L"svchost.exe", L"explorer.exe", L"userinit.exe", L"dwm.exe", L"logonui.exe", L"sihost.exe",
    L"taskhostw.exe", L"runtimebroker.exe", L"conhost.exe", L"taskmgr.exe", L"cmd.exe",
    L"powershell.exe", L"regedit.exe", L"control.exe", L"dllhost.exe", L"fontdrvhost.exe",
    L"ctfmon.exe", L"spoolsv.exe", L"searchhost.exe", L"startmenuexperiencehost.exe",
};

std::wstring ifeoKeyPath(const std::wstring& image) {
    return std::wstring(L"HKLM\\") + kIfeoRoot + image;
}

// Normalise whatever the profile wrote ("copilot", "C:\...\Copilot.exe") to "Copilot.exe".
static std::wstring normaliseImage(const std::wstring& raw) {
    std::wstring image = trim(raw);
    size_t slash = image.find_last_of(L'\\');
    if (slash != std::wstring::npos) image = image.substr(slash + 1);
    if (image.empty()) return image;
    if (!iEndsWith(image, L".exe")) image += L".exe";
    return image;
}

static bool imageRefused(const std::wstring& image) {
    for (const wchar_t* n : kIfeoNever)
        if (_wcsicmp(image.c_str(), n) == 0) return true;
    return false;
}

bool execIfeo(const Action& a, Journal& j, std::wstring& status) {
    std::wstring image = normaliseImage(a.procName);
    if (image.empty()) {
        status = L"no image name (set image= in the profile)";
        return false;
    }
    if (imageRefused(image)) {
        status = L"REFUSED: '" + image + L"' is needed to boot, sign in or run the shell";
        return false;
    }

    std::wstring key = ifeoKeyPath(image);
    std::wstring dbg = trim(a.regData);
    bool clear = lower(dbg) == L"off" || lower(dbg) == L"delete" || lower(dbg) == L"none";
    if (!clear && dbg.empty()) dbg = L"systray.exe";

    if (clear) {
        std::wstring st;
        if (!regWrite(key, L"Debugger", L"delete", L"", &j, st)) {
            status = st;
            return false;
        }
        bool present = false;
        regReadString(key, L"Debugger", present);
        status = format(L"IFEO entry for %s removed (Debugger present = %s)", image.c_str(),
                        present ? L"True" : L"False");
        return !present;
    }

    std::wstring st;
    if (!regWrite(key, L"Debugger", L"sz", dbg, &j, st)) {
        status = st;
        return false;
    }
    bool present = false;
    std::wstring now = regReadString(key, L"Debugger", present);
    if (!present || _wcsicmp(now.c_str(), dbg.c_str()) != 0) {
        status = format(L"IFEO write did not stick (reads back '%s')", now.c_str());
        return false;
    }
    status = format(L"%s will not start (IFEO Debugger = %s)", image.c_str(), dbg.c_str());
    return true;
}

} // namespace ak
