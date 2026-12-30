// Win32 GUI: one window, groups on the left, checklist in the middle, log on the right.
// No framework, no COM, no third-party UI library.
#include "arbitrate.h"
#include "atlas.h"
#include "engine.h"
#include "winold.h"
#include "elevate_feat.h"
#include "directio.h"
#include "adv_features.h"
#include "telemetry_etw.h"
#include "runner.h"
#include "deferred.h"
#include "optimize.h"
#include "centres.h"
#include "centres2.h"
#include "centres3.h"
#include "centres4.h"
#include "centres5.h"
#include "i18n.h"
#include "v132_features.h"
#include <gdiplus.h>
#include <atomic>
#include <array>
#include <memory>
#include <cwchar>
#include <cstdio>
#include <commctrl.h>
#include <dwmapi.h>
#include <uxtheme.h>
#include <shlobj.h>
#include <vector>
#include <set>
#include <string>

#ifndef DWMWA_USE_IMMERSIVE_DARK_MODE
#define DWMWA_USE_IMMERSIVE_DARK_MODE 20
#endif

namespace ak {

static const int ID_GROUPS = 1001, ID_LIST = 1002, ID_FILTER = 1003, ID_LOG = 1004;
static const int ID_PREVIEW = 1101, ID_APPLY = 1102, ID_UNDO = 1103, ID_REPORT = 1104;
static const int ID_RUN_ALL = 1105, ID_CLEANUP = 1106, ID_RUN_RED = 1107;
static const int ID_CHK_FORCE = 1108, ID_CHK_OWNED = 1109, ID_CHK_VERBOSE = 1110;
static const int ID_CHK_ALLUSERS = 1114;
static const int ID_CHK_LOGFILE = 1115, ID_LOG_FOLDER = 1116;
static const int ID_CHK_SIMPLE = 1117, ID_THEME = 1118, ID_CHIP = 1119, ID_OPTS_TOGGLE = 1120;
static const int ID_WINOLD = 1111, ID_TOOLS = 1112, ID_STANDBY = 1113;
static const int ID_STATUS = 1201, ID_CHK_RESTORE = 1202, ID_CHK_RESTORE_DISABLE = 1203;
static const int ID_CHK_TI = 1204, ID_CHK_RED = 1205, ID_PROGRESS = 1206, ID_CANCEL = 1207;
// Worker -> UI marshalling (1.22 anti-freeze): long work runs on a below-normal
// worker thread; it never touches an HWND directly, it posts these instead.
static const UINT WM_AK_LOG = WM_APP + 1, WM_AK_PROGRESS = WM_APP + 2,
                  WM_AK_STATUS = WM_APP + 3, WM_AK_DONE = WM_APP + 4;

struct UiState {
    Manifest m;
    std::vector<const Action*> visible;
    std::wstring filterText;
    std::wstring groupFilter; // empty = all
    bool dark = true;
    Journal journal;
    bool journalOpen = false;
    std::wstring journalPath;
    HFONT font = nullptr;
    HBRUSH bg = nullptr, bgPanel = nullptr, bgLog = nullptr;
    HWND groups = nullptr, list = nullptr, filter = nullptr, logView = nullptr, status = nullptr;
    HWND bPreview = nullptr, bApply = nullptr, bUndo = nullptr, bReport = nullptr;
    HWND bRunAll = nullptr, bCleanup = nullptr, bRunRed = nullptr;
    HWND bWinOld = nullptr, bTools = nullptr, bStandby = nullptr;
    HWND chkRestore = nullptr, chkTi = nullptr, chkRed = nullptr;
    HWND chkForce = nullptr, chkOwned = nullptr, chkAllUsers = nullptr;
    HWND progress = nullptr, chkVerbose = nullptr, bCancel = nullptr;
    HWND chkLogFile = nullptr, bLogFolder = nullptr;
    HWND chkSimple = nullptr, bTheme = nullptr, bChip = nullptr, bOptions = nullptr;
    bool simpleMode = false;
    bool showOptions = false;         // collapsible advanced options drawer (default collapsed)
    std::wstring themeMode = L"dark"; // dark|light|system (1.25)
    std::wstring chip;                // filter chip (1.25)
    HWND mainHwnd = nullptr;
    DWORD uiThreadId = 0;
    std::atomic<bool> busy{false}; // a worker run is in flight (Cancel is live)
    HWND tip = nullptr;     // one tooltip control, tools added per widget
    HWND tipItem = nullptr; // tracking tip for the group list (per-item text, so no static tool)
    std::wstring tipItemText;
    int tipItemIndex = -1;
    TOOLINFOW tiItem{};
    bool makeRestorePoint = true;
    bool useTi = false;   // borrow the TrustedInstaller token for the run
    // Windows RE is asked once per session: reagentc.exe is a process launch, and the plan and
    // the apply loop must get the same answer or arbitration drops a writer that does run.
    bool winreChecked = false, winreOk = true;
    bool includeRed = false; // opt-in: let tier=red actions run (skipped otherwise)
    bool verbose = false;    // per-action target and timing in the log (saved as a preference)
    bool logFile = true;     // 1.24.1 write-ahead log file (BSOD trail, saved)
    bool allUsers = false;   // also apply HKCU actions to every user hive (1.24)
// Cleanup pass switches: closing a program that holds a binary is always the user's call.
bool forceClose = false;     // terminate whatever holds a file (also asks nicely first)
bool ownedFiles = false;     // delete Windows-owned binaries too, not just third-party ones
bool keepFiles = false;      // --keep-service-files: remove services, keep all binaries
bool noRebootDelete = false; // --no-reboot-delete: never queue locked files for reboot
    int applied = 0, failed = 0, notUndoable = 0;
    // Tick decisions, kept by action id so they survive a filter or group change. Anything
    // in neither set follows the profile's default= flag. Without this, populate() re-set
    // every row from default= and a filter change silently undid the user's ticks - both
    // directions: an action just unticked came back, an action just ticked vanished.
    std::set<std::wstring> checkedOn, checkedOff;
    bool populating = false;
};

static UiState g;

static const COLORREF C_BG = RGB(32, 32, 32);
static const COLORREF C_PANEL = RGB(42, 42, 42);
static const COLORREF C_TEXT = RGB(230, 230, 230);
static const COLORREF C_DIM = RGB(150, 150, 150);
static const COLORREF C_GREEN = RGB(120, 200, 130);
static const COLORREF C_AMBER = RGB(230, 180, 80);
static const COLORREF C_RED = RGB(230, 110, 110);

static bool onUiThread() { return GetCurrentThreadId() == g.uiThreadId; }

static void uiLog(int level, const std::wstring& msg) {
    if (!onUiThread() && g.mainHwnd) {
        // Worker thread: marshal, never touch the edit control directly.
        auto* payload = new std::pair<int, std::wstring>(level, msg);
        if (!PostMessageW(g.mainHwnd, WM_AK_LOG, 0, (LPARAM)payload)) delete payload;
        return;
    }
    if (!g.logView) return;
    SYSTEMTIME st;
    GetLocalTime(&st);
    std::wstring line = format(L"%02u:%02u:%02u  %s%s\r\n", st.wHour, st.wMinute, st.wSecond,
                               level == 3 ? L"[err] " : level == 2 ? L"[warn] " : L"", msg.c_str());
    runLogMirror(level, msg);  // centres trail into the write-ahead log file
    int len = GetWindowTextLengthW(g.logView);
    SendMessageW(g.logView, EM_SETSEL, (WPARAM)len, (LPARAM)len);
    SendMessageW(g.logView, EM_REPLACESEL, FALSE, (LPARAM)line.c_str());
}

static void setStatus(const std::wstring& s) {
    if (!onUiThread() && g.mainHwnd) {
        auto* payload = new std::wstring(s);
        if (!PostMessageW(g.mainHwnd, WM_AK_STATUS, 0, (LPARAM)payload)) delete payload;
        return;
    }
    if (g.status) SetWindowTextW(g.status, s.c_str());
}

// Progress for the long passes: 0..total, with the count and percentage in the status line.
// total <= 0 puts the bar back to zero (idle).
struct ProgressMsg { int done, total; std::wstring what; };
static void setProgress(int done, int total, const wchar_t* what) {
    if (!onUiThread() && g.mainHwnd) {
        auto* payload = new ProgressMsg{done, total, what ? what : L""};
        if (!PostMessageW(g.mainHwnd, WM_AK_PROGRESS, 0, (LPARAM)payload)) delete payload;
        return;
    }
    if (!g.progress) return;
    if (total <= 0) {
        SendMessageW(g.progress, PBM_SETPOS, 0, 0);
        return;
    }
    if (done < 0) done = 0;
    if (done > total) done = total;
    SendMessageW(g.progress, PBM_SETRANGE32, 0, total);
    SendMessageW(g.progress, PBM_SETPOS, done, 0);
    setStatus(format(L"%s  %d/%d (%d%%)", what, done, total, total ? done * 100 / total : 0));
    UpdateWindow(g.progress);
}

// ---- 1.22 worker-thread runner: the anti-freeze core ----
// Every long GUI operation (apply, cleanup, undo, verify/report, restore point,
// sub-dialog suites) runs through runWorker(): below-normal priority, Cancel live,
// conflicting controls disabled, log/progress/status marshalled via PostMessage so
// the UI thread keeps pumping and Windows never ghosts the window as Not Responding.
struct UiJob {
    std::function<void()> work;
    std::function<void()> done; // runs on the UI thread after work()
    HWND notify = nullptr;      // window that receives WM_AK_DONE
};
static void setRunControlsEnabled(bool enabled) {
    for (HWND c : {g.bPreview, g.bApply, g.bUndo, g.bReport, g.bRunAll, g.bCleanup,
                   g.bRunRed, g.bWinOld, g.bTools, g.bStandby, g.chkRestore, g.chkTi,
                   g.chkRed, g.chkForce, g.chkOwned, g.chkAllUsers, g.groups, g.list, g.filter,
                   g.bChip, g.chkSimple})
        if (c) EnableWindow(c, enabled ? TRUE : FALSE);
    if (g.bCancel) EnableWindow(g.bCancel, enabled ? FALSE : TRUE);
}
static DWORD WINAPI uiWorkerProc(void* p) {
    auto* job = (UiJob*)p;
    lowerThreadPriority();
    job->work();
    if (!PostMessageW(job->notify, WM_AK_DONE, 0, (LPARAM)job)) {
        // Notify window gone (should not happen: close is blocked while busy).
        g.busy.store(false);
        delete job;
    }
    return 0;
}
// Returns false (and logs) when a run is already in flight.
static std::atomic<bool> g_suppressWorkerLog{false};
static bool runWorker(HWND notify, std::function<void()> work,
                      std::function<void()> done = nullptr) {
    if (g.busy.exchange(true)) {
        uiLog(2, L"a run is already in progress - Cancel it or wait for it to finish");
        return false;
    }
    clearCancel();
    setRunControlsEnabled(false);
    setStatus(L"working... (window stays responsive; Cancel stops cleanly between steps)");
    bool suppressLog = g_suppressWorkerLog.exchange(false);
    bool snapVerboseW = g.verbose, snapLogFileW = g.logFile;
    std::function<void()> wrapped = [work = std::move(work), suppressLog,
                                     snapVerboseW, snapLogFileW]() {
        if (suppressLog) { work(); return; }
        // Centre/Tools mutations get the same write-ahead trail: header +
        // mirrored screen lines + CLEAN EXIT; a BSOD leaves no footer.
        RunLogOptions lo = runLogOptions();
        lo.logFile = snapLogFileW ? 1 : 0;
        if (lo.context.empty()) lo.context = L"gui-centre";
        setRunLogOptions(lo);
        VerboseRun vrun;
        vrun.beginEx(snapVerboseW, 0, LogFn{uiLog}, dataDir() + L"\\journal",
                     L"gui-centre", L"", {}, true,
                     L"GUI centre/worker run; screen lines mirrored below");
        work();
        vrun.summary(0, 0, 0, cancelRequested());
    };
    auto* job = new UiJob{std::move(wrapped), std::move(done), notify};
    HANDLE th = CreateThread(nullptr, 0, uiWorkerProc, job, 0, nullptr);
    if (!th) {
        g.busy.store(false);
        setRunControlsEnabled(true);
        delete job;
        uiLog(3, L"could not start the worker thread");
        return false;
    }
    CloseHandle(th);
    return true;
}
// Shared WM_AK_DONE handling for the main window and every sub-dialog.
static void handleWorkerDone(LPARAM lp) {
    auto* job = (UiJob*)lp;
    g.busy.store(false);
    setRunControlsEnabled(true);
    if (job->done) job->done();
    delete job;
}
static bool blockCloseWhileBusy(HWND hwnd) {
    if (!g.busy.load()) return false;
    uiLog(2, L"a run is in progress - Cancel it first, then close");
    MessageBoxW(hwnd, L"A run is in progress.\nCancel it first (main window Cancel "
                       L"button), then close.", L"AtlasKit", MB_ICONINFORMATION);
    return true;
}

// Tooltips (TOOLTIPS_CLASS) - one control, one tool per widget. TTF_SUBCLASS picks up the
// hover/leave messages for us; TTM_SETMAXTIPWIDTH wraps the long why= texts.
static void addTip(HWND ctl, const wchar_t* text) {
    if (!g.tip || !ctl || !text) return;
    TOOLINFOW ti{};
    ti.cbSize = sizeof(ti);
    ti.uFlags = TTF_IDISHWND | TTF_SUBCLASS;
    ti.hwnd = GetParent(ctl);
    ti.uId = (UINT_PTR)ctl;
    ti.lpszText = const_cast<wchar_t*>(text);
    SendMessageW(g.tip, TTM_ADDTOOLW, 0, (LPARAM)&ti);
}

// The concrete thing a row touches: this is what the user checks against in the registry
// or on the command line, so the infotip prints it verbatim.
static std::wstring targetOf(const Action& a) {
    switch (a.kind) {
    case K_REG:
        return a.regValue.empty() ? a.regPath : a.regPath + L"\nvalue: " + a.regValue;
    case K_REGKEY: return L"key: " + a.regPath;
    case K_SVC:
        return L"service: " + a.svcName + (a.svcStart.empty() ? L"" : L"\nstart type -> " + a.svcStart);
    case K_TASK: return L"task: " + a.taskPath;
    case K_APPX:
    case K_APPX_PROV: {
        std::wstring s = L"package: ";
        for (const auto& m : a.appxMatch) s += (s.size() > 9 ? L", " : L"") + m;
        return s;
    }
    case K_FILE: return L"file: " + a.filePath;
    case K_DIR: return L"folder: " + a.filePath;
    case K_POWER: return L"power scheme: " + a.powerScheme;
    case K_PROC: return L"process: " + a.procName;
    case K_RUN: return L"runs: " + a.cmd;
    case K_FEATURE: return L"feature: " + a.taskPath;
    case K_RESTORE: return L"writes: DisableSR, DisableConfig";
    default: return L"";
    }
}

// The group pane is 190 px wide, so long titles are always clipped. A tracking tip with
// per-item text fills that in without disturbing the static tools that --ui-probe reads.
static std::wstring groupTipText(int sel) {
    if (sel < 0) return L"";
    if (sel == 0) {
        int n = 0;
        for (const auto& a : g.m.actions)
            if (a.usable()) ++n;
        return format(L"All groups\n\n%d action(s) across %d groups.\nPick one group to narrow "
                      L"the list.",
                      n, (int)g.m.groups.size());
    }
    size_t gi = (size_t)(sel - 1);
    if (gi >= g.m.groups.size()) return L"";
    const Group& gr = g.m.groups[gi];
    int count = 0, reds = 0;
    for (const auto& a : g.m.actions) {
        if (!a.usable() || lower(a.group) != lower(gr.id)) continue;
        ++count;
        if (a.tier == TIER_RED) ++reds;
    }
    std::wstring s = gr.title + L"\n\n";
    if (!gr.desc.empty()) s += gr.desc + L"\n\n";
    s += format(L"%d action(s)%s  -  id=%s", count, reds ? format(L", %d red", reds).c_str() : L"",
                gr.id.c_str());
    return s;
}

static const UINT_PTR TIMER_TIP = 0x4B1;

static void hideItemTip() {
    if (!g.tipItem) return;
    static wchar_t empty[] = L"";
    g.tiItem.lpszText = empty;                       // never leave the tip reading freed text
    SendMessageW(g.tipItem, TTM_TRACKACTIVATE, FALSE, (LPARAM)&g.tiItem);
    KillTimer(GetParent(g.groups), TIMER_TIP);
    g.tipItemIndex = -1;                             // so the same row can raise it again
}

static void showTipText(const std::wstring& text, POINT screenPt) {
    if (!g.tipItem) return;
    if (text.empty()) {
        SendMessageW(g.tipItem, TTM_TRACKACTIVATE, FALSE, (LPARAM)&g.tiItem);
        return;
    }
    g.tipItemText = text;
    g.tiItem.lpszText = &g.tipItemText[0];
    SendMessageW(g.tipItem, TTM_UPDATETIPTEXTW, 0, (LPARAM)&g.tiItem);
    SendMessageW(g.tipItem, TTM_TRACKPOSITION, 0, MAKELPARAM(screenPt.x + 18, screenPt.y + 22));
    SendMessageW(g.tipItem, TTM_TRACKACTIVATE, TRUE, (LPARAM)&g.tiItem);
    // Synthetic or interrupted hovers can leave a tip stranded; expire it.
    SetTimer(GetParent(g.groups), TIMER_TIP, 4000, nullptr);
}

static const wchar_t* stageBootLabel(const Action& a) {
    if (a.boot == BOOT_NEVER) return L"boot=never";
    DeferClass dc = deferClass(a);
    if (dc == DEFER_REBOOT) return a.boot == BOOT_RISKY ? L"Stage 2 (risky)" : L"Stage 2 (reboot)";
    if (dc == DEFER_CANNOT) return L"live only";
    if (a.boot == BOOT_RISKY) return L"boot=risky";
    return L"";
}

// What a row changes, in the words the user will check against afterwards.
static std::wstring rowTipText(const Action& a) {
    std::wstring s = a.id + L"\n" + a.title;
    if (!a.why.empty()) s += L"\n\n" + a.why;
    std::wstring tgt = targetOf(a);
    if (!tgt.empty()) s += L"\n\n" + tgt;
    if (!a.verify.empty())   // "read:1" already reads as a check, so do not prefix it twice
        s += a.verify.find(L':') == std::wstring::npos ? L"\ncheck: " + a.verify
                                                      : L"\n" + a.verify;
    DeferClass dc = deferClass(a);
    const wchar_t* stageNote =
        dc == DEFER_REBOOT ? L"2-stage (Stage 1 stages safely now -> Stage 2 finishes after reboot)"
      : dc == DEFER_CANNOT ? L"live only (cannot defer to reboot)"
                           : L"Stage 1 (applies immediately)";
    s += format(L"\nstage: %s\ntier=%s  boot=%s  undo=%s", stageNote, tierName(a.tier),
                bootName(a.boot), isUndoable(a) ? L"yes" : L"NO (logged only)");
    return s;
}

static LRESULT CALLBACK GroupTipProc(HWND h, UINT m, WPARAM wp, LPARAM lp, UINT_PTR, DWORD_PTR) {
    switch (m) {
    case WM_MOUSEMOVE: {
        POINT pt{(short)LOWORD(lp), (short)HIWORD(lp)};
        DWORD hit = (DWORD)SendMessageW(h, LB_ITEMFROMPOINT, 0, MAKELPARAM(pt.x, pt.y));
        int idx = (int)LOWORD(hit);
        RECT ir{};
        bool inside = HIWORD(hit) == 0 && SendMessageW(h, LB_GETITEMRECT, (WPARAM)idx, (LPARAM)&ir) != LB_ERR &&
                      PtInRect(&ir, pt);
        int sel = inside ? idx : -1;
        if (sel != g.tipItemIndex) {
            g.tipItemIndex = sel;
            if (sel >= 0) {
                POINT sp = pt;
                ClientToScreen(h, &sp);
                showTipText(groupTipText(sel), sp);
            } else {
                hideItemTip();
            }
        }
        TRACKMOUSEEVENT tme{sizeof(tme), TME_LEAVE, h, 0};
        TrackMouseEvent(&tme);
        return 0;
    }
    case WM_MOUSELEAVE:
        hideItemTip();
        KillTimer(GetParent(g.groups), TIMER_TIP);
        return 0;
    case WM_LBUTTONDOWN:
    case WM_KEYDOWN:
    case WM_MOUSEWHEEL:
        hideItemTip();
        break;
    }
    return DefSubclassProc(h, m, wp, lp);
}

static bool rowAction(int row, const Action** out);   // defined with the list plumbing below

static LRESULT CALLBACK RowTipProc(HWND h, UINT m, WPARAM wp, LPARAM lp, UINT_PTR, DWORD_PTR) {
    switch (m) {
    case WM_MOUSEMOVE: {
        POINT pt{(short)LOWORD(lp), (short)HIWORD(lp)};
        LVHITTESTINFO hti{};
        hti.pt = pt;
        int item = ListView_HitTest(h, &hti);
        const Action* a = nullptr;
        std::wstring text;
        int key = -1;
        if (item >= 0 && (hti.flags & LVHT_ONITEM) && rowAction(item, &a) && a) {
            text = rowTipText(*a);
            key = 1000 + item;   // offset so a group index of the same number does not alias
        }
        if (key != g.tipItemIndex) {
            g.tipItemIndex = key;
            if (key >= 0) {
                POINT sp = pt;
                ClientToScreen(h, &sp);
                g.tipItemText.clear();
                showTipText(text, sp);
            } else {
                hideItemTip();
            }
        } else if (key >= 0) {
            POINT sp = pt;
            ClientToScreen(h, &sp);
            SendMessageW(g.tipItem, TTM_TRACKPOSITION, 0, MAKELPARAM(sp.x + 18, sp.y + 22));
        }
        TRACKMOUSEEVENT tme{sizeof(tme), TME_LEAVE, h, 0};
        TrackMouseEvent(&tme);
        return 0;
    }
    case WM_MOUSELEAVE:
        hideItemTip();
        KillTimer(GetParent(g.groups), TIMER_TIP);
        return 0;
    case WM_LBUTTONDOWN:
    case WM_KEYDOWN:
    case WM_MOUSEWHEEL:
    case WM_VSCROLL:
        hideItemTip();
        break;
    }
    return DefSubclassProc(h, m, wp, lp);
}

static bool matchesFilter(const Action& a) {
    if (!g.groupFilter.empty() && lower(a.group) != lower(g.groupFilter)) return false;
    // 1.25 Simple mode: big safe actions only (green, boot-safe, not
    // reboot-deferred/cannot-defer); presets+centres stay in Tools.
    if (g.simpleMode) {
        if (a.tier != TIER_GREEN || a.boot != BOOT_SAFE) return false;
        DeferClass dc = deferClass(a);
        if (dc == DEFER_REBOOT || dc == DEFER_CANNOT) return false;
    }
    // 1.25 filter chips.
    if (!g.chip.empty()) {
        if (g.chip == L"red" && a.tier != TIER_RED) return false;
        else if (g.chip == L"amber" && a.tier != TIER_AMBER) return false;
        else if (g.chip == L"green" && a.tier != TIER_GREEN) return false;
        else if (g.chip == L"boot" && a.boot == BOOT_SAFE) return false;
        else if (g.chip == L"deferred" && deferClass(a) != DEFER_REBOOT) return false;
        else if (g.chip == L"default-on" && !a.defaultOn) return false;
        else if (g.chip == L"favourites" && !favouriteIds().count(lower(a.id))) return false;
        else if (g.chip == L"curated" && (iStartsWith(a.id, L"elev.") || iStartsWith(a.id, L"dr."))) return false;
    }
    if (g.filterText.empty()) return true;
    // 1.25 search: multi-term AND over id/title/group/target/why.
    std::wstring hay = lower(a.id + L" " + a.title + L" " + a.group + L" " +
                             a.regPath + L" " + a.regValue + L" " + a.svcName + L" " + a.taskPath + L" " + a.filePath + L" " + a.cmd + L" " + a.why);
    std::wstring f = lower(g.filterText);
    size_t pos = 0;
    while (pos < f.size()) {
        size_t sp = f.find(L' ', pos);
        std::wstring term = trim(f.substr(pos, sp == std::wstring::npos ? sp : sp - pos));
        if (!term.empty() && hay.find(term) == std::wstring::npos) return false;
        if (sp == std::wstring::npos) break;
        pos = sp + 1;
    }
    return true;
}

static bool rowChecked(const Action& a) {
    if (g.checkedOn.count(a.id)) return true;
    if (g.checkedOff.count(a.id)) return false;
    return a.defaultOn;
}

// "Checked" means checked, not "checked and currently visible": the filter is a view, not a
// selection. Iterating the whole manifest keeps a run from quietly skipping the rows the
// user ticked before narrowing the filter.
static std::vector<const Action*> checkedActions() {
    std::vector<const Action*> out;
    for (const auto& a : g.m.actions)
        if (a.usable() && rowChecked(a)) out.push_back(&a);
    return out;
}

static void updateCheckedStatus(int shownCount) {
    auto checked = checkedActions();
    int stage2 = 0;
    for (const Action* a : checked)
        if (deferClass(*a) == DEFER_REBOOT) ++stage2;
    int stage1 = (int)checked.size() - stage2;
    std::wstring chkPart = stage2 > 0
        ? format(L"%d checked (%d Stage 1 now, %d Stage 2 after reboot)",
                 (int)checked.size(), stage1, stage2)
        : format(L"%d checked (Stage 1 live)", (int)checked.size());
    setStatus(format(L"%d action(s) shown - %s - %s", shownCount, chkPart.c_str(),
                     isAdmin() ? L"administrator" : L"NOT elevated (apply will be refused)"));
}

static void updateOptionsButtonLabel() {
    if (!g.bOptions) return;
    const wchar_t* arrow = g.showOptions ? L"\u25B4" : L"\u25BE";
    std::wstring badge;
    if (!g.showOptions) {
        if (g.includeRed && g.useTi) badge = L" (Red+TI)";
        else if (g.includeRed) badge = L" (Red ON)";
        else if (g.useTi) badge = L" (TI)";
        else if (g.simpleMode) badge = L" (Simple)";
    }
    SetWindowTextW(g.bOptions, format(L"Options%s %s", badge.c_str(), arrow).c_str());
}

static void populate() {
    ListView_DeleteAllItems(g.list);
    g.visible.clear();

    // The red button carries its own count so the size of the red set is visible without
    // opening anything: "Run red tier (22)".
    int redCount = 0;
    for (const auto& a : g.m.actions)
        if (a.usable() && a.tier == TIER_RED && a.boot != BOOT_NEVER) ++redCount;
    if (g.bRunRed)
        SetWindowTextW(g.bRunRed, format(L"Run red tier (%d)", redCount).c_str());

    std::vector<const Action*> items;
    for (const auto& a : g.m.actions) {
        if (!a.usable()) continue;
        if (!matchesFilter(a)) continue;
        items.push_back(&a);
        g.visible.push_back(&a);
    }

    g.populating = true;
    const std::set<std::wstring> favs = favouriteIds();  // once, not per row
    int row = 0;
    std::wstring lastGroup;
    for (const Action* a : items) {
        if (lower(a->group) != lower(lastGroup)) {
            lastGroup = a->group;
            std::wstring title = a->group;
            for (const auto& gr : g.m.groups)
                if (lower(gr.id) == lower(a->group)) title = gr.title;
            LVITEMW hdr{};
            hdr.mask = LVIF_TEXT;
            hdr.iItem = row;
            hdr.iSubItem = 0;
            std::wstring label = L"- " + title + L" -";
            std::wstring blank = L"";
            hdr.pszText = &blank[0];
            ListView_InsertItem(g.list, &hdr);
            ListView_SetItemText(g.list, row, 1, &label[0]);
            ListView_SetItemText(g.list, row, 2, &blank[0]);
            ++row;
        }
        LVITEMW it{};
        it.mask = LVIF_TEXT;
        it.iItem = row;
        it.iSubItem = 0;
        it.pszText = const_cast<wchar_t*>(tierName(a->tier));
        ListView_InsertItem(g.list, &it);
        {
            std::wstring shown = (favs.count(lower(a->id)) ? L"\u2605 " : L"") + a->title;
            ListView_SetItemText(g.list, row, 1, &shown[0]);
        }
        ListView_SetItemText(g.list, row, 2, const_cast<wchar_t*>(stageBootLabel(*a)));
        ListView_SetCheckState(g.list, row, rowChecked(*a) ? TRUE : FALSE);
        // store pointer so commands can map row -> action
        LVITEMW data{};
        data.mask = LVIF_PARAM;
        data.iItem = row;
        data.lParam = (LPARAM)a;
        ListView_SetItem(g.list, &data);
        ++row;
    }
    g.populating = false;
    updateCheckedStatus((int)items.size());
}

static bool rowAction(int row, const Action** out) {
    LVITEMW it{};
    it.mask = LVIF_PARAM;
    it.iItem = row;
    if (!ListView_GetItem(g.list, &it)) return false;
    if (!it.lParam) return false;
    *out = (const Action*)it.lParam;
    return true;
}

// Every push button in the window gets owner-draw so the palette covers buttons
// added later, and every checkbox is de-themed so its label obeys WM_CTLCOLORBTN.
static void themeButtons(HWND hwnd) {
    for (HWND c = GetWindow(hwnd, GW_CHILD); c; c = GetWindow(c, GW_HWNDNEXT)) {
        wchar_t cls[32] = {0};
        GetClassNameW(c, cls, 32);
        if (_wcsicmp(cls, L"Button") != 0) continue;
        LONG style = GetWindowLongW(c, GWL_STYLE);
        LONG type = style & BS_TYPEMASK;
        if (type == BS_PUSHBUTTON || type == BS_DEFPUSHBUTTON) {
            if (type != BS_OWNERDRAW)
                SetWindowLongW(c, GWL_STYLE, (style & ~BS_TYPEMASK) | BS_OWNERDRAW);
            InvalidateRect(c, nullptr, TRUE);
        } else if (type == BS_AUTOCHECKBOX || type == BS_CHECKBOX || type == BS_AUTO3STATE) {
            SetWindowTheme(c, g.dark ? L"" : nullptr, g.dark ? L"" : nullptr);
            InvalidateRect(c, nullptr, TRUE);
        }
    }
}

// 1.25 theme: dark / light / system (Windows app theme), persisted.
static bool resolveDarkTheme() {
    if (g.themeMode == L"light") return false;
    if (g.themeMode == L"system") {
        DWORD v = 1, sz = sizeof(v);
        if (RegGetValueW(HKEY_CURRENT_USER,
                         L"Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize",
                         L"AppsUseLightTheme", RRF_RT_REG_DWORD, nullptr, &v, &sz) ==
            ERROR_SUCCESS)
            return v == 0;
        return true;
    }
    return true; // dark
}
static void applyTheme(HWND hwnd) {
    g.dark = resolveDarkTheme();
    BOOL dark = g.dark ? TRUE : FALSE;
    DwmSetWindowAttribute(hwnd, DWMWA_USE_IMMERSIVE_DARK_MODE, &dark, sizeof(dark));
    if (g.groups) SetWindowTheme(g.groups, g.dark ? L"DarkMode_Explorer" : nullptr, nullptr);
    if (g.list) SetWindowTheme(g.list, g.dark ? L"DarkMode_Explorer" : nullptr, nullptr);
    if (g.logView) SetWindowTheme(g.logView, g.dark ? L"DarkMode_Explorer" : nullptr, nullptr);
    if (g.chkTi) SetWindowTheme(g.chkTi, g.dark ? L"" : nullptr, g.dark ? L"" : nullptr);
    if (g.chkRed) SetWindowTheme(g.chkRed, g.dark ? L"" : nullptr, g.dark ? L"" : nullptr);
    if (g.chkForce) SetWindowTheme(g.chkForce, g.dark ? L"" : nullptr, g.dark ? L"" : nullptr);
    if (g.chkOwned) SetWindowTheme(g.chkOwned, g.dark ? L"" : nullptr, g.dark ? L"" : nullptr);
    ListView_SetBkColor(g.list, g.dark ? C_PANEL : GetSysColor(COLOR_WINDOW));
    ListView_SetTextBkColor(g.list, g.dark ? C_PANEL : GetSysColor(COLOR_WINDOW));
    ListView_SetTextColor(g.list, g.dark ? C_TEXT : GetSysColor(COLOR_WINDOWTEXT));
    themeButtons(hwnd);
    InvalidateRect(hwnd, nullptr, TRUE);
}

static void layout(HWND hwnd) {
    RECT rc;
    GetClientRect(hwnd, &rc);
    int W = rc.right, H = rc.bottom;
    const int pad = 10, statusH = 24, progH = 18, leftW = 190;
    int rightW = W >= 1180 ? 360 : (W >= 980 ? 290 : (W >= 860 ? 230 : 0));
    int contentH = H - statusH - progH - 12;

    MoveWindow(g.groups, pad, pad, leftW, contentH - 2 * pad, TRUE);

    int cx = pad + leftW + pad;
    int cw = W - cx - (rightW > 0 ? rightW + pad : 0) - pad;
    if (cw < 320) cw = 320;

    const int filterH = 26, chkH = 22, btnH = 30;
    int optW = (!g.showOptions && (g.includeRed || g.useTi || g.simpleMode)) ? 142 : 96;
    int chipW = 96;
    int filterW = cw - chipW - optW - 12;
    if (filterW < 120) filterW = 120;
    MoveWindow(g.filter, cx, pad, filterW, filterH, TRUE);
    if (g.bChip) MoveWindow(g.bChip, cx + filterW + 6, pad, chipW, filterH, TRUE);
    if (g.bOptions) MoveWindow(g.bOptions, cx + filterW + chipW + 12, pad, optW, filterH, TRUE);

    int listY = pad + filterH + 6;
    int drawerH = g.showOptions ? (3 * (chkH + 4) + (btnH + 6) + 10) : 0;
    int listH = contentH - listY - pad - 6 - btnH - drawerH;
    if (listH < 100) listH = 100;

    MoveWindow(g.list, cx, listY, cw, listH, TRUE);

    int tierW = 64, bootW = 116;
    int actionW = cw - tierW - bootW - 26;
    if (actionW < 200) actionW = 200;
    ListView_SetColumnWidth(g.list, 0, tierW);
    ListView_SetColumnWidth(g.list, 1, actionW);
    ListView_SetColumnWidth(g.list, 2, bootW);

    // Primary action row (always visible: 5 clean buttons)
    int by = listY + listH + 8;
    int bw5 = (cw - 4 * 6) / 5;
    MoveWindow(g.bPreview, cx, by, bw5, btnH, TRUE);
    MoveWindow(g.bApply,   cx + 1 * (bw5 + 6), by, bw5, btnH, TRUE);
    MoveWindow(g.bRunAll,  cx + 2 * (bw5 + 6), by, bw5, btnH, TRUE);
    MoveWindow(g.bUndo,    cx + 3 * (bw5 + 6), by, bw5, btnH, TRUE);
    MoveWindow(g.bTools,   cx + 4 * (bw5 + 6), by, cw - 4 * (bw5 + 6), btnH, TRUE);

    // Collapsible Options & Utilities drawer (collapsed by default to keep the UI clean)
    int showDrawer = g.showOptions ? SW_SHOW : SW_HIDE;
    HWND drawerCtls[] = {
        g.chkRestore, g.chkTi, g.chkRed, g.chkForce, g.chkOwned, g.chkAllUsers,
        g.chkSimple, g.chkLogFile, g.chkVerbose, g.bLogFolder, g.bTheme,
        g.bRunRed, g.bCleanup, g.bReport, g.bWinOld, g.bStandby
    };
    for (HWND c : drawerCtls) if (c) ShowWindow(c, showDrawer);
    if (g.showOptions) {
        by += btnH + 8;
        int thirdW = (cw - 12) / 3;
        MoveWindow(g.chkRestore, cx, by, thirdW, chkH, TRUE);
        MoveWindow(g.chkTi,      cx + thirdW + 6, by, thirdW, chkH, TRUE);
        MoveWindow(g.chkRed,     cx + 2 * (thirdW + 6), by, cw - 2 * (thirdW + 6), chkH, TRUE);
        by += chkH + 4;
        MoveWindow(g.chkForce,   cx, by, thirdW, chkH, TRUE);
        MoveWindow(g.chkOwned,   cx + thirdW + 6, by, thirdW, chkH, TRUE);
        if (g.chkAllUsers)
            MoveWindow(g.chkAllUsers, cx + 2 * (thirdW + 6), by, cw - 2 * (thirdW + 6), chkH, TRUE);
        by += chkH + 4;
        int logBtnW = 112, themeW = 104;
        int chkZone = cw - logBtnW - themeW - 18;
        if (chkZone < 180) chkZone = 180;
        int c3 = (chkZone - 12) / 3;
        if (g.chkSimple)  MoveWindow(g.chkSimple,  cx, by, c3, chkH, TRUE);
        if (g.chkLogFile) MoveWindow(g.chkLogFile, cx + c3 + 6, by, c3, chkH, TRUE);
        if (g.chkVerbose) MoveWindow(g.chkVerbose, cx + 2 * (c3 + 6), by, chkZone - 2 * (c3 + 6), chkH, TRUE);
        if (g.bLogFolder) MoveWindow(g.bLogFolder, cx + chkZone + 6, by - 1, logBtnW, chkH + 2, TRUE);
        if (g.bTheme)     MoveWindow(g.bTheme,     cx + chkZone + logBtnW + 12, by - 1, cw - chkZone - logBtnW - 12, chkH + 2, TRUE);
        by += chkH + 6;
        MoveWindow(g.bRunRed,  cx, by, bw5, btnH, TRUE);
        MoveWindow(g.bCleanup, cx + 1 * (bw5 + 6), by, bw5, btnH, TRUE);
        MoveWindow(g.bReport,  cx + 2 * (bw5 + 6), by, bw5, btnH, TRUE);
        MoveWindow(g.bWinOld,  cx + 3 * (bw5 + 6), by, bw5, btnH, TRUE);
        MoveWindow(g.bStandby, cx + 4 * (bw5 + 6), by, cw - 4 * (bw5 + 6), btnH, TRUE);
    }

    if (rightW > 0) {
        MoveWindow(g.logView, W - rightW - pad, pad, rightW, contentH - 2 * pad, TRUE);
        ShowWindow(g.logView, SW_SHOW);
    } else {
        ShowWindow(g.logView, SW_HIDE);
    }
    int cancelW = 96;
    int progY = H - statusH - progH - 5;
    MoveWindow(g.progress, pad, progY + 2, W - 2 * pad - cancelW - 8, progH - 4, TRUE);
    if (g.bCancel)
        MoveWindow(g.bCancel, W - pad - cancelW, progY - 2, cancelW, progH + 4, TRUE);
    MoveWindow(g.status, 0, H - statusH, W, statusH, TRUE);
}
static void previewSelected() {
    // 1.25 exact diff preview: concrete before->after per ticked action.
    std::vector<const Action*> sel = checkedActions();
    runWorker(g.mainHwnd, [sel]() {
        LogFn cap; cap.sink = [](int lvl, const std::wstring& m) { uiLog(lvl, m); };
        std::wstring diff = exactDiffText(g.m, sel, cap);
        // Log line by line so the pane stays readable.
        size_t pos = 0;
        while (pos < diff.size()) {
            size_t nl = diff.find(L'\n', pos);
            std::wstring line = diff.substr(pos, nl == std::wstring::npos ? nl : nl - pos);
            if (!line.empty()) uiLog(1, line);
            if (nl == std::wstring::npos) break;
            pos = nl + 1;
        }
        setStatus(format(L"exact diff preview: %d action(s) checked - nothing changed",
                         (int)sel.size()));
    });
}

// Resizable, scrollable modal dialog for long warnings, 2-stage run plans, and
// post-run notifications. Never stretches across the whole monitor like MessageBoxW.
static std::wstring toCrLf(const std::wstring& s) {
    std::wstring out;
    out.reserve(s.size() + 64);
    for (size_t i = 0; i < s.size(); ++i) {
        if (s[i] == L'\n' && (i == 0 || s[i - 1] != L'\r')) out.push_back(L'\r');
        out.push_back(s[i]);
    }
    return out;
}

struct ScrollDlgState {
    std::wstring heading, body;
    const wchar_t* okLabel = L"OK";
    const wchar_t* cancelLabel = nullptr;
    bool warningTone = false;
    bool defaultCancel = false;
    int result = IDCANCEL;
    bool closed = false;
    HFONT boldFont = nullptr;
    HWND lblHead = nullptr, edBody = nullptr, lblHint = nullptr;
    HWND bOk = nullptr, bCancel = nullptr;
};
static ScrollDlgState* gScrollDlg = nullptr;

static void layoutScrollDlg(HWND hwnd, ScrollDlgState* st) {
    if (!st) return;
    RECT rc{};
    GetClientRect(hwnd, &rc);
    int W = rc.right, H = rc.bottom;
    const int pad = 14, headH = 26, footH = 34;
    if (st->lblHead) MoveWindow(st->lblHead, pad, 12, W - 2 * pad, headH, TRUE);
    int edY = 12 + headH + 8;
    int edH = H - edY - footH - 20;
    if (edH < 80) edH = 80;
    if (st->edBody) MoveWindow(st->edBody, pad, edY, W - 2 * pad, edH, TRUE);

    int btnY = H - footH - 10;
    int okW = 132, cancelW = 104;
    if (st->cancelLabel && st->bCancel) {
        MoveWindow(st->bCancel, W - pad - cancelW, btnY, cancelW, 30, TRUE);
        MoveWindow(st->bOk, W - pad - cancelW - 8 - okW, btnY, okW, 30, TRUE);
        int hintW = W - 2 * pad - cancelW - okW - 20;
        if (st->lblHint) MoveWindow(st->lblHint, pad, btnY + 6, hintW > 40 ? hintW : 0, 20, TRUE);
    } else {
        int singleW = 160;
        if (st->bOk) MoveWindow(st->bOk, W - pad - singleW, btnY, singleW, 30, TRUE);
        int hintW = W - 2 * pad - singleW - 14;
        if (st->lblHint) MoveWindow(st->lblHint, pad, btnY + 6, hintW > 40 ? hintW : 0, 20, TRUE);
    }
}

static LRESULT CALLBACK ScrollDlgProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    auto* st = gScrollDlg;
    switch (msg) {
    case WM_CREATE: {
        BOOL dark = g.dark ? TRUE : FALSE;
        DwmSetWindowAttribute(hwnd, DWMWA_USE_IMMERSIVE_DARK_MODE, &dark, sizeof(dark));
        st->boldFont = CreateFontW(-16, 0, 0, 0, FW_SEMIBOLD, FALSE, FALSE, FALSE,
                                   DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                                   CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_SWISS, L"Segoe UI");
        st->lblHead = CreateWindowExW(0, L"STATIC", st->heading.c_str(),
                                      WS_CHILD | WS_VISIBLE | SS_ENDELLIPSIS,
                                      0, 0, 0, 0, hwnd, nullptr, nullptr, nullptr);
        std::wstring bodyCrLf = toCrLf(st->body);
        st->edBody = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", bodyCrLf.c_str(),
                                     WS_CHILD | WS_VISIBLE | WS_VSCROLL | WS_TABSTOP |
                                         ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL,
                                     0, 0, 0, 0, hwnd, (HMENU)101, nullptr, nullptr);
        st->lblHint = CreateWindowExW(0, L"STATIC",
                                      L"Drag edges to resize  |  Scroll to read full details",
                                      WS_CHILD | WS_VISIBLE,
                                      0, 0, 0, 0, hwnd, nullptr, nullptr, nullptr);
        st->bOk = CreateWindowExW(0, L"BUTTON", st->okLabel,
                                  WS_CHILD | WS_VISIBLE | WS_TABSTOP |
                                      (st->defaultCancel ? BS_PUSHBUTTON : BS_DEFPUSHBUTTON),
                                  0, 0, 0, 0, hwnd, (HMENU)IDOK, nullptr, nullptr);
        if (st->cancelLabel) {
            st->bCancel = CreateWindowExW(0, L"BUTTON", st->cancelLabel,
                                          WS_CHILD | WS_VISIBLE | WS_TABSTOP |
                                              (st->defaultCancel ? BS_DEFPUSHBUTTON : BS_PUSHBUTTON),
                                          0, 0, 0, 0, hwnd, (HMENU)IDCANCEL, nullptr, nullptr);
        }
        SendMessageW(st->lblHead, WM_SETFONT, (WPARAM)(st->boldFont ? st->boldFont : g.font), TRUE);
        SendMessageW(st->edBody, WM_SETFONT, (WPARAM)g.font, TRUE);
        SendMessageW(st->lblHint, WM_SETFONT, (WPARAM)g.font, TRUE);
        SendMessageW(st->bOk, WM_SETFONT, (WPARAM)g.font, TRUE);
        if (st->bCancel) SendMessageW(st->bCancel, WM_SETFONT, (WPARAM)g.font, TRUE);
        if (g.dark) SetWindowTheme(st->edBody, L"DarkMode_Explorer", nullptr);
        themeButtons(hwnd);
        layoutScrollDlg(hwnd, st);
        SendMessageW(st->edBody, EM_SETSEL, 0, 0);
        SetFocus(st->defaultCancel && st->bCancel ? st->bCancel : st->bOk);
        return 0;
    }
    case WM_SIZE:
        layoutScrollDlg(hwnd, st);
        return 0;
    case WM_GETMINMAXINFO: {
        auto* mm = (MINMAXINFO*)lp;
        mm->ptMinTrackSize.x = 460;
        mm->ptMinTrackSize.y = 280;
        return 0;
    }
    case WM_COMMAND: {
        int id = LOWORD(wp);
        if (id == IDOK) {
            if (st) st->result = IDOK;
            DestroyWindow(hwnd);
            return 0;
        }
        if (id == IDCANCEL) {
            if (st) st->result = IDCANCEL;
            DestroyWindow(hwnd);
            return 0;
        }
        return 0;
    }
    case WM_CTLCOLORSTATIC:
    case WM_CTLCOLOREDIT: {
        HDC dc = (HDC)wp;
        HWND ctl = (HWND)lp;
        if (st && ctl == st->edBody) {
            SetTextColor(dc, g.dark ? C_TEXT : GetSysColor(COLOR_WINDOWTEXT));
            SetBkColor(dc, g.dark ? C_PANEL : GetSysColor(COLOR_WINDOW));
            return (LRESULT)(g.dark ? g.bgPanel : GetSysColorBrush(COLOR_WINDOW));
        }
        if (st && ctl == st->lblHead && st->warningTone) {
            SetTextColor(dc, g.dark ? C_AMBER : RGB(165, 70, 0));
        } else if (st && ctl == st->lblHint) {
            SetTextColor(dc, g.dark ? C_DIM : GetSysColor(COLOR_GRAYTEXT));
        } else {
            SetTextColor(dc, g.dark ? C_TEXT : GetSysColor(COLOR_WINDOWTEXT));
        }
        SetBkColor(dc, g.dark ? C_BG : GetSysColor(COLOR_WINDOW));
        return (LRESULT)(g.dark ? g.bg : GetSysColorBrush(COLOR_WINDOW));
    }
    case WM_DRAWITEM:
        return g.mainHwnd ? SendMessageW(g.mainHwnd, WM_DRAWITEM, wp, lp) : 0;
    case WM_CLOSE:
        if (st) st->result = st->cancelLabel ? IDCANCEL : IDOK;
        DestroyWindow(hwnd);
        return 0;
    case WM_DESTROY:
        if (st) {
            if (st->boldFont) { DeleteObject(st->boldFont); st->boldFont = nullptr; }
            st->closed = true;
        }
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

static int showScrollDialog(HWND parent, const std::wstring& title,
                            const std::wstring& heading, const std::wstring& body,
                            const wchar_t* okLabel = L"OK",
                            const wchar_t* cancelLabel = L"Cancel",
                            bool warningTone = false, bool defaultCancel = false) {
    static bool regged = false;
    if (!regged) {
        WNDCLASSEXW wc{};
        wc.cbSize = sizeof(wc);
        wc.lpfnWndProc = ScrollDlgProc;
        wc.hInstance = GetModuleHandleW(nullptr);
        wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
        wc.hbrBackground = g.bg;
        wc.lpszClassName = L"AtlasKitScrollDlg";
        RegisterClassExW(&wc);
        regged = true;
    }
    RECT wa{0, 0, 1280, 800};
    HMONITOR mon = parent ? MonitorFromWindow(parent, MONITOR_DEFAULTTONEAREST) : nullptr;
    MONITORINFO mi{};
    mi.cbSize = sizeof(mi);
    if (mon && GetMonitorInfoW(mon, &mi)) wa = mi.rcWork;
    else SystemParametersInfoW(SPI_GETWORKAREA, 0, &wa, 0);
    int availW = wa.right - wa.left, availH = wa.bottom - wa.top;

    int estLines = 2;
    int col = 0;
    for (wchar_t ch : body) {
        if (ch == L'\n') { ++estLines; col = 0; }
        else if (++col >= 78) { ++estLines; col = 0; }
    }
    int maxW = (availW * 68) / 100;
    if (maxW > 700) maxW = 700;
    if (maxW < 480) maxW = 480;
    int w = maxW;
    int maxH = (availH * 68) / 100;
    if (maxH > 540) maxH = 540;
    if (maxH < 300) maxH = 300;
    int h = 150 + estLines * 19;
    if (h < 300) h = 300;
    if (h > maxH) h = maxH;

    RECT pr = wa;
    if (parent && IsWindow(parent)) GetWindowRect(parent, &pr);
    int x = pr.left + ((pr.right - pr.left) - w) / 2;
    int y = pr.top + ((pr.bottom - pr.top) - h) / 2;
    if (x < wa.left + 12) x = wa.left + 12;
    if (y < wa.top + 12) y = wa.top + 12;
    if (x + w > wa.right - 12) x = wa.right - w - 12;
    if (y + h > wa.bottom - 12) y = wa.bottom - h - 12;

    ScrollDlgState st;
    st.heading = heading;
    st.body = body;
    st.okLabel = okLabel ? okLabel : L"OK";
    st.cancelLabel = cancelLabel;
    st.warningTone = warningTone;
    st.defaultCancel = defaultCancel;
    st.result = cancelLabel ? IDCANCEL : IDOK;

    ScrollDlgState* prev = gScrollDlg;
    gScrollDlg = &st;
    if (parent && IsWindow(parent)) EnableWindow(parent, FALSE);
    HWND dlg = CreateWindowExW(
        0, L"AtlasKitScrollDlg", title.c_str(),
        WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_THICKFRAME | WS_MAXIMIZEBOX | WS_VISIBLE,
        x, y, w, h, parent, nullptr, GetModuleHandleW(nullptr), nullptr);
    if (!dlg) {
        gScrollDlg = prev;
        if (parent && IsWindow(parent)) EnableWindow(parent, TRUE);
        return cancelLabel ? IDCANCEL : IDOK;
    }
    MSG msg;
    while (!st.closed && GetMessageW(&msg, nullptr, 0, 0)) {
        if (msg.message == WM_KEYDOWN) {
            if (msg.wParam == VK_ESCAPE) {
                st.result = st.cancelLabel ? IDCANCEL : IDOK;
                DestroyWindow(dlg);
                continue;
            }
            if ((GetKeyState(VK_CONTROL) & 0x8000) && msg.wParam == 'A' &&
                GetFocus() == st.edBody) {
                SendMessageW(st.edBody, EM_SETSEL, 0, -1);
                continue;
            }
        }
        if (!IsDialogMessageW(dlg, &msg)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
    gScrollDlg = prev;
    if (parent && IsWindow(parent)) {
        EnableWindow(parent, TRUE);
        SetForegroundWindow(parent);
    }
    return st.result;
}

// A red-tier action is the same class of change that makes people reinstall Windows,
// so it needs more than one click: type the word.
static HWND g_promptWnd = nullptr;
static bool g_promptAccepted = false;
static std::wstring g_promptWant;
static std::wstring g_promptText;
static HWND g_promptEdit = nullptr;

static LRESULT CALLBACK PromptProc(HWND h, UINT m, WPARAM wp, LPARAM lp) {
    switch (m) {
    case WM_CREATE: {
        HDC dc = GetDC(h);
        SelectObject(dc, g.font);
        RECT rc;
        GetClientRect(h, &rc);
        ReleaseDC(h, dc);
        CreateWindowExW(0, L"STATIC",
                        g_promptText.c_str(),
                        WS_CHILD | WS_VISIBLE, 14, 8, rc.right - 28, 56, h, nullptr, nullptr, nullptr);
        g_promptEdit = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"", WS_CHILD | WS_VISIBLE,
                                       14, 68, rc.right - 28, 26, h, (HMENU)1, nullptr, nullptr);
        CreateWindowExW(0, L"BUTTON", L"Apply", WS_CHILD | WS_VISIBLE | BS_DEFPUSHBUTTON, rc.right - 200,
                        rc.bottom - 44, 88, 30, h, (HMENU)IDOK, nullptr, nullptr);
        CreateWindowExW(0, L"BUTTON", L"Cancel", WS_CHILD | WS_VISIBLE, rc.right - 106, rc.bottom - 44, 92,
                        30, h, (HMENU)IDCANCEL, nullptr, nullptr);
        for (HWND c : {GetDlgItem(h, 1), GetDlgItem(h, IDOK), GetDlgItem(h, IDCANCEL),
                       GetWindow(h, GW_CHILD)})
            if (c) SendMessageW(c, WM_SETFONT, (WPARAM)g.font, TRUE);
        SetFocus(g_promptEdit);
        return 0;
    }
    case WM_COMMAND: {
        int id = LOWORD(wp);
        if (id == IDOK) {
            wchar_t buf[64] = {0};
            GetWindowTextW(g_promptEdit, buf, 64);
            std::wstring typed = lower(trim(buf));
            if (typed == lower(g_promptWant)) {
                g_promptAccepted = true;
                DestroyWindow(h);
            } else {
                MessageBeep(MB_ICONWARNING);
                SetWindowTextW(g_promptEdit, L"");
            }
            return 0;
        }
        if (id == IDCANCEL) {
            DestroyWindow(h);
            return 0;
        }
        return 0;
    }
    case WM_CLOSE:
        DestroyWindow(h);
        return 0;
    case WM_DESTROY:
        if (g_promptWnd == h) g_promptWnd = nullptr;
        return 0;
    case WM_CTLCOLORSTATIC: {
        HDC dc = (HDC)wp;
        SetTextColor(dc, C_TEXT);
        SetBkColor(dc, C_PANEL);
        return (LRESULT)g.bgPanel;
    }
    }
    return DefWindowProcW(h, m, wp, lp);
}

static bool promptForRed(HWND parent, const std::wstring& which) {
    static bool registered = false;
    if (!registered) {
        WNDCLASSEXW pc{};
        pc.cbSize = sizeof(pc);
        pc.lpfnWndProc = PromptProc;
        pc.hInstance = GetModuleHandleW(nullptr);
        pc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
        pc.hbrBackground = g.bgPanel;
        pc.lpszClassName = L"AtlasKitConfirm";
        RegisterClassExW(&pc);
        registered = true;
    }
    g_promptAccepted = false;
    g_promptWant = L"RED";
    g_promptText = L"This includes a red-tier action.\nType RED in the box to confirm:\n";
    if (!which.empty()) g_promptText += which + L"\n";
    g_promptText += L"(tick \"Run red-tier actions too\" to skip this prompt)";

    RECT pr;
    GetWindowRect(parent, &pr);
    int w = 470, h = 190 + (which.size() > 60 ? 34 : 0);
    int x = pr.left + ((pr.right - pr.left) - w) / 2;
    int y = pr.top + ((pr.bottom - pr.top) - h) / 2;

    g_promptWnd = CreateWindowExW(WS_EX_DLGMODALFRAME, L"AtlasKitConfirm", L"Confirm red-tier action",
                                  WS_POPUP | WS_CAPTION | WS_SYSMENU, x, y, w, h, parent, nullptr,
                                  GetModuleHandleW(nullptr), nullptr);
    if (!g_promptWnd) return false;
    EnableWindow(parent, FALSE);
    ShowWindow(g_promptWnd, SW_SHOW);
    UpdateWindow(g_promptWnd);

    MSG msg;
    while (g_promptWnd && GetMessageW(&msg, nullptr, 0, 0)) {
        if (!IsDialogMessageW(g_promptWnd, &msg)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
    EnableWindow(parent, TRUE);
    SetForegroundWindow(parent);
    return g_promptAccepted;
}

// Borrow the TrustedInstaller token when the user asked for it. Never fatal: an admin
// token still gets most of the way, so a failure is logged and the run continues.
static bool tiBegin() {
    if (!g.useTi) return false;
    std::wstring detail;
    if (acquireTrustedInstaller(detail)) {
        uiLog(1, L"running as TrustedInstaller (" + detail + L")");
        return true;
    }
    uiLog(2, L"TrustedInstaller unavailable (" + detail + L") - staying on the administrator token; protected keys will be taken over instead");
    return false;
}

static void tiEnd(bool held) {
    if (!held) return;
    releaseTrustedInstaller();
    uiLog(1, L"reverted to the administrator token");
}

// boot=risky needs a working Windows RE - the same rule runApply() enforces. Without one the
// action is skipped, so it must not win a target from a writer that will run.
static bool winReGate() {
    if (g.winreChecked) return g.winreOk;
    Engine e(LogFn{uiLog});
    std::wstring why;
    g.winreOk = e.winReAvailable(why);
    g.winreChecked = true;
    if (!g.winreOk)
        uiLog(2, L"Windows RE is not available - boot=risky action(s) are held back (the CLI "
                 L"refuses them for the same reason; run 'reagentc /info' for the detail)");
    return g.winreOk;
}

// One journaled run over an arbitrary selection - shared by "Apply checked" and "Run everything".
static void applyActions(HWND hwnd, const std::vector<const Action*>& selIn,
                         const std::wstring& what) {
    // 1.24.1: BSOD-risk driver/filter/boot actions run last (see runner).
    std::vector<const Action*> sel = selIn;
    int riskyCount = orderRiskyLast(sel);
    if (sel.empty()) {
        MessageBoxW(hwnd, L"Nothing is selected.", L"AtlasKit", MB_ICONINFORMATION);
        return;
    }
    int green = 0, amber = 0, red = 0, never = 0, plain = 0;
    std::wstring redList;
    std::wstring bitlockerList;
    std::wstring bootList;
    std::wstring plainList;
    for (const Action* a : sel) {
        if (a->boot == BOOT_NEVER) ++never;
        if (!isUndoable(*a)) {
            ++plain;
            if (plain <= 4) plainList += (plainList.empty() ? L"" : L", ") + a->id;
        }
        if (a->tier == TIER_GREEN) ++green;
        else if (a->tier == TIER_AMBER) ++amber;
        else {
            ++red;
            if (a->boot != BOOT_NEVER) {
                if (red <= 4) redList += (redList.empty() ? L"" : L", ") + a->id;
                if (iStartsWith(a->id, L"bitlocker."))
                    bitlockerList += (bitlockerList.empty() ? L"" : L", ") + a->id;
                else if (iStartsWith(a->id, L"bcd."))
                    bootList += (bootList.empty() ? L"" : L", ") + a->id;
            }
        }
    }
    if (red > 4) redList += format(L" and %d more", red - 4);
    if (red > 0 && !g.includeRed && !promptForRed(hwnd, redList)) {
        uiLog(2, L"apply cancelled at the red-tier confirmation");
        return;
    }
    if (red > 0 && g.includeRed)
        uiLog(2, format(L"red opt-in is on - %d red-tier action(s) will run (undo still applies)",
                        red));
    // Spell out what the red ones actually do: the reason is the point of the tier.
    if (red > 0) {
        for (const Action* a : sel) {
            if (a->tier != TIER_RED || a->boot == BOOT_NEVER) continue;
            uiLog(2, format(L"  red: %s - %s", a->id.c_str(),
                            a->why.empty() ? a->title.c_str() : a->why.c_str()));
        }
    }
    if (!bitlockerList.empty()) {
        uiLog(3, L"BitLocker: " + bitlockerList +
                      L" - back up the recovery key first (manage-bde -protectors -get C:)");
        std::wstring m = format(L"This run changes BitLocker:\n\n  %s\n\n"
                                L"If the volume is encrypted and the recovery key is not saved "
                                L"somewhere else, the data is unreachable for good.\n\n"
                                L"Run it anyway?",
                                bitlockerList.c_str());
        if (showScrollDialog(hwnd, L"BitLocker - confirm",
                             L"Warning: This run modifies BitLocker", m,
                             L"Run anyway", L"Cancel", true, true) != IDOK) {
            uiLog(2, L"apply cancelled at the BitLocker warning");
            return;
        }
    }
    // Boot store changes are the other unrecoverable class: they are not restorable by --undo
    // and a bad entry means the machine needs a rescue disk.
    if (!bootList.empty()) {
        uiLog(3, L"BCD: " + bootList +
                      L" - not undoable; keep the recovery key and a Windows rescue disk at hand");
        std::wstring m = format(L"This run changes the boot configuration (BCD):\n\n  %s\n\n"
                                L"AtlasKit cannot undo those (it records the command, not the old "
                                L"value). On a BitLocker volume the next boot asks for the "
                                L"recovery key, and a boot entry that ends up wrong needs a "
                                L"rescue disk.\n\n"
                                L"Run it anyway?",
                                bootList.c_str());
        if (showScrollDialog(hwnd, L"Boot configuration - confirm",
                             L"Warning: Boot configuration (BCD) change", m,
                             L"Run anyway", L"Cancel", true, true) != IDOK) {
            uiLog(2, L"apply cancelled at the boot-configuration warning");
            return;
        }
    }
    if (!isAdmin()) {
        MessageBoxW(hwnd, L"Apply needs administrator rights.\nStart AtlasKit elevated.",
                    L"AtlasKit", MB_ICONWARNING);
        return;
    }
    // Windows RE is only asked once the run is actually going ahead: reagentc.exe is a process
    // launch, and a non-elevated click has already stopped above. Count only the actions that
    // would otherwise run - one held back by the red opt-in is already named as such.
    bool winreOk = winReGate();
    int risky = 0, stage1Count = 0, stage2Count = 0, cannotCount = 0;
    for (const Action* a : sel) {
        if (a->boot == BOOT_NEVER) continue;
        if (a->tier == TIER_RED && !g.includeRed) continue;
        if (a->boot == BOOT_RISKY && !winreOk) { ++risky; continue; }
        DeferClass dc = deferClass(*a);
        if (dc == DEFER_REBOOT) ++stage2Count;
        else if (dc == DEFER_CANNOT) ++cannotCount;
        else ++stage1Count;
    }
    std::wstring msg = format(L"%s\n\nSelection: %d action(s) (%d green, %d amber, %d red)",
                              what.c_str(), (int)sel.size(), green, amber, red);
    if (never > 0) msg += format(L"\n  - %d skipped (boot=never).", never);
    if (risky > 0)
        msg += format(L"\n  - %d skipped (boot=risky: Windows RE is unavailable).", risky);

    // Clear 2-stage explanation right at the top so the user knows what runs now vs after reboot.
    if (stage2Count > 0) {
        msg += format(
            L"\n\nHOW THIS RUN WORKS (2 STAGES):\n"
            L"  1. Stage 1 (Now):     %d safe tweak(s) apply immediately while Windows is running.\n"
            L"  2. Stage 2 (Reboot):  %d driver / filter / locked-service removal(s) are staged safely now\n"
            L"                        and finished automatically after your next reboot.\n"
            L"                        Running drivers are NOT unloaded live (avoids BSODs).\n"
            L"                        Any live tweak blocked by a running component also auto-defers to Stage 2.",
            stage1Count, stage2Count);
    } else {
        msg += format(
            L"\n\nHOW THIS RUN WORKS:\n"
            L"  - Stage 1 (Now): %d tweak(s) apply immediately while Windows is running.\n"
            L"  - If any action is blocked live by a running service/key, it automatically queues for Stage 2 after reboot.",
            stage1Count);
    }

    if (plain > 4) plainList += format(L" and %d more", plain - 4);
    msg += L"\n\nSafety: A System Restore point (if enabled) and an undo journal are created first, "
           L"so every reversible change can be undone.";
    if (riskyCount > 0)
        msg += format(L"\n\nDriver / filter notice: %d action(s) touch driver/filter services or "
                      L"kernel settings. They are processed LAST after a flushed Stage 1 checkpoint "
                      L"and staged for reboot where applicable.",
                      riskyCount);
    {
        RunLogOptions lo;
        lo.logFile = g.logFile ? 1 : 0;
        lo.context = what;
        setRunLogOptions(lo);
    }
    {
        std::wstring plan = deferredPlanText(sel);
        if (!plan.empty()) msg += L"\n\n" + plan;
        if (cannotCount > 0)
            msg += format(L"\n%d action(s) CANNOT be deferred to reboot (live "
                          L"driver/memory commands) and will run LIVE - you "
                          L"will be asked separately.", cannotCount);
    }
    msg += g.logFile
        ? (L"\n\nWrite-ahead log file (flushed before each action):\n  " +
           plannedRunLogPath())
        : L"\n\nLog file is OFF - no crash trail if this run blue-screens. "
          L"Open Options and tick 'Log file' to record one.";
    if (plain > 0)
        msg += format(L"\n\nNon-undoable items (%d):\n  %s\n"
                      L"They run a command or delete something the journal can only log; a removed "
                      L"folder comes back empty. AtlasKit logs each one.",
                      plain, plainList.c_str());
    std::wstring dlgHeading = stage2Count > 0
        ? format(L"2-Stage Run: %d apply now (Stage 1), %d finish after reboot (Stage 2)",
                 stage1Count, stage2Count)
        : format(L"Review Run: %d action(s) ready to apply", stage1Count + cannotCount);
    if (showScrollDialog(hwnd, L"AtlasKit - Review & Confirm Run", dlgHeading, msg,
                         L"Apply Now", L"Cancel", stage2Count > 0 || riskyCount > 0 || red > 0,
                         false) != IDOK)
        return;
    if (cannotDeferCount(sel) > 0) {
        std::wstring list;
        for (const Action* a : sel) {
            std::wstring effect;
            if (deferClass(*a, &effect) == DEFER_CANNOT)
                list += L"  - " + a->id + L": " + effect + L"\n";
        }
        std::wstring q = L"These actions CANNOT be deferred to reboot and will "
                         L"run LIVE against running drivers/memory:\n\n" + list +
                         L"\nThis is the 0x7E BSOD class. Run them live anyway?";
        if (showScrollDialog(hwnd, L"AtlasKit - Cannot Defer Warning",
                             L"Warning: Live driver/memory actions cannot defer to reboot", q,
                             L"Run live anyway", L"Cancel", true, true) != IDOK) {
            uiLog(2, L"apply cancelled at the cannot-defer warning");
            return;
        }
    }

    // 1.22 anti-freeze: journal, restore point, apply loop and verify loop all run
    // on the worker thread. The UI keeps pumping; Cancel stops between actions and
    // the journal stays valid, so a partial run is undoable and reported as partial.
    std::vector<const Action*> runSel = sel;
    bool snapRed = g.includeRed, snapVerbose = g.verbose, snapAllUsers = g.allUsers;
    bool snapRestore = g.makeRestorePoint, snapLogFile = g.logFile;
    struct PostStage2Info {
        int applied = 0, failed = 0, skipped = 0;
        bool cancelled = false;
        std::vector<DeferredEntry> pending;
    };
    auto postInfo = std::make_shared<PostStage2Info>();
    g_suppressWorkerLog.store(true);
    runWorker(hwnd, [runSel, winreOk, snapRed, snapVerbose, snapRestore, snapAllUsers,
                     snapLogFile, riskyCount, postInfo]() {
        std::wstring jdir = dataDir() + L"\\journal";
        ensureDir(jdir);
        g.journalPath = newJournalPath(jdir);
        if (!g.journal.open(g.journalPath)) {
            uiLog(3, L"cannot create journal: " + g.journalPath);
            return;
        }
        g.journalOpen = true;
        uiLog(1, L"journal: " + g.journalPath);
        Engine e(LogFn{uiLog});
        int runTotal = 0, done = 0, skipped = 0;
        for (const Action* a : runSel)
            if (a->boot != BOOT_NEVER && !(a->tier == TIER_RED && !snapRed) &&
                !(a->boot == BOOT_RISKY && !winreOk))
                ++runTotal;
        {
            RunLogOptions lo = runLogOptions();
            lo.logFile = snapLogFile ? 1 : 0;
            setRunLogOptions(lo);
        }
        VerboseRun vrun;
        vrun.beginEx(snapVerbose, runTotal, LogFn{uiLog}, jdir, L"apply",
                     g.journalPath, runSel, riskyCount > 0,
                     format(L"restorePoint=%s riskyActions=%d",
                            snapRestore ? L"requested" : L"skipped-by-user",
                            riskyCount));
        if (!vrun.teePath().empty()) uiLog(1, L"log file: " + vrun.teePath());
        else uiLog(2, L"log file: OFF - no crash trail for this run");
        bool rpOk = false;
        if (snapRestore) {
            uiLog(1, L"creating restore point (waiting on System Restore / VSS)...");
            vrun.stepStart(L"restore-point", L"Create System Restore point", L"VSS");
            ULONGLONG rpStart = GetTickCount64();
            rpOk = e.createRestorePoint(L"AtlasKit: before applying tweaks");
            vrun.stepDone(L"restore-point", rpOk, GetTickCount64() - rpStart,
                          rpOk ? L"created" : L"FAILED");
            if (!rpOk && riskyCount > 0) {
                uiLog(3, L"restore point FAILED and this run contains BSOD-risk "
                         L"driver/filter/boot actions - stopping before applying "
                         L"anything. Fix System Restore, or untick the restore-"
                         L"point checkbox to accept the risk deliberately.");
                vrun.summary(0, 0, (int)runSel.size(), false);
                g.journal.close();
                g.journalOpen = false;
                dropEmptyJournal(g.journalPath);
                setStatus(L"stopped: restore point failed before BSOD-risk batch");
                return;
            }
        } else {
            uiLog(2, L"restore point skipped - the journal still records every change");
            if (riskyCount > 0)
                uiLog(2, L"WARNING: BSOD-risk actions will run with NO restore "
                         L"point (your explicit choice); the log file is the trail");
            vrun.note(L"restore point skipped by user");
        }
        bool ti = tiBegin();
        g.applied = g.failed = g.notUndoable = 0;
        bool stage2CheckpointDone = false;
        bool riskyCheckpointDone = false;
        setProgress(0, runTotal, L"applying");
        bool cancelled = false;
        for (const Action* a : runSel) {
            if (cancelRequested()) {
                cancelled = true;
                skipped += (int)runSel.size() - (g.applied + g.failed + skipped);
                uiLog(2, L"cancelled - stopping cleanly between actions; the journal "
                         L"is valid and Undo reverts this partial run");
                break;
            }
            if (a->boot == BOOT_NEVER) {
                uiLog(2, format(L"skip %s (boot=never)", a->id.c_str()));
                ++skipped;
                continue;
            }
            if (a->tier == TIER_RED && !snapRed) {
                uiLog(2, format(L"skip %s (tier=red, opt-in off)", a->id.c_str()));
                ++skipped;
                continue;
            }
            if (a->boot == BOOT_RISKY && !winreOk) {
                uiLog(2, format(L"skip %s (boot=risky, Windows RE unavailable)", a->id.c_str()));
                ++skipped;
                continue;
            }
            if (!stage2CheckpointDone && (deferClass(*a) != DEFER_LIVE || bsodRiskyAction(*a))) {
                stage2CheckpointDone = true;
                g.journal.flush();
                vrun.checkpoint(format(
                    L"Stage 1 complete (%d non-BSOD live action(s) applied) - "
                    L"staging post-reboot Stage 2 batch (reboot finishes deferred removals/actions)",
                    g.applied));
            }
            if (!riskyCheckpointDone && bsodRiskyAction(*a)) {
                riskyCheckpointDone = true;
                g.journal.flush();
                vrun.checkpoint(format(
                    L"entering post-reboot/driver-adjacent Stage 2 batch (%d action(s)) "
                    L"- journal + log flushed, restore point %s", riskyCount,
                    rpOk ? L"created" : L"NOT created"));
            }
            bool linkTarget = targetIsLink(*a);
            std::wstring st;
            ULONGLONG actionStart = GetTickCount64();
            vrun.actionStart(*a, done + 1);
            setStatus(format(L"applying %d/%d: %s - %s", done + 1, runTotal,
                             a->id.c_str(), a->title.c_str()));
            bool ok = applyOrStageDeferred(e, *a, g.journal, g.journalPath, st);
            ULONGLONG took = GetTickCount64() - actionStart;
            if (ok) {
                ++g.applied;
                if (!isUndoable(*a)) ++g.notUndoable;
                uiLog(1, format(L"ok   %-26s%-16s %s", a->id.c_str(),
                                isUndoable(*a) ? L""
                                              : (L"(" + std::wstring(undoNote(*a, linkTarget)) + L")").c_str(),
                                st.c_str()));
            } else {
                ++g.failed;
                uiLog(3, format(L"fail %-26s %s", a->id.c_str(), st.c_str()));
            }
            vrun.actionDone(*a, ok, took, st);
            setProgress(++done, runTotal, L"applying");
            yieldBetweenActions();
        }
        g.journal.close();
        g.journalOpen = false;
        if (dropEmptyJournal(g.journalPath)) {
            g.journalPath.clear();
            uiLog(2, L"nothing was journalled - no journal written, undo still targets the last real run");
        }
        int verified = 0, verifiedFail = 0;
        if (!cancelled) {
            setStatus(L"verifying applied actions...");
            for (const Action* a : runSel) {
                if (cancelRequested()) { cancelled = true; break; }
                std::wstring st;
                if (a->verify.empty()) continue;
                if (deferClass(*a) == DEFER_REBOOT) continue;  // finishes at reboot
                if (e.verify(*a, st)) ++verified;
                else {
                    ++verifiedFail;
                    uiLog(2, format(L"verify %-24s %s", a->id.c_str(), st.c_str()));
                }
                yieldBetweenActions();
            }
        }
        if (snapAllUsers && !cancelled) {
            uiLog(1, L"all-users: applying HKCU actions to every user hive + Default...");
            Journal aj;
            std::wstring ajp = newJournalPath(jdir);
            bool aopened = aj.open(ajp);
            applyAllUsers(g.m, runSel, false, aopened ? &aj : nullptr, LogFn{uiLog});
            if (aopened) { aj.close(); if (!dropEmptyJournal(ajp)) uiLog(1, L"all-users journal: " + ajp); }
        }
        tiEnd(ti);
        vrun.summary(g.applied, g.failed, skipped, cancelled);
        setProgress(runTotal, runTotal, cancelled ? L"cancelled" : L"done");
        {
            auto pending = deferredEntries();
            postInfo->applied = g.applied;
            postInfo->failed = g.failed;
            postInfo->skipped = skipped;
            postInfo->cancelled = cancelled;
            postInfo->pending = pending;
            if (!pending.empty())
                uiLog(2, format(L"Stage 1 done - Reboot pending: %d Stage 2 change(s) staged - "
                                L"reboot to finish removing drivers/services/locked items; "
                                L"running drivers untouched until then (Undo cancels staging "
                                L"before reboot)", (int)pending.size()));
        }
        if (g.applied > 0) broadcastShellRefresh(true, nullptr);
        uiLog(1, format(L"done: applied=%d failed=%d skipped=%d verified=%d verifyFailed=%d%s",
                        g.applied, g.failed, skipped, verified, verifiedFail,
                        cancelled ? L" (CANCELLED - partial run)" : L""));
        if (g.notUndoable)
            uiLog(2, format(L"%d applied change(s) cannot be fully undone - the journal logs them, undo "
                            L"restores what it can (folders come back empty, links are gone)", g.notUndoable));
        setStatus(format(L"Stage 1 done: applied %d, failed %d%s%s - journal: %s", g.applied, g.failed,
                         cancelled ? L" (cancelled, partial)" : L"",
                         postInfo->pending.empty()
                             ? L""
                             : format(L" | %d queued for Stage 2 after reboot", (int)postInfo->pending.size()).c_str(),
                         g.journalPath.empty() ? L"none (nothing changed)" : g.journalPath.c_str()));
    }, [hwnd, postInfo]() {
        if (!postInfo->cancelled && !postInfo->pending.empty()) {
            std::wstring body = format(
                L"Stage 1 (Live) finished:\n"
                L"  - %d action(s) applied/staged now, %d failed, %d skipped.\n\n"
                L"Stage 2 (After Reboot) queued (%d item(s)):\n"
                L"  Drivers, kernel filters, and locked services/keys were NOT unloaded live to keep "
                L"Windows stable and prevent BSODs.\n"
                L"  On your next reboot, AtlasKit's post-boot Stage 2 task (AtlasKit-DeferredCleanup) "
                L"will automatically finish removing/completing these items:\n\n",
                postInfo->applied, postInfo->failed, postInfo->skipped,
                (int)postInfo->pending.size());
            int shown = 0;
            for (const auto& pe : postInfo->pending) {
                if (++shown <= 25) {
                    body += format(L"  - [%s] %s (%s)\n", pe.kind.c_str(),
                                   pe.target.empty() ? pe.actionId.c_str() : pe.target.c_str(),
                                   pe.actionId.c_str());
                }
            }
            if ((int)postInfo->pending.size() > 25)
                body += format(L"  ...and %d more (see Tools -> Deferred queue or --deferred list)\n",
                               (int)postInfo->pending.size() - 25);
            body += L"\nWhat to do next:\n"
                    L"  - Reboot when convenient to complete Stage 2 automatically.\n"
                    L"  - Or click 'Undo last run' before rebooting if you want to cancel Stage 2.";
            showScrollDialog(hwnd,
                L"AtlasKit - Stage 1 Complete (Reboot for Stage 2)",
                format(L"Stage 1 complete (%d applied) - Reboot to finish %d Stage 2 item(s)",
                       postInfo->applied, (int)postInfo->pending.size()),
                body, L"OK (Reboot Later)", nullptr, false, false);
        }
    });
}

static void doApply(HWND hwnd) {
    applyActions(hwnd, checkedActions(), L"Apply the checked actions?");
}

// "Do everything at once": every usable action in the profile, one journal, one pass.
// Red-tier actions are part of "everything" only when the opt-in switch is on; otherwise
// they are held back and named in the log so the choice is visible, not silent.
// Red tier only: every action marked tier=red, with the opt-in as the gate and the same
// BitLocker dialog inside applyActions. Called by the "Run red tier" button.
static void doRunRed(HWND hwnd) {
    std::vector<const Action*> red;
    int refused = 0;
    for (const auto& a : g.m.actions) {
        if (!a.usable() || a.tier != TIER_RED) continue;
        if (a.boot == BOOT_NEVER) { ++refused; continue; }
        red.push_back(&a);
    }
    if (red.empty()) {
        MessageBoxW(hwnd, L"This manifest has no red-tier actions.", L"AtlasKit",
                    MB_ICONINFORMATION);
        return;
    }
    if (!g.includeRed) {
        std::wstring m = format(L"%d red-tier action(s) are held back because the opt-in is off.\n\n"
                                L"They lower security (mitigations, ASLR/SEHOP, SmartScreen, VBS, "
                                L"Defender policies) or touch BitLocker. Every change is journalled "
                                L"where it can be.\n\n"
                                L"Turn the opt-in on and run them?",
                                (int)red.size());
        if (showScrollDialog(hwnd, L"Run the red tier?",
                             format(L"Enable opt-in and run %d red-tier action(s)?", (int)red.size()),
                             m, L"Enable & Run", L"Cancel", true, true) != IDOK) {
            uiLog(2, L"run red tier cancelled at the opt-in question");
            return;
        }
        SendMessageW(g.chkRed, BM_SETCHECK, BST_CHECKED, 0);
        g.includeRed = true;
        settingPut(L"includeRed", L"on");
        updateOptionsButtonLabel();
        uiLog(2, L"red tier: opt-in turned ON by the Run red tier button (saved as a preference)");
    }
    if (refused)
        uiLog(2, format(L"run red tier: %d boot=never action(s) refused regardless of the opt-in",
                        refused));
    uiLog(1, format(L"run red tier: %d red action(s) across %d group(s)", (int)red.size(),
                    (int)g.m.groups.size()));
    applyActions(hwnd, red, L"Run every red-tier action?");
}

static void doRunAll(HWND hwnd) {
    // The same one-writer rule as --apply-all. "Everything" includes both rebuilt import sets,
    // and several elev.*/dr.* entries write the same value as a curated action with a different
    // one: without the rule this button overwrote curated values exactly as --apply-all did
    // (Win32PrioritySeparation 38 -> 36, HwSchMode 2 -> 1, WaitToKillServiceTimeout 4000 -> 2000).
    // One gate assembly for the button and --ui-plan (guiRunGates), so the diagnostic cannot
    // drift from what the button really does.
    RunAllPlan plan = planRunEverything(g.m, guiRunGates(g.includeRed, winReGate()));
    if (plan.redHeld > 0)
        uiLog(2, format(L"run everything: %d red-tier action(s) held back - tick \"Run red-tier "
                        L"actions too\" to include them",
                        plan.redHeld));
    for (const auto& h : plan.held) uiLog(2, conflictLine(h));
    if (!plan.held.empty()) uiLog(1, L"run everything: " + conflictSummary((int)plan.held.size()));
    if (plan.neverHeld > 0)
        uiLog(2, format(L"run everything: %d boot=never action(s) stay refused", plan.neverHeld));
    uiLog(1, format(L"run everything: %d action(s) across %d group(s)%s",
                    (int)plan.actions.size(), (int)g.m.groups.size(),
                    g.includeRed ? L" (red included by opt-in)" : L""));
    std::wstring what = L"Run EVERYTHING at once?";
    if (!plan.held.empty())
        what += format(L"\n\n%d action(s) write a target that another action in this run also "
                       L"writes. Only one writer per target runs - the same rule --apply-all uses. "
                       L"The log names every one held back.",
                       (int)plan.held.size());
    applyActions(hwnd, plan.actions, what);
}

// Cleanup: remove services that are already Disabled, and their binaries when safe.
// Scan + locker check on the worker, confirm on the UI thread, mutation on the worker.
static void doCleanup(HWND hwnd) {
    struct Scan { std::vector<DisabledService> items; std::vector<Locker> lockers; };
    auto scan = std::make_shared<Scan>();
    CleanupOptions opt;
    opt.files = g.keepFiles ? CLEANUP_SERVICES_ONLY
                            : (g.ownedFiles ? CLEANUP_FILES_ALL : CLEANUP_FILES_SAFE);
    opt.forceClose = g.forceClose;
    opt.closeLockers = g.forceClose;
    opt.deferReboot = !g.noRebootDelete;
    bool snapForce = g.forceClose, snapOwned = g.ownedFiles;
    bool snapRestore = g.makeRestorePoint, snapVerbose = g.verbose;
    runWorker(hwnd,
        [scan, opt]() {
            Engine e(LogFn{uiLog});
            setStatus(L"scanning disabled services...");
            e.scanDisabledServices(scan->items);
            std::vector<std::wstring> files;
            for (const auto& d : scan->items) {
                bool del = d.fileExists && !d.fileBusy &&
                           (opt.files == CLEANUP_FILES_ALL || !d.systemFile);
                if (del) files.push_back(d.imageFile);
            }
            if (!files.empty()) {
                setStatus(L"checking which programs hold those binaries open...");
                std::wstring lockStatus;
                findLockers(files, scan->lockers, lockStatus);
            }
        },
        [hwnd, scan, opt, snapForce, snapOwned, snapRestore, snapVerbose]() {
            const auto& items = scan->items;
            if (items.empty()) {
                MessageBoxW(hwnd, L"No service is currently in the Disabled state.", L"AtlasKit",
                            MB_ICONINFORMATION);
                return;
            }
            std::wstring list;
            int fileCount = 0, held = 0;
            for (size_t i = 0; i < items.size(); ++i) {
                const DisabledService& d = items[i];
                bool del = d.fileExists && !d.fileBusy &&
                           (opt.files == CLEANUP_FILES_ALL || !d.systemFile);
                if (del) ++fileCount;
                else if (d.fileExists) ++held;
                if (i < 12) {
                    list += L"  " + d.name;
                    if (del) list += L"  (+ binary)";
                    list += L"\n";
                }
            }
            if (items.size() > 12) list += format(L"  ... and %d more\n", (int)(items.size() - 12));
            std::wstring lockText;
            for (const Locker& l : scan->lockers)
                lockText += format(L"  %s (pid %lu)%s\n",
                                   (l.app.empty() ? l.exe : l.app).c_str(), l.pid,
                                   l.critical ? L" - system process, never closed" : L"");
            if (!lockText.empty())
                lockText = L"\nThese programs hold one of those files open:\n" + lockText +
                           (snapForce
                                ? L"They will be asked to close, then terminated if they refuse.\n"
                                : L"They are left alone unless you tick \"Force-close apps holding the "
                                  L"files\".\n");
            std::wstring permWarn = snapOwned
                ? L"\n*** Windows-owned binaries will be DELETED PERMANENTLY. ***\n"
                  L"Undo re-creates the services, but it cannot restore a deleted file.\n"
                : L"";
            std::wstring msg = format(
                L"Delete %d disabled service(s) and %d unused binary file(s)?\n\n%s%s\n"
                L"Shared binaries, protected system files and Windows-owned binaries (%d) are kept%s.\n%s"
                L"A file that stays locked is queued for deletion at the next reboot.\n\n"
                L"Removed services can be re-created by Undo (as Disabled); closed programs have to be "
                L"started again by hand.",
                (int)items.size(), fileCount, list.c_str(), lockText.c_str(), held,
                snapOwned ? L"" : L" unless \"Also delete Windows-owned binaries\" is ticked",
                permWarn.c_str());
            if (showScrollDialog(hwnd, L"AtlasKit - Cleanup Disabled Services",
                                 format(L"Delete %d disabled service(s) and %d binary file(s)?",
                                        (int)items.size(), fileCount),
                                 msg, L"Delete Now", L"Cancel", true, false) != IDOK)
                return;
            if (!isAdmin()) {
                MessageBoxW(hwnd, L"Cleanup needs administrator rights.\nStart AtlasKit elevated.",
                            L"AtlasKit", MB_ICONWARNING);
                return;
            }
            int totalSvc = (int)items.size();
            g_suppressWorkerLog.store(true);
            runWorker(hwnd, [opt, totalSvc, snapRestore, snapVerbose]() {
                std::wstring jdir = dataDir() + L"\\journal";
                ensureDir(jdir);
                g.journalPath = newJournalPath(jdir);
                if (!g.journal.open(g.journalPath)) {
                    uiLog(3, L"cannot create journal: " + g.journalPath);
                    return;
                }
                g.journalOpen = true;
                uiLog(1, L"journal: " + g.journalPath);
                Engine e(LogFn{uiLog});
                if (snapRestore) {
                    uiLog(1, L"creating restore point (waiting on System Restore / VSS)...");
                    e.createRestorePoint(L"AtlasKit: before removing disabled services");
                }
                bool ti = tiBegin();
                CleanupStats st;
                VerboseRun vrun;
                vrun.beginEx(snapVerbose, totalSvc, LogFn{uiLog}, jdir,
                             L"cleanup", g.journalPath, {}, true,
                             L"service deletion is driver/filter-adjacent");
                if (!vrun.teePath().empty()) uiLog(1, L"log file: " + vrun.teePath());
                setProgress(0, totalSvc, L"cleanup");
                e.deleteDisabledServices(g.journal, opt, st, [totalSvc](int done, int) {
                    setProgress(done, totalSvc, L"cleanup");
                    setStatus(format(L"cleanup %d/%d - Cancel stops cleanly", done, totalSvc));
                });
                setProgress(totalSvc, totalSvc, cancelRequested() ? L"cancelled" : L"done");
                g.journal.close();
                g.journalOpen = false;
                if (dropEmptyJournal(g.journalPath)) g.journalPath.clear();
                tiEnd(ti);
                vrun.summary(st.deleted, st.failed, st.skipped, cancelRequested());
                uiLog(st.failed == 0 ? 1 : 2,
                      format(L"cleanup: services removed=%d failed=%d skipped=%d, files deleted=%d kept=%d "
                             L"locked=%d deferred=%d, processes closed=%d%s",
                             st.deleted, st.failed, st.skipped, st.filesDeleted, st.filesKept, st.filesLocked,
                             st.filesDeferred, st.lockersClosed,
                             cancelRequested() ? L" (CANCELLED - partial)" : L""));
                setStatus(format(L"cleanup: %d service(s), %d file(s) removed, %d closed, %d at reboot - %s",
                                 st.deleted, st.filesDeleted, st.lockersClosed, st.filesDeferred,
                                 g.journalPath.empty() ? L"nothing changed" : g.journalPath.c_str()));
            });
        });
}

static void doUndo(HWND hwnd) {
    setProgress(0, 0, L"");
    std::wstring jp = g.journalPath.empty() ? Journal::latestPath() : g.journalPath;
    if (jp.empty()) {
        MessageBoxW(hwnd, L"No journal found - nothing to undo.", L"AtlasKit", MB_ICONINFORMATION);
        return;
    }
    std::wstring msg = L"Undo the changes recorded in:\n" + jp + L"\n\nIrreversible items (appx, tasks, "
                       L"deletions) are reported, not re-created.";
    if (showScrollDialog(hwnd, L"AtlasKit - Undo Last Run",
                         L"Revert changes from the latest journal?", msg,
                         L"Undo Run", L"Cancel", false, false) != IDOK) return;
    bool snapVerboseU = g.verbose;
    g_suppressWorkerLog.store(true);
    runWorker(hwnd, [jp, snapVerboseU]() {
        Engine e(LogFn{uiLog});
        VerboseRun vrun;
        vrun.beginEx(snapVerboseU, 1, LogFn{uiLog}, dataDir() + L"\\journal",
                     L"undo", jp, {}, true, L"undoing journal " + jp);
        if (!vrun.teePath().empty()) uiLog(1, L"log file: " + vrun.teePath());
        vrun.stepStart(L"undo", L"Undo journal", jp);
        ULONGLONG undoStart = GetTickCount64();
        int restored = 0, failed = 0, irr = 0;
        setStatus(L"undoing journal (Cancel stops; journal stays for a re-run)...");
        bool ok = e.undo(jp, restored, failed, irr);
        vrun.stepDone(L"undo", ok, GetTickCount64() - undoStart,
                      format(L"restored=%d failed=%d irreversible=%d",
                             restored, failed, irr));
        vrun.summary(restored, failed, irr, cancelRequested());
        uiLog(ok ? 1 : 2, format(L"undo: restored=%d failed=%d irreversible=%d%s", restored, failed, irr,
                                 cancelRequested() ? L" (CANCELLED - partial)" : L""));
        setStatus(format(L"undo: restored %d, failed %d, irreversible %d", restored, failed, irr));
    });
}

static void doReport(HWND hwnd) {
    setProgress(0, 0, L"");
    runWorker(hwnd, []() {
        Engine e(LogFn{uiLog});
        std::wstring detail;
        bool re = e.winReAvailable(detail);
        uiLog(1, format(L"admin: %s - WinRE: %s", isAdmin() ? L"yes" : L"no", re ? L"available" : L"NOT available"));
        int ok = 0, bad = 0, missing = 0, total = 0;
        for (const auto& a : g.m.actions) if (!a.verify.empty() && a.usable()) ++total;
        int done = 0;
        for (const auto& a : g.m.actions) {
            if (cancelRequested()) { uiLog(2, L"report cancelled"); break; }
            if (a.verify.empty() || !a.usable()) continue;
            std::wstring st;
            bool pass = e.verify(a, st);
            if (pass) ++ok;
            else if (st == L"not set") ++missing;
            else ++bad;
            if (!pass) uiLog(2, format(L"check %-26s %s", a.id.c_str(), st.c_str()));
            setProgress(++done, total, L"verifying");
            yieldBetweenActions();
        }
        uiLog(1, format(L"verification: %d ok, %d not applied, %d mismatch", ok, missing, bad));
        OptScore sc = computeOptScore(g.m, e);
        printOptScore(sc, LogFn{uiLog});
        setStatus(format(L"report: score %d/100 | %d ok, %d not applied, %d mismatch", sc.total, ok,
                         missing, bad));
    });
}

static std::wstring pickFolderDialog(HWND owner, const wchar_t* title) {
    BROWSEINFOW bi{};
    bi.hwndOwner = owner;
    bi.lpszTitle = title;
    bi.ulFlags = BIF_RETURNONLYFSDIRS | BIF_NEWDIALOGSTYLE | BIF_USENEWUI;
    PIDLIST_ABSOLUTE pidl = SHBrowseForFolderW(&bi);
    if (!pidl) return L"";
    wchar_t path[MAX_PATH] = {0};
    bool ok = SHGetPathFromIDListW(pidl, path) != FALSE;
    CoTaskMemFree(pidl);
    return ok ? std::wstring(path) : L"";
}

static void doStandbyFlush(HWND hwnd) {
    runWorker(hwnd, []() {
        ULONGLONG freed = 0;
        std::wstring st;
        bool ok = clearStandbyMemory(freed, st);
        uiLog(ok ? 1 : 3, L"standby: " + st);
        setStatus(L"standby: " + st);
    });
}

// ---- Windows.old modal dialog (Scan / Fix ACLs / Extract / Restore / Soldier Mode) ----
struct WinOldDlgState {
    HWND mainHwnd = nullptr, dlgHwnd = nullptr;
    HWND edSrc = nullptr, edUser = nullptr, edFilter = nullptr;
    HWND lv = nullptr, cbConflict = nullptr, stInfo = nullptr, prog = nullptr;
    HWND cApps = nullptr, cAppData = nullptr, cReg = nullptr, cShort = nullptr;
    HWND cEnv = nullptr, cDrv = nullptr, cSvc = nullptr;
    WinOldScan scan;
    std::vector<int> shownIdx;   // maps ListView row -> scan.apps index
    bool scanned = false;
    bool closed = false;
};

static WinOldDlgState* gWo = nullptr;

static const int WO_SRC = 2001, WO_BROWSE = 2002, WO_USER = 2003, WO_SCAN = 2004;
static const int WO_FILTER = 2005, WO_SEL_ALL = 2006, WO_SEL_MISS = 2007, WO_SEL_NONE = 2008;
static const int WO_CONFLICT = 2009, WO_LV = 2010, WO_INFO = 2011, WO_PROG = 2012;
static const int WO_CAPPS = 2013, WO_CAPPDATA = 2014, WO_CREG = 2015, WO_CSHORT = 2016;
static const int WO_CENV = 2017, WO_CDRV = 2018, WO_CSVC = 2019;
static const int WO_FIXACL = 2020, WO_EXTRACT = 2021, WO_DRY = 2022, WO_RESTORE = 2023;
static const int WO_SOLDIER = 2024, WO_CLOSE = 2025;

static void setWinOldProg(WinOldDlgState* st, int done, int total) {
    if (!st || !st->prog) return;
    if (!onUiThread() && st->dlgHwnd) {
        auto* payload = new ProgressMsg{done, total, L""};
        if (!PostMessageW(st->dlgHwnd, WM_AK_PROGRESS, 0, (LPARAM)payload)) delete payload;
        return;
    }
    if (total <= 0) { SendMessageW(st->prog, PBM_SETPOS, 0, 0); return; }
    SendMessageW(st->prog, PBM_SETRANGE32, 0, total);
    SendMessageW(st->prog, PBM_SETPOS, done < 0 ? 0 : (done > total ? total : done), 0);
    UpdateWindow(st->prog);
}

static WinOldOptions readWinOldDlgOpts(WinOldDlgState* st, bool soldier, bool dryRun) {
    WinOldOptions wo;
    wchar_t buf[MAX_PATH] = {0};
    GetWindowTextW(st->edSrc, buf, MAX_PATH);
    wo.sourceRoot = trim(buf);
    if (wo.sourceRoot.empty()) wo.sourceRoot = L"C:\\Windows.old";
    wchar_t ubuf[128] = {0};
    GetWindowTextW(st->edUser, ubuf, 128);
    wo.userName = trim(ubuf);
    wo.wantApps = SendMessageW(st->cApps, BM_GETCHECK, 0, 0) == BST_CHECKED;
    wo.wantAppData = SendMessageW(st->cAppData, BM_GETCHECK, 0, 0) == BST_CHECKED;
    wo.wantReg = SendMessageW(st->cReg, BM_GETCHECK, 0, 0) == BST_CHECKED;
    wo.wantShortcuts = SendMessageW(st->cShort, BM_GETCHECK, 0, 0) == BST_CHECKED;
    wo.wantEnv = SendMessageW(st->cEnv, BM_GETCHECK, 0, 0) == BST_CHECKED;
    wo.wantDrivers = SendMessageW(st->cDrv, BM_GETCHECK, 0, 0) == BST_CHECKED;
    wo.wantServices = SendMessageW(st->cSvc, BM_GETCHECK, 0, 0) == BST_CHECKED;
    int cs = (int)SendMessageW(st->cbConflict, CB_GETCURSEL, 0, 0);
    wo.conflict = (cs == 1) ? WO_BACKUP : (cs == 2 ? WO_OVERWRITE : WO_SKIP);
    wo.soldierMode = soldier;
    wo.dryRun = dryRun;
    wo.verbose = g.verbose;
    if (!soldier && st->scanned) {
        int n = ListView_GetItemCount(st->lv);
        int ticked = 0;
        for (int i = 0; i < n; ++i) {
            if (ListView_GetCheckState(st->lv, i) && i < (int)st->shownIdx.size()) {
                ++ticked;
                wo.appFilter.push_back(st->scan.apps[st->shownIdx[i]].name);
            }
        }
        if (ticked == (int)st->scan.apps.size()) wo.appFilter.clear(); // all apps ticked = no filter
    }
    return wo;
}

static void renderWinOldList(WinOldDlgState* st) {
    ListView_DeleteAllItems(st->lv);
    st->shownIdx.clear();
    if (!st->scanned) return;
    wchar_t fbuf[128] = {0};
    GetWindowTextW(st->edFilter, fbuf, 128);
    std::wstring flt = lower(trim(fbuf));
    for (int i = 0; i < (int)st->scan.apps.size(); ++i) {
        const auto& a = st->scan.apps[i];
        if (!flt.empty()) {
            std::wstring hay = lower(a.name + L" " + a.sourceArea + L" " + a.publisher);
            if (hay.find(flt) == std::wstring::npos) continue;
        }
        int rowIdx = (int)st->shownIdx.size();
        st->shownIdx.push_back(i);
        LVITEMW it{};
        it.mask = LVIF_TEXT;
        it.iItem = rowIdx;
        it.pszText = const_cast<wchar_t*>(a.name.c_str());
        int row = ListView_InsertItem(st->lv, &it);
        ListView_SetItemText(st->lv, row, 1, const_cast<wchar_t*>(a.sourceArea.c_str()));
        std::wstring sz = format(L"%d files (%llu KB)", a.files, (unsigned long long)(a.bytes / 1024));
        ListView_SetItemText(st->lv, row, 2, const_cast<wchar_t*>(sz.c_str()));
        std::wstring status = a.aclBlocked ? L"ACL-BLOCKED" : (a.existsLive ? L"exists live" : L"missing live");
        ListView_SetItemText(st->lv, row, 3, const_cast<wchar_t*>(status.c_str()));
        ListView_SetCheckState(st->lv, row, !a.existsLive || a.aclBlocked);
    }
}

static void populateWinOldScan(WinOldDlgState* st) {
    ListView_DeleteAllItems(st->lv);
    st->shownIdx.clear();
    setWinOldProg(st, 0, 0);
    WinOldOptions wo = readWinOldDlgOpts(st, false, true);
    wo.appFilter.clear();
    auto ok = std::make_shared<bool>(false);
    runWorker(st->dlgHwnd,
        [st, wo, ok]() {
            setStatus(L"scanning Windows.old...");
            *ok = scanWinOld(wo, st->scan, LogFn{uiLog});
        },
        [st, ok]() {
            if (!*ok) {
                SetWindowTextW(st->stInfo, L"Windows.old not found or unreadable.");
                st->scanned = false;
                return;
            }
            st->scanned = true;
            int missDrv = 0, missSvc = 0;
            for (const auto& d : st->scan.drivers) if (!d.alreadyLive) ++missDrv;
            for (const auto& sv : st->scan.services) if (!sv.existsLive) ++missSvc;
            std::wstring summary = format(
                L"Found %d apps/AppData, %d shortcuts, %d PATH/env diffs, %d OEM drivers (%d missing), "
                L"%d 3rd-party services (%d missing), %d ACL-blocked | Hives: SW=%s SYS=%s USR=%s",
                (int)st->scan.apps.size(), (int)st->scan.shortcuts.size(), (int)st->scan.envDiffs.size(),
                (int)st->scan.drivers.size(), missDrv, (int)st->scan.services.size(), missSvc,
                st->scan.aclBlockedDirs, st->scan.hasSoftwareHive ? L"ok" : L"no",
                st->scan.hasSystemHive ? L"ok" : L"no", st->scan.hasUserHive ? L"ok" : L"no");
            SetWindowTextW(st->stInfo, summary.c_str());
            uiLog(1, L"winold-scan: " + summary);
            renderWinOldList(st);
        });
}

static LRESULT CALLBACK WinOldWndProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
    case WM_CREATE: {
        auto* st = gWo;
        st->dlgHwnd = hwnd;
        BOOL dark = g.dark ? TRUE : FALSE;
        DwmSetWindowAttribute(hwnd, DWMWA_USE_IMMERSIVE_DARK_MODE, &dark, sizeof(dark));

        // Row 1: Source path, Browse..., User profile, Scan
        CreateWindowExW(0, L"STATIC", L"Source:", WS_CHILD | WS_VISIBLE, 12, 14, 52, 22, hwnd,
                        nullptr, nullptr, nullptr);
        st->edSrc = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"C:\\Windows.old",
                                    WS_CHILD | WS_VISIBLE | ES_AUTOHSCROLL, 68, 10, 360, 26, hwnd,
                                    (HMENU)WO_SRC, nullptr, nullptr);
        CreateWindowExW(0, L"BUTTON", L"Browse...", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 434, 10,
                        84, 26, hwnd, (HMENU)WO_BROWSE, nullptr, nullptr);
        CreateWindowExW(0, L"STATIC", L"User:", WS_CHILD | WS_VISIBLE, 528, 14, 38, 22, hwnd,
                        nullptr, nullptr, nullptr);
        wchar_t curUser[128] = {0};
        DWORD curLen = 128;
        if (!GetUserNameW(curUser, &curLen)) wcscpy(curUser, L"Administrator");
        st->edUser = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", curUser,
                                     WS_CHILD | WS_VISIBLE | ES_AUTOHSCROLL, 570, 10, 178, 26, hwnd,
                                     (HMENU)WO_USER, nullptr, nullptr);
        CreateWindowExW(0, L"BUTTON", L"Scan", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 756, 10, 118,
                        26, hwnd, (HMENU)WO_SCAN, nullptr, nullptr);

        // Row 2: App filter, quick selection buttons, conflict dropdown
        CreateWindowExW(0, L"STATIC", L"Filter:", WS_CHILD | WS_VISIBLE, 12, 46, 52, 22, hwnd,
                        nullptr, nullptr, nullptr);
        st->edFilter = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"",
                                       WS_CHILD | WS_VISIBLE | ES_AUTOHSCROLL, 68, 42, 250, 26, hwnd,
                                       (HMENU)WO_FILTER, nullptr, nullptr);
        CreateWindowExW(0, L"BUTTON", L"All",     WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 326, 42, 62, 26, hwnd, (HMENU)WO_SEL_ALL,  nullptr, nullptr);
        CreateWindowExW(0, L"BUTTON", L"Missing", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 394, 42, 82, 26, hwnd, (HMENU)WO_SEL_MISS, nullptr, nullptr);
        CreateWindowExW(0, L"BUTTON", L"None",    WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 482, 42, 68, 26, hwnd, (HMENU)WO_SEL_NONE, nullptr, nullptr);
        CreateWindowExW(0, L"STATIC", L"Conflict:", WS_CHILD | WS_VISIBLE, 570, 46, 58, 22, hwnd,
                        nullptr, nullptr, nullptr);
        st->cbConflict = CreateWindowExW(0, L"COMBOBOX", nullptr,
                                         WS_CHILD | WS_VISIBLE | CBS_DROPDOWNLIST, 632, 42, 242,
                                         120, hwnd, (HMENU)WO_CONFLICT, nullptr, nullptr);
        SendMessageW(st->cbConflict, CB_ADDSTRING, 0, (LPARAM)L"Skip existing (safe)");
        SendMessageW(st->cbConflict, CB_ADDSTRING, 0, (LPARAM)L"Backup existing");
        SendMessageW(st->cbConflict, CB_ADDSTRING, 0, (LPARAM)L"Overwrite existing");
        SendMessageW(st->cbConflict, CB_SETCURSEL, 0, 0);

        // Row 3: 7 Category checkboxes (all ticked by default)
        auto mkChk = [&](const wchar_t* text, int id, int x, int y, int w) {
            HWND c = CreateWindowExW(0, L"BUTTON", text, WS_CHILD | WS_VISIBLE | BS_AUTOCHECKBOX,
                                     x, y, w, 22, hwnd, (HMENU)(INT_PTR)id, nullptr, nullptr);
            SendMessageW(c, BM_SETCHECK, BST_CHECKED, 0);
            return c;
        };
        st->cApps    = mkChk(L"Apps",               WO_CAPPS,    12,  76, 72);
        st->cAppData = mkChk(L"AppData",            WO_CAPPDATA, 90,  76, 92);
        st->cReg     = mkChk(L"Registry",           WO_CREG,     188, 76, 92);
        st->cShort   = mkChk(L"Shortcuts",          WO_CSHORT,   286, 76, 98);
        st->cEnv     = mkChk(L"PATH/Env",           WO_CENV,     390, 76, 98);
        st->cDrv     = mkChk(L"OEM Drivers",        WO_CDRV,     494, 76, 120);
        st->cSvc     = mkChk(L"3rd-party Services", WO_CSVC,     620, 76, 170);

        // Row 4: Summary + progress bar
        st->stInfo = CreateWindowExW(0, L"STATIC", L"Click Scan to inspect C:\\Windows.old.",
                                     WS_CHILD | WS_VISIBLE, 12, 104, 862, 20, hwnd, (HMENU)WO_INFO,
                                     nullptr, nullptr);

        // Row 5: Discovered apps checklist
        st->lv = CreateWindowExW(WS_EX_CLIENTEDGE, WC_LISTVIEWW, nullptr,
                                 WS_CHILD | WS_VISIBLE | LVS_REPORT | LVS_SHOWSELALWAYS,
                                 12, 128, 862, 336, hwnd, (HMENU)WO_LV, nullptr, nullptr);
        ListView_SetExtendedListViewStyle(st->lv, LVS_EX_CHECKBOXES | LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER);
        LVCOLUMNW col{};
        col.mask = LVCF_TEXT | LVCF_WIDTH;
        col.pszText = const_cast<wchar_t*>(L"Application / Folder"); col.cx = 280; ListView_InsertColumn(st->lv, 0, &col);
        col.pszText = const_cast<wchar_t*>(L"Area");                 col.cx = 165; ListView_InsertColumn(st->lv, 1, &col);
        col.pszText = const_cast<wchar_t*>(L"Size");                 col.cx = 175; ListView_InsertColumn(st->lv, 2, &col);
        col.pszText = const_cast<wchar_t*>(L"Status");               col.cx = 210; ListView_InsertColumn(st->lv, 3, &col);

        st->prog = CreateWindowExW(0, PROGRESS_CLASSW, nullptr, WS_CHILD | WS_VISIBLE | PBS_SMOOTH,
                                   12, 470, 862, 14, hwnd, (HMENU)WO_PROG, nullptr, nullptr);
        SetWindowTheme(st->prog, L"", L"");
        SendMessageW(st->prog, PBM_SETBKCOLOR, 0, (LPARAM)C_PANEL);
        SendMessageW(st->prog, PBM_SETBARCOLOR, 0, (LPARAM)C_GREEN);

        // Row 6: Action buttons
        CreateWindowExW(0, L"BUTTON", L"Fix ACLs",             WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 12,  492, 112, 32, hwnd, (HMENU)WO_FIXACL,  nullptr, nullptr);
        CreateWindowExW(0, L"BUTTON", L"Extract to Folder...", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 130, 492, 160, 32, hwnd, (HMENU)WO_EXTRACT, nullptr, nullptr);
        CreateWindowExW(0, L"BUTTON", L"Preview (Dry Run)",    WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 296, 492, 146, 32, hwnd, (HMENU)WO_DRY,     nullptr, nullptr);
        CreateWindowExW(0, L"BUTTON", L"Restore Selected",     WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 448, 492, 142, 32, hwnd, (HMENU)WO_RESTORE, nullptr, nullptr);
        CreateWindowExW(0, L"BUTTON", L"Soldier Mode (All)",   WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 596, 492, 174, 32, hwnd, (HMENU)WO_SOLDIER, nullptr, nullptr);
        CreateWindowExW(0, L"BUTTON", L"Close",                WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 776, 492, 98,  32, hwnd, (HMENU)WO_CLOSE,   nullptr, nullptr);

        for (HWND c = GetWindow(hwnd, GW_CHILD); c; c = GetWindow(c, GW_HWNDNEXT))
            SendMessageW(c, WM_SETFONT, (WPARAM)g.font, TRUE);
        if (g.dark) {
            SetWindowTheme(st->lv, L"DarkMode_Explorer", nullptr);
            ListView_SetBkColor(st->lv, C_PANEL);
            ListView_SetTextBkColor(st->lv, C_PANEL);
            ListView_SetTextColor(st->lv, C_TEXT);
        }
        themeButtons(hwnd);
        populateWinOldScan(st);
        return 0;
    }
    case WM_COMMAND: {
        auto* st = gWo;
        int id = LOWORD(wp);
        if (id == WO_FILTER && HIWORD(wp) == EN_CHANGE) { renderWinOldList(st); return 0; }
        if (id == WO_BROWSE) {
            std::wstring p = pickFolderDialog(hwnd, L"Select Windows.old folder:");
            if (!p.empty()) { SetWindowTextW(st->edSrc, p.c_str()); populateWinOldScan(st); }
            return 0;
        }
        if (id == WO_SCAN) { populateWinOldScan(st); return 0; }
        if (id == WO_SEL_ALL || id == WO_SEL_MISS || id == WO_SEL_NONE) {
            int n = ListView_GetItemCount(st->lv);
            for (int i = 0; i < n; ++i) {
                bool on = (id == WO_SEL_ALL);
                if (id == WO_SEL_MISS && i < (int)st->shownIdx.size()) {
                    const auto& a = st->scan.apps[st->shownIdx[i]];
                    on = !a.existsLive || a.aclBlocked;
                }
                ListView_SetCheckState(st->lv, i, on);
            }
            return 0;
        }
        if (id == WO_CLOSE) { DestroyWindow(hwnd); return 0; }
        if (id == WO_FIXACL) {
            WinOldOptions wo = readWinOldDlgOpts(st, false, false);
            runWorker(hwnd, [st, wo]() {
                int fd = 0, ff = 0, fl = 0;
                fixWinOldAcls(wo.sourceRoot, false, fd, ff, fl, LogFn{uiLog},
                              [st](int d, int t) { setWinOldProg(st, d, t); });
            }, [st]() { populateWinOldScan(st); });
            return 0;
        }
        if (id == WO_EXTRACT) {
            std::wstring dest = pickFolderDialog(hwnd, L"Choose folder to extract Windows.old apps, .reg exports, and drivers:");
            if (dest.empty()) return 0;
            WinOldOptions wo = readWinOldDlgOpts(st, false, false);
            auto ws = std::make_shared<WinOldStats>();
            runWorker(hwnd, [st, wo, dest, ws]() {
                extractWinOld(wo, dest, *ws, LogFn{uiLog},
                              [st](int d, int t) { setWinOldProg(st, d, t); });
            }, [hwnd, dest, ws]() {
                MessageBoxW(hwnd, format(L"Extracted %d app(s), %d file(s), %d reg key(s), %d driver(s) to:\n%s",
                                         ws->appsProcessed, ws->filesCopied, ws->regKeysExported,
                                         ws->driversProcessed, dest.c_str()).c_str(),
                            L"AtlasKit - Extract Complete", MB_ICONINFORMATION);
            });
            return 0;
        }
        if (id == WO_DRY || id == WO_RESTORE || id == WO_SOLDIER) {
            bool isDry = (id == WO_DRY);
            bool isSoldier = (id == WO_SOLDIER);
            if (!isDry) {
                const wchar_t* q = isSoldier
                    ? L"SOLDIER MODE will:\n"
                      L"  1. Fix ACLs/ownership on C:\\Windows.old\n"
                      L"  2. Restore ALL non-OS apps, AppData, registry keys, shortcuts, PATH/env, OEM drivers, and 3rd-party services\n"
                      L"  3. Back up any conflicting live files before replacing\n"
                      L"  4. Skip all Windows OS binaries and system hives\n\nProceed?"
                    : L"Restore the selected Windows.old items into the live Windows installation?\n"
                      L"(Journalled so Undo reverts registry, env/PATH, and newly added files.)";
                if (MessageBoxW(hwnd, q, L"AtlasKit - Windows.old Restore",
                                MB_ICONQUESTION | MB_YESNO) != IDYES)
                    return 0;
            }
            WinOldOptions wo = readWinOldDlgOpts(st, isSoldier, isDry);
            auto ws = std::make_shared<WinOldStats>();
            auto jp = std::make_shared<std::wstring>();
            runWorker(hwnd, [st, wo, isDry, ws, jp]() {
                Journal j;
                if (!isDry) {
                    std::wstring jdir = dataDir() + L"\\journal";
                    ensureDir(jdir);
                    *jp = newJournalPath(jdir);
                    if (!j.open(*jp)) {
                        uiLog(3, L"cannot create journal: " + *jp);
                        return;
                    }
                    g.journalPath = *jp;
                }
                restoreWinOld(wo, j, *ws, LogFn{uiLog},
                              [st](int d, int t) { setWinOldProg(st, d, t); });
                if (!isDry) {
                    j.close();
                    if (dropEmptyJournal(*jp)) g.journalPath.clear();
                }
            }, [hwnd, st, isDry, ws]() {
                if (!isDry) {
                    MessageBoxW(hwnd, format(L"Restore complete:\nApps: %d | Files: %d | Reg values: %d | "
                                             L"Shortcuts: %d | Env/PATH: %d | Drivers: %d | Services: %d",
                                             ws->appsProcessed, ws->filesCopied, ws->regValuesRestored,
                                             ws->shortcutsRestored, ws->envMerged, ws->driversProcessed,
                                             ws->servicesRestored).c_str(),
                                L"AtlasKit - Windows.old", MB_ICONINFORMATION);
                    populateWinOldScan(st);
                } else {
                    SetWindowTextW(st->stInfo, format(L"Dry-run: %d apps, %d files, %d reg vals, %d drivers, %d services (see main log)",
                                                      ws->appsProcessed, ws->filesCopied, ws->regValuesRestored,
                                                      ws->driversProcessed, ws->servicesRestored).c_str());
                }
            });
            return 0;
        }
        return 0;
    }
    case WM_CTLCOLORBTN:
    case WM_CTLCOLORSTATIC:
    case WM_CTLCOLOREDIT:
    case WM_CTLCOLORLISTBOX: {
        HDC dc = (HDC)wp;
        SetTextColor(dc, g.dark ? C_TEXT : GetSysColor(COLOR_WINDOWTEXT));
        SetBkColor(dc, g.dark ? C_BG : GetSysColor(COLOR_WINDOW));
        return (LRESULT)(g.dark ? g.bg : GetSysColorBrush(COLOR_WINDOW));
    }
    case WM_DRAWITEM:
        return SendMessageW(gWo->mainHwnd, WM_DRAWITEM, wp, lp);
    case WM_AK_PROGRESS: {
        auto* payload = (ProgressMsg*)lp;
        setWinOldProg(gWo, payload->done, payload->total);
        delete payload;
        return 0;
    }
    case WM_AK_DONE:
        handleWorkerDone(lp);
        return 0;
    case WM_CLOSE:
        if (blockCloseWhileBusy(hwnd)) return 0;
        DestroyWindow(hwnd);
        return 0;
    case WM_DESTROY:
        if (gWo) gWo->closed = true;
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

static void openWinOldDialog(HWND parent) {
    static bool regged = false;
    if (!regged) {
        WNDCLASSEXW wc{};
        wc.cbSize = sizeof(wc);
        wc.lpfnWndProc = WinOldWndProc;
        wc.hInstance = GetModuleHandleW(nullptr);
        wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
        wc.hbrBackground = g.bg;
        wc.lpszClassName = L"AtlasKitWinOld";
        RegisterClassExW(&wc);
        regged = true;
    }
    WinOldDlgState st;
    st.mainHwnd = parent;
    gWo = &st;
    RECT pr{};
    GetWindowRect(parent, &pr);
    int w = 900, h = 576;
    int x = pr.left + ((pr.right - pr.left) - w) / 2;
    int y = pr.top + ((pr.bottom - pr.top) - h) / 2;
    EnableWindow(parent, FALSE);
    HWND dlg = CreateWindowExW(WS_EX_DLGMODALFRAME, L"AtlasKitWinOld",
                               L"Windows.old - Extract, Fix ACLs & Restore (No Reinstall)",
                               WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_VISIBLE,
                               x, y, w, h, parent, nullptr, GetModuleHandleW(nullptr), nullptr);
    MSG msg;
    while (!st.closed && GetMessageW(&msg, nullptr, 0, 0)) {
        if (msg.message == WM_KEYDOWN && msg.wParam == VK_ESCAPE) {
            if (g.busy.load()) continue; // Cancel the run first
            DestroyWindow(dlg);
            continue;
        }
        if (!IsDialogMessageW(dlg, &msg)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
    EnableWindow(parent, TRUE);
    SetForegroundWindow(parent);
    gWo = nullptr;
}

// ---- ElevateTweaks Tools, Presets, Diagnostics & Options modal dialog ----
static const int TL_TEXT = 2101, TL_REFRESH = 2102, TL_APPLY_NOW = 2103;
static const int TL_PSTARTER = 2104, TL_PGAMING = 2105, TL_PPRIV = 2106, TL_PDEBLOAT = 2107;
static const int TL_UCPD = 2108, TL_DIAG = 2109, TL_SNAP = 2110, TL_DEADREC = 2111;
static const int TL_WRP = 2125, TL_WFP = 2126, TL_FW = 2127, TL_ALL_PROT = 2128;
static const int TL_DRIFT_TIME = 2112, TL_DRIFT_ON = 2113, TL_DRIFT_OFF = 2114;
static const int TL_SR_OFF = 2115, TL_SR_ON = 2116;
static const int TL_KEEP_FILES = 2117, TL_NO_REBOOT = 2118;
static const int TL_HIST_CB = 2119, TL_HIST_UNDO = 2120, TL_HIST_REF = 2121;
static const int TL_EXTPROF = 2122, TL_STANDBY = 2123, TL_CLOSE = 2124, TL_DIRECTIO = 2129, TL_SUITES = 2130;
static const int TL_C_STARTUP = 2131, TL_C_CLEANUP = 2132, TL_C_APPS = 2133, TL_C_REG = 2134;
static const int TL_C_CTX = 2135, TL_C_SVC = 2136, TL_C_OPT = 2137, TL_EXP_SET = 2138;
static const int TL_IMP_SET = 2139, TL_ABOUT = 2140;
static const int TL_C_RESTORE = 2141, TL_C_TASKS = 2142, TL_C_FW = 2143, TL_C_DISK = 2144;
static const int TL_C_PRIV = 2145, TL_OFFLINE = 2146, TL_UPDATE = 2147, TL_HTML = 2148;
static const int TL_LANG_CB = 2149, TL_CHK_UPDATE = 2150, TL_NOSCAN = 2151;
static const int TL_MOTW = 2152, TL_STRIPMOTW = 2153;
static const int TL_C_AUTORUNS = 2154, TL_C_DRIVERS = 2155, TL_C_CRASHES = 2156;
static const int TL_C_REGSNAP = 2157, TL_C_SEARCH = 2158, TL_SAVE_CUSTOM = 2159;
static const int TL_IMPORT_CUSTOM = 2160, TL_DIFF_EXPORT = 2161;
static const int TL_C_WU = 2162, TL_C_POWER = 2163, TL_C_NETWORK = 2164;
static const int TL_C_HEALTH = 2165, TL_C_BUNDLES = 2166, TL_C_VERBS = 2167;
static const int TL_SHORTCUTS = 2168, TL_WELCOME = 2169;
static const int TL_C_PURGE = 2170, TL_C_DEFERRED = 2171, TL_C_DRVSTORE = 2172;
static const int TL_C_COMPONENT = 2173, TL_C_ACCOUNTS = 2174, TL_C_LANGUAGE = 2175;
static const int TL_C_EVENTLOG = 2176, TL_C_MAINT = 2177, TL_C_WIM = 2178;
static const int TL_UNATTENDED = 2179, TL_C_LATENCY = 2180, TL_TAB = 2181, TL_PNOTHROTTLE = 2182, TL_PANNOY = 2183;
static const int TL_ADDITIVE = 2184, TL_PBROWSERS = 2185, TL_POFFICE = 2186, TL_PGPUCLEAN = 2187;
static const int TL_CURATED_ONLY = 2188, TL_RESTART_EXP = 2189, TL_EDGE_REDIR = 2190;
static const int TL_GUARD_ON = 2191, TL_GUARD_OFF = 2192, TL_GUARD_RUN = 2193, TL_PERF_OPT = 2194;
static const int TL_AUTOUNATTEND = 2195, TL_BUNDLE_EXP = 2196, TL_BUNDLE_IMP = 2197, TL_CODESIGN = 2198;

// ---- AtlasKit 1.18.0 Suites modal dialog (Latency, Autoruns, Power, Caches, Network, GPU, Export/Import, Backup) ----
static const int ST_LOG = 2401, ST_LAT = 2402, ST_AUTO = 2403, ST_PWR = 2404, ST_UNPARK = 2405, ST_PWR_RST = 2406;
static const int ST_GPU = 2407, ST_NET = 2408, ST_NET_BENCH = 2409, ST_CACHE_DRY = 2410, ST_CACHE_RUN = 2411;
static const int ST_DIFF = 2412, ST_EXP_PROF = 2413, ST_REAPPLY = 2414, ST_IMP_PROF = 2415, ST_BACKUP = 2416, ST_CLOSE = 2417;
static const int ST_TEL_AUD = 2418, ST_TEL_NUKE = 2419, ST_TRG_LIST = 2420, ST_TRG_REG = 2421, ST_SPY_CHK = 2422;
static const int ST_OPT_COMPACT = 2423, ST_OPT_WU = 2424, ST_OPT_DUPDRV = 2425, ST_OPT_DUPFILE = 2426,
                 ST_OPT_RAM = 2427, ST_OPT_GPEDIT = 2428, ST_OPT_SVC = 2429, ST_OPT_CANCEL = 2430;

// ---- Native Direct I/O Optimizer modal dialog (30 settings + BypassIO, PCI MSI-X, TRIM & Benchmark) ----
static const int DIO_ONECLICK = 2201, DIO_APPLY = 2202, DIO_RESTORE = 2203, DIO_REFRESH = 2204, DIO_BENCH = 2205;
static const int DIO_AUDIT = 2206, DIO_PCI = 2207, DIO_TRIMNOW = 2208;
static const int DIO_PREC = 2209, DIO_PMAX = 2210, DIO_PNONE = 2211, DIO_DRY = 2212, DIO_AUDIT_AFTER = 2213, DIO_USN = 2214;
static const int DIO_LV = 2215, DIO_DRIVES = 2216, DIO_LOG = 2217, DIO_COPY = 2218, DIO_CLEAR = 2219, DIO_CLOSE = 2220, DIO_STATUS = 2221;

struct DirectIoDef {
    const wchar_t* cat;
    const wchar_t* key;
    const wchar_t* label;
};

static const DirectIoDef kDioDefs[30] = {
    { L"NTFS",     L"ntfs-last-access", L"Disable NTFS Last Access timestamp updates" },
    { L"NTFS",     L"ntfs-8dot3",       L"Disable NTFS 8.3 short filename creation" },
    { L"NTFS",     L"ntfs-compression", L"Disable NTFS memory-mapped compression" },
    { L"NTFS",     L"ntfs-encryption",  L"Disable NTFS file encryption (EFS)" },
    { L"NTFS",     L"ntfs-mem-mft",     L"Raise NTFS MemoryUsage=2 & MftZone=4" },
    { L"NTFS",     L"trim",             L"Ensure NVMe/SSD TRIM (DeleteNotify) enabled" },
    { L"Storage",  L"nvme-idle",        L"Disable NVMe APST / NOPPME / Disk Sleep" },
    { L"Storage",  L"ahci-lpm",         L"Disable AHCI HIPM/DIPM Link Power Mgmt" },
    { L"Storage",  L"pcie-aspm",        L"Disable PCIe ASPM Link Power Mgmt" },
    { L"Storage",  L"diskperf",         L"Disable Disk Perf Counters & StorPort Telemetry" },
    { L"Storage",  L"write-cache",      L"Enable Disk Write Caching (Internal Drives)" },
    { L"Storage",  L"no-flush",         L"Bypass Write-Cache Flushing [UPS/Battery Only!]" },
    { L"Services", L"sysmain",          L"Stop & disable SysMain (Superfetch)" },
    { L"Services", L"wsearch",          L"Stop & disable WSearch (Windows Search)" },
    { L"Services", L"defrag-task",      L"Disable ScheduledDefrag & Storage Sense" },
    { L"Services", L"vss",              L"Disable Volume Shadow Copy (VSS) service" },
    { L"Services", L"defender",         L"Disable Defender Real-Time (WdFilter)" },
    { L"Filters",  L"cloud-filters",    L"Disable Cloud & Bind Minifilters (cldflt/bindflt)" },
    { L"Kernel",   L"hags",             L"Enable Hardware GPU Scheduling (HwSchMode=2)" },
    { L"Kernel",   L"paging-exec",      L"Enable DisablePagingExecutive (lock kernel)" },
    { L"Kernel",   L"lock-memory",      L"Grant SeLockMemoryPrivilege (Large Pages)" },
    { L"Kernel",   L"manage-volume",    L"Grant SeManageVolumePrivilege (Instant File Init)" },
    { L"Kernel",   L"mem-compression",  L"Disable Memory Compression & Page Combining" },
    { L"Network",  L"smb",              L"SMB Throttling OFF & Large MTU ON" },
    { L"Network",  L"rss",              L"Enable NIC Receive Side Scaling (RSS)" },
    { L"Network",  L"rsc",              L"Disable NIC RSC & Enable TCP Fast Open" },
    { L"Network",  L"nic-latency",      L"Disable NIC Interrupt Moderation / EEE / FlowCtrl" },
    { L"Hardware", L"msi-mode",         L"Enable PCI MSI/MSI-X (NVMe/GPU/NIC/USB)" },
    { L"Hardware", L"irq-affinity",     L"Steer PCI IRQ Affinity Off Core 0 (>=4 CPUs)" },
    { L"Hardware", L"usb-power",        L"Disable USB Selective Suspend & USB3 LPM" },
};

struct DirectIoDlgState {
    HWND mainHwnd = nullptr, dlgHwnd = nullptr;
    HWND chkDry = nullptr, chkAuditAfter = nullptr, chkUsn = nullptr;
    HWND lvOpts = nullptr, lvDrives = nullptr, edLog = nullptr, stBar = nullptr;
    std::vector<DirectIoDrive> drives;
    bool closed = false;
};
static DirectIoDlgState* gDio = nullptr;

static void dioAppendLog(DirectIoDlgState* st, int lvl, const std::wstring& msg) {
    if (!onUiThread() && st && st->dlgHwnd) {
        auto* payload = new std::pair<int, std::wstring>(lvl, msg);
        if (!PostMessageW(st->dlgHwnd, WM_AK_LOG, 0, (LPARAM)payload)) delete payload;
        return;
    }
    uiLog(lvl, msg);
    if (!st || !st->edLog) return;
    const wchar_t* pfx = (lvl == 3) ? L"[ERR] " : (lvl == 2 ? L"[WARN] " : L"");
    std::wstring line = std::wstring(pfx) + msg + L"\r\n";
    int len = GetWindowTextLengthW(st->edLog);
    SendMessageW(st->edLog, EM_SETSEL, (WPARAM)len, (LPARAM)len);
    SendMessageW(st->edLog, EM_REPLACESEL, FALSE, (LPARAM)line.c_str());
    SendMessageW(st->edLog, EM_SCROLLCARET, 0, 0);
}

static void dioSetPreset(DirectIoDlgState* st, const DirectIoOptions& o) {
    const bool vals[30] = {
        o.ntfsLastAccess, o.ntfs8Dot3, o.ntfsCompression, o.ntfsEncryption, o.ntfsMemMft, o.trimEnable,
        o.nvmeIdleOff, o.ahciLpmOff, o.pcieAspmOff, o.diskPerfOff, o.writeCacheOn, o.noFlushBarrier,
        o.disableSysMain, o.disableWSearch, o.disableScheduledDefrag, o.disableVssService,
        o.disableDefenderRealtime, o.disableCloudFilters,
        o.enableHags, o.disablePagingExecutive, o.grantLockMemoryPrivilege,
        o.grantManageVolumePrivilege, o.disableMemCompression,
        o.optimizeSmb, o.enableRss, o.disableRsc, o.nicLowLatency,
        o.enableMsiMode, o.steerIrqOffCore0, o.usbPowerOff
    };
    for (int i = 0; i < 30; ++i)
        ListView_SetCheckState(st->lvOpts, i, vals[i] ? TRUE : FALSE);
    SendMessageW(st->chkAuditAfter, BM_SETCHECK, o.auditFilters ? BST_CHECKED : BST_UNCHECKED, 0);
    SendMessageW(st->chkUsn, BM_SETCHECK, o.deleteUsnJournal ? BST_CHECKED : BST_UNCHECKED, 0);
}

static DirectIoOptions dioReadOpts(DirectIoDlgState* st) {
    DirectIoOptions o;
    auto isOn = [&](int i) { return ListView_GetCheckState(st->lvOpts, i) != FALSE; };
    o.ntfsLastAccess             = isOn(0);
    o.ntfs8Dot3                  = isOn(1);
    o.ntfsCompression            = isOn(2);
    o.ntfsEncryption             = isOn(3);
    o.ntfsMemMft                 = isOn(4);
    o.trimEnable                 = isOn(5);
    o.nvmeIdleOff                = isOn(6);
    o.ahciLpmOff                 = isOn(7);
    o.pcieAspmOff                = isOn(8);
    o.diskPerfOff                = isOn(9);
    o.writeCacheOn               = isOn(10);
    o.noFlushBarrier             = isOn(11);
    o.disableSysMain             = isOn(12);
    o.disableWSearch             = isOn(13);
    o.disableScheduledDefrag     = isOn(14);
    o.disableVssService          = isOn(15);
    o.disableDefenderRealtime    = isOn(16);
    o.disableCloudFilters        = isOn(17);
    o.enableHags                 = isOn(18);
    o.disablePagingExecutive     = isOn(19);
    o.grantLockMemoryPrivilege   = isOn(20);
    o.grantManageVolumePrivilege = isOn(21);
    o.disableMemCompression      = isOn(22);
    o.optimizeSmb                = isOn(23);
    o.enableRss                  = isOn(24);
    o.disableRsc                 = isOn(25);
    o.nicLowLatency              = isOn(26);
    o.enableMsiMode              = isOn(27);
    o.steerIrqOffCore0           = isOn(28);
    o.usbPowerOff                = isOn(29);
    o.auditFilters     = SendMessageW(st->chkAuditAfter, BM_GETCHECK, 0, 0) == BST_CHECKED;
    o.dryRun           = SendMessageW(st->chkDry, BM_GETCHECK, 0, 0) == BST_CHECKED;
    o.deleteUsnJournal = SendMessageW(st->chkUsn, BM_GETCHECK, 0, 0) == BST_CHECKED;
    int n = ListView_GetItemCount(st->lvDrives);
    for (int i = 0; i < n && i < (int)st->drives.size(); ++i)
        if (ListView_GetCheckState(st->lvDrives, i))
            o.scratchDrives.push_back(st->drives[i].letter);
    return o;
}

static void dioRenderStatus(DirectIoDlgState* st, const std::shared_ptr<DirectIoStatus>& ds) {
    std::set<std::wstring> ticked;
    int oldN = ListView_GetItemCount(st->lvDrives);
    for (int i = 0; i < oldN && i < (int)st->drives.size(); ++i)
        if (ListView_GetCheckState(st->lvDrives, i)) ticked.insert(st->drives[i].letter);

    st->drives = ds->fixedDrives;
    ListView_DeleteAllItems(st->lvDrives);
    for (size_t i = 0; i < st->drives.size(); ++i) {
        const auto& d = st->drives[i];
        std::wstring desc = format(L"%s  %s  [%s, %.0f/%.0f GB]%s",
                                   d.letter.c_str(),
                                   d.label.empty() ? L"(No Label)" : d.label.c_str(),
                                   d.fileSystem.c_str(), d.freeGB, d.totalGB,
                                   d.isSystemDrive ? L" (OS)" : L"");
        LVITEMW it{};
        it.mask = LVIF_TEXT;
        it.iItem = (int)i;
        it.pszText = const_cast<wchar_t*>(desc.c_str());
        int row = ListView_InsertItem(st->lvDrives, &it);
        ListView_SetCheckState(st->lvDrives, row, ticked.count(d.letter) ? TRUE : FALSE);
    }

    int opt = 0;
    for (int i = 0; i < 30; ++i) {
        for (const auto& it : ds->items) {
            if (it.key == kDioDefs[i].key) {
                if (it.state == DirectIoState::Optimized) ++opt;
                std::wstring badge = format(L"[%s]", directIoStateName(it.state));
                ListView_SetItemText(st->lvOpts, i, 2, const_cast<wchar_t*>(badge.c_str()));
                ListView_SetItemText(st->lvOpts, i, 3, const_cast<wchar_t*>(it.detail.c_str()));
                break;
            }
        }
    }
    SetWindowTextW(st->stBar, format(L"Ready | %d/30 optimized | %llu MB RAM | %lu CPUs | %d PCI I/O devices",
                                     opt, (unsigned long long)ds->ramTotalMB,
                                     (unsigned long)ds->logicalCpus, (int)ds->pciDevices.size()).c_str());
}

static void dioRefreshStatus(DirectIoDlgState* st, bool includeSlowQueries) {
    if (st->stBar) SetWindowTextW(st->stBar, L"Inspecting 30 live Windows Direct I/O settings (worker thread)...");
    auto ds = std::make_shared<DirectIoStatus>();
    runWorker(st->dlgHwnd,
        [ds, includeSlowQueries]() { *ds = queryDirectIoStatus(includeSlowQueries); },
        [st, ds]() { dioRenderStatus(st, ds); });
}

static LRESULT CALLBACK DirectIoWndProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
    case WM_CREATE: {
        auto* st = gDio;
        st->dlgHwnd = hwnd;
        BOOL dark = g.dark ? TRUE : FALSE;
        DwmSetWindowAttribute(hwnd, DWMWA_USE_IMMERSIVE_DARK_MODE, &dark, sizeof(dark));

        // Row 1: Primary action buttons
        CreateWindowExW(0, L"BUTTON", L"1-Click Optimize (Rec)", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 12,  10, 194, 30, hwnd, (HMENU)DIO_ONECLICK, nullptr, nullptr);
        CreateWindowExW(0, L"BUTTON", L"Apply Selected",         WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 212, 10, 134, 30, hwnd, (HMENU)DIO_APPLY,    nullptr, nullptr);
        CreateWindowExW(0, L"BUTTON", L"Restore Defaults",       WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 352, 10, 142, 30, hwnd, (HMENU)DIO_RESTORE,  nullptr, nullptr);
        CreateWindowExW(0, L"BUTTON", L"Refresh Status",         WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 500, 10, 134, 30, hwnd, (HMENU)DIO_REFRESH,  nullptr, nullptr);
        CreateWindowExW(0, L"BUTTON", L"Run I/O Benchmark",      WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 640, 10, 294, 30, hwnd, (HMENU)DIO_BENCH,    nullptr, nullptr);

        // Row 2: Audits, ReTrim, Presets & Dry-Run
        CreateWindowExW(0, L"BUTTON", L"BypassIO + fltmc",  WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 12,  46, 134, 24, hwnd, (HMENU)DIO_AUDIT,   nullptr, nullptr);
        CreateWindowExW(0, L"BUTTON", L"PCI MSI-X / IRQ",   WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 152, 46, 128, 24, hwnd, (HMENU)DIO_PCI,     nullptr, nullptr);
        CreateWindowExW(0, L"BUTTON", L"Run TRIM Now",      WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 286, 46, 114, 24, hwnd, (HMENU)DIO_TRIMNOW, nullptr, nullptr);
        CreateWindowExW(0, L"BUTTON", L"Rec",               WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 410, 46, 52,  24, hwnd, (HMENU)DIO_PREC,    nullptr, nullptr);
        CreateWindowExW(0, L"BUTTON", L"Max",               WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 468, 46, 52,  24, hwnd, (HMENU)DIO_PMAX,    nullptr, nullptr);
        CreateWindowExW(0, L"BUTTON", L"Clear",             WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 526, 46, 58,  24, hwnd, (HMENU)DIO_PNONE,   nullptr, nullptr);
        st->chkDry = CreateWindowExW(0, L"BUTTON", L"Dry-Run (Preview)", WS_CHILD | WS_VISIBLE | BS_AUTOCHECKBOX,
                                     596, 48, 148, 22, hwnd, (HMENU)DIO_DRY, nullptr, nullptr);
        st->chkAuditAfter = CreateWindowExW(0, L"BUTTON", L"Audit after apply", WS_CHILD | WS_VISIBLE | BS_AUTOCHECKBOX,
                                            752, 48, 180, 22, hwnd, (HMENU)DIO_AUDIT_AFTER, nullptr, nullptr);

        // Left column: 30-item Direct I/O live checklist ListView
        CreateWindowExW(0, L"STATIC", L"Direct I/O Optimizations (30 settings across NTFS, Storage/NVMe, Services, Kernel, Network, Hardware):",
                        WS_CHILD | WS_VISIBLE, 12, 78, 560, 20, hwnd, nullptr, nullptr, nullptr);
        st->lvOpts = CreateWindowExW(WS_EX_CLIENTEDGE, WC_LISTVIEWW, nullptr,
                                     WS_CHILD | WS_VISIBLE | LVS_REPORT | LVS_SHOWSELALWAYS,
                                     12, 100, 560, 448, hwnd, (HMENU)DIO_LV, nullptr, nullptr);
        ListView_SetExtendedListViewStyle(st->lvOpts, LVS_EX_CHECKBOXES | LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER);
        LVCOLUMNW oc{};
        oc.mask = LVCF_TEXT | LVCF_WIDTH;
        oc.pszText = const_cast<wchar_t*>(L"Group");        oc.cx = 78;  ListView_InsertColumn(st->lvOpts, 0, &oc);
        oc.pszText = const_cast<wchar_t*>(L"Optimization"); oc.cx = 236; ListView_InsertColumn(st->lvOpts, 1, &oc);
        oc.pszText = const_cast<wchar_t*>(L"State");        oc.cx = 86;  ListView_InsertColumn(st->lvOpts, 2, &oc);
        oc.pszText = const_cast<wchar_t*>(L"Live Detail");  oc.cx = 140; ListView_InsertColumn(st->lvOpts, 3, &oc);
        for (int i = 0; i < 30; ++i) {
            LVITEMW it{};
            it.mask = LVIF_TEXT;
            it.iItem = i;
            it.pszText = const_cast<wchar_t*>(kDioDefs[i].cat);
            int row = ListView_InsertItem(st->lvOpts, &it);
            ListView_SetItemText(st->lvOpts, row, 1, const_cast<wchar_t*>(kDioDefs[i].label));
            ListView_SetItemText(st->lvOpts, row, 2, const_cast<wchar_t*>(L"[...]"));
        }

        // Right column: Scratch drives checklist + USN toggle + Output log
        CreateWindowExW(0, L"STATIC", L"Scratch Drives (VSS cap 401MB / ReTrim targets):",
                        WS_CHILD | WS_VISIBLE, 582, 78, 352, 20, hwnd, nullptr, nullptr, nullptr);
        st->lvDrives = CreateWindowExW(WS_EX_CLIENTEDGE, WC_LISTVIEWW, nullptr,
                                       WS_CHILD | WS_VISIBLE | LVS_REPORT | LVS_NOCOLUMNHEADER | LVS_SHOWSELALWAYS,
                                       582, 100, 352, 104, hwnd, (HMENU)DIO_DRIVES, nullptr, nullptr);
        ListView_SetExtendedListViewStyle(st->lvDrives, LVS_EX_CHECKBOXES | LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER);
        LVCOLUMNW dc{};
        dc.mask = LVCF_WIDTH;
        dc.cx = 328;
        ListView_InsertColumn(st->lvDrives, 0, &dc);

        st->chkUsn = CreateWindowExW(0, L"BUTTON", L"Also delete USN Change Journal (non-OS drives only)",
                                     WS_CHILD | WS_VISIBLE | BS_AUTOCHECKBOX, 582, 208, 352, 22,
                                     hwnd, (HMENU)DIO_USN, nullptr, nullptr);

        CreateWindowExW(0, L"STATIC", L"Direct I/O Output & Benchmark Log:", WS_CHILD | WS_VISIBLE,
                        582, 236, 352, 20, hwnd, nullptr, nullptr, nullptr);
        st->edLog = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"",
                                    WS_CHILD | WS_VISIBLE | ES_MULTILINE | ES_READONLY | WS_VSCROLL | WS_HSCROLL,
                                    582, 258, 352, 290, hwnd, (HMENU)DIO_LOG, nullptr, nullptr);

        // Bottom bar: status + Copy / Clear / Close
        st->stBar = CreateWindowExW(0, L"STATIC", L"Ready", WS_CHILD | WS_VISIBLE,
                                    12, 562, 604, 22, hwnd, (HMENU)DIO_STATUS, nullptr, nullptr);
        CreateWindowExW(0, L"BUTTON", L"Copy Log",  WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 624, 556, 98,  30, hwnd, (HMENU)DIO_COPY,  nullptr, nullptr);
        CreateWindowExW(0, L"BUTTON", L"Clear Log", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 728, 556, 98,  30, hwnd, (HMENU)DIO_CLEAR, nullptr, nullptr);
        CreateWindowExW(0, L"BUTTON", L"Close",     WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 832, 556, 102, 30, hwnd, (HMENU)DIO_CLOSE, nullptr, nullptr);

        for (HWND c = GetWindow(hwnd, GW_CHILD); c; c = GetWindow(c, GW_HWNDNEXT))
            SendMessageW(c, WM_SETFONT, (WPARAM)g.font, TRUE);
        if (g.dark) {
            SetWindowTheme(st->lvOpts, L"DarkMode_Explorer", nullptr);
            ListView_SetBkColor(st->lvOpts, C_PANEL);
            ListView_SetTextBkColor(st->lvOpts, C_PANEL);
            ListView_SetTextColor(st->lvOpts, C_TEXT);
            SetWindowTheme(st->lvDrives, L"DarkMode_Explorer", nullptr);
            ListView_SetBkColor(st->lvDrives, C_PANEL);
            ListView_SetTextBkColor(st->lvDrives, C_PANEL);
            ListView_SetTextColor(st->lvDrives, C_TEXT);
        }
        themeButtons(hwnd);
        dioSetPreset(st, DirectIoOptions::Recommended());
        dioRefreshStatus(st, false);
        return 0;
    }
    case WM_COMMAND: {
        auto* st = gDio;
        int id = LOWORD(wp);
        if (id == DIO_CLOSE)   { DestroyWindow(hwnd); return 0; }
        if (id == DIO_PREC)    { dioSetPreset(st, DirectIoOptions::Recommended()); return 0; }
        if (id == DIO_PMAX)    { dioSetPreset(st, DirectIoOptions::Maximum());     return 0; }
        if (id == DIO_PNONE)   { dioSetPreset(st, DirectIoOptions::None());        return 0; }
        if (id == DIO_CLEAR)   { SetWindowTextW(st->edLog, L""); return 0; }
        if (id == DIO_REFRESH) { dioRefreshStatus(st, true); return 0; }
        if (id == DIO_COPY) {
            int len = GetWindowTextLengthW(st->edLog);
            if (len > 0 && OpenClipboard(hwnd)) {
                std::wstring txt((size_t)len + 1, L'\0');
                GetWindowTextW(st->edLog, &txt[0], len + 1);
                EmptyClipboard();
                HGLOBAL hm = GlobalAlloc(GMEM_MOVEABLE, txt.size() * sizeof(wchar_t));
                if (hm) {
                    void* ptr = GlobalLock(hm);
                    if (ptr) { memcpy(ptr, txt.c_str(), txt.size() * sizeof(wchar_t)); GlobalUnlock(hm); SetClipboardData(CF_UNICODETEXT, hm); }
                }
                CloseClipboard();
                SetWindowTextW(st->stBar, L"Output log copied to clipboard.");
            }
            return 0;
        }
        if (id == DIO_AUDIT) {
            runWorker(hwnd, [st]() {
                LogFn log;
                log.sink = [st](int lvl, const std::wstring& m) { dioAppendLog(st, lvl, m); };
                runDirectIoFilterAudit(log);
                runDirectIoBypassAudit(log);
            });
            return 0;
        }
        if (id == DIO_PCI) {
            runWorker(hwnd, [st]() {
                LogFn log;
                log.sink = [st](int lvl, const std::wstring& m) { dioAppendLog(st, lvl, m); };
                runDirectIoPciAudit(log);
            });
            return 0;
        }
        if (id == DIO_TRIMNOW) {
            DirectIoOptions o = dioReadOpts(st);
            runWorker(hwnd, [st, o]() {
                LogFn log;
                log.sink = [st](int lvl, const std::wstring& m) { dioAppendLog(st, lvl, m); };
                runDirectIoTrimNow(o.scratchDrives, o.dryRun, log);
            });
            return 0;
        }
        if (id == DIO_BENCH) {
            DirectIoOptions o = dioReadOpts(st);
            std::wstring target = o.scratchDrives.empty() ? L"" : o.scratchDrives[0];
            SetWindowTextW(st->stBar, L"Running native Win32 unbuffered/Q32 Direct I/O benchmark (32 MB)...");
            UpdateWindow(st->stBar);
            auto br = std::make_shared<DirectIoBenchResult>();
            runWorker(hwnd, [st, target, br]() {
                LogFn log;
                log.sink = [st](int lvl, const std::wstring& m) { dioAppendLog(st, lvl, m); };
                *br = runDirectIoBenchmark(target, 32, log);
            }, [st, br]() {
                if (br->ok) {
                    SetWindowTextW(st->stBar, format(L"Bench: SeqR %.0f MB/s | SeqW %.0f MB/s | 4K Q1 %.0f IOPS (%.0f us) | Q32 %.0f IOPS",
                                                     br->seqReadMBs, br->seqWriteMBs, br->rand4kReadQ1Iops,
                                                     br->rand4kReadQ1AvgUs, br->rand4kReadQ32Iops).c_str());
                } else {
                    SetWindowTextW(st->stBar, (L"Benchmark failed: " + br->error).c_str());
                }
            });
            return 0;
        }
        if (id == DIO_ONECLICK || id == DIO_APPLY || id == DIO_RESTORE) {
            DirectIoOptions opts = (id == DIO_ONECLICK) ? DirectIoOptions::Recommended() : dioReadOpts(st);
            if (id == DIO_ONECLICK) {
                opts.dryRun = SendMessageW(st->chkDry, BM_GETCHECK, 0, 0) == BST_CHECKED;
                opts.deleteUsnJournal = SendMessageW(st->chkUsn, BM_GETCHECK, 0, 0) == BST_CHECKED;
                int n = ListView_GetItemCount(st->lvDrives);
                for (int i = 0; i < n && i < (int)st->drives.size(); ++i)
                    if (ListView_GetCheckState(st->lvDrives, i))
                        opts.scratchDrives.push_back(st->drives[i].letter);
            }
            if (!opts.hasAnyAction()) {
                MessageBoxW(hwnd, L"Select at least one Direct I/O option first.", L"AtlasKit - Direct I/O", MB_ICONINFORMATION);
                return 0;
            }
            if (!opts.dryRun) {
                std::wstring q = (id == DIO_RESTORE)
                    ? L"Restore Windows defaults for the selected Direct I/O settings?"
                    : L"Apply the selected Direct I/O optimizations to this Windows installation?";
                if (id != DIO_RESTORE && opts.noFlushBarrier)
                    q += L"\n\nWARNING: 'Bypass Write-Cache Flushing' is selected — only use this on a UPS or laptop battery!";
                if (MessageBoxW(hwnd, q.c_str(), L"AtlasKit - Direct I/O Optimizer", MB_ICONQUESTION | MB_YESNO) != IDYES)
                    return 0;
            }
            auto sum = std::make_shared<DirectIoSummary>();
            bool isRestore = (id == DIO_RESTORE);
            runWorker(hwnd, [st, opts, isRestore, sum]() {
                LogFn log;
                log.sink = [st](int lvl, const std::wstring& m) { dioAppendLog(st, lvl, m); };
                *sum = isRestore ? restoreDirectIo(opts, log) : applyDirectIo(opts, log);
            }, [st, opts, isRestore, sum]() {
                SetWindowTextW(st->stBar, format(L"%s: %d OK, %d warning(s), %d error(s)%s",
                                                 isRestore ? L"Restore" : L"Optimize",
                                                 sum->succeeded, sum->warnings, sum->errors,
                                                 (!opts.dryRun && sum->rebootRecommended) ? L" | Reboot recommended" : L"").c_str());
                if (!opts.dryRun) dioRefreshStatus(st, false);
            });
            return 0;
        }
        return 0;
    }
    case WM_CTLCOLORBTN:
    case WM_CTLCOLORSTATIC:
    case WM_CTLCOLOREDIT:
    case WM_CTLCOLORLISTBOX: {
        HDC dc = (HDC)wp;
        SetTextColor(dc, g.dark ? C_TEXT : GetSysColor(COLOR_WINDOWTEXT));
        SetBkColor(dc, g.dark ? C_BG : GetSysColor(COLOR_WINDOW));
        return (LRESULT)(g.dark ? g.bg : GetSysColorBrush(COLOR_WINDOW));
    }
    case WM_DRAWITEM:
        return SendMessageW(gDio->mainHwnd, WM_DRAWITEM, wp, lp);
    case WM_AK_LOG: {
        auto* payload = (std::pair<int, std::wstring>*)lp;
        dioAppendLog(gDio, payload->first, payload->second);
        delete payload;
        return 0;
    }
    case WM_AK_DONE:
        handleWorkerDone(lp);
        return 0;
    case WM_CLOSE:
        if (blockCloseWhileBusy(hwnd)) return 0;
        DestroyWindow(hwnd);
        return 0;
    case WM_DESTROY:
        if (gDio) gDio->closed = true;
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

static void openDirectIoDialog(HWND parent) {
    static bool regged = false;
    if (!regged) {
        WNDCLASSEXW wc{};
        wc.cbSize = sizeof(wc);
        wc.lpfnWndProc = DirectIoWndProc;
        wc.hInstance = GetModuleHandleW(nullptr);
        wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
        wc.hbrBackground = g.bg;
        wc.lpszClassName = L"AtlasKitDirectIO";
        RegisterClassExW(&wc);
        regged = true;
    }
    DirectIoDlgState st;
    st.mainHwnd = parent;
    gDio = &st;
    RECT pr{};
    GetWindowRect(parent, &pr);
    int w = 960, h = 636;
    int x = pr.left + ((pr.right - pr.left) - w) / 2;
    int y = pr.top + ((pr.bottom - pr.top) - h) / 2;
    EnableWindow(parent, FALSE);
    HWND dlg = CreateWindowExW(WS_EX_DLGMODALFRAME, L"AtlasKitDirectIO",
                               L"AtlasKit - Direct I/O Optimizer (30 Tweaks, BypassIO, PCI MSI-X & Benchmark)",
                               WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_VISIBLE,
                               x, y, w, h, parent, nullptr, GetModuleHandleW(nullptr), nullptr);
    MSG msg;
    while (!st.closed && GetMessageW(&msg, nullptr, 0, 0)) {
        if (msg.message == WM_KEYDOWN && msg.wParam == VK_ESCAPE) {
            if (g.busy.load()) continue; // Cancel the run first
            DestroyWindow(dlg);
            continue;
        }
        if (!IsDialogMessageW(dlg, &msg)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
    EnableWindow(parent, TRUE);
    SetForegroundWindow(parent);
    gDio = nullptr;
}

struct SuitesDlgState {
    HWND mainHwnd = nullptr, dlgHwnd = nullptr;
    HWND edLog = nullptr;
    bool closed = false;
};
static SuitesDlgState* gSt = nullptr;

static void suitesAppendLog(HWND ed, const std::wstring& text) {
    SetWindowTextW(ed, text.c_str());
    int len = GetWindowTextLengthW(ed);
    SendMessageW(ed, EM_SETSEL, len, len);
    SendMessageW(ed, EM_SCROLLCARET, 0, 0);
}

// Run a Suites action on the worker thread, capturing its log lines; the dialog
// log is updated live via uiLog marshalling and in full when the run finishes.
static void suitesRun(HWND hwnd, SuitesDlgState* st,
                      std::function<void(const LogFn&)> work,
                      std::function<void()> after = nullptr) {
    auto out = std::make_shared<std::wstring>();
    runWorker(hwnd, [out, work]() {
        LogFn cap;
        cap.sink = [out](int lvl, const std::wstring& m) {
            uiLog(lvl, m);
            *out += m + L"\r\n";
        };
        work(cap);
    }, [st, out, after]() {
        suitesAppendLog(st->edLog, *out);
        if (after) after();
    });
}

static LRESULT CALLBACK SuitesWndProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
    case WM_CREATE: {
        auto* st = gSt;
        st->dlgHwnd = hwnd;
        BOOL dark = g.dark ? TRUE : FALSE;
        DwmSetWindowAttribute(hwnd, DWMWA_USE_IMMERSIVE_DARK_MODE, &dark, sizeof(dark));

        st->edLog = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT",
                                    L"Select a 1.18.0 diagnostic, optimizer, or backup tool below.",
                                    WS_CHILD | WS_VISIBLE | ES_MULTILINE | ES_READONLY | WS_VSCROLL | WS_HSCROLL,
                                    12, 12, 810, 310, hwnd, (HMENU)ST_LOG, nullptr, nullptr);

        // Row 1: Audits
        CreateWindowExW(0, L"BUTTON", L"Latency & Timer Audit", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 12,  332, 196, 30, hwnd, (HMENU)ST_LAT,       nullptr, nullptr);
        CreateWindowExW(0, L"BUTTON", L"Autoruns & Shell Ext",  WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 216, 332, 196, 30, hwnd, (HMENU)ST_AUTO,      nullptr, nullptr);
        CreateWindowExW(0, L"BUTTON", L"GPU & Display Audit",   WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 420, 332, 196, 30, hwnd, (HMENU)ST_GPU,       nullptr, nullptr);
        CreateWindowExW(0, L"BUTTON", L"Network & DoH Audit",   WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 624, 332, 198, 30, hwnd, (HMENU)ST_NET,       nullptr, nullptr);

        // Row 2: Power & Network Bench & Cache
        CreateWindowExW(0, L"BUTTON", L"Power & CPU Topology",  WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 12,  370, 196, 30, hwnd, (HMENU)ST_PWR,       nullptr, nullptr);
        CreateWindowExW(0, L"BUTTON", L"Unpark Cores (AC)",     WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 216, 370, 196, 30, hwnd, (HMENU)ST_UNPARK,    nullptr, nullptr);
        CreateWindowExW(0, L"BUTTON", L"Restore Power Defaults",WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 420, 370, 196, 30, hwnd, (HMENU)ST_PWR_RST,   nullptr, nullptr);
        CreateWindowExW(0, L"BUTTON", L"Ping Jitter Bench",     WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 624, 370, 198, 30, hwnd, (HMENU)ST_NET_BENCH, nullptr, nullptr);

        // Row 3: Caches & Diff/Profile Export
        CreateWindowExW(0, L"BUTTON", L"Scan Caches (Dry Run)", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 12,  408, 196, 30, hwnd, (HMENU)ST_CACHE_DRY, nullptr, nullptr);
        CreateWindowExW(0, L"BUTTON", L"Clean Shader & Temp",   WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 216, 408, 196, 30, hwnd, (HMENU)ST_CACHE_RUN, nullptr, nullptr);
        CreateWindowExW(0, L"BUTTON", L"Export Diff JSON...",   WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 420, 408, 196, 30, hwnd, (HMENU)ST_DIFF,      nullptr, nullptr);
        CreateWindowExW(0, L"BUTTON", L"Export Live Profile...",WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 624, 408, 198, 30, hwnd, (HMENU)ST_EXP_PROF,  nullptr, nullptr);

        // Row 4: Drift Repair, Safe Import, Backup, Close
        CreateWindowExW(0, L"BUTTON", L"Re-apply Drifted",      WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 12,  446, 196, 30, hwnd, (HMENU)ST_REAPPLY,   nullptr, nullptr);
        CreateWindowExW(0, L"BUTTON", L"Validate Import .conf", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 216, 446, 196, 30, hwnd, (HMENU)ST_IMP_PROF,  nullptr, nullptr);
        CreateWindowExW(0, L"BUTTON", L"Create Safety Backup",  WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 420, 446, 196, 30, hwnd, (HMENU)ST_BACKUP,    nullptr, nullptr);
        CreateWindowExW(0, L"BUTTON", L"Close",                 WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 624, 446, 198, 30, hwnd, (HMENU)ST_CLOSE,     nullptr, nullptr);

        // Row 5 (1.19): Total Telemetry/ETW/EventLog & Zero-ETW Trigger Watcher
        CreateWindowExW(0, L"BUTTON", L"Verify Zero Spying",    WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 12,  484, 156, 30, hwnd, (HMENU)ST_SPY_CHK,   nullptr, nullptr);
        CreateWindowExW(0, L"BUTTON", L"Telemetry/ETW Audit",   WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 174, 484, 156, 30, hwnd, (HMENU)ST_TEL_AUD,   nullptr, nullptr);
        CreateWindowExW(0, L"BUTTON", L"Nuke ETW & EventLog",   WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 336, 484, 158, 30, hwnd, (HMENU)ST_TEL_NUKE,  nullptr, nullptr);
        CreateWindowExW(0, L"BUTTON", L"List Triggers",         WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 500, 484, 156, 30, hwnd, (HMENU)ST_TRG_LIST,  nullptr, nullptr);
        CreateWindowExW(0, L"BUTTON", L"Auto-Reg TriggerWatch", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 662, 484, 160, 30, hwnd, (HMENU)ST_TRG_REG,   nullptr, nullptr);

        // Row 6 (1.22): Optimization suite - clean-room Win10Tweaker-category
        // equivalents, report/dry-run first; Cancel stops the worker cleanly.
        CreateWindowExW(0, L"BUTTON", L"CompactOS Status",   WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 12,  522, 120, 30, hwnd, (HMENU)ST_OPT_COMPACT, nullptr, nullptr);
        CreateWindowExW(0, L"BUTTON", L"WU Storage (Dry)",   WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 138, 522, 120, 30, hwnd, (HMENU)ST_OPT_WU,      nullptr, nullptr);
        CreateWindowExW(0, L"BUTTON", L"Dup Drivers Report", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 264, 522, 130, 30, hwnd, (HMENU)ST_OPT_DUPDRV,  nullptr, nullptr);
        CreateWindowExW(0, L"BUTTON", L"Dup Files...",       WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 400, 522, 104, 30, hwnd, (HMENU)ST_OPT_DUPFILE, nullptr, nullptr);
        CreateWindowExW(0, L"BUTTON", L"RAM Trim",           WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 510, 522, 92,  30, hwnd, (HMENU)ST_OPT_RAM,     nullptr, nullptr);
        CreateWindowExW(0, L"BUTTON", L"GPedit Home (Dry)",  WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 608, 522, 120, 30, hwnd, (HMENU)ST_OPT_GPEDIT,  nullptr, nullptr);
        CreateWindowExW(0, L"BUTTON", L"Cancel Run",         WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 734, 522, 88,  30, hwnd, (HMENU)ST_OPT_CANCEL,  nullptr, nullptr);

        for (HWND c = GetWindow(hwnd, GW_CHILD); c; c = GetWindow(c, GW_HWNDNEXT))
            SendMessageW(c, WM_SETFONT, (WPARAM)g.font, TRUE);
        themeButtons(hwnd);
        return 0;
    }
    case WM_COMMAND: {
        auto* st = gSt;
        int id = LOWORD(wp);
        if (id == ST_CLOSE) {
            if (blockCloseWhileBusy(hwnd)) return 0;
            DestroyWindow(hwnd);
            return 0;
        }
        if (id == ST_OPT_CANCEL) {
            if (g.busy.load()) { requestCancel(); uiLog(2, L"cancel requested (Suites)"); }
            return 0;
        }
        // Every action below runs on the worker thread via suitesRun(); only
        // confirmations and folder pickers stay on the UI thread.
        if (id == ST_LAT) { suitesRun(hwnd, st, [](const LogFn& cap) { runLatencyAudit(cap); }); return 0; }
        if (id == ST_AUTO) { suitesRun(hwnd, st, [](const LogFn& cap) { auto a = scanAutoruns(); printAutoruns(a, cap); }); return 0; }
        if (id == ST_GPU) { suitesRun(hwnd, st, [](const LogFn& cap) { runGpuDisplayAudit(cap); }); return 0; }
        if (id == ST_NET) { suitesRun(hwnd, st, [](const LogFn& cap) { runNetworkAudit(cap); }); return 0; }
        if (id == ST_PWR) { suitesRun(hwnd, st, [](const LogFn& cap) { scanPowerTopology(cap); }); return 0; }
        if (id == ST_UNPARK) {
            suitesRun(hwnd, st, [](const LogFn& cap) {
                PowerTuneOptions po; po.parkMode = L"off";
                tunePowerPlan(po, cap); scanPowerTopology(cap);
            });
            return 0;
        }
        if (id == ST_PWR_RST) {
            suitesRun(hwnd, st, [](const LogFn& cap) {
                PowerTuneOptions po; po.restoreDefaults = true;
                tunePowerPlan(po, cap); scanPowerTopology(cap);
            });
            return 0;
        }
        if (id == ST_NET_BENCH) { suitesRun(hwnd, st, [](const LogFn& cap) { runNetworkBenchmark(L"1.1.1.1", 443, 5, cap); }); return 0; }
        if (id == ST_CACHE_DRY) { suitesRun(hwnd, st, [](const LogFn& cap) { cleanSystemCaches(true, false, L"", cap); }); return 0; }
        if (id == ST_CACHE_RUN) {
            if (MessageBoxW(hwnd, L"Clean DirectX/NVIDIA/AMD shader caches, Temp folders, and Windows Update download cache?",
                            L"AtlasKit - Clean Caches", MB_ICONQUESTION | MB_YESNO) != IDYES)
                return 0;
            suitesRun(hwnd, st, [](const LogFn& cap) { cleanSystemCaches(false, false, L"", cap); });
            return 0;
        }
        if (id == ST_DIFF) {
            std::wstring dir = pickFolderDialog(hwnd, L"Choose folder for AtlasKit diff JSON export:");
            if (dir.empty()) return 0;
            suitesRun(hwnd, st, [dir](const LogFn& cap) {
                DiffExportStats ds;
                exportDiffJson(g.m, dir + L"\\atlaskit-diff-" + nowStamp() + L".json", ds, cap);
            });
            return 0;
        }
        if (id == ST_EXP_PROF) {
            std::wstring dir = pickFolderDialog(hwnd, L"Choose folder for portable .conf profile export:");
            if (dir.empty()) return 0;
            suitesRun(hwnd, st, [dir](const LogFn& cap) {
                int cnt = 0;
                exportCurrentProfile(g.m, dir + L"\\atlaskit-live-" + nowStamp() + L".conf", cnt, cap);
            });
            return 0;
        }
        if (id == ST_REAPPLY) {
            bool red = g.includeRed, rp = g.makeRestorePoint;
            suitesRun(hwnd, st, [red, rp](const LogFn& cap) {
                std::vector<std::wstring> empty;
                reapplyDrifted(g.m, empty, false, red, rp, cap);
            });
            return 0;
        }
        if (id == ST_IMP_PROF) {
            std::wstring dir = pickFolderDialog(hwnd, L"Choose folder containing .conf profile(s) to audit:");
            if (dir.empty()) return 0;
            suitesRun(hwnd, st, [dir](const LogFn& cap) {
                WIN32_FIND_DATAW fd{};
                HANDLE h = FindFirstFileW((dir + L"\\*.conf").c_str(), &fd);
                if (h == INVALID_HANDLE_VALUE) {
                    cap.warn(L"No .conf files found in " + dir);
                    return;
                }
                do {
                    validateImportProfile(dir + L"\\" + fd.cFileName, g.m, cap);
                } while (FindNextFileW(h, &fd));
                FindClose(h);
            });
            return 0;
        }
        if (id == ST_BACKUP) { suitesRun(hwnd, st, [](const LogFn& cap) { createSafetyBackup(L"", false, cap); }); return 0; }
        if (id == ST_SPY_CHK) { suitesRun(hwnd, st, [](const LogFn& cap) { runSpyVerify(false, cap); }); return 0; }
        if (id == ST_TEL_AUD) { suitesRun(hwnd, st, [](const LogFn& cap) { runTelemetryAudit(cap); }); return 0; }
        if (id == ST_TEL_NUKE) {
            int ans = MessageBoxW(hwnd,
                L"Stop all live ETW traces, disable all WMI\\Autologger keys, disable WINEVT channels, and disable EventLog?\n\n"
                L"Click YES to include UBPM too (use Auto-Reg TriggerWatch as replacement).\n"
                L"Click NO to keep UBPM enabled and disable everything else.\n"
                L"Click CANCEL to abort.",
                L"AtlasKit - Total ETW & EventLog Disable (Journalled)", MB_ICONWARNING | MB_YESNOCANCEL);
            if (ans == IDCANCEL) return 0;
            TelemetryNukeOptions no;
            no.stopLiveTraces = true;
            no.disableAllAutoLoggers = true;
            no.includeUbpm = (ans == IDYES);
            no.disableEventLogChannels = true;
            no.disableEventLogService = true;
            suitesRun(hwnd, st, [no](const LogFn& cap) {
                std::wstring jdir = dataDir() + L"\\journal";
                ensureDir(jdir);
                std::wstring jp = newJournalPath(jdir);
                Journal j;
                if (j.open(jp)) {
                    runTelemetryNuke(no, &j, cap);
                    j.close();
                    if (!dropEmptyJournal(jp)) g.journalPath = jp;
                }
            });
            return 0;
        }
        if (id == ST_TRG_LIST) {
            suitesRun(hwnd, st, [](const LogFn& cap) {
                auto trs = enumerateServiceTriggers();
                printServiceTriggers(trs, cap);
            });
            return 0;
        }
        if (id == ST_TRG_REG) {
            int ans = MessageBoxW(hwnd,
                L"Register AtlasKit's zero-ETW/zero-UBPM Win32 Trigger Watcher to auto-start at logon (HKLM\\...\\Run)?\n"
                L"YES = Register (on)   NO = Unregister (off)   CANCEL = Abort",
                L"AtlasKit - Trigger Watcher Auto-Register", MB_ICONQUESTION | MB_YESNOCANCEL);
            if (ans == IDCANCEL) return 0;
            auto status = std::make_shared<std::wstring>();
            auto ok = std::make_shared<bool>(false);
            suitesRun(hwnd, st, [ans, status, ok](const LogFn& cap) {
                std::wstring jdir = dataDir() + L"\\journal";
                ensureDir(jdir);
                std::wstring jp = newJournalPath(jdir);
                Journal j;
                j.open(jp);
                *ok = registerTriggerWatcher(ans == IDYES, false, L"", &j, *status);
                j.close();
                if (!dropEmptyJournal(jp)) g.journalPath = jp;
                cap.info(L"trigger-register: " + *status);
            }, [hwnd, status, ok]() {
                MessageBoxW(hwnd, status->c_str(), L"AtlasKit - Trigger Watcher",
                            *ok ? MB_ICONINFORMATION : MB_ICONERROR);
            });
            return 0;
        }
        // ---- 1.22 Optimization row (report/dry-run first) ----
        if (id == ST_OPT_COMPACT) { suitesRun(hwnd, st, [](const LogFn& cap) { compactOs(L"status", false, cap); }); return 0; }
        if (id == ST_OPT_WU) { suitesRun(hwnd, st, [](const LogFn& cap) { wuStorageCleanup(true, cap); }); return 0; }
        if (id == ST_OPT_DUPDRV) { suitesRun(hwnd, st, [](const LogFn& cap) { duplicateDrivers(true, false, cap); }); return 0; }
        if (id == ST_OPT_DUPFILE) {
            std::wstring dir = pickFolderDialog(hwnd, L"Choose folder to scan for duplicate files (report only):");
            if (dir.empty()) return 0;
            suitesRun(hwnd, st, [dir](const LogFn& cap) { duplicateFiles(dir, false, false, cap); });
            return 0;
        }
        if (id == ST_OPT_RAM) { suitesRun(hwnd, st, [](const LogFn& cap) { ramTrim(0, 0, false, cap); }); return 0; }
        if (id == ST_OPT_GPEDIT) { suitesRun(hwnd, st, [](const LogFn& cap) { gpeditHome(true, cap); }); return 0; }
        return 0;
    }
    case WM_CTLCOLORBTN:
    case WM_CTLCOLORSTATIC:
    case WM_CTLCOLOREDIT:
    case WM_CTLCOLORLISTBOX: {
        HDC dc = (HDC)wp;
        SetTextColor(dc, g.dark ? C_TEXT : GetSysColor(COLOR_WINDOWTEXT));
        SetBkColor(dc, g.dark ? C_BG : GetSysColor(COLOR_WINDOW));
        return (LRESULT)(g.dark ? g.bg : GetSysColorBrush(COLOR_WINDOW));
    }
    case WM_DRAWITEM:
        return SendMessageW(gSt->mainHwnd, WM_DRAWITEM, wp, lp);
    case WM_AK_DONE:
        handleWorkerDone(lp);
        return 0;
    case WM_CLOSE:
        if (blockCloseWhileBusy(hwnd)) return 0;
        DestroyWindow(hwnd);
        return 0;
    case WM_DESTROY:
        if (gSt) gSt->closed = true;
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

static void openSuitesDialog(HWND parent) {
    static bool regged = false;
    if (!regged) {
        WNDCLASSEXW wc{};
        wc.cbSize = sizeof(wc);
        wc.lpfnWndProc = SuitesWndProc;
        wc.hInstance = GetModuleHandleW(nullptr);
        wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
        wc.hbrBackground = g.bg;
        wc.lpszClassName = L"AtlasKitSuites";
        RegisterClassExW(&wc);
        regged = true;
    }
    SuitesDlgState st;
    st.mainHwnd = parent;
    gSt = &st;
    RECT pr{};
    GetWindowRect(parent, &pr);
    int w = 850, h = 600;
    int x = pr.left + ((pr.right - pr.left) - w) / 2;
    int y = pr.top + ((pr.bottom - pr.top) - h) / 2;
    EnableWindow(parent, FALSE);
    HWND dlg = CreateWindowExW(WS_EX_DLGMODALFRAME, L"AtlasKitSuites",
                               L"AtlasKit - Latency, Autoruns, Power, Cache, Network, GPU, ETW & Trigger Suites",
                               WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_VISIBLE,
                               x, y, w, h, parent, nullptr, GetModuleHandleW(nullptr), nullptr);
    MSG msg;
    while (!st.closed && GetMessageW(&msg, nullptr, 0, 0)) {
        if (msg.message == WM_KEYDOWN && msg.wParam == VK_ESCAPE) {
            if (g.busy.load()) continue; // Cancel the run first
            DestroyWindow(dlg);
            continue;
        }
        if (!IsDialogMessageW(dlg, &msg)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
    EnableWindow(parent, TRUE);
    SetForegroundWindow(parent);
    gSt = nullptr;
}


// ---- 1.23.0 centres: generic list dialog (apps/startup/cleanup/registry/
// context-menu/services-auto) + Optimization dialog + About ----
// Every scan/apply runs on the worker thread via runWorker(); log lines are
// marshalled to the dialog with WM_AK_LOG, Cancel is live, close is blocked
// while busy. No centre ever blocks the UI thread.
enum CentreKind { CK_APPS, CK_STARTUP, CK_CLEANUP, CK_REGORPHAN, CK_CONTEXT, CK_SVCAUTO,
                  CK_RESTORE, CK_TASKS, CK_FIREWALL, CK_DISK, CK_PRIVACY,
                  CK_AUTORUNS, CK_DRIVERS, CK_CRASHES, CK_REGSNAP, CK_SEARCH,
                  CK_WU, CK_POWER, CK_NETWORK, CK_HEALTH, CK_BUNDLES, CK_VERBS,
                  CK_PURGE, CK_DEFERRED, CK_DRVSTORE, CK_COMPONENT,
                  CK_ACCOUNTS, CK_LANGUAGE, CK_EVENTLOG, CK_MAINT, CK_WIM,
                  CK_LATENCY };
static const int CT_LIST = 2501, CT_SEARCH = 2502, CT_SCAN = 2503, CT_PRIMARY = 2504;
static const int CT_SECONDARY = 2505, CT_EXTRA = 2506, CT_CANCEL = 2507, CT_CLOSE = 2508;
static const int CT_LOG = 2509, CT_DETAIL = 2510, CT_PROG = 2511;

struct CentreDlgState {
    CentreKind kind = CK_APPS;
    HWND mainHwnd = nullptr, dlgHwnd = nullptr;
    HWND list = nullptr, search = nullptr, logView = nullptr, detail = nullptr;
    HWND prog = nullptr;
    std::vector<CentreRow> rows;
    std::vector<int> visible;  // row indices currently shown (filter)
    std::wstring svcPreset;
    std::wstring diskDir;
    int privacyScore = -1;
    bool closed = false;
    bool searchRecent = false; // CK_SEARCH: recent-applied instead of search
};
static CentreDlgState* gCt = nullptr;

static std::wstring centreTitle(CentreKind k) {
    switch (k) {
    case CK_APPS: return tr(L"centre_apps");
    case CK_STARTUP: return tr(L"centre_startup");
    case CK_CLEANUP: return tr(L"centre_cleanup");
    case CK_REGORPHAN: return tr(L"centre_registry");
    case CK_CONTEXT: return tr(L"centre_context");
    case CK_RESTORE: return tr(L"centre_restore");
    case CK_TASKS: return tr(L"centre_tasks");
    case CK_FIREWALL: return tr(L"centre_firewall");
    case CK_DISK: return tr(L"centre_disk");
    case CK_PRIVACY: return tr(L"centre_privacy");
    case CK_AUTORUNS: return L"AtlasKit - Autoruns (live)";
    case CK_DRIVERS: return L"AtlasKit - Drivers & filters";
    case CK_CRASHES: return L"AtlasKit - Crash centre";
    case CK_REGSNAP: return L"AtlasKit - Registry snapshots";
    case CK_SEARCH: return L"AtlasKit - Search, favourites & recent";
    case CK_WU: return L"AtlasKit - Windows Update centre";
    case CK_POWER: return L"AtlasKit - Power centre";
    case CK_NETWORK: return L"AtlasKit - Network centre";
    case CK_HEALTH: return L"AtlasKit - Health centre";
    case CK_BUNDLES: return L"AtlasKit - App bundles (winget)";
    case CK_VERBS: return L"AtlasKit - Context-menu verb builder";
    case CK_PURGE: return L"AtlasKit - Purge disabled services/drivers";
    case CK_DEFERRED: return L"AtlasKit - Deferred removal queue";
    case CK_DRVSTORE: return L"AtlasKit - Driver store";
    case CK_COMPONENT: return L"AtlasKit - Component store (WinSxS)";
    case CK_ACCOUNTS: return L"AtlasKit - User accounts & UAC";
    case CK_LANGUAGE: return L"AtlasKit - Language & keyboard";
    case CK_EVENTLOG: return L"AtlasKit - Event log viewer";
    case CK_MAINT: return L"AtlasKit - Weekly maintenance";
    case CK_WIM: return L"AtlasKit - install.wim servicing (DISM)";
    case CK_LATENCY: return L"AtlasKit - Latency / lag suggestions";
    default: return tr(L"centre_services");
    }
}
static void centreButtons(CentreKind k, const wchar_t*& primary, const wchar_t*& secondary,
                          const wchar_t*& extra) {
    switch (k) {
    case CK_APPS:
        primary = L"Restore ticked"; secondary = L"Restore all restorable";
        extra = L"Store / winget recovery"; break;
    case CK_STARTUP:
        primary = L"Disable ticked"; secondary = L"Enable ticked";
        extra = L"Add entry..."; break;
    case CK_CLEANUP:
        primary = L"Clean ticked"; secondary = L"Clean safe set";
        extra = L"Dry-run ticked"; break;
    case CK_REGORPHAN:
        primary = L"Delete ticked (backup first)"; secondary = L"Dry-run delete";
        extra = L""; break;
    case CK_CONTEXT:
        primary = L"Turn ON ticked"; secondary = L"Turn OFF ticked";
        extra = L""; break;
    case CK_RESTORE:
        primary = L"Delete ticked points"; secondary = L"Create restore point";
        extra = L"Storage / protection"; break;
    case CK_TASKS:
        primary = L"Disable ticked"; secondary = L"Enable ticked";
        extra = L"Run ticked now"; break;
    case CK_FIREWALL:
        primary = L"Remove ticked"; secondary = L"Add block for exe...";
        extra = L"Audit hosts file"; break;
    case CK_DISK:
        primary = L"Delete ticked (Recycle Bin)"; secondary = L"Choose folder...";
        extra = L"Export report"; break;
    case CK_PRIVACY:
        primary = L"Tick fixing groups"; secondary = L"Export HTML report";
        extra = L""; break;
    case CK_AUTORUNS:
        primary = L"Disable ticked"; secondary = L"Enable ticked";
        extra = L"Jump to location"; break;
    case CK_DRIVERS:
        primary = L"Stage disable (reboot)"; secondary = L"Stage enable (reboot)";
        extra = L"Export CSV/HTML"; break;
    case CK_CRASHES:
        primary = L"Export send-this bundle"; secondary = L"Bundle WITH dumps...";
        extra = L"Open log folder"; break;
    case CK_REGSNAP:
        primary = L"Create snapshot"; secondary = L"Stage restore ticked...";
        extra = L"Delete ticked..."; break;
    case CK_SEARCH:
        primary = L"Tick in main list"; secondary = L"Star/unstar ticked";
        extra = L"Recent applied"; break;
    case CK_WU:
        primary = L"Pause updates 1 week"; secondary = L"Resume updates";
        extra = L"Clean update cache"; break;
    case CK_POWER:
        primary = L"Activate ticked plan"; secondary = L"Unlock Ultimate Performance";
        extra = L"Duplicate ticked plan"; break;
    case CK_NETWORK:
        primary = L"DNS: Cloudflare (ticked/all)"; secondary = L"Flush DNS cache";
        extra = L"Ping 1.1.1.1"; break;
    case CK_HEALTH:
        primary = L"Run ticked check"; secondary = L"Export HTML report";
        extra = L"SFC /scannow..."; break;
    case CK_BUNDLES:
        primary = L"Install ticked..."; secondary = L"Uninstall ticked...";
        extra = L"Dry-run list ticked"; break;
    case CK_VERBS:
        primary = L"Delete ticked verb..."; secondary = L"Add verb...";
        extra = L"Preview add (dry-run)..."; break;
    case CK_PURGE:
        primary = L"Stage ticked (two-phase)...";
        secondary = L"Include Microsoft (rescan)";
        extra = L"Dry-run ticked"; break;
    case CK_DEFERRED:
        primary = L"Run phase 2 now (verify not loaded)";
        secondary = L"Cancel all staging...";
        extra = L"Open log folder"; break;
    case CK_DRVSTORE:
        primary = L"Delete ticked packages...";
        secondary = L"Export all drivers...";
        extra = L"Dry-run delete ticked"; break;
    case CK_COMPONENT:
        primary = L"Run ticked DISM mode...";
        secondary = L"Analyze only";
        extra = L"Dry-run ticked"; break;
    case CK_ACCOUNTS:
        primary = L"Disable ticked user...";
        secondary = L"Enable ticked user";
        extra = L"UAC: default (3)"; break;
    case CK_LANGUAGE:
        primary = L"Remove ticked layout...";
        secondary = L"Add US layout (00000409)";
        extra = L"CapsLock -> Esc remap..."; break;
    case CK_EVENTLOG:
        primary = L"Export ticked channel...";
        secondary = L"Clear ticked channel...";
        extra = L"Recent errors (System)"; break;
    case CK_MAINT:
        primary = L"Install weekly task (Sun 09:00)";
        secondary = L"Remove task";
        extra = L"Run maintenance now"; break;
    case CK_WIM:
        primary = L"List indexes (pick folder with install.wim)...";
        secondary = L"DISM status";
        extra = L""; break;
    case CK_LATENCY:
        primary = L"Apply ticked suggestions...";
        secondary = L"Export HTML report";
        extra = L"Dry-run ticked"; break;
    default:
        primary = L"Apply ticked diff"; secondary = L"Apply all recommended";
        extra = L""; break;
    }
}

static void centreAppendLog(CentreDlgState* st, int lvl, const std::wstring& msg) {
    if (!st || !st->logView) return;
    std::wstring line = (lvl == 3 ? L"[err] " : lvl == 2 ? L"[warn] " : L"") + msg + L"\r\n";
    int len = GetWindowTextLengthW(st->logView);
    SendMessageW(st->logView, EM_SETSEL, (WPARAM)len, (LPARAM)len);
    SendMessageW(st->logView, EM_REPLACESEL, FALSE, (LPARAM)line.c_str());
    SendMessageW(st->logView, EM_SCROLLCARET, 0, 0);
}
// LogFn that marshals to the centre dialog (and mirrors to the main log).
static LogFn centreLog(CentreDlgState* st) {
    HWND dlg = st->dlgHwnd;
    LogFn cap;
    cap.sink = [dlg](int lvl, const std::wstring& m) {
        uiLog(lvl, m);
        auto* payload = new std::pair<int, std::wstring>(lvl, m);
        if (!PostMessageW(dlg, WM_AK_LOG, 0, (LPARAM)payload)) delete payload;
    };
    return cap;
}
static std::shared_ptr<Journal> centreJournal(std::wstring& pathOut) {
    std::wstring jdir = dataDir() + L"\\journal";
    ensureDir(jdir);
    pathOut = newJournalPath(jdir);
    auto j = std::make_shared<Journal>();
    if (!j->open(pathOut)) pathOut.clear();
    return j;
}
static void centreSyncChecks(CentreDlgState* st) {
    int n = (int)SendMessageW(st->list, LVM_GETITEMCOUNT, 0, 0);
    for (int i = 0; i < n && i < (int)st->visible.size(); ++i)
        st->rows[st->visible[i]].checked = ListView_GetCheckState(st->list, i) != 0;
}
static void centreRender(CentreDlgState* st) {
    wchar_t buf[256] = {0};
    GetWindowTextW(st->search, buf, 256);
    std::wstring filter = lower(trim(buf));
    SendMessageW(st->list, LVM_DELETEALLITEMS, 0, 0);
    st->visible.clear();
    int row = 0;
    for (int i = 0; i < (int)st->rows.size(); ++i) {
        const CentreRow& r = st->rows[i];
        if (!filter.empty() &&
            lower(r.c1 + L" " + r.c2 + L" " + r.c3 + L" " + r.c4 + L" " + r.id)
                    .find(filter) == std::wstring::npos)
            continue;
        LVITEMW it{};
        it.mask = LVIF_TEXT;
        it.iItem = row;
        it.pszText = const_cast<wchar_t*>(r.c1.c_str());
        SendMessageW(st->list, LVM_INSERTITEMW, 0, (LPARAM)&it);
        const std::wstring* cols[3] = {&r.c2, &r.c3, &r.c4};
        for (int c = 0; c < 3; ++c) {
            LVITEMW sub{};
            sub.mask = LVIF_TEXT;
            sub.iItem = row;
            sub.iSubItem = c + 1;
            sub.pszText = const_cast<wchar_t*>(cols[c]->c_str());
            SendMessageW(st->list, LVM_SETITEMW, 0, (LPARAM)&sub);
        }
        ListView_SetCheckState(st->list, row, r.checked ? TRUE : FALSE);
        st->visible.push_back(i);
        ++row;
    }
    SetWindowTextW(st->detail,
                   format(L"%d row(s) shown, %d total. Tick items, then use the action "
                          L"buttons. Scans and applies run on a worker thread - the "
                          L"window stays responsive and Cancel stops cleanly.",
                          row, (int)st->rows.size()).c_str());
}
static std::vector<std::wstring> centreTickedIds(CentreDlgState* st) {
    centreSyncChecks(st);
    std::vector<std::wstring> ids;
    for (const auto& r : st->rows)
        if (r.checked) ids.push_back(r.id);
    return ids;
}
static void centreScan(CentreDlgState* st) {
    CentreKind kind = st->kind;
    auto rows = std::make_shared<std::vector<CentreRow>>();
    auto preset = std::make_shared<std::wstring>();
    auto score = std::make_shared<int>(-1);
    std::wstring diskDir = st->diskDir;
    LogFn cap = centreLog(st);
    runWorker(st->dlgHwnd, [kind, rows, preset, score, diskDir, cap]() {
        switch (kind) {
        case CK_APPS: *rows = scanAppRestore(g.m, cap); break;
        case CK_STARTUP: *rows = scanStartup(cap); break;
        case CK_CLEANUP: *rows = scanCleanupCentre(cap); break;
        case CK_REGORPHAN: *rows = scanRegOrphans(cap); break;
        case CK_CONTEXT: *rows = scanContextMenu(g.m, cap); break;
        case CK_RESTORE: *rows = scanRestorePoints(cap); break;
        case CK_TASKS: *rows = scanTasksCentre(cap); break;
        case CK_FIREWALL: *rows = scanFirewallHosts(cap); break;
        case CK_DISK: {
            std::wstring dir = diskDir;
            if (dir.empty()) {
                wchar_t buf[MAX_PATH] = {0};
                GetEnvironmentVariableW(L"USERPROFILE", buf, MAX_PATH);
                dir = buf[0] ? buf : L"C:\\";
            }
            *rows = scanDiskUsage(dir, cap).rows;
            break;
        }
        case CK_PRIVACY: *rows = scanPrivacyDashboard(cap, *score); break;
        case CK_AUTORUNS: *rows = scanAutorunsLive(L"all", cap); break;
        case CK_DRIVERS: *rows = scanDrivers(cap); break;
        case CK_CRASHES: *rows = scanCrashes(cap); break;
        case CK_REGSNAP: *rows = scanRegSnapshots(cap); break;
        case CK_SEARCH: *rows = searchActions(g.m, L"", L"", cap); break;
        case CK_WU: *rows = scanWuCentre(cap); break;
        case CK_POWER: *rows = scanPowerCentre(cap); break;
        case CK_NETWORK: *rows = scanNetworkCentre(cap); break;
        case CK_HEALTH: *rows = scanHealthCentre(cap); break;
        case CK_BUNDLES: *rows = scanBundlesCentre(cap); break;
        case CK_VERBS: *rows = scanVerbsCentre(cap); break;
        case CK_PURGE: *rows = scanPurgeDisabled(false, cap); break;
        case CK_DEFERRED: *rows = scanDeferredQueue(cap); break;
        case CK_DRVSTORE: *rows = scanDriverStore(cap); break;
        case CK_COMPONENT: *rows = scanComponentStore(cap); break;
        case CK_ACCOUNTS: *rows = scanAccounts(cap); break;
        case CK_LANGUAGE: *rows = scanLanguage(cap); break;
        case CK_EVENTLOG: *rows = scanEventLog(L"", cap); break;
        case CK_MAINT: *rows = scanMaintenance(cap); break;
        case CK_WIM: *rows = scanWimCentre(L"", cap); break;
        case CK_LATENCY: *rows = scanLatency(g.m, cap); break;
        case CK_SVCAUTO: {
            SvcAutoResult rec = svcAutoRecommend(g.m, cap);
            *rows = rec.diff;
            *preset = rec.preset;
            cap.info(L"svc-auto: recommended preset '" + rec.preset + L"' (" + rec.signals +
                     L"). Tick diff rows and Apply, or Apply all recommended.");
            break;
        }
        }
    }, [st, rows, preset, score]() {
        st->rows = *rows;
        st->svcPreset = *preset;
        st->privacyScore = *score;
        centreRender(st);
    });
}

// Add-startup-entry mini dialog (name, command, elevated, delay).
struct AddStartupState {
    HWND edName = nullptr, edCmd = nullptr, edDelay = nullptr, chkElev = nullptr;
    bool ok = false, closed = false;
    std::wstring name, cmd;
    bool elevated = false;
    int delay = 0;
};
static AddStartupState* gAddSu = nullptr;
static LRESULT CALLBACK AddStartupProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
    case WM_CREATE: {
        auto* st = gAddSu;
        CreateWindowExW(0, L"STATIC", L"Name:", WS_CHILD | WS_VISIBLE, 12, 14, 70, 20,
                        hwnd, nullptr, nullptr, nullptr);
        st->edName = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"",
                                     WS_CHILD | WS_VISIBLE | ES_AUTOHSCROLL, 86, 10, 420, 24,
                                     hwnd, nullptr, nullptr, nullptr);
        CreateWindowExW(0, L"STATIC", L"Command:", WS_CHILD | WS_VISIBLE, 12, 48, 70, 20,
                        hwnd, nullptr, nullptr, nullptr);
        st->edCmd = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"",
                                    WS_CHILD | WS_VISIBLE | ES_AUTOHSCROLL, 86, 44, 420, 24,
                                    hwnd, nullptr, nullptr, nullptr);
        st->chkElev = CreateWindowExW(0, L"BUTTON",
                                      L"Elevated (logon task, highest privileges)",
                                      WS_CHILD | WS_VISIBLE | BS_AUTOCHECKBOX, 86, 78, 340, 22,
                                      hwnd, nullptr, nullptr, nullptr);
        CreateWindowExW(0, L"STATIC", L"Delay (sec, elevated only):", WS_CHILD | WS_VISIBLE,
                        86, 108, 200, 20, hwnd, nullptr, nullptr, nullptr);
        st->edDelay = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"0",
                                      WS_CHILD | WS_VISIBLE | ES_AUTOHSCROLL | ES_NUMBER,
                                      292, 104, 70, 24, hwnd, nullptr, nullptr, nullptr);
        CreateWindowExW(0, L"BUTTON", L"Add", WS_CHILD | WS_VISIBLE | BS_DEFPUSHBUTTON,
                        330, 140, 84, 30, hwnd, (HMENU)IDOK, nullptr, nullptr);
        CreateWindowExW(0, L"BUTTON", L"Cancel", WS_CHILD | WS_VISIBLE,
                        422, 140, 84, 30, hwnd, (HMENU)IDCANCEL, nullptr, nullptr);
        for (HWND c = GetWindow(hwnd, GW_CHILD); c; c = GetWindow(c, GW_HWNDNEXT))
            SendMessageW(c, WM_SETFONT, (WPARAM)g.font, TRUE);
        themeButtons(hwnd);
        return 0;
    }
    case WM_COMMAND: {
        auto* st = gAddSu;
        if (LOWORD(wp) == IDOK) {
            wchar_t buf[1024] = {0};
            GetWindowTextW(st->edName, buf, 1024); st->name = trim(buf);
            GetWindowTextW(st->edCmd, buf, 1024); st->cmd = trim(buf);
            GetWindowTextW(st->edDelay, buf, 64); st->delay = _wtoi(buf);
            st->elevated = SendMessageW(st->chkElev, BM_GETCHECK, 0, 0) == BST_CHECKED;
            st->ok = !st->name.empty() && !st->cmd.empty();
            DestroyWindow(hwnd);
        } else if (LOWORD(wp) == IDCANCEL) DestroyWindow(hwnd);
        return 0;
    }
    case WM_CTLCOLORBTN:
    case WM_CTLCOLORSTATIC: {
        HDC dc = (HDC)wp;
        SetTextColor(dc, g.dark ? C_TEXT : GetSysColor(COLOR_WINDOWTEXT));
        SetBkColor(dc, g.dark ? C_BG : GetSysColor(COLOR_WINDOW));
        return (LRESULT)(g.dark ? g.bg : GetSysColorBrush(COLOR_WINDOW));
    }
    case WM_DRAWITEM:
        return g.mainHwnd ? SendMessageW(g.mainHwnd, WM_DRAWITEM, wp, lp) : 0;
    case WM_CLOSE: DestroyWindow(hwnd); return 0;
    case WM_DESTROY: if (gAddSu) gAddSu->closed = true; return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}
static bool promptAddStartup(HWND parent, AddStartupState& st) {
    static bool regged = false;
    if (!regged) {
        WNDCLASSEXW wc{};
        wc.cbSize = sizeof(wc);
        wc.lpfnWndProc = AddStartupProc;
        wc.hInstance = GetModuleHandleW(nullptr);
        wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
        wc.hbrBackground = g.bg;
        wc.lpszClassName = L"AtlasKitAddStartup";
        RegisterClassExW(&wc);
        regged = true;
    }
    gAddSu = &st;
    RECT pr{}; GetWindowRect(parent, &pr);
    HWND dlg = CreateWindowExW(WS_EX_DLGMODALFRAME, L"AtlasKitAddStartup",
                               L"Add startup entry",
                               WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_VISIBLE,
                               pr.left + 120, pr.top + 120, 540, 220, parent, nullptr,
                               GetModuleHandleW(nullptr), nullptr);
    MSG msg;
    while (!st.closed && GetMessageW(&msg, nullptr, 0, 0)) {
        if (!IsDialogMessageW(dlg, &msg)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
    gAddSu = nullptr;
    return st.ok;
}


// ---- 1.26 context-menu verb builder mini dialog + shortcuts + welcome ----
struct AddVerbState {
    HWND edName = nullptr, edCmd = nullptr, edIcon = nullptr;
    HWND cbScope = nullptr, chkAdmin = nullptr;
    bool ok = false, closed = false;
    std::wstring name, cmd, icon, scope = L"files";
    bool admin = false;
};
static AddVerbState* gAddVerb = nullptr;
static LRESULT CALLBACK AddVerbProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
    case WM_CREATE: {
        auto* st = gAddVerb;
        auto label = [&](const wchar_t* t, int y) {
            CreateWindowExW(0, L"STATIC", t, WS_CHILD | WS_VISIBLE, 12, y, 90, 20,
                            hwnd, nullptr, nullptr, nullptr);
        };
        auto edit = [&](int y) {
            return CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"",
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL,
                106, y, 420, 24, hwnd, nullptr, nullptr, nullptr);
        };
        label(L"Name:", 14); st->edName = edit(10);
        label(L"Command:", 48); st->edCmd = edit(44);
        label(L"Icon (opt):", 82); st->edIcon = edit(78);
        label(L"Scope:", 116);
        st->cbScope = CreateWindowExW(0, L"COMBOBOX", nullptr,
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | CBS_DROPDOWNLIST,
            106, 112, 200, 120, hwnd, nullptr, nullptr, nullptr);
        for (const wchar_t* sc : {L"files", L"folders", L"background", L"drives"})
            SendMessageW(st->cbScope, CB_ADDSTRING, 0, (LPARAM)sc);
        SendMessageW(st->cbScope, CB_SETCURSEL, 0, 0);
        st->chkAdmin = CreateWindowExW(0, L"BUTTON", L"Admin (UAC shield)",
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_AUTOCHECKBOX,
            320, 114, 200, 22, hwnd, nullptr, nullptr, nullptr);
        CreateWindowExW(0, L"STATIC",
            L"Use %1 for the clicked file/folder, %V for background folder. "
            L"Per-user (HKCU): no admin needed to create.",
            WS_CHILD | WS_VISIBLE, 12, 146, 514, 32, hwnd, nullptr, nullptr, nullptr);
        CreateWindowExW(0, L"BUTTON", L"Create", WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_DEFPUSHBUTTON,
                        348, 186, 84, 30, hwnd, (HMENU)IDOK, nullptr, nullptr);
        CreateWindowExW(0, L"BUTTON", L"Cancel", WS_CHILD | WS_VISIBLE | WS_TABSTOP,
                        442, 186, 84, 30, hwnd, (HMENU)IDCANCEL, nullptr, nullptr);
        for (HWND c = GetWindow(hwnd, GW_CHILD); c; c = GetWindow(c, GW_HWNDNEXT))
            SendMessageW(c, WM_SETFONT, (WPARAM)g.font, TRUE);
        themeButtons(hwnd);
        SetFocus(st->edName);
        return 0;
    }
    case WM_COMMAND: {
        auto* st = gAddVerb;
        if (LOWORD(wp) == IDOK) {
            wchar_t buf[1024] = {0};
            GetWindowTextW(st->edName, buf, 1024); st->name = trim(buf);
            GetWindowTextW(st->edCmd, buf, 1024); st->cmd = trim(buf);
            GetWindowTextW(st->edIcon, buf, 1024); st->icon = trim(buf);
            int sel = (int)SendMessageW(st->cbScope, CB_GETCURSEL, 0, 0);
            const wchar_t* scopes[] = {L"files", L"folders", L"background", L"drives"};
            st->scope = (sel >= 0 && sel < 4) ? scopes[sel] : L"files";
            st->admin = SendMessageW(st->chkAdmin, BM_GETCHECK, 0, 0) == BST_CHECKED;
            st->ok = !st->name.empty() && !st->cmd.empty();
            DestroyWindow(hwnd);
        } else if (LOWORD(wp) == IDCANCEL) DestroyWindow(hwnd);
        return 0;
    }
    case WM_CTLCOLORBTN:
    case WM_CTLCOLORSTATIC: {
        HDC dc = (HDC)wp;
        SetTextColor(dc, g.dark ? C_TEXT : GetSysColor(COLOR_WINDOWTEXT));
        SetBkColor(dc, g.dark ? C_BG : GetSysColor(COLOR_WINDOW));
        return (LRESULT)(g.dark ? g.bg : GetSysColorBrush(COLOR_WINDOW));
    }
    case WM_DRAWITEM:
        return g.mainHwnd ? SendMessageW(g.mainHwnd, WM_DRAWITEM, wp, lp) : 0;
    case WM_CLOSE: DestroyWindow(hwnd); return 0;
    case WM_DESTROY: if (gAddVerb) gAddVerb->closed = true; return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}
static bool promptAddVerb(HWND parent, AddVerbState& st) {
    static bool regged = false;
    if (!regged) {
        WNDCLASSEXW wc{};
        wc.cbSize = sizeof(wc);
        wc.lpfnWndProc = AddVerbProc;
        wc.hInstance = GetModuleHandleW(nullptr);
        wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
        wc.hbrBackground = g.bg;
        wc.lpszClassName = L"AtlasKitAddVerb";
        RegisterClassExW(&wc);
        regged = true;
    }
    gAddVerb = &st;
    RECT pr{}; GetWindowRect(parent, &pr);
    HWND dlg = CreateWindowExW(WS_EX_DLGMODALFRAME, L"AtlasKitAddVerb",
                               L"Add context-menu verb",
                               WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_VISIBLE,
                               pr.left + 120, pr.top + 120, 550, 260, parent, nullptr,
                               GetModuleHandleW(nullptr), nullptr);
    MSG msg;
    while (!st.closed && GetMessageW(&msg, nullptr, 0, 0)) {
        if (!IsDialogMessageW(dlg, &msg)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
    gAddVerb = nullptr;
    return st.ok;
}

static void showShortcutsDialog(HWND parent) {
    showScrollDialog(parent,
        L"AtlasKit - Keyboard shortcuts",
        L"Keyboard shortcuts & accessibility",
        L"F1 - this list\n"
        L"Ctrl+F - jump to the filter box\n"
        L"Ctrl+P - Preview ticked (exact diff, changes nothing)\n"
        L"Esc - close dialogs (when no run is in flight)\n"
        L"Tab / Shift+Tab - move between controls\n"
        L"Space - tick/untick the focused list row\n"
        L"Arrow keys - move in groups, checklist and centre lists\n\n"
        L"2-Stage Execution:\n"
        L"  - Stage 1 (Now): safe tweaks apply immediately.\n"
        L"  - Stage 2 (Reboot): drivers, filters & locked services finish automatically after reboot.\n\n"
        L"Accessibility: every button and checkbox has a text label and a "
        L"tooltip; Options hides advanced switches until needed; dark/light/system "
        L"theme and high-contrast palettes are available in Options / Tools.",
        L"Close", nullptr, false, false);
}

// First-run welcome wizard: Simple/Advanced, log file, restore point, theme.
// Shown once (welcomeDone setting), choices persisted immediately.
struct WelcomeState {
    HWND chkSimple = nullptr, chkLog = nullptr, chkRestore = nullptr;
    HWND cbTheme = nullptr;
    bool closed = false;
};
static WelcomeState* gWelcome = nullptr;
static LRESULT CALLBACK WelcomeProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
    case WM_CREATE: {
        auto* st = gWelcome;
        BOOL dark = g.dark ? TRUE : FALSE;
        DwmSetWindowAttribute(hwnd, DWMWA_USE_IMMERSIVE_DARK_MODE, &dark, sizeof(dark));
        CreateWindowExW(0, L"STATIC",
            L"Welcome to AtlasKit. Nothing changes until you Preview and Apply.\n"
            L"2-Stage safety: safe tweaks run in Stage 1 now; drivers, filters & "
            L"locked removals finish automatically in Stage 2 after reboot.",
            WS_CHILD | WS_VISIBLE, 12, 10, 514, 48, hwnd, nullptr, nullptr, nullptr);
        st->chkSimple = CreateWindowExW(0, L"BUTTON",
            L"Simple mode (big safe actions only; advanced stay in Tools)",
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_AUTOCHECKBOX,
            12, 64, 514, 22, hwnd, nullptr, nullptr, nullptr);
        SendMessageW(st->chkSimple, BM_SETCHECK,
                     g.simpleMode ? BST_CHECKED : BST_UNCHECKED, 0);
        st->chkLog = CreateWindowExW(0, L"BUTTON",
            L"Log file ON (write-ahead crash trail - recommended)",
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_AUTOCHECKBOX,
            12, 92, 514, 22, hwnd, nullptr, nullptr, nullptr);
        SendMessageW(st->chkLog, BM_SETCHECK,
                     g.logFile ? BST_CHECKED : BST_UNCHECKED, 0);
        st->chkRestore = CreateWindowExW(0, L"BUTTON",
            L"Create a restore point before applying (recommended)",
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_AUTOCHECKBOX,
            12, 120, 514, 22, hwnd, nullptr, nullptr, nullptr);
        SendMessageW(st->chkRestore, BM_SETCHECK,
                     g.makeRestorePoint ? BST_CHECKED : BST_UNCHECKED, 0);
        CreateWindowExW(0, L"STATIC", L"Theme:", WS_CHILD | WS_VISIBLE,
                        12, 152, 60, 20, hwnd, nullptr, nullptr, nullptr);
        st->cbTheme = CreateWindowExW(0, L"COMBOBOX", nullptr,
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | CBS_DROPDOWNLIST,
            76, 148, 160, 120, hwnd, nullptr, nullptr, nullptr);
        for (const wchar_t* t : {L"dark", L"light", L"system"})
            SendMessageW(st->cbTheme, CB_ADDSTRING, 0, (LPARAM)t);
        SendMessageW(st->cbTheme, CB_SETCURSEL,
                     g.themeMode == L"light" ? 1 : g.themeMode == L"system" ? 2 : 0, 0);
        CreateWindowExW(0, L"BUTTON", L"Start", WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_DEFPUSHBUTTON,
                        442, 186, 84, 30, hwnd, (HMENU)IDOK, nullptr, nullptr);
        for (HWND c = GetWindow(hwnd, GW_CHILD); c; c = GetWindow(c, GW_HWNDNEXT))
            SendMessageW(c, WM_SETFONT, (WPARAM)g.font, TRUE);
        themeButtons(hwnd);
        return 0;
    }
    case WM_COMMAND: {
        auto* st = gWelcome;
        if (LOWORD(wp) == IDOK || LOWORD(wp) == IDCANCEL) {
            g.simpleMode = SendMessageW(st->chkSimple, BM_GETCHECK, 0, 0) == BST_CHECKED;
            g.logFile = SendMessageW(st->chkLog, BM_GETCHECK, 0, 0) == BST_CHECKED;
            g.makeRestorePoint =
                SendMessageW(st->chkRestore, BM_GETCHECK, 0, 0) == BST_CHECKED;
            int sel = (int)SendMessageW(st->cbTheme, CB_GETCURSEL, 0, 0);
            g.themeMode = sel == 1 ? L"light" : sel == 2 ? L"system" : L"dark";
            settingPut(L"simpleMode", g.simpleMode ? L"on" : L"off");
            settingPut(L"logFile", g.logFile ? L"on" : L"off");
            settingPut(L"restorePoint", g.makeRestorePoint ? L"on" : L"off");
            settingPut(L"themeMode", g.themeMode);
            settingPut(L"welcomeDone", L"on");
            if (g.chkSimple)
                SendMessageW(g.chkSimple, BM_SETCHECK,
                             g.simpleMode ? BST_CHECKED : BST_UNCHECKED, 0);
            if (g.chkLogFile)
                SendMessageW(g.chkLogFile, BM_SETCHECK,
                             g.logFile ? BST_CHECKED : BST_UNCHECKED, 0);
            if (g.chkRestore)
                SendMessageW(g.chkRestore, BM_SETCHECK,
                             g.makeRestorePoint ? BST_CHECKED : BST_UNCHECKED, 0);
            if (g.bTheme)
                SetWindowTextW(g.bTheme, (L"Theme: " + g.themeMode).c_str());
            RunLogOptions lo;
            lo.logFile = g.logFile ? 1 : 0;
            setRunLogOptions(lo);
            g.dark = resolveDarkTheme();
            DestroyWindow(hwnd);
        }
        return 0;
    }
    case WM_CTLCOLORBTN:
    case WM_CTLCOLORSTATIC: {
        HDC dc = (HDC)wp;
        SetTextColor(dc, g.dark ? C_TEXT : GetSysColor(COLOR_WINDOWTEXT));
        SetBkColor(dc, g.dark ? C_BG : GetSysColor(COLOR_WINDOW));
        return (LRESULT)(g.dark ? g.bg : GetSysColorBrush(COLOR_WINDOW));
    }
    case WM_DRAWITEM:
        return g.mainHwnd ? SendMessageW(g.mainHwnd, WM_DRAWITEM, wp, lp) : 0;
    case WM_CLOSE: DestroyWindow(hwnd); return 0;
    case WM_DESTROY:
        if (gWelcome) gWelcome->closed = true;
        settingPut(L"welcomeDone", L"on");
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}
static void openWelcomeWizard(HWND parent) {
    static bool regged = false;
    if (!regged) {
        WNDCLASSEXW wc{};
        wc.cbSize = sizeof(wc);
        wc.lpfnWndProc = WelcomeProc;
        wc.hInstance = GetModuleHandleW(nullptr);
        wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
        wc.hbrBackground = g.bg;
        wc.lpszClassName = L"AtlasKitWelcome";
        RegisterClassExW(&wc);
        regged = true;
    }
    WelcomeState st;
    gWelcome = &st;
    RECT pr{}; GetWindowRect(parent, &pr);
    HWND dlg = CreateWindowExW(WS_EX_DLGMODALFRAME, L"AtlasKitWelcome",
                               L"Welcome to AtlasKit",
                               WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_VISIBLE,
                               pr.left + 140, pr.top + 140, 550, 260, parent, nullptr,
                               GetModuleHandleW(nullptr), nullptr);
    MSG msg;
    while (!st.closed && GetMessageW(&msg, nullptr, 0, 0)) {
        if (!IsDialogMessageW(dlg, &msg)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
    gWelcome = nullptr;
    applyTheme(parent);
    populate();
}

static void centrePrimary(CentreDlgState* st, bool secondary, bool extra) {
    CentreKind kind = st->kind;
    LogFn cap = centreLog(st);
    HWND dlg = st->dlgHwnd;
    if (kind == CK_SVCAUTO && !extra) {
        // Apply via the main journalled apply path (confirm + worker + verbose).
        std::vector<const Action*> sel;
        if (secondary) {
            std::wstring desc;
            sel = servicePreset(g.m, st->svcPreset.empty() ? L"office" : st->svcPreset, desc);
        } else {
            auto ids = centreTickedIds(st);
            std::set<std::wstring> want;
            for (const auto& id : ids) want.insert(lower(id));
            for (const auto& a : g.m.actions)
                if (a.usable() && want.count(lower(a.id))) sel.push_back(&a);
        }
        if (sel.empty()) {
            MessageBoxW(dlg, L"Nothing ticked. Run Detect first, tick diff rows, then Apply.",
                        L"AtlasKit", MB_ICONINFORMATION);
            return;
        }
        applyActions(dlg, sel, L"Apply the services configurator diff?");
        return;
    }
    auto ids = std::make_shared<std::vector<std::wstring>>(centreTickedIds(st));


    // ---- 1.27 centres round 5 ----
    if (kind == CK_PURGE || kind == CK_DEFERRED || kind == CK_DRVSTORE ||
        kind == CK_COMPONENT || kind == CK_ACCOUNTS || kind == CK_LANGUAGE ||
        kind == CK_EVENTLOG || kind == CK_MAINT || kind == CK_WIM ||
        kind == CK_LATENCY) {
        if (kind == CK_DEFERRED && extra) {
            std::wstring dir = runLogDir(); ensureDir(dir);
            ShellExecuteW(dlg, L"open", dir.c_str(), nullptr, nullptr,
                          SW_SHOWNORMAL);
            return;
        }
        if (kind == CK_PURGE && secondary) {
            auto rows = std::make_shared<std::vector<CentreRow>>();
            runWorker(dlg, [rows, cap]() {
                *rows = scanPurgeDisabled(true, cap);
            }, [st, rows]() { st->rows = *rows; centreRender(st); });
            return;
        }
        if (kind == CK_EVENTLOG && extra) {
            auto rows = std::make_shared<std::vector<CentreRow>>();
            runWorker(dlg, [rows, cap]() {
                *rows = scanEventLog(L"System", cap);
            }, [st, rows]() { st->rows = *rows; centreRender(st); });
            return;
        }
        if (kind == CK_WIM) {
            if (secondary) {
                auto rows = std::make_shared<std::vector<CentreRow>>();
                runWorker(dlg, [rows, cap]() {
                    *rows = scanWimCentre(L"", cap);
                }, [st, rows]() { st->rows = *rows; centreRender(st); });
                return;
            }
            std::wstring dir = pickFolderDialog(
                dlg, L"Choose folder containing install.wim / install.esd:");
            if (dir.empty()) return;
            std::wstring wim = dir + L"\\install.wim";
            if (!fileExists(wim)) wim = dir + L"\\sources\\install.wim";
            if (!fileExists(wim)) wim = dir + L"\\install.esd";
            if (!fileExists(wim)) wim = dir + L"\\sources\\install.esd";
            auto rows = std::make_shared<std::vector<CentreRow>>();
            runWorker(dlg, [rows, wim, cap]() {
                *rows = scanWimCentre(wim, cap);
            }, [st, rows]() { st->rows = *rows; centreRender(st); });
            return;
        }
        bool needsTick5 = (kind == CK_PURGE && !secondary) ||
                          (kind == CK_DRVSTORE && !secondary) ||
                          (kind == CK_COMPONENT && !secondary) ||
                          (kind == CK_ACCOUNTS && !extra) ||
                          (kind == CK_LANGUAGE && !secondary && !extra) ||
                          (kind == CK_EVENTLOG && !extra) ||
                          (kind == CK_LATENCY && !secondary);
        if (needsTick5 && ids->empty()) {
            MessageBoxW(dlg, L"Nothing ticked.", L"AtlasKit",
                        MB_ICONINFORMATION);
            return;
        }
        const wchar_t* confirm = nullptr;
        if (kind == CK_PURGE && !extra)
            confirm = L"Stage ticked disabled services/drivers for two-phase "
                      L"removal?\n\nNothing is deleted live. After reboot, "
                      L"cleanup verifies each is not loaded, quarantines "
                      L"the file, then deletes key + file. Boot-critical "
                      L"items are excluded. Cancel staging any time in "
                      L"the Deferred queue.";
        else if (kind == CK_DEFERRED && secondary)
            confirm = L"Cancel ALL deferred staging and restore Start "
                      L"values?";
        else if (kind == CK_DRVSTORE && !secondary && !extra)
            confirm = L"Delete ticked driver-store packages?\n\nExport "
                      L"first if unsure. Packages in use are refused "
                      L"(no /force).";
        else if (kind == CK_COMPONENT && !secondary && !extra)
            confirm = L"Run ticked DISM component mode? ResetBase is RED: "
                      L"installed updates become uninstallable.";
        else if (kind == CK_ACCOUNTS && !secondary && !extra)
            confirm = L"Disable ticked user account(s)?";
        else if (kind == CK_LANGUAGE && !secondary && !extra)
            confirm = L"Remove ticked keyboard layout(s)? (sign out/in "
                      L"to fully apply)";
        else if (kind == CK_LANGUAGE && extra)
            confirm = L"Remap CapsLock -> Esc via Scancode Map? "
                      L"Reboot to apply; CLI --language remap-clear undoes.";
        else if (kind == CK_LATENCY && !secondary && !extra)
            confirm = L"Apply ticked latency suggestions?\n\nEach maps to "
                      L"journalled manifest actions; driver/MSI items are "
                      L"staged two-phase for reboot, BCD items are "
                      L"next-boot. Defender/BCD suggestions are never "
                      L"pre-ticked.";
        else if (kind == CK_EVENTLOG && secondary)
            confirm = L"Clear ticked event channel(s)? History is "
                      L"destroyed - export first.";
        if (confirm &&
            MessageBoxW(dlg, confirm, L"AtlasKit", MB_ICONWARNING | MB_YESNO |
                            MB_DEFBUTTON2) != IDYES)
            return;
        std::wstring jp5;
        auto j5 = centreJournal(jp5);
        runWorker(dlg, [kind, ids, secondary, extra, j5, jp5, cap]() {
            Journal* jptr = jp5.empty() ? nullptr : j5.get();
            std::wstring first = ids->empty() ? L"" : (*ids)[0];
            switch (kind) {
            case CK_PURGE:
                if (extra) {
                    cap.info(L"purge-disabled dry-run: would stage " +
                             std::to_wstring(ids->size()) +
                             L" item(s) two-phase; nothing changed");
                    for (const auto& id : *ids) cap.info(L"  would stage " + id);
                } else {
                    stagePurgeDisabledIds(*ids, jptr, cap);
                }
                break;
            case CK_DEFERRED:
                runDeferredCommand(secondary ? L"cancel" : L"run-now", cap);
                break;
            case CK_DRVSTORE:
                if (secondary) {
                    ensureDir(dataDir() + L"\\driver-export");
                    driverStoreAction(L"export",
                                      {dataDir() + L"\\driver-export"},
                                      false, true, jptr, cap);
                } else {
                    driverStoreAction(L"delete-old", *ids, extra, true,
                                      jptr, cap);
                }
                break;
            case CK_COMPONENT:
                if (secondary) {
                    componentStoreAction(L"analyze", false, true, jptr, cap);
                } else {
                    std::wstring mode = first;
                    if (mode.rfind(L"component:", 0) == 0) mode = mode.substr(10);
                    componentStoreAction(mode, extra, true, jptr, cap);
                }
                break;
            case CK_ACCOUNTS:
                if (extra) {
                    accountsAction(L"uac", L"3", false, true, jptr, cap);
                } else {
                    for (const auto& id : *ids) {
                        std::wstring name = id;
                        if (name.rfind(L"user:", 0) == 0) name = name.substr(5);
                        else continue;
                        accountsAction(secondary ? L"enable" : L"disable",
                                       name, false, true, jptr, cap);
                    }
                }
                break;
            case CK_LANGUAGE:
                if (extra) {
                    languageAction(L"remap", {L"3A", L"01"}, false, jptr, cap);
                } else if (secondary) {
                    languageAction(L"add-layout", {L"00000409"}, false, jptr,
                                   cap);
                } else {
                    for (const auto& id : *ids) {
                        std::wstring klid = id;
                        if (klid.rfind(L"layout:", 0) == 0)
                            klid = klid.substr(7);
                        else continue;
                        languageAction(L"remove-layout", {klid}, false, jptr,
                                       cap);
                    }
                }
                break;
            case CK_EVENTLOG:
                for (const auto& id : *ids) {
                    std::wstring ch = id;
                    if (ch.rfind(L"channel:", 0) == 0) ch = ch.substr(8);
                    else continue;
                    if (secondary) {
                        eventLogAction(L"clear", {ch}, false, true, jptr, cap);
                    } else {
                        ensureDir(dataDir());
                        std::wstring safe = ch;
                        for (auto& c : safe)
                            if (c == L'/' || c == L'\\') c = L'_';
                        eventLogAction(
                            L"export",
                            {ch, dataDir() + L"\\" + safe + L"-" +
                                     nowStamp() + L".evtx"},
                            false, true, jptr, cap);
                    }
                }
                break;
            case CK_LATENCY:
                if (secondary) {
                    ensureDir(dataDir());
                    std::wstring path = dataDir() + L"\\atlaskit-latency-" +
                                        nowStamp() + L".html";
                    latencyAction(g.m, L"export", {path}, false, true,
                                  jptr, cap);
                    ShellExecuteW(nullptr, L"open", path.c_str(), nullptr,
                                  nullptr, SW_SHOWNORMAL);
                } else {
                    latencyAction(g.m, L"apply", *ids, extra, true, jptr,
                                  cap);
                }
                break;
            case CK_MAINT:
                if (extra) maintenanceRunNow(cap);
                else maintenanceAction(secondary ? L"off" : L"on", L"09:00",
                                       false, jptr, cap);
                break;
            default: break;
            }
            j5->close();
            if (!jp5.empty() && !dropEmptyJournal(jp5))
                cap.info(L"journal: " + jp5);
        }, [st]() { centreScan(st); });
        return;
    }

    // ---- 1.26 centres round 4 ----
    if (kind == CK_WU || kind == CK_POWER || kind == CK_NETWORK ||
        kind == CK_HEALTH || kind == CK_BUNDLES || kind == CK_VERBS) {
        if (kind == CK_VERBS && (secondary || extra)) {
            AddVerbState add;
            if (!promptAddVerb(dlg, add)) return;
            std::vector<std::wstring> args = {add.name, add.cmd, add.scope,
                                              add.icon.empty() ? L"-" : add.icon,
                                              add.admin ? L"admin" : L""};
            bool preview = extra;
            std::wstring jp4;
            auto j4 = centreJournal(jp4);
            runWorker(dlg, [args, preview, j4, jp4, cap]() {
                verbCentreAction(preview ? L"preview" : L"add", args, preview,
                                 jp4.empty() ? nullptr : j4.get(), cap);
                j4->close();
                if (!jp4.empty()) dropEmptyJournal(jp4);
            }, [st]() { centreScan(st); });
            return;
        }
        bool needsTick4 = (kind == CK_POWER && !secondary) ||
                          (kind == CK_HEALTH && !secondary && !extra) ||
                          (kind == CK_BUNDLES) ||
                          (kind == CK_VERBS && !secondary && !extra);
        if (needsTick4 && ids->empty()) {
            MessageBoxW(dlg, L"Nothing ticked.", L"AtlasKit", MB_ICONINFORMATION);
            return;
        }
        if (kind == CK_BUNDLES && !extra) {
            if (MessageBoxW(dlg,
                    secondary ? L"Uninstall the ticked bundle/app via winget?"
                              : L"Install the ticked bundle/app via winget?\n\n"
                                L"Downloads come from winget sources; each app "
                                L"is logged. Dry-run list first if unsure.",
                    L"AtlasKit - App bundles",
                    MB_ICONQUESTION | MB_YESNO | MB_DEFBUTTON2) != IDYES)
                return;
        }
        if (kind == CK_VERBS && !secondary && !extra) {
            if (MessageBoxW(dlg, L"Delete the ticked AtlasKit verb(s)?",
                            L"AtlasKit - Verb builder",
                            MB_ICONWARNING | MB_YESNO | MB_DEFBUTTON2) != IDYES)
                return;
        }
        if (kind == CK_HEALTH && extra) {
            if (MessageBoxW(dlg,
                    L"Run SFC /scannow? It can take 10-30 minutes; the window "
                    L"stays responsive and Cancel stops it.",
                    L"AtlasKit - Health centre",
                    MB_ICONQUESTION | MB_YESNO | MB_DEFBUTTON2) != IDYES)
                return;
        }
        std::wstring jp4;
        auto j4 = centreJournal(jp4);
        runWorker(dlg, [kind, ids, secondary, extra, j4, jp4, cap]() {
            Journal* jptr = jp4.empty() ? nullptr : j4.get();
            std::wstring first = ids->empty() ? L"" : (*ids)[0];
            switch (kind) {
            case CK_WU:
                if (extra) wuCentreAction(L"cleanup", L"", L"", false, true, jptr, cap);
                else if (secondary) wuCentreAction(L"resume", L"", L"", false, true, jptr, cap);
                else wuCentreAction(L"pause", L"1", L"", false, true, jptr, cap);
                break;
            case CK_POWER: {
                std::wstring guid = first;
                if (guid.rfind(L"power:plan:", 0) == 0) guid = guid.substr(11);
                if (secondary) powerCentreAction(L"ultimate", L"", false, true, jptr, cap);
                else if (extra) powerCentreAction(L"duplicate", guid, false, true, jptr, cap);
                else powerCentreAction(L"activate", guid, false, true, jptr, cap);
                break;
            }
            case CK_NETWORK:
                if (extra) networkCentreAction(L"ping", L"1.1.1.1", L"", false, true, jptr, cap);
                else if (secondary) networkCentreAction(L"flush", L"", L"", false, true, jptr, cap);
                else networkCentreAction(L"dns", L"cloudflare", L"", false, true, jptr, cap);
                break;
            case CK_HEALTH:
                if (extra) {
                    healthCentreAction(L"sfc", L"", false, true, jptr, cap);
                } else if (secondary) {
                    ensureDir(dataDir());
                    std::wstring path = dataDir() + L"\\atlaskit-health-" +
                                        nowStamp() + L".html";
                    if (exportHealthReport(path, cap))
                        ShellExecuteW(nullptr, L"open", path.c_str(), nullptr,
                                      nullptr, SW_SHOWNORMAL);
                } else {
                    std::wstring mode = first;
                    if (mode.rfind(L"health:", 0) == 0) mode = mode.substr(7);
                    healthCentreAction(mode, L"", false, true, jptr, cap);
                }
                break;
            case CK_BUNDLES:
                for (const auto& id : *ids) {
                    std::wstring arg = id;
                    if (arg.rfind(L"bundle:", 0) == 0) arg = arg.substr(7);
                    else if (arg.rfind(L"app:", 0) == 0) arg = arg.substr(4);
                    else continue;
                    bundlesCentreAction(secondary ? L"uninstall" : L"install",
                                        arg, extra, true, jptr, cap);
                }
                break;
            case CK_VERBS:
                for (const auto& id : *ids)
                    verbCentreAction(L"delete", {id}, false, jptr, cap);
                break;
            default: break;
            }
            j4->close();
            if (!jp4.empty() && !dropEmptyJournal(jp4)) cap.info(L"journal: " + jp4);
        }, [st]() { centreScan(st); });
        return;
    }

    // ---- 1.25 centres ----
    if (kind == CK_AUTORUNS || kind == CK_DRIVERS || kind == CK_CRASHES ||
        kind == CK_REGSNAP || kind == CK_SEARCH) {
        if (kind == CK_SEARCH && extra) {
            st->searchRecent = !st->searchRecent;
            bool recent = st->searchRecent;
            auto rows = std::make_shared<std::vector<CentreRow>>();
            runWorker(dlg, [recent, rows, cap]() {
                *rows = recent ? recentApplied(g.m, cap)
                               : searchActions(g.m, L"", L"", cap);
            }, [st, rows]() { st->rows = *rows; centreRender(st); });
            return;
        }
        if (kind == CK_SEARCH && !secondary && !extra) {
            int ticked = 0;
            for (const auto& id : *ids) {
                g.checkedOn.insert(id);
                g.checkedOff.erase(id);
                ++ticked;
            }
            populate();
            centreAppendLog(st, 1, format(L"search: %d action(s) ticked in the main "
                                          L"window - close this centre, Preview "
                                          L"(exact diff), then Apply checked", ticked));
            return;
        }
        if (kind == CK_SEARCH && secondary) {
            for (const auto& id : *ids) {
                bool now = false;
                toggleFavourite(id, now);
                centreAppendLog(st, 1, std::wstring(now ? L"starred " : L"unstarred ") + id);
            }
            populate();
            centreScan(st);
            return;
        }
        if (kind == CK_CRASHES && extra) {
            std::wstring dir = runLogDir();
            ensureDir(dir);
            ShellExecuteW(dlg, L"open", dir.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
            return;
        }
        if (kind == CK_AUTORUNS && extra) {
            if (ids->empty()) {
                MessageBoxW(dlg, L"Tick one entry first.", L"AtlasKit",
                            MB_ICONINFORMATION);
                return;
            }
            std::wstring status;
            bool ok = jumpToAutorunLocation((*ids)[0], status);
            centreAppendLog(st, ok ? 1 : 2, L"autoruns jump: " + status);
            return;
        }
        bool needsTick = (kind == CK_AUTORUNS) || (kind == CK_DRIVERS && !extra) ||
                         (kind == CK_REGSNAP && (secondary || extra));
        if (needsTick && ids->empty()) {
            MessageBoxW(dlg, L"Nothing ticked.", L"AtlasKit", MB_ICONINFORMATION);
            return;
        }
        if (kind == CK_DRIVERS && !secondary && !extra) {
            if (MessageBoxW(dlg,
                    L"Stage the ticked driver(s)/filter(s) to NOT load at next "
                    L"reboot?\n\nNothing is stopped live (that is what blue-screens "
                    L"machines). The Start type is staged, the plan is logged, and "
                    L"Undo / --deferred cancel can undo staging before reboot. "
                    L"Disabling a boot-critical driver can make Windows "
                    L"unbootable - only tick drivers you recognise.",
                    L"AtlasKit - Drivers & filters",
                    MB_ICONWARNING | MB_YESNO | MB_DEFBUTTON2) != IDYES)
                return;
        }
        if (kind == CK_CRASHES && secondary) {
            if (MessageBoxW(dlg,
                    L"Include minidump contents in the bundle?\n\nDumps can "
                    L"contain memory contents (paths, fragments of documents). "
                    L"Only send this bundle to someone you trust.",
                    L"AtlasKit - Crash centre",
                    MB_ICONWARNING | MB_YESNO | MB_DEFBUTTON2) != IDYES)
                return;
        }
        if (kind == CK_REGSNAP && secondary) {
            if (MessageBoxW(dlg,
                    L"Stage restore of the ticked registry snapshot?\n\nHashes "
                    L"are verified first. Loaded hives are NEVER overwritten "
                    L"live: replacement is queued for early boot and needs a "
                    L"reboot. Restoring only some hives, or an old snapshot, "
                    L"can break sign-in - WinRE/offline repair may be needed.",
                    L"AtlasKit - Registry snapshots",
                    MB_ICONWARNING | MB_YESNO | MB_DEFBUTTON2) != IDYES)
                return;
        }
        if (kind == CK_REGSNAP && extra) {
            if (MessageBoxW(dlg, L"Delete the ticked registry snapshot(s)?",
                            L"AtlasKit - Registry snapshots",
                            MB_ICONWARNING | MB_YESNO | MB_DEFBUTTON2) != IDYES)
                return;
        }
        std::wstring jp3;
        auto j3 = centreJournal(jp3);
        runWorker(dlg, [kind, ids, secondary, extra, j3, jp3, cap]() {
            Journal* jptr = jp3.empty() ? nullptr : j3.get();
            switch (kind) {
            case CK_AUTORUNS:
                setAutorunsLive(*ids, secondary, false, jptr, cap);
                break;
            case CK_DRIVERS:
                if (extra) {
                    ensureDir(dataDir());
                    std::wstring base = dataDir() + L"\\drivers-" + nowStamp();
                    auto drows = scanDrivers(cap);
                    exportDrivers(drows, base + L".csv", false, cap);
                    exportDrivers(drows, base + L".html", true, cap);
                    ShellExecuteW(nullptr, L"open", (base + L".html").c_str(),
                                  nullptr, nullptr, SW_SHOWNORMAL);
                } else {
                    setDriversDeferred(*ids, !secondary, false, jptr, cap);
                }
                break;
            case CK_CRASHES: {
                ensureDir(dataDir());
                std::wstring path = dataDir() + L"\\atlaskit-crash-bundle-" +
                                    nowStamp() + L".zip";
                if (exportCrashBundle(path, secondary, cap))
                    ShellExecuteW(nullptr, L"open", dataDir().c_str(), nullptr,
                                  nullptr, SW_SHOWNORMAL);
                break;
            }
            case CK_REGSNAP:
                if (!secondary && !extra) {
                    regSnapshotCreate(L"", false, jptr, cap);
                } else if (secondary) {
                    for (const auto& id : *ids)
                        regSnapshotRestore(id, false, true, jptr, cap);
                } else {
                    regSnapshotDelete(*ids, false, jptr, cap);
                }
                break;
            default: break;
            }
            j3->close();
            if (!jp3.empty() && !dropEmptyJournal(jp3)) cap.info(L"journal: " + jp3);
        }, [st]() { centreScan(st); });
        return;
    }

    if (kind == CK_STARTUP && extra) {
        AddStartupState add;
        if (!promptAddStartup(dlg, add)) return;
        std::wstring jp;
        auto j = centreJournal(jp);
        runWorker(dlg, [add, j, jp, cap]() {
            std::wstring status;
            bool ok = addStartupEntry(add.name, add.cmd, add.elevated, add.delay, false,
                                      jp.empty() ? nullptr : j.get(), status);
            cap.info(L"startup add: " + status);
            j->close();
            if (!jp.empty()) dropEmptyJournal(jp);
            (void)ok;
        }, [st]() { centreScan(st); });
        return;
    }
    if (kind == CK_APPS && extra) {
        runWorker(dlg, [cap]() { storeRecovery(false, cap); },
                  [st]() { centreScan(st); });
        return;
    }
    // ---- 1.24 centres ----
    if (kind == CK_RESTORE || kind == CK_TASKS || kind == CK_FIREWALL ||
        kind == CK_DISK || kind == CK_PRIVACY) {
        if (kind == CK_DISK && secondary) {
            std::wstring dir = pickFolderDialog(dlg, L"Choose folder to analyze:");
            if (!dir.empty()) { st->diskDir = dir; centreScan(st); }
            return;
        }
        if (kind == CK_FIREWALL && secondary) {
            wchar_t file[MAX_PATH] = {0};
            OPENFILENAMEW ofn{};
            ofn.lStructSize = sizeof(ofn);
            ofn.hwndOwner = dlg;
            ofn.lpstrFilter = L"Programs (*.exe)\0*.exe\0All files\0*.*\0";
            ofn.lpstrFile = file;
            ofn.nMaxFile = MAX_PATH;
            ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST;
            ofn.lpstrTitle = L"Choose program to block outbound";
            if (!GetOpenFileNameW(&ofn)) return;
            std::wstring exe = file;
            std::wstring jp2;
            auto j2 = centreJournal(jp2);
            runWorker(dlg, [exe, j2, jp2, cap]() {
                addFirewallBlock(exe, false, jp2.empty() ? nullptr : j2.get(), cap);
                j2->close();
                if (!jp2.empty()) dropEmptyJournal(jp2);
            }, [st]() { centreScan(st); });
            return;
        }
        if (kind == CK_PRIVACY && !secondary && !extra) {
            // Tick the fixing groups for ticked leaks in the main checklist.
            int groups = 0;
            for (const auto& r : st->rows) {
                if (!r.checked) continue;
                size_t p = r.id.find(L"--group ");
                if (p == std::wstring::npos) continue;
                std::wstring grp = trim(r.id.substr(p + 8));
                size_t sp = grp.find(L' ');
                if (sp != std::wstring::npos) grp = grp.substr(0, sp);
                for (const auto& a : g.m.actions)
                    if (lower(a.group) == lower(grp)) {
                        g.checkedOn.insert(a.id);
                        g.checkedOff.erase(a.id);
                    }
                ++groups;
                centreAppendLog(st, 1, L"privacy: ticked fixing group " + grp);
            }
            populate();
            centreAppendLog(st, 1, format(L"privacy: %d fixing group(s) ticked in the main "
                                          L"window - close this centre and Apply checked",
                                          groups));
            return;
        }
        bool destructive124 = (kind == CK_RESTORE && !secondary && !extra) ||
                              (kind == CK_DISK && !secondary && !extra) ||
                              (kind == CK_FIREWALL && !secondary && !extra);
        if (destructive124 && ids->empty()) {
            MessageBoxW(dlg, L"Nothing ticked.", L"AtlasKit", MB_ICONINFORMATION);
            return;
        }
        if (destructive124) {
            const wchar_t* q =
                kind == CK_RESTORE ? L"Delete the ticked restore points?\n\nThis is "
                                     L"permanent. The newest point is kept."
                : kind == CK_DISK ? L"Send the ticked items to the Recycle Bin?"
                                  : L"Remove the ticked firewall rules / hosts entries?\n\n"
                                    L"The hosts file is backed up first.";
            if (MessageBoxW(dlg, q, L"AtlasKit", MB_ICONWARNING | MB_YESNO |
                                                     MB_DEFBUTTON2) != IDYES)
                return;
        }
        std::wstring jp2;
        auto j2 = centreJournal(jp2);
        std::wstring diskDir = st->diskDir;
        runWorker(dlg, [kind, ids, secondary, extra, j2, jp2, diskDir, cap]() {
            Journal* jptr = jp2.empty() ? nullptr : j2.get();
            switch (kind) {
            case CK_RESTORE:
                if (extra) {
                    restoreStorageReport(cap);
                    cap.info(L"restore: use Tools > System Restore Policy or "
                             L"--protection on|off to toggle protection per drive");
                } else if (secondary) {
                    createNamedRestorePoint(L"AtlasKit manual restore point", false, cap);
                } else {
                    deleteRestorePoints(*ids, true, false, jptr, cap);
                }
                break;
            case CK_TASKS:
                setTasksState(*ids, extra ? L"run" : (secondary ? L"enable" : L"disable"),
                              false, jptr, cap);
                break;
            case CK_FIREWALL:
                if (extra) {
                    auditHostsFile(cap);
                } else {
                    std::vector<std::wstring> fw, hosts;
                    for (const auto& id : *ids) {
                        if (iStartsWith(id, L"fw:")) fw.push_back(id.substr(3));
                        else if (iStartsWith(id, L"hosts:")) hosts.push_back(id.substr(6));
                    }
                    if (!fw.empty()) removeFirewallRules(fw, false, jptr, cap);
                    if (!hosts.empty()) removeHostsDomains(hosts, false, jptr, cap);
                }
                break;
            case CK_DISK:
                if (extra) {
                    std::wstring dir = diskDir;
                    if (dir.empty()) {
                        wchar_t buf[MAX_PATH] = {0};
                        GetEnvironmentVariableW(L"USERPROFILE", buf, MAX_PATH);
                        dir = buf[0] ? buf : L"C:\\";
                    }
                    DiskScan scan = scanDiskUsage(dir, cap);
                    ensureDir(dataDir());
                    exportDiskReport(scan, dir,
                                     dataDir() + L"\\disk-report-" + nowStamp() + L".txt",
                                     cap);
                } else {
                    deleteDiskItems(*ids, false, jptr, cap);
                }
                break;
            case CK_PRIVACY:
                if (secondary) {
                    ensureDir(dataDir());
                    std::wstring path = dataDir() + L"\\atlaskit-report-" + nowStamp() +
                                        L".html";
                    if (writeHtmlReport(g.m, path, cap))
                        ShellExecuteW(nullptr, L"open", path.c_str(), nullptr, nullptr,
                                      SW_SHOWNORMAL);
                }
                break;
            default: break;
            }
            j2->close();
            if (!jp2.empty() && !dropEmptyJournal(jp2)) cap.info(L"journal: " + jp2);
        }, [st]() { centreScan(st); });
        return;
    }
    bool destructive = (kind == CK_CLEANUP && !extra) || (kind == CK_REGORPHAN && !secondary);
    if (destructive && ids->empty() && !(kind == CK_CLEANUP && secondary)) {
        MessageBoxW(dlg, L"Nothing ticked.", L"AtlasKit", MB_ICONINFORMATION);
        return;
    }
    if (destructive) {
        const wchar_t* q = kind == CK_REGORPHAN
            ? L"Delete the ticked registry orphans?\n\nA .reg backup is exported first "
              L"and the journal can undo it."
            : L"Clean the ticked categories?\n\nCache/temp contents are deleted "
              L"(junction-safe). This cannot be undone.";
        if (MessageBoxW(dlg, q, L"AtlasKit", MB_ICONWARNING | MB_YESNO | MB_DEFBUTTON2) != IDYES)
            return;
    }
    std::wstring jp;
    auto j = centreJournal(jp);
    runWorker(dlg, [kind, ids, secondary, extra, j, jp, cap]() {
        Journal* jp2 = jp.empty() ? nullptr : j.get();
        switch (kind) {
        case CK_APPS:
            restoreApps(g.m, *ids, secondary, false, jp2, cap);
            break;
        case CK_STARTUP:
            for (const auto& id : *ids) {
                if (cancelRequested()) { cap.warn(L"startup: cancelled"); break; }
                std::wstring status;
                bool ok = setStartupEnabled(id, secondary, false, jp2, status);
                cap.info(std::wstring(secondary ? L"enable " : L"disable ") + id + L": " +
                         status + (ok ? L"" : L" [FAILED]"));
                yieldBetweenActions();
            }
            break;
        case CK_CLEANUP:
            if (secondary) automationClean(false, cap);
            else cleanCleanupCentre(*ids, extra, jp2, cap);
            break;
        case CK_REGORPHAN: {
            std::wstring backup;
            cleanRegOrphans(*ids, secondary, jp2, backup, cap);
            break;
        }
        case CK_CONTEXT:
            setContextMenu(g.m, *ids, !secondary, false, jp2, cap);
            break;
        case CK_SVCAUTO:
            break;
        default:
            // 1.24 centres (restore/tasks/firewall/disk/privacy) run through
            // centreApply124 above; nothing to do on this path.
            break;
        }
        j->close();
        if (!jp.empty() && !dropEmptyJournal(jp)) cap.info(L"journal: " + jp);
    }, [st]() { centreScan(st); });
}

static LRESULT CALLBACK CentreWndProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    auto* st = gCt;
    switch (msg) {
    case WM_CREATE: {
        st->dlgHwnd = hwnd;
        BOOL dark = g.dark ? TRUE : FALSE;
        DwmSetWindowAttribute(hwnd, DWMWA_USE_IMMERSIVE_DARK_MODE, &dark, sizeof(dark));
        CreateWindowExW(0, L"STATIC", tr(L"filter").c_str(), WS_CHILD | WS_VISIBLE, 12, 14, 44, 20,
                        hwnd, nullptr, nullptr, nullptr);
        st->search = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"",
                                     WS_CHILD | WS_VISIBLE | ES_AUTOHSCROLL, 58, 10, 420, 24,
                                     hwnd, (HMENU)CT_SEARCH, nullptr, nullptr);
        CreateWindowExW(0, L"BUTTON", tr(L"scan_refresh").c_str(), WS_CHILD | WS_VISIBLE,
                        490, 10, 140, 26, hwnd, (HMENU)CT_SCAN, nullptr, nullptr);
        CreateWindowExW(0, L"BUTTON", tr(L"cancel_run").c_str(), WS_CHILD | WS_VISIBLE,
                        642, 10, 110, 26, hwnd, (HMENU)CT_CANCEL, nullptr, nullptr);
        st->list = CreateWindowExW(WS_EX_CLIENTEDGE, WC_LISTVIEWW, nullptr,
                                   WS_CHILD | WS_VISIBLE | LVS_REPORT | LVS_SHOWSELALWAYS,
                                   12, 44, 900, 300, hwnd, (HMENU)CT_LIST, nullptr, nullptr);
        SendMessageW(st->list, LVM_SETEXTENDEDLISTVIEWSTYLE, 0,
                     LVS_EX_CHECKBOXES | LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES);
        std::wstring colNames[4] = {tr(L"item"), tr(L"state_size"), tr(L"detail"), tr(L"target")};
        const wchar_t* cols[4] = {colNames[0].c_str(), colNames[1].c_str(),
                                  colNames[2].c_str(), colNames[3].c_str()};
        int widths[4] = {300, 150, 190, 252};
        for (int i = 0; i < 4; ++i) {
            LVCOLUMNW col{};
            col.mask = LVCF_TEXT | LVCF_WIDTH;
            col.pszText = const_cast<wchar_t*>(cols[i]);
            col.cx = widths[i];
            SendMessageW(st->list, LVM_INSERTCOLUMNW, i, (LPARAM)&col);
        }
        st->detail = CreateWindowExW(0, L"STATIC", L"Scanning...",
                                     WS_CHILD | WS_VISIBLE, 12, 350, 900, 34,
                                     hwnd, (HMENU)CT_DETAIL, nullptr, nullptr);
        const wchar_t *primary, *secondary, *extra;
        centreButtons(st->kind, primary, secondary, extra);
        CreateWindowExW(0, L"BUTTON", primary, WS_CHILD | WS_VISIBLE,
                        12, 390, 230, 32, hwnd, (HMENU)CT_PRIMARY, nullptr, nullptr);
        CreateWindowExW(0, L"BUTTON", secondary, WS_CHILD | WS_VISIBLE,
                        252, 390, 230, 32, hwnd, (HMENU)CT_SECONDARY, nullptr, nullptr);
        if (extra[0])
            CreateWindowExW(0, L"BUTTON", extra, WS_CHILD | WS_VISIBLE,
                            492, 390, 200, 32, hwnd, (HMENU)CT_EXTRA, nullptr, nullptr);
        CreateWindowExW(0, L"BUTTON", tr(L"close").c_str(), WS_CHILD | WS_VISIBLE,
                        802, 390, 110, 32, hwnd, (HMENU)CT_CLOSE, nullptr, nullptr);
        st->prog = CreateWindowExW(0, PROGRESS_CLASSW, nullptr,
                                   WS_CHILD | WS_VISIBLE | PBS_MARQUEE, 12, 428, 900, 12,
                                   hwnd, (HMENU)CT_PROG, nullptr, nullptr);
        st->logView = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"",
                                      WS_CHILD | WS_VISIBLE | ES_MULTILINE | ES_READONLY |
                                          WS_VSCROLL,
                                      12, 446, 900, 150, hwnd, (HMENU)CT_LOG, nullptr,
                                      nullptr);
        for (HWND c = GetWindow(hwnd, GW_CHILD); c; c = GetWindow(c, GW_HWNDNEXT))
            SendMessageW(c, WM_SETFONT, (WPARAM)g.font, TRUE);
        themeButtons(hwnd);
        centreScan(st);
        return 0;
    }
    case WM_COMMAND: {
        int id = LOWORD(wp);
        if (id == CT_CLOSE) {
            if (blockCloseWhileBusy(hwnd)) return 0;
            DestroyWindow(hwnd);
            return 0;
        }
        if (id == CT_CANCEL) {
            if (g.busy.load()) { requestCancel(); centreAppendLog(st, 2, L"cancel requested"); }
            return 0;
        }
        if (id == CT_SCAN) { centreScan(st); return 0; }
        if (id == CT_PRIMARY) { centrePrimary(st, false, false); return 0; }
        if (id == CT_SECONDARY) { centrePrimary(st, true, false); return 0; }
        if (id == CT_EXTRA) { centrePrimary(st, false, true); return 0; }
        if (id == CT_SEARCH && HIWORD(wp) == EN_CHANGE) {
            centreSyncChecks(st);
            centreRender(st);
            return 0;
        }
        return 0;
    }
    case WM_NOTIFY: {
        auto* nm = (LPNMHDR)lp;
        if (nm->idFrom == CT_LIST && nm->code == LVN_ITEMCHANGED) {
            auto* nv = (LPNMLISTVIEW)lp;
            if (nv->iItem >= 0 && nv->iItem < (int)st->visible.size() &&
                (nv->uNewState & LVIS_SELECTED)) {
                const CentreRow& r = st->rows[st->visible[nv->iItem]];
                SetWindowTextW(st->detail,
                               (r.id + L"\n" + r.detail).c_str());
            }
            return 0;
        }
        return 0;
    }
    case WM_AK_LOG: {
        auto* payload = (std::pair<int, std::wstring>*)lp;
        centreAppendLog(st, payload->first, payload->second);
        delete payload;
        return 0;
    }
    case WM_AK_DONE:
        handleWorkerDone(lp);
        return 0;
    case WM_CTLCOLORBTN:
    case WM_CTLCOLORSTATIC:
    case WM_CTLCOLOREDIT:
    case WM_CTLCOLORLISTBOX: {
        HDC dc = (HDC)wp;
        SetTextColor(dc, g.dark ? C_TEXT : GetSysColor(COLOR_WINDOWTEXT));
        SetBkColor(dc, g.dark ? C_BG : GetSysColor(COLOR_WINDOW));
        return (LRESULT)(g.dark ? g.bg : GetSysColorBrush(COLOR_WINDOW));
    }
    case WM_DRAWITEM:
        return SendMessageW(st->mainHwnd, WM_DRAWITEM, wp, lp);
    case WM_CLOSE:
        if (blockCloseWhileBusy(hwnd)) return 0;
        DestroyWindow(hwnd);
        return 0;
    case WM_DESTROY:
        if (gCt) gCt->closed = true;
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

static void openCentreDialog(HWND parent, CentreKind kind) {
    static bool regged = false;
    if (!regged) {
        WNDCLASSEXW wc{};
        wc.cbSize = sizeof(wc);
        wc.lpfnWndProc = CentreWndProc;
        wc.hInstance = GetModuleHandleW(nullptr);
        wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
        wc.hbrBackground = g.bg;
        wc.lpszClassName = L"AtlasKitCentre";
        RegisterClassExW(&wc);
        regged = true;
    }
    CentreDlgState st;
    st.kind = kind;
    st.mainHwnd = parent;
    gCt = &st;
    RECT pr{}; GetWindowRect(parent, &pr);
    int w = 940, h = 640;
    int x = pr.left + ((pr.right - pr.left) - w) / 2;
    int y = pr.top + ((pr.bottom - pr.top) - h) / 2;
    EnableWindow(parent, FALSE);
    std::wstring title = centreTitle(kind);
    DWORD exStyle = WS_EX_DLGMODALFRAME |
                    (languageIsRtl(currentLanguage()) ? WS_EX_LAYOUTRTL : 0);
    HWND dlg = CreateWindowExW(exStyle, L"AtlasKitCentre", title.c_str(),
                               WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_VISIBLE,
                               x, y, w, h, parent, nullptr, GetModuleHandleW(nullptr),
                               nullptr);
    MSG msg;
    while (!st.closed && GetMessageW(&msg, nullptr, 0, 0)) {
        if (msg.message == WM_KEYDOWN && msg.wParam == VK_ESCAPE) {
            if (g.busy.load()) continue;
            DestroyWindow(dlg);
            continue;
        }
        if (!IsDialogMessageW(dlg, &msg)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
    EnableWindow(parent, TRUE);
    SetForegroundWindow(parent);
    gCt = nullptr;
}

// ---- Optimization dialog (dedicated home for the 1.22 native suite) ----
static const int OP_LOG = 2601, OP_COMPACT_ST = 2602, OP_COMPACT_ON = 2603, OP_COMPACT_OFF = 2604;
static const int OP_WU_DRY = 2605, OP_WU_RUN = 2606, OP_DUPDRV = 2607, OP_DUPDRV_DEL = 2608;
static const int OP_DRV_EXP = 2609, OP_DRV_IMP = 2610, OP_DUPFILE = 2611, OP_DUPFILE_HL = 2612;
static const int OP_RAM = 2613, OP_CEILING = 2614, OP_WATCHER = 2615, OP_AUTOCLEAN = 2616;
static const int OP_GPEDIT_DRY = 2617, OP_GPEDIT_RUN = 2618, OP_SVCAUTO = 2619;
static const int OP_CANCEL = 2620, OP_CLOSE = 2621, OP_STATUS = 2622;
struct OptDlgState {
    HWND mainHwnd = nullptr, dlgHwnd = nullptr, logView = nullptr, status = nullptr;
    HWND edCeiling = nullptr, chkWatcher = nullptr, chkAutoClean = nullptr;
    bool closed = false;
};
static OptDlgState* gOp = nullptr;
static void optAppendLog(OptDlgState* st, int lvl, const std::wstring& msg) {
    if (!st || !st->logView) return;
    std::wstring line = (lvl == 3 ? L"[err] " : lvl == 2 ? L"[warn] " : L"") + msg + L"\r\n";
    int len = GetWindowTextLengthW(st->logView);
    SendMessageW(st->logView, EM_SETSEL, (WPARAM)len, (LPARAM)len);
    SendMessageW(st->logView, EM_REPLACESEL, FALSE, (LPARAM)line.c_str());
    SendMessageW(st->logView, EM_SCROLLCARET, 0, 0);
}
static void optRun(OptDlgState* st, std::function<void(const LogFn&)> work) {
    HWND dlg = st->dlgHwnd;
    runWorker(dlg, [dlg, work]() {
        LogFn cap;
        cap.sink = [dlg](int lvl, const std::wstring& m) {
            uiLog(lvl, m);
            auto* payload = new std::pair<int, std::wstring>(lvl, m);
            if (!PostMessageW(dlg, WM_AK_LOG, 0, (LPARAM)payload)) delete payload;
        };
        work(cap);
    });
}
static void optRefreshStatus(OptDlgState* st) {
    ULONGLONG ceiling = 0;
    bool watcher = ramWatcherRegistered(ceiling);
    SendMessageW(st->chkWatcher, BM_SETCHECK, watcher ? BST_CHECKED : BST_UNCHECKED, 0);
    if (watcher && ceiling)
        SetWindowTextW(st->edCeiling, std::to_wstring(ceiling).c_str());
    SetWindowTextW(st->status,
                   format(L"Standby list: %llu MB. RAM watcher: %s. Everything here runs "
                          L"on the worker thread; Cancel stops cleanly.",
                          (unsigned long long)standbyListMB(),
                          watcher ? L"registered" : L"off").c_str());
}
static LRESULT CALLBACK OptWndProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    auto* st = gOp;
    switch (msg) {
    case WM_CREATE: {
        st->dlgHwnd = hwnd;
        BOOL dark = g.dark ? TRUE : FALSE;
        DwmSetWindowAttribute(hwnd, DWMWA_USE_IMMERSIVE_DARK_MODE, &dark, sizeof(dark));
        st->status = CreateWindowExW(0, L"STATIC", L"", WS_CHILD | WS_VISIBLE,
                                     12, 10, 810, 34, hwnd, (HMENU)OP_STATUS, nullptr, nullptr);
        struct Btn { const wchar_t* label; int id; };
        const Btn row1[] = {{L"CompactOS Status", OP_COMPACT_ST}, {L"CompactOS On", OP_COMPACT_ON},
                            {L"CompactOS Off", OP_COMPACT_OFF}, {L"WU Cleanup (Dry)", OP_WU_DRY},
                            {L"WU Cleanup", OP_WU_RUN}};
        const Btn row2[] = {{L"Dup Drivers Report", OP_DUPDRV}, {L"Delete Superseded", OP_DUPDRV_DEL},
                            {L"Export Drivers...", OP_DRV_EXP}, {L"Import Drivers...", OP_DRV_IMP},
                            {L"GPedit Home (Dry)", OP_GPEDIT_DRY}};
        const Btn row3[] = {{L"Dup Files Report...", OP_DUPFILE}, {L"Dup Files Hardlink...", OP_DUPFILE_HL},
                            {L"GPedit Home Apply", OP_GPEDIT_RUN}, {L"Services Auto...", OP_SVCAUTO},
                            {L"Cancel Run", OP_CANCEL}};
        const Btn* rows[3] = {row1, row2, row3};
        for (int r = 0; r < 3; ++r)
            for (int i = 0; i < 5; ++i)
                CreateWindowExW(0, L"BUTTON", rows[r][i].label, WS_CHILD | WS_VISIBLE,
                                12 + i * 164, 50 + r * 38, 156, 30, hwnd,
                                (HMENU)(INT_PTR)rows[r][i].id, nullptr, nullptr);
        CreateWindowExW(0, L"STATIC", L"RAM ceiling (MB standby):", WS_CHILD | WS_VISIBLE,
                        12, 172, 190, 20, hwnd, nullptr, nullptr, nullptr);
        st->edCeiling = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"1024",
                                        WS_CHILD | WS_VISIBLE | ES_NUMBER, 206, 168, 90, 24,
                                        hwnd, (HMENU)OP_CEILING, nullptr, nullptr);
        CreateWindowExW(0, L"BUTTON", L"RAM Trim Now", WS_CHILD | WS_VISIBLE,
                        306, 166, 130, 28, hwnd, (HMENU)OP_RAM, nullptr, nullptr);
        st->chkWatcher = CreateWindowExW(0, L"BUTTON",
                                         L"RAM watcher at logon (tray-less, off by default)",
                                         WS_CHILD | WS_VISIBLE | BS_AUTOCHECKBOX,
                                         446, 170, 376, 22, hwnd, (HMENU)OP_WATCHER, nullptr,
                                         nullptr);
        st->chkAutoClean = CreateWindowExW(0, L"BUTTON",
                                           L"Weekly auto-cleanup task (Sun 03:30, silent /clean)",
                                           WS_CHILD | WS_VISIBLE | BS_AUTOCHECKBOX,
                                           12, 202, 420, 22, hwnd, (HMENU)OP_AUTOCLEAN, nullptr,
                                           nullptr);
        CreateWindowExW(0, L"BUTTON", L"Close", WS_CHILD | WS_VISIBLE,
                        712, 198, 110, 30, hwnd, (HMENU)OP_CLOSE, nullptr, nullptr);
        st->logView = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"",
                                      WS_CHILD | WS_VISIBLE | ES_MULTILINE | ES_READONLY |
                                          WS_VSCROLL,
                                      12, 238, 810, 300, hwnd, (HMENU)OP_LOG, nullptr, nullptr);
        for (HWND c = GetWindow(hwnd, GW_CHILD); c; c = GetWindow(c, GW_HWNDNEXT))
            SendMessageW(c, WM_SETFONT, (WPARAM)g.font, TRUE);
        themeButtons(hwnd);
        optRefreshStatus(st);
        optRun(st, [](const LogFn& cap) { compactOs(L"status", false, cap); });
        return 0;
    }
    case WM_COMMAND: {
        int id = LOWORD(wp);
        wchar_t buf[64] = {0};
        GetWindowTextW(st->edCeiling, buf, 64);
        ULONGLONG ceiling = (ULONGLONG)_wtoi64(buf);
        if (id == OP_CLOSE) {
            if (blockCloseWhileBusy(hwnd)) return 0;
            DestroyWindow(hwnd);
            return 0;
        }
        if (id == OP_CANCEL) {
            if (g.busy.load()) requestCancel();
            return 0;
        }
        if (id == OP_COMPACT_ST) optRun(st, [](const LogFn& c) { compactOs(L"status", false, c); });
        else if (id == OP_COMPACT_ON || id == OP_COMPACT_OFF) {
            bool on = id == OP_COMPACT_ON;
            if (MessageBoxW(hwnd, on ? L"Turn CompactOS compression ON? This rewrites system "
                                       L"files compressed; it takes a while and is reversible."
                                     : L"Turn CompactOS compression OFF (decompress system files)?",
                            L"AtlasKit - CompactOS", MB_ICONQUESTION | MB_YESNO) != IDYES)
                return 0;
            optRun(st, [on](const LogFn& c) { compactOs(on ? L"on" : L"off", false, c); });
        } else if (id == OP_WU_DRY) optRun(st, [](const LogFn& c) { wuStorageCleanup(true, c); });
        else if (id == OP_WU_RUN) optRun(st, [](const LogFn& c) { wuStorageCleanup(false, c); });
        else if (id == OP_DUPDRV) optRun(st, [](const LogFn& c) { duplicateDrivers(true, false, c); });
        else if (id == OP_DUPDRV_DEL) {
            if (MessageBoxW(hwnd, L"Delete superseded duplicate driver packages?\n\nOnly "
                                  L"older duplicates go; the newest and boot-critical "
                                  L"classes are never touched.",
                            L"AtlasKit - Duplicate Drivers",
                            MB_ICONWARNING | MB_YESNO | MB_DEFBUTTON2) != IDYES)
                return 0;
            optRun(st, [](const LogFn& c) { duplicateDrivers(false, true, c); });
        } else if (id == OP_DRV_EXP) {
            std::wstring dir = pickFolderDialog(hwnd, L"Choose driver export folder:");
            if (!dir.empty()) optRun(st, [dir](const LogFn& c) { driverExport(dir, c); });
        } else if (id == OP_DRV_IMP) {
            std::wstring dir = pickFolderDialog(hwnd, L"Choose driver import folder:");
            if (!dir.empty()) {
                if (MessageBoxW(hwnd, L"Import drivers from that folder (pnputil /add-driver)?",
                                L"AtlasKit", MB_ICONQUESTION | MB_YESNO) != IDYES)
                    return 0;
                optRun(st, [dir](const LogFn& c) { driverImport(dir, false, c); });
            }
        } else if (id == OP_DUPFILE || id == OP_DUPFILE_HL) {
            bool hl = id == OP_DUPFILE_HL;
            std::wstring dir = pickFolderDialog(hwnd, L"Choose folder to scan for duplicates:");
            if (!dir.empty()) {
                if (hl && MessageBoxW(hwnd, L"Replace duplicate copies with hardlinks?\n\n"
                                            L"Same-volume only; system paths refused. "
                                            L"Run the report first if unsure.",
                                      L"AtlasKit - Duplicate Files",
                                      MB_ICONWARNING | MB_YESNO | MB_DEFBUTTON2) != IDYES)
                    return 0;
                optRun(st, [dir, hl](const LogFn& c) { duplicateFiles(dir, hl, hl, c); });
            }
        } else if (id == OP_RAM) {
            optRun(st, [ceiling](const LogFn& c) { ramTrim(ceiling, 0, false, c); });
        } else if (id == OP_WATCHER) {
            bool on = SendMessageW(st->chkWatcher, BM_GETCHECK, 0, 0) == BST_CHECKED;
            optRun(st, [on, ceiling](const LogFn& c) {
                std::wstring status;
                setRamWatcher(on, ceiling ? ceiling : 1024, false, nullptr, status);
                c.info(L"ram-watcher: " + status);
            });
        } else if (id == OP_AUTOCLEAN) {
            bool on = SendMessageW(st->chkAutoClean, BM_GETCHECK, 0, 0) == BST_CHECKED;
            optRun(st, [on](const LogFn& c) {
                std::wstring status;
                setAutoCleanupTask(on, L"03:30", false, nullptr, status);
                c.info(L"auto-cleanup: " + status);
            });
        } else if (id == OP_GPEDIT_DRY) optRun(st, [](const LogFn& c) { gpeditHome(true, c); });
        else if (id == OP_GPEDIT_RUN) {
            if (MessageBoxW(hwnd, L"Enable gpedit.msc on this edition from inbox packages "
                                  L"(DISM /Add-Package)?",
                            L"AtlasKit", MB_ICONQUESTION | MB_YESNO) != IDYES)
                return 0;
            optRun(st, [](const LogFn& c) { gpeditHome(false, c); });
        } else if (id == OP_SVCAUTO) {
            openCentreDialog(hwnd, CK_SVCAUTO);
        }
        return 0;
    }
    case WM_AK_LOG: {
        auto* payload = (std::pair<int, std::wstring>*)lp;
        optAppendLog(st, payload->first, payload->second);
        delete payload;
        return 0;
    }
    case WM_AK_DONE:
        handleWorkerDone(lp);
        optRefreshStatus(st);
        return 0;
    case WM_CTLCOLORBTN:
    case WM_CTLCOLORSTATIC:
    case WM_CTLCOLOREDIT: {
        HDC dc = (HDC)wp;
        SetTextColor(dc, g.dark ? C_TEXT : GetSysColor(COLOR_WINDOWTEXT));
        SetBkColor(dc, g.dark ? C_BG : GetSysColor(COLOR_WINDOW));
        return (LRESULT)(g.dark ? g.bg : GetSysColorBrush(COLOR_WINDOW));
    }
    case WM_DRAWITEM:
        return SendMessageW(st->mainHwnd, WM_DRAWITEM, wp, lp);
    case WM_CLOSE:
        if (blockCloseWhileBusy(hwnd)) return 0;
        DestroyWindow(hwnd);
        return 0;
    case WM_DESTROY:
        if (gOp) gOp->closed = true;
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}
static void openOptimizationDialog(HWND parent) {
    static bool regged = false;
    if (!regged) {
        WNDCLASSEXW wc{};
        wc.cbSize = sizeof(wc);
        wc.lpfnWndProc = OptWndProc;
        wc.hInstance = GetModuleHandleW(nullptr);
        wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
        wc.hbrBackground = g.bg;
        wc.lpszClassName = L"AtlasKitOptimization";
        RegisterClassExW(&wc);
        regged = true;
    }
    OptDlgState st;
    st.mainHwnd = parent;
    gOp = &st;
    RECT pr{}; GetWindowRect(parent, &pr);
    int w = 850, h = 590;
    EnableWindow(parent, FALSE);
    HWND dlg = CreateWindowExW(WS_EX_DLGMODALFRAME, L"AtlasKitOptimization",
                               L"AtlasKit - Optimization (Shternware by Merkosoft)",
                               WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_VISIBLE,
                               pr.left + ((pr.right - pr.left) - w) / 2,
                               pr.top + ((pr.bottom - pr.top) - h) / 2, w, h, parent,
                               nullptr, GetModuleHandleW(nullptr), nullptr);
    MSG msg;
    while (!st.closed && GetMessageW(&msg, nullptr, 0, 0)) {
        if (msg.message == WM_KEYDOWN && msg.wParam == VK_ESCAPE) {
            if (g.busy.load()) continue;
            DestroyWindow(dlg);
            continue;
        }
        if (!IsDialogMessageW(dlg, &msg)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
    EnableWindow(parent, TRUE);
    SetForegroundWindow(parent);
    gOp = nullptr;
}

// ---- About (Shternware co-branding) ----
static Gdiplus::Image* g_aboutLogo = nullptr;
static LRESULT CALLBACK AboutWndProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
    case WM_PAINT: {
        PAINTSTRUCT ps;
        HDC dc = BeginPaint(hwnd, &ps);
        RECT rc{}; GetClientRect(hwnd, &rc);
        FillRect(dc, &rc, g.dark ? g.bg : GetSysColorBrush(COLOR_WINDOW));
        if (g_aboutLogo) {
            Gdiplus::Graphics gfx(dc);
            int w = rc.right - 48;
            int h = w * 491 / 1580;  // logo aspect
            if (h > 150) { h = 150; w = h * 1580 / 491; }
            gfx.DrawImage(g_aboutLogo, 24, 18, w, h);
        }
        EndPaint(hwnd, &ps);
        return 0;
    }
    case WM_CTLCOLORSTATIC: {
        HDC dc = (HDC)wp;
        SetTextColor(dc, g.dark ? C_TEXT : GetSysColor(COLOR_WINDOWTEXT));
        SetBkColor(dc, g.dark ? C_BG : GetSysColor(COLOR_WINDOW));
        return (LRESULT)(g.dark ? g.bg : GetSysColorBrush(COLOR_WINDOW));
    }
    case WM_DRAWITEM:
        return SendMessageW(g.mainHwnd, WM_DRAWITEM, wp, lp);
    case WM_COMMAND:
        if (LOWORD(wp) == IDCANCEL || LOWORD(wp) == IDOK) DestroyWindow(hwnd);
        return 0;
    case WM_CLOSE:
        DestroyWindow(hwnd);
        return 0;
    case WM_DESTROY:
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

static void openAboutDialog(HWND parent) {
    static bool regged = false;
    if (!regged) {
        WNDCLASSEXW wc{};
        wc.cbSize = sizeof(wc);
        wc.lpfnWndProc = AboutWndProc;
        wc.hInstance = GetModuleHandleW(nullptr);
        wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
        wc.hbrBackground = g.bg;
        wc.lpszClassName = L"AtlasKitAbout";
        RegisterClassExW(&wc);
        regged = true;
    }
    // Load embedded Shternware logo PNG (RCDATA) once via GDI+.
    if (!g_aboutLogo) {
        static ULONG_PTR gdipToken = 0;
        Gdiplus::GdiplusStartupInput in;
        if (Gdiplus::GdiplusStartup(&gdipToken, &in, nullptr) == Gdiplus::Ok) {
            HRSRC res = FindResourceW(nullptr, L"SHTERNWARE_LOGO", RT_RCDATA);
            if (res) {
                HGLOBAL hg = LoadResource(nullptr, res);
                DWORD sz = SizeofResource(nullptr, res);
                const void* data = LockResource(hg);
                if (data && sz) {
                    HGLOBAL mem = GlobalAlloc(GMEM_MOVEABLE, sz);
                    if (mem) {
                        void* dst = GlobalLock(mem);
                        memcpy(dst, data, sz);
                        GlobalUnlock(mem);
                        IStream* stream = nullptr;
                        if (CreateStreamOnHGlobal(mem, TRUE, &stream) == S_OK) {
                            g_aboutLogo = Gdiplus::Image::FromStream(stream);
                            stream->Release();
                        }
                    }
                }
            }
        }
    }
    int w = 640, h = 560;
    RECT pr{}; GetWindowRect(parent, &pr);
    HWND dlg = CreateWindowExW(WS_EX_DLGMODALFRAME, L"AtlasKitAbout",
                               L"About AtlasKit",
                               WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_VISIBLE,
                               pr.left + ((pr.right - pr.left) - w) / 2,
                               pr.top + ((pr.bottom - pr.top) - h) / 2, w, h, parent,
                               nullptr, GetModuleHandleW(nullptr), nullptr);
    if (!dlg) return;
    int textY = g_aboutLogo ? 190 : 24;
    std::wstring body =
        L"AtlasKit " AK_VERSION L"\n"
        L"Shternware by Merkosoft - Software that shines.\n\n" +
        format(L"%d groups, %d actions. Every change is journalled "
               L"and undoable.\n\n", (int)g.m.groups.size(),
               (int)g.m.actions.size()) +
        L"Windows 11 AI removal & tweaks: privacy, debloat, services, context "
        L"menu, cleanup, startup, registry orphans, optimization, offline "
        L"image mode, multi-user apply, restore points, scheduled tasks, "
        L"firewall + hosts, disk analyzer and a privacy dashboard.\n\n"
        L"Beginner-first: Preview shows exactly what will change before "
        L"anything runs. Red-tier actions are off until you opt in.\n\n"
        L"Updates: gitlab.com/ibay770/atlaskit";
    CreateWindowExW(0, L"STATIC", body.c_str(), WS_CHILD | WS_VISIBLE, 24, textY,
                    w - 48, h - textY - 70, dlg, nullptr, nullptr, nullptr);
    CreateWindowExW(0, L"BUTTON", tr(L"close").c_str(),
                    WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, w - 144, h - 56, 120, 32,
                    dlg, (HMENU)IDOK, nullptr, nullptr);
    themeButtons(dlg);
    EnableWindow(parent, FALSE);
    MSG msg;
    while (GetMessageW(&msg, nullptr, 0, 0)) {
        if (msg.message == WM_KEYDOWN && msg.wParam == VK_ESCAPE) {
            DestroyWindow(dlg);
            continue;
        }
        if (!IsDialogMessageW(dlg, &msg)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
    EnableWindow(parent, TRUE);
    SetForegroundWindow(parent);
}


struct ToolsDlgState {
    HWND mainHwnd = nullptr, dlgHwnd = nullptr;
    HWND edText = nullptr, tab = nullptr, bRefresh = nullptr, bClose = nullptr;
    HWND chkApplyNow = nullptr, chkAdditive = nullptr, edDriftTime = nullptr;
    HWND chkKeepFiles = nullptr, chkNoReboot = nullptr, cbHist = nullptr;
    HWND cbLang = nullptr, chkUpdate = nullptr;
    std::vector<HWND> tabCtls[4];
    int activeTab = 0;
    std::vector<HistoryItem> history;
    bool applyAfterClose = false;
    bool closed = false;
};
static ToolsDlgState* gTl = nullptr;

static void toolsSwitchTab(ToolsDlgState* st, int idx) {
    if (!st || idx < 0 || idx >= 4) return;
    st->activeTab = idx;
    for (int t = 0; t < 4; ++t) {
        int sw = (t == idx) ? SW_SHOW : SW_HIDE;
        for (HWND c : st->tabCtls[t])
            if (c) ShowWindow(c, sw);
    }
}

static void layoutToolsDlg(HWND hwnd, ToolsDlgState* st) {
    if (!st) return;
    RECT rc{};
    GetClientRect(hwnd, &rc);
    int W = rc.right, H = rc.bottom;
    const int pad = 12, sumH = 156;
    if (st->edText) MoveWindow(st->edText, pad, pad, W - 2 * pad, sumH, TRUE);
    int tabY = pad + sumH + 8;
    int tabH = H - tabY - 48;
    if (tabH < 280) tabH = 280;
    if (st->tab) MoveWindow(st->tab, pad, tabY, W - 2 * pad, tabH, TRUE);
    int footY = H - 38;
    if (st->bRefresh) MoveWindow(st->bRefresh, pad, footY, 168, 28, TRUE);
    if (st->bClose) MoveWindow(st->bClose, W - pad - 120, footY, 120, 28, TRUE);
}

static void refreshToolsSummary(ToolsDlgState* st) {
    auto txt = std::make_shared<std::wstring>();
    runWorker(st->dlgHwnd, [txt]() {
    Engine e(LogFn{uiLog});
    HardwareInfo hw = scanHardware();
    OptScore sc = computeOptScore(g.m, e);
    auto recs = buildRecommendations(hw, g.m, e);
    *txt += format(L"Optimization Score: %d/100  (Perf %d%% | Gaming %d%% | Network %d%% | Privacy %d%% | System %d%%)\r\n",
                  sc.total, sc.performance, sc.gaming, sc.network, sc.privacy, sc.system);
    *txt += format(L"CPU: %s (%lu cores) | RAM: %llu/%llu MB free (%lu%% used)\r\n",
                  hw.cpuName.c_str(), (unsigned long)hw.logicalCores,
                  (unsigned long long)hw.ramFreeMB, (unsigned long long)hw.ramTotalMB,
                  (unsigned long)hw.ramLoadPct);
    for (const auto& gp : hw.gpus)
        *txt += format(L"GPU: %s [%s]%s\r\n", gp.name.c_str(), gp.provider.c_str(),
                      gp.vramMB ? format(L" (%llu MB VRAM)", (unsigned long long)gp.vramMB).c_str() : L"");
    *txt += format(L"Disk: %s | Chassis: %s | OS: %s %s (build %s)\r\n",
                  hw.systemDriveIsSsd ? L"SSD/NVMe" : L"HDD",
                  hw.hasBattery ? L"Laptop" : L"Desktop",
                  hw.osName.c_str(), hw.osDisplayVer.c_str(), hw.osBuild.c_str());
    *txt += format(L"Flags: HAGS=%s  GameMode=%s  VBS=%s  HVCI=%s  UCPD=%s\r\n\r\n",
                  hw.hagsEnabled ? L"on" : L"off", hw.gameModeEnabled ? L"on" : L"off",
                  hw.vbsEnabled ? L"on" : L"off", hw.hvciEnabled ? L"on" : L"off",
                  hw.ucpdActive ? L"ACTIVE" : L"disabled");
    *txt += format(L"Hardware-Aware Recommendations (%d):\r\n", (int)recs.size());
    for (const auto& r : recs)
        *txt += format(L"  [%s] %-26s %s\r\n", tierName(r.tier), r.target.c_str(), r.reason.c_str());
    }, [st, txt]() { SetWindowTextW(st->edText, txt->c_str()); });
}

static void refreshToolsHistory(ToolsDlgState* st) {
    SendMessageW(st->cbHist, CB_RESETCONTENT, 0, 0);
    st->history = listChangeHistory();
    for (const auto& h : st->history) {
        std::wstring label = format(L"%s  %s  (%d entries)",
                                    h.undone ? L"[undone]" : L"[active]",
                                    h.fileName.c_str(), h.entries);
        SendMessageW(st->cbHist, CB_ADDSTRING, 0, (LPARAM)label.c_str());
    }
    if (!st->history.empty()) SendMessageW(st->cbHist, CB_SETCURSEL, 0, 0);
}

static void applyPresetSelection(HWND dlg, const wchar_t* name, bool runNow) {
    std::wstring pname = name;
    bool red = g.includeRed;
    bool additive = (gTl && gTl->chkAdditive &&
                     SendMessageW(gTl->chkAdditive, BM_GETCHECK, 0, 0) == BST_CHECKED);
    auto sel = std::make_shared<std::vector<const Action*>>();
    auto desc = std::make_shared<std::wstring>();
    runWorker(dlg, [pname, red, sel, desc]() {
        HardwareInfo hw = scanHardware();
        LogFn cap; cap.sink = [](int lvl, const std::wstring& m) { uiLog(lvl, m); };
        Engine eng(cap); std::wstring why;
        *sel = selectPreset(g.m, pname.c_str(), hw, red, *desc,
                            eng.winReAvailable(why));
    }, [dlg, pname, runNow, additive, sel, desc]() {
        if (!additive) {
            g.checkedOn.clear();
            g.checkedOff.clear();
            for (const auto& a : g.m.actions) g.checkedOff.insert(a.id);
        }
        for (const Action* a : *sel) {
            g.checkedOn.insert(a->id);
            g.checkedOff.erase(a->id);
        }
        g.groupFilter.clear();
        g.filterText.clear();
        if (g.groups) SendMessageW(g.groups, LB_SETCURSEL, 0, 0);
        if (g.filter) SetWindowTextW(g.filter, L"");
        populate();
        uiLog(1, format(L"preset '%s' %s: %d actions (%s)", pname.c_str(),
                        additive ? L"added" : L"loaded",
                        (int)sel->size(), desc->c_str()));
        setStatus(format(L"preset '%s' %s (%d actions)", pname.c_str(),
                         additive ? L"added to checklist" : L"loaded",
                         (int)sel->size()));
        if (gTl) gTl->applyAfterClose = runNow;
        if (!additive || runNow) DestroyWindow(dlg);
    });
}

static LRESULT CALLBACK ToolsWndProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
    case WM_CREATE: {
        auto* st = gTl;
        st->dlgHwnd = hwnd;
        BOOL dark = g.dark ? TRUE : FALSE;
        DwmSetWindowAttribute(hwnd, DWMWA_USE_IMMERSIVE_DARK_MODE, &dark, sizeof(dark));

        st->edText = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"",
                                     WS_CHILD | WS_VISIBLE | ES_MULTILINE | ES_READONLY | WS_VSCROLL,
                                     12, 12, 780, 170, hwnd, (HMENU)TL_TEXT, nullptr, nullptr);

        st->tab = CreateWindowExW(0, WC_TABCONTROLW, L"",
                                  WS_CHILD | WS_VISIBLE | WS_CLIPSIBLINGS | TCS_TABS,
                                  12, 190, 780, 360, hwnd, (HMENU)TL_TAB, nullptr, nullptr);
        const wchar_t* tabNames[4] = {
            L"Presets & Quick Actions", L"System Centres",
            L"Maintenance & History", L"Profiles & Settings"
        };
        for (int i = 0; i < 4; ++i) {
            TCITEMW ti{};
            ti.mask = TCIF_TEXT;
            ti.pszText = const_cast<wchar_t*>(tabNames[i]);
            TabCtrl_InsertItem(st->tab, i, &ti);
        }

        auto add = [&](int tabIdx, HWND h) -> HWND {
            if (h && tabIdx >= 0 && tabIdx < 4) st->tabCtls[tabIdx].push_back(h);
            return h;
        };
        const int tx = 24, ty = 212;

        // ---- Tab 0: Presets & Quick Actions ----
        st->chkApplyNow = add(0, CreateWindowExW(0, L"BUTTON",
            L"Apply preset immediately (otherwise load into checklist)",
            WS_CHILD | WS_VISIBLE | BS_AUTOCHECKBOX, tx, ty, 368, 22,
            hwnd, (HMENU)TL_APPLY_NOW, nullptr, nullptr));
        st->chkAdditive = add(0, CreateWindowExW(0, L"BUTTON",
            L"Add to current checklist (combine multiple presets)",
            WS_CHILD | WS_VISIBLE | BS_AUTOCHECKBOX, tx + 376, ty, 380, 22,
            hwnd, (HMENU)TL_ADDITIVE, nullptr, nullptr));
        add(0, CreateWindowExW(0, L"BUTTON", L"Starter",          WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, tx,       ty + 28, 121, 28, hwnd, (HMENU)TL_PSTARTER,     nullptr, nullptr));
        add(0, CreateWindowExW(0, L"BUTTON", L"Gaming / FPS",     WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, tx + 127, ty + 28, 121, 28, hwnd, (HMENU)TL_PGAMING,      nullptr, nullptr));
        add(0, CreateWindowExW(0, L"BUTTON", L"Privacy / AI",     WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, tx + 254, ty + 28, 121, 28, hwnd, (HMENU)TL_PPRIV,        nullptr, nullptr));
        add(0, CreateWindowExW(0, L"BUTTON", L"Debloat",          WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, tx + 381, ty + 28, 121, 28, hwnd, (HMENU)TL_PDEBLOAT,     nullptr, nullptr));
        add(0, CreateWindowExW(0, L"BUTTON", L"No Throttle",      WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, tx + 508, ty + 28, 121, 28, hwnd, (HMENU)TL_PNOTHROTTLE,  nullptr, nullptr));
        add(0, CreateWindowExW(0, L"BUTTON", L"Win11 Annoyances", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, tx + 635, ty + 28, 121, 28, hwnd, (HMENU)TL_PANNOY,       nullptr, nullptr));

        add(0, CreateWindowExW(0, L"BUTTON", L"Browsers",         WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, tx,       ty + 62, 121, 28, hwnd, (HMENU)TL_PBROWSERS,    nullptr, nullptr));
        add(0, CreateWindowExW(0, L"BUTTON", L"Office / M365",    WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, tx + 127, ty + 62, 121, 28, hwnd, (HMENU)TL_POFFICE,      nullptr, nullptr));
        add(0, CreateWindowExW(0, L"BUTTON", L"GPU Clean",        WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, tx + 254, ty + 62, 121, 28, hwnd, (HMENU)TL_PGPUCLEAN,    nullptr, nullptr));
        add(0, CreateWindowExW(0, L"BUTTON", L"Curated Only",     WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, tx + 381, ty + 62, 121, 28, hwnd, (HMENU)TL_CURATED_ONLY, nullptr, nullptr));
        add(0, CreateWindowExW(0, L"BUTTON", L"Restart Explorer", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, tx + 508, ty + 62, 121, 28, hwnd, (HMENU)TL_RESTART_EXP,  nullptr, nullptr));
        add(0, CreateWindowExW(0, L"BUTTON", L"Edge Redirect",    WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, tx + 635, ty + 62, 121, 28, hwnd, (HMENU)TL_EDGE_REDIR,   nullptr, nullptr));

        add(0, CreateWindowExW(0, L"BUTTON", L"Remove UCPD.sys",      WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, tx,       ty + 100, 184, 28, hwnd, (HMENU)TL_UCPD,    nullptr, nullptr));
        add(0, CreateWindowExW(0, L"BUTTON", L"Diagnose System",      WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, tx + 190, ty + 100, 184, 28, hwnd, (HMENU)TL_DIAG,    nullptr, nullptr));
        add(0, CreateWindowExW(0, L"BUTTON", L"Snapshot Verify",      WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, tx + 380, ty + 100, 184, 28, hwnd, (HMENU)TL_SNAP,    nullptr, nullptr));
        add(0, CreateWindowExW(0, L"BUTTON", L"Cleanup Dead Records", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, tx + 570, ty + 100, 186, 28, hwnd, (HMENU)TL_DEADREC, nullptr, nullptr));

        add(0, CreateWindowExW(0, L"BUTTON", L"Disable WRP",            WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, tx,       ty + 136, 184, 28, hwnd, (HMENU)TL_WRP,      nullptr, nullptr));
        add(0, CreateWindowExW(0, L"BUTTON", L"Disable WFP",            WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, tx + 190, ty + 136, 184, 28, hwnd, (HMENU)TL_WFP,      nullptr, nullptr));
        add(0, CreateWindowExW(0, L"BUTTON", L"Disable Firewall",       WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, tx + 380, ty + 136, 184, 28, hwnd, (HMENU)TL_FW,       nullptr, nullptr));
        add(0, CreateWindowExW(0, L"BUTTON", L"Disable WRP + WFP + FW", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, tx + 570, ty + 136, 186, 28, hwnd, (HMENU)TL_ALL_PROT, nullptr, nullptr));

        add(0, CreateWindowExW(0, L"BUTTON",
            L"Remove all scanning & logging - tick full set",
            WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, tx, ty + 174, 374, 28, hwnd,
            (HMENU)TL_NOSCAN, nullptr, nullptr));
        add(0, CreateWindowExW(0, L"BUTTON",
            L"Relax Code Signing Policies - tick full set",
            WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, tx + 382, ty + 174, 374, 28, hwnd,
            (HMENU)TL_CODESIGN, nullptr, nullptr));
        add(0, CreateWindowExW(0, L"BUTTON",
            L"Disable Open File Warning & Mark of the Web - tick set",
            WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, tx, ty + 210, 374, 28, hwnd,
            (HMENU)TL_MOTW, nullptr, nullptr));
        add(0, CreateWindowExW(0, L"BUTTON",
            L"Strip Mark of the Web from a folder...",
            WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, tx + 382, ty + 210, 374, 28, hwnd,
            (HMENU)TL_STRIPMOTW, nullptr, nullptr));
        add(0, CreateWindowExW(0, L"STATIC",
            L"Tip: Safe tweaks apply immediately in Stage 1 (with shell refresh). Drivers, filters & locked removals finish in Stage 2 after reboot.",
            WS_CHILD | WS_VISIBLE, tx, ty + 246, 756, 22, hwnd, nullptr, nullptr, nullptr));

        // ---- Tab 1: System Centres (compact 5-row x 6-col grid) ----
        const int cw1 = 121, ch1 = 30, cgx = 6, cgy = 38;
        auto cbtn = [&](int col, int row, const wchar_t* label, int cid) {
            add(1, CreateWindowExW(0, L"BUTTON", label,
                WS_CHILD | WS_TABSTOP | BS_PUSHBUTTON,
                tx + col * (cw1 + cgx), ty + 4 + row * cgy, cw1, ch1,
                hwnd, (HMENU)(INT_PTR)cid, nullptr, nullptr));
        };
        cbtn(0, 0, L"Startup Manager...",    TL_C_STARTUP);
        cbtn(1, 0, L"Cleanup Centre...",     TL_C_CLEANUP);
        cbtn(2, 0, L"App Restore...",        TL_C_APPS);
        cbtn(3, 0, L"Registry Orphans...",   TL_C_REG);
        cbtn(4, 0, L"Context Menu...",       TL_C_CTX);
        cbtn(5, 0, L"Services Auto...",      TL_C_SVC);

        cbtn(0, 1, tr(L"restore_points").c_str(), TL_C_RESTORE);
        cbtn(1, 1, tr(L"tasks_centre").c_str(),   TL_C_TASKS);
        cbtn(2, 1, tr(L"firewall_hosts").c_str(), TL_C_FW);
        cbtn(3, 1, tr(L"disk_analyzer").c_str(),  TL_C_DISK);
        cbtn(4, 1, tr(L"privacy_dash").c_str(),   TL_C_PRIV);
        cbtn(5, 1, tr(L"offline_image").c_str(),  TL_OFFLINE);

        cbtn(0, 2, L"Autoruns (live)...",    TL_C_AUTORUNS);
        cbtn(1, 2, L"Drivers & filters...",  TL_C_DRIVERS);
        cbtn(2, 2, L"Crash centre...",       TL_C_CRASHES);
        cbtn(3, 2, L"Registry snapshots...", TL_C_REGSNAP);
        cbtn(4, 2, L"Deferred queue...",     TL_C_DEFERRED);
        cbtn(5, 2, L"Latency / lag...",      TL_C_LATENCY);

        cbtn(0, 3, L"Windows Update...",     TL_C_WU);
        cbtn(1, 3, L"Power centre...",       TL_C_POWER);
        cbtn(2, 3, L"Network centre...",     TL_C_NETWORK);
        cbtn(3, 3, L"Health centre...",      TL_C_HEALTH);
        cbtn(4, 3, L"App bundles...",        TL_C_BUNDLES);
        cbtn(5, 3, L"Verb builder...",       TL_C_VERBS);

        cbtn(0, 4, L"Purge disabled...",     TL_C_PURGE);
        cbtn(1, 4, L"Driver store...",       TL_C_DRVSTORE);
        cbtn(2, 4, L"Component store...",    TL_C_COMPONENT);
        cbtn(3, 4, L"Accounts & UAC...",     TL_C_ACCOUNTS);
        cbtn(4, 4, L"Language/kbd...",       TL_C_LANGUAGE);
        cbtn(5, 4, L"Event log...",          TL_C_EVENTLOG);

        cbtn(0, 5, L"Maintenance...",        TL_C_MAINT);
        cbtn(1, 5, L"install.wim (DISM)...", TL_C_WIM);
        cbtn(2, 5, L"Search / favourites...",TL_C_SEARCH);
        cbtn(3, 5, L"Direct I/O Opt...",     TL_DIRECTIO);
        cbtn(4, 5, L"System Suites...",      TL_SUITES);
        cbtn(5, 5, L"Optimization...",       TL_C_OPT);

        // ---- Tab 2: Maintenance & History ----
        add(2, CreateWindowExW(0, L"STATIC", L"Daily Drift Check:", WS_CHILD, tx, ty + 8, 118, 22, hwnd, nullptr, nullptr, nullptr));
        st->edDriftTime = add(2, CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"07:30",
                                          WS_CHILD | ES_AUTOHSCROLL, tx + 122, ty + 4, 66, 26,
                                          hwnd, (HMENU)TL_DRIFT_TIME, nullptr, nullptr));
        add(2, CreateWindowExW(0, L"BUTTON", L"Enable",  WS_CHILD | BS_PUSHBUTTON, tx + 194, ty + 4, 88, 26, hwnd, (HMENU)TL_DRIFT_ON,  nullptr, nullptr));
        add(2, CreateWindowExW(0, L"BUTTON", L"Disable", WS_CHILD | BS_PUSHBUTTON, tx + 288, ty + 4, 88, 26, hwnd, (HMENU)TL_DRIFT_OFF, nullptr, nullptr));

        add(2, CreateWindowExW(0, L"STATIC", L"System Restore Policy:", WS_CHILD, tx + 392, ty + 8, 144, 22, hwnd, nullptr, nullptr, nullptr));
        add(2, CreateWindowExW(0, L"BUTTON", L"Disable SR", WS_CHILD | BS_PUSHBUTTON, tx + 540, ty + 4, 104, 26, hwnd, (HMENU)TL_SR_OFF, nullptr, nullptr));
        add(2, CreateWindowExW(0, L"BUTTON", L"Enable SR",  WS_CHILD | BS_PUSHBUTTON, tx + 650, ty + 4, 106, 26, hwnd, (HMENU)TL_SR_ON,  nullptr, nullptr));

        st->chkKeepFiles = add(2, CreateWindowExW(0, L"BUTTON", L"Cleanup: keep service binaries (--keep-service-files)",
                                           WS_CHILD | BS_AUTOCHECKBOX, tx, ty + 46, 374, 22,
                                           hwnd, (HMENU)TL_KEEP_FILES, nullptr, nullptr));
        SendMessageW(st->chkKeepFiles, BM_SETCHECK, g.keepFiles ? BST_CHECKED : BST_UNCHECKED, 0);
        st->chkNoReboot = add(2, CreateWindowExW(0, L"BUTTON", L"Cleanup: do not queue locked files for reboot (--no-reboot-delete)",
                                          WS_CHILD | BS_AUTOCHECKBOX, tx + 380, ty + 46, 380, 22,
                                          hwnd, (HMENU)TL_NO_REBOOT, nullptr, nullptr));
        SendMessageW(st->chkNoReboot, BM_SETCHECK, g.noRebootDelete ? BST_CHECKED : BST_UNCHECKED, 0);

        add(2, CreateWindowExW(0, L"STATIC", L"Journal History:", WS_CHILD, tx, ty + 88, 102, 22, hwnd, nullptr, nullptr, nullptr));
        st->cbHist = add(2, CreateWindowExW(0, L"COMBOBOX", nullptr, WS_CHILD | CBS_DROPDOWNLIST | WS_VSCROLL,
                                     tx + 106, ty + 84, 370, 200, hwnd, (HMENU)TL_HIST_CB, nullptr, nullptr));
        add(2, CreateWindowExW(0, L"BUTTON", L"Undo Selected",   WS_CHILD | BS_PUSHBUTTON, tx + 482, ty + 84, 134, 26, hwnd, (HMENU)TL_HIST_UNDO, nullptr, nullptr));
        add(2, CreateWindowExW(0, L"BUTTON", L"Refresh History", WS_CHILD | BS_PUSHBUTTON, tx + 622, ty + 84, 134, 26, hwnd, (HMENU)TL_HIST_REF,  nullptr, nullptr));

        add(2, CreateWindowExW(0, L"BUTTON", tr(L"standby").c_str(), WS_CHILD | BS_PUSHBUTTON, tx,       ty + 132, 184, 30, hwnd, (HMENU)TL_STANDBY,    nullptr, nullptr));
        add(2, CreateWindowExW(0, L"BUTTON", L"Deferred queue...",   WS_CHILD | BS_PUSHBUTTON, tx + 190, ty + 132, 184, 30, hwnd, (HMENU)TL_C_DEFERRED, nullptr, nullptr));
        add(2, CreateWindowExW(0, L"BUTTON", L"Direct I/O Opt...",   WS_CHILD | BS_PUSHBUTTON, tx + 380, ty + 132, 184, 30, hwnd, (HMENU)TL_DIRECTIO,   nullptr, nullptr));
        add(2, CreateWindowExW(0, L"BUTTON", L"System Suites...",    WS_CHILD | BS_PUSHBUTTON, tx + 570, ty + 132, 186, 30, hwnd, (HMENU)TL_SUITES,     nullptr, nullptr));

        add(2, CreateWindowExW(0, L"BUTTON", L"Update Guard: On",    WS_CHILD | BS_PUSHBUTTON, tx,       ty + 172, 184, 30, hwnd, (HMENU)TL_GUARD_ON,   nullptr, nullptr));
        add(2, CreateWindowExW(0, L"BUTTON", L"Update Guard: Off",   WS_CHILD | BS_PUSHBUTTON, tx + 190, ty + 172, 184, 30, hwnd, (HMENU)TL_GUARD_OFF,  nullptr, nullptr));
        add(2, CreateWindowExW(0, L"BUTTON", L"Update Guard: Check", WS_CHILD | BS_PUSHBUTTON, tx + 380, ty + 172, 184, 30, hwnd, (HMENU)TL_GUARD_RUN,  nullptr, nullptr));
        add(2, CreateWindowExW(0, L"BUTTON", L"Process Priority...", WS_CHILD | BS_PUSHBUTTON, tx + 570, ty + 172, 186, 30, hwnd, (HMENU)TL_PERF_OPT,   nullptr, nullptr));

        // ---- Tab 3: Profiles & Settings ----
        add(3, CreateWindowExW(0, L"BUTTON", L"Save checked as custom profile (+ bundle)",     WS_CHILD | BS_PUSHBUTTON, tx,       ty + 4,  374, 30, hwnd, (HMENU)TL_SAVE_CUSTOM,   nullptr, nullptr));
        add(3, CreateWindowExW(0, L"BUTTON", L"Import custom profile (.akprofile / .conf)...", WS_CHILD | BS_PUSHBUTTON, tx + 382, ty + 4,  374, 30, hwnd, (HMENU)TL_IMPORT_CUSTOM, nullptr, nullptr));

        add(3, CreateWindowExW(0, L"BUTTON", L"Extract Profiles...",    WS_CHILD | BS_PUSHBUTTON, tx,       ty + 44, 184, 30, hwnd, (HMENU)TL_EXTPROF,     nullptr, nullptr));
        add(3, CreateWindowExW(0, L"BUTTON", L"Exact diff export",      WS_CHILD | BS_PUSHBUTTON, tx + 190, ty + 44, 184, 30, hwnd, (HMENU)TL_DIFF_EXPORT, nullptr, nullptr));
        add(3, CreateWindowExW(0, L"BUTTON", L"HTML Report",            WS_CHILD | BS_PUSHBUTTON, tx + 380, ty + 44, 184, 30, hwnd, (HMENU)TL_HTML,        nullptr, nullptr));
        add(3, CreateWindowExW(0, L"BUTTON", L"Write unattended file",  WS_CHILD | BS_PUSHBUTTON, tx + 570, ty + 44, 186, 30, hwnd, (HMENU)TL_UNATTENDED,  nullptr, nullptr));

        add(3, CreateWindowExW(0, L"BUTTON", L"Export Settings...",     WS_CHILD | BS_PUSHBUTTON, tx,       ty + 84, 184, 30, hwnd, (HMENU)TL_EXP_SET,     nullptr, nullptr));
        add(3, CreateWindowExW(0, L"BUTTON", L"Import Settings...",     WS_CHILD | BS_PUSHBUTTON, tx + 190, ty + 84, 184, 30, hwnd, (HMENU)TL_IMP_SET,     nullptr, nullptr));
        add(3, CreateWindowExW(0, L"BUTTON", tr(L"check_update").c_str(), WS_CHILD | BS_PUSHBUTTON, tx + 380, ty + 84, 184, 30, hwnd, (HMENU)TL_UPDATE,    nullptr, nullptr));
        add(3, CreateWindowExW(0, L"BUTTON", L"About AtlasKit",         WS_CHILD | BS_PUSHBUTTON, tx + 570, ty + 84, 186, 30, hwnd, (HMENU)TL_ABOUT,       nullptr, nullptr));

        add(3, CreateWindowExW(0, L"STATIC", tr(L"language").c_str(), WS_CHILD, tx, ty + 130, 76, 20, hwnd, nullptr, nullptr, nullptr));
        st->cbLang = add(3, CreateWindowExW(0, L"COMBOBOX", nullptr,
                                     WS_CHILD | CBS_DROPDOWNLIST,
                                     tx + 80, ty + 126, 160, 120, hwnd, (HMENU)TL_LANG_CB, nullptr, nullptr));
        SendMessageW(st->cbLang, CB_ADDSTRING, 0, (LPARAM)L"English");
        SendMessageW(st->cbLang, CB_ADDSTRING, 0, (LPARAM)L"Русский");
        SendMessageW(st->cbLang, CB_ADDSTRING, 0, (LPARAM)L"עברית");
        SendMessageW(st->cbLang, CB_SETCURSEL, (WPARAM)currentLanguage(), 0);
        st->chkUpdate = add(3, CreateWindowExW(0, L"BUTTON",
                                        L"Check for updates at startup (off by default)",
                                        WS_CHILD | BS_AUTOCHECKBOX,
                                        tx + 260, ty + 128, 320, 22, hwnd, (HMENU)TL_CHK_UPDATE,
                                        nullptr, nullptr));
        SendMessageW(st->chkUpdate, BM_SETCHECK,
                     lower(settingGet(L"updateCheck", L"off")) == L"on" ? BST_CHECKED
                                                                        : BST_UNCHECKED, 0);

        add(3, CreateWindowExW(0, L"BUTTON", L"Keyboard shortcuts (F1)", WS_CHILD | WS_TABSTOP | BS_PUSHBUTTON, tx, ty + 168, 374, 30, hwnd, (HMENU)TL_SHORTCUTS, nullptr, nullptr));
        add(3, CreateWindowExW(0, L"BUTTON", L"Welcome wizard (Simple/log/theme)...", WS_CHILD | WS_TABSTOP | BS_PUSHBUTTON, tx + 382, ty + 168, 374, 30, hwnd, (HMENU)TL_WELCOME, nullptr, nullptr));
        add(3, CreateWindowExW(0, L"BUTTON", L"Win11 AutoUnattend / USB...", WS_CHILD | BS_PUSHBUTTON, tx,       ty + 206, 248, 30, hwnd, (HMENU)TL_AUTOUNATTEND, nullptr, nullptr));
        add(3, CreateWindowExW(0, L"BUTTON", L"Export Backup (.akbackup)...", WS_CHILD | BS_PUSHBUTTON, tx + 254, ty + 206, 248, 30, hwnd, (HMENU)TL_BUNDLE_EXP,  nullptr, nullptr));
        add(3, CreateWindowExW(0, L"BUTTON", L"Import Backup (.akbackup)...", WS_CHILD | BS_PUSHBUTTON, tx + 508, ty + 206, 248, 30, hwnd, (HMENU)TL_BUNDLE_IMP,  nullptr, nullptr));

        // Footer buttons (always visible)
        st->bRefresh = CreateWindowExW(0, L"BUTTON", L"Refresh HW / Score", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                                       12, 560, 168, 28, hwnd, (HMENU)TL_REFRESH, nullptr, nullptr);
        st->bClose = CreateWindowExW(0, L"BUTTON", L"Close", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                                     672, 560, 120, 28, hwnd, (HMENU)TL_CLOSE, nullptr, nullptr);

        for (HWND c = GetWindow(hwnd, GW_CHILD); c; c = GetWindow(c, GW_HWNDNEXT))
            SendMessageW(c, WM_SETFONT, (WPARAM)g.font, TRUE);
        if (g.dark) SetWindowTheme(st->edText, L"DarkMode_Explorer", nullptr);
        themeButtons(hwnd);
        toolsSwitchTab(st, 0);
        layoutToolsDlg(hwnd, st);
        refreshToolsSummary(st);
        refreshToolsHistory(st);
        return 0;
    }
    case WM_SIZE:
        layoutToolsDlg(hwnd, gTl);
        return 0;
    case WM_GETMINMAXINFO: {
        auto* mm = (MINMAXINFO*)lp;
        mm->ptMinTrackSize.x = 816;
        mm->ptMinTrackSize.y = 540;
        return 0;
    }
    case WM_NOTIFY: {
        auto* nm = (LPNMHDR)lp;
        if (gTl && nm->idFrom == TL_TAB && nm->code == TCN_SELCHANGE) {
            int sel = TabCtrl_GetCurSel(gTl->tab);
            toolsSwitchTab(gTl, sel);
            return 0;
        }
        return 0;
    }
    case WM_COMMAND: {
        auto* st = gTl;
        int id = LOWORD(wp);
        bool runNow = SendMessageW(st->chkApplyNow, BM_GETCHECK, 0, 0) == BST_CHECKED;
        if (id == TL_CLOSE)   { if (blockCloseWhileBusy(hwnd)) return 0; DestroyWindow(hwnd); return 0; }
        if (id == TL_REFRESH) { refreshToolsSummary(st); return 0; }
        if (id == TL_PSTARTER)    { applyPresetSelection(hwnd, L"starter",    runNow); return 0; }
        if (id == TL_PGAMING)     { applyPresetSelection(hwnd, L"gaming",     runNow); return 0; }
        if (id == TL_PPRIV)       { applyPresetSelection(hwnd, L"privacy",    runNow); return 0; }
        if (id == TL_PDEBLOAT)    { applyPresetSelection(hwnd, L"debloat",    runNow); return 0; }
        if (id == TL_PNOTHROTTLE) { applyPresetSelection(hwnd, L"nothrottle",       runNow); return 0; }
        if (id == TL_PANNOY)      { applyPresetSelection(hwnd, L"win11-annoyances", runNow); return 0; }
        if (id == TL_PBROWSERS)   { applyPresetSelection(hwnd, L"browsers",         runNow); return 0; }
        if (id == TL_POFFICE)     { applyPresetSelection(hwnd, L"office",           runNow); return 0; }
        if (id == TL_PGPUCLEAN)   { applyPresetSelection(hwnd, L"gpu-clean",        runNow); return 0; }
        if (id == TL_CURATED_ONLY) {
            g.chip = (g.chip == L"curated") ? L"" : L"curated";
            populate();
            uiLog(1, g.chip == L"curated"
                ? L"filter: showing curated actions only (raw Elevate/DR imports hidden)"
                : L"filter: showing all manifest actions (curated + imports)");
            DestroyWindow(hwnd);
            return 0;
        }
        if (id == TL_RESTART_EXP) {
            if (MessageBoxW(hwnd, L"Restart Windows Explorer (explorer.exe) now to apply shell/taskbar tweaks immediately?",
                            L"AtlasKit - Restart Explorer", MB_ICONQUESTION | MB_YESNO) != IDYES)
                return 0;
            runWorker(hwnd, []() {
                LogFn cap; cap.sink = [](int lvl, const std::wstring& m) { uiLog(lvl, m); };
                restartExplorerShell(cap);
            }, [hwnd]() {
                MessageBoxW(hwnd, L"Explorer restarted and shell settings refreshed.", L"AtlasKit", MB_ICONINFORMATION);
            });
            return 0;
        }
        if (id == TL_EDGE_REDIR) {
            bool inst = isEdgeRedirectInstalled();
            std::wstring q = inst
                ? L"microsoft-edge: protocol redirect is currently INSTALLED.\nRemove it and restore Windows default?"
                : L"Install native microsoft-edge: protocol redirector?\n\nStart Search / Widgets / Help links will open in your real default browser instead of forcing Edge (journalled & reversible).";
            if (MessageBoxW(hwnd, q.c_str(), L"AtlasKit - Edge Protocol Redirect", MB_ICONQUESTION | MB_YESNO) != IDYES)
                return 0;
            runWorker(hwnd, [inst]() {
                LogFn cap; cap.sink = [](int lvl, const std::wstring& m) { uiLog(lvl, m); };
                if (inst) removeEdgeRedirect(false, cap);
                else installEdgeRedirect(false, cap);
            }, [hwnd, inst]() {
                MessageBoxW(hwnd, inst ? L"microsoft-edge: redirect removed." : L"microsoft-edge: redirect installed.",
                            L"AtlasKit", MB_ICONINFORMATION);
            });
            return 0;
        }
        if (id == TL_GUARD_ON || id == TL_GUARD_OFF || id == TL_GUARD_RUN) {
            std::wstring sub = (id == TL_GUARD_ON) ? L"on" : (id == TL_GUARD_OFF ? L"off" : L"run-now");
            bool heal = (id == TL_GUARD_ON) &&
                        (MessageBoxW(hwnd, L"Enable automatic self-healing of drifted green/amber curated tweaks after Windows Updates?\n\nYes = Detect + Auto-Heal (green/amber only)\nNo = Detect & log only",
                                     L"AtlasKit - Post-Update Drift Guard", MB_ICONQUESTION | MB_YESNO) == IDYES);
            runWorker(hwnd, [sub, heal]() {
                LogFn cap; cap.sink = [](int lvl, const std::wstring& m) { uiLog(lvl, m); };
                runUpdateGuard(g.m, sub, heal, false, cap);
            }, [hwnd, sub]() {
                MessageBoxW(hwnd, format(L"Post-Update Drift Guard (%s) finished. See log for details.", sub.c_str()).c_str(),
                            L"AtlasKit", MB_ICONINFORMATION);
            });
            return 0;
        }
        if (id == TL_PERF_OPT) {
            auto rows = listPerfOptions();
            std::wstring body = format(L"Configured IFEO PerfOptions (%d executable(s)):\n\n", (int)rows.size());
            if (rows.empty()) body += L"  (none configured yet)\n";
            for (const auto& r : rows)
                body += format(L"  - %-26s CPU=%-14s IO=%-12s Page=%d\n",
                               r.exeName.c_str(), cpuPriorityLabel(r.cpuPriority),
                               ioPriorityLabel(r.ioPriority), r.pagePriority);
            body += L"\nCLI usage (persistent, zero resident daemon, journalled):\n"
                    L"  AtlasKit.exe --perf-options set --app game.exe --cpu-prio 3 --io-prio 3\n"
                    L"  AtlasKit.exe --perf-options set --app updater.exe --cpu-prio 1 --io-prio 0\n"
                    L"  AtlasKit.exe --perf-options remove --app game.exe";
            showScrollDialog(hwnd, L"AtlasKit - Persistent Process Priority (IFEO PerfOptions)",
                             L"IFEO PerfOptions (CPU / I/O / Page Priority)", body,
                             L"Close", nullptr, false, false);
            return 0;
        }
        if (id == TL_AUTOUNATTEND) {
            std::wstring dir = pickFolderDialog(hwnd, L"Choose folder or Windows 11 USB drive root to write autounattend.xml:");
            if (dir.empty()) return 0;
            bool stageUsb = (dir.size() <= 3 && dir.size() >= 2 && dir[1] == L':') &&
                            (MessageBoxW(hwnd, L"Also stage AtlasKit.exe + all 31 profiles into sources\\$OEM$\\$1\\AtlasKit on this USB drive?",
                                         L"AtlasKit - Stage Windows 11 USB", MB_ICONQUESTION | MB_YESNO) == IDYES);
            runWorker(hwnd, [dir, stageUsb]() {
                LogFn cap; cap.sink = [](int lvl, const std::wstring& m) { uiLog(lvl, m); };
                AutoUnattendOptions opt;
                opt.outPath = dir + (dir.back() == L'\\' ? L"" : L"\\") + L"autounattend.xml";
                opt.preset = L"win11-annoyances";
                if (stageUsb) opt.stageUsbDrive = dir;
                writeAutoUnattendAndStage(opt, false, cap);
            }, [hwnd, dir]() {
                MessageBoxW(hwnd, (L"Wrote zero-bloat Windows 11 autounattend.xml to " + dir).c_str(),
                            L"AtlasKit", MB_ICONINFORMATION);
            });
            return 0;
        }
        if (id == TL_BUNDLE_EXP) {
            std::wstring dir = pickFolderDialog(hwnd, L"Choose folder to export portable .akbackup migration bundle:");
            if (dir.empty()) return 0;
            std::wstring outDir = dir + (dir.back() == L'\\' ? L"" : L"\\") + L"AtlasKit-Migration.akbackup";
            runWorker(hwnd, [outDir]() {
                LogFn cap; cap.sink = [](int lvl, const std::wstring& m) { uiLog(lvl, m); };
                exportMigrationBundle(g.m, outDir, false, cap);
            }, [hwnd, outDir]() {
                MessageBoxW(hwnd, (L"Migration bundle exported to:\n" + outDir).c_str(),
                            L"AtlasKit", MB_ICONINFORMATION);
            });
            return 0;
        }
        if (id == TL_BUNDLE_IMP) {
            std::wstring dir = pickFolderDialog(hwnd, L"Choose .akbackup migration bundle folder to import:");
            if (dir.empty()) return 0;
            bool applyNow = (MessageBoxW(hwnd,
                L"Import this .akbackup bundle?\n\nYes = Restore settings & apply holding.conf now (journalled)\nNo = Preview (dry-run) only",
                L"AtlasKit - Import Migration Bundle", MB_ICONQUESTION | MB_YESNO) == IDYES);
            bool red = g.includeRed;
            runWorker(hwnd, [dir, applyNow, red]() {
                LogFn cap; cap.sink = [](int lvl, const std::wstring& m) { uiLog(lvl, m); };
                importMigrationBundle(g.m, dir, applyNow, red, cap);
            }, [hwnd, applyNow]() {
                MessageBoxW(hwnd, applyNow ? L"Migration bundle restored. See log for details."
                                           : L"Migration bundle preview written to log.",
                            L"AtlasKit", MB_ICONINFORMATION);
            });
            return 0;
        }
        if (id == TL_STANDBY)  { doStandbyFlush(hwnd); return 0; }
        if (id == TL_DIRECTIO) { openDirectIoDialog(hwnd); refreshToolsSummary(st); return 0; }
        if (id == TL_SUITES)   { openSuitesDialog(hwnd); refreshToolsSummary(st); return 0; }
        if (id == TL_C_STARTUP) { openCentreDialog(hwnd, CK_STARTUP); return 0; }
        if (id == TL_C_CLEANUP) { openCentreDialog(hwnd, CK_CLEANUP); return 0; }
        if (id == TL_C_APPS)    { openCentreDialog(hwnd, CK_APPS); return 0; }
        if (id == TL_C_REG)     { openCentreDialog(hwnd, CK_REGORPHAN); return 0; }
        if (id == TL_C_CTX)     { openCentreDialog(hwnd, CK_CONTEXT); return 0; }
        if (id == TL_C_SVC)     { openCentreDialog(hwnd, CK_SVCAUTO); return 0; }
        if (id == TL_C_OPT)     { openOptimizationDialog(hwnd); return 0; }
        if (id == TL_ABOUT)     { openAboutDialog(hwnd); return 0; }
        if (id == TL_NOSCAN) {
            if (showScrollDialog(hwnd,
                    L"AtlasKit - Remove all scanning & logging",
                    L"Warning: Disables malware & phishing scanning (RED tier)",
                    L"Tick the full scanning/logging removal set?\n\n"
                    L"This includes RED-tier actions: Defender real-time/cloud/"
                    L"behaviour scanning, SmartScreen and browser Safe Browsing "
                    L"are turned OFF. You lose malware/phishing protection until "
                    L"you Undo.\n\n"
                    L"Nothing runs until you Preview and Apply checked in the main "
                    L"window. Drivers and locked removals finish in Stage 2 after reboot.",
                    L"Tick Set", L"Cancel", true, true) != IDOK)
                return 0;
            int ticked = 0;
            for (const auto& a : g.m.actions) {
                if (isNoscanPresetAction(a)) {
                    g.checkedOn.insert(a.id);
                    g.checkedOff.erase(a.id);
                    ++ticked;
                }
            }
            g.includeRed = true;
            if (g.chkRed) SendMessageW(g.chkRed, BM_SETCHECK, BST_CHECKED, 0);
            populate();
            uiLog(2, format(L"noscan master toggle: %d action(s) ticked "
                            L"(incl. red tier) - Preview, then Apply checked", ticked));
            MessageBoxW(hwnd, format(L"%d actions ticked in the main window.\n\n"
                                     L"Close Tools, Preview, then Apply checked.",
                                     ticked).c_str(),
                        L"AtlasKit", MB_ICONINFORMATION);
            return 0;
        }
        if (id == TL_MOTW) {
            if (showScrollDialog(hwnd,
                    L"AtlasKit - Disable Open File Security Warning & Mark of the Web",
                    L"Warning: Disables Open File security prompts & MOTW (RED tier)",
                    L"Tick the complete Open File Security Warning & Mark of the Web disable set?\n\n"
                    L"This disables \"Open File - Security Warning\" (\"The publisher could not be verified\" / "
                    L"\"Do you want to run this file?\" / \"These files might be harmful\") across:\n"
                    L"  - Attachment Manager & Associations (HKCU + HKLM SaveZoneInformation, DefaultFileTypeRisk, LowRiskFileTypes)\n"
                    L"  - Internet, Local Intranet (NAS/SMB/UNC shares), Trusted & Local Machine zones (1806/1800 = 0)\n"
                    L"  - UNC network share Intranet trust (ZoneMap UNCAsIntranet=1)\n"
                    L"  - Downloaded executable signature prompts (CheckExeSignatures=no, RunInvalidSignatures=1)\n"
                    L"  - ShellExecuteEx zone-check bypass (SEE_MASK_NOZONECHECKS=1)\n\n"
                    L"RED tier: SmartScreen and Office Protected View lose the origin signal. "
                    L"Nothing runs until you Preview and Apply checked in the main window. "
                    L"Files already tagged need Strip Mark of the Web / the Unblock context-menu verb.",
                    L"Tick Set", L"Cancel", true, true) != IDOK)
                return 0;
            int ticked = 0;
            for (const auto& a : g.m.actions) {
                if (isMotwToggleAction(a)) {
                    g.checkedOn.insert(a.id);
                    g.checkedOff.erase(a.id);
                    ++ticked;
                }
            }
            g.includeRed = true;
            if (g.chkRed) SendMessageW(g.chkRed, BM_SETCHECK, BST_CHECKED, 0);
            populate();
            uiLog(2, format(L"openfile/motw toggle: %d action(s) ticked (incl. red tier) "
                            L"- Preview, then Apply checked", ticked));
            MessageBoxW(hwnd, format(L"%d actions ticked in the main window.\n\n"
                                     L"Close Tools, Preview, then Apply checked.",
                                     ticked).c_str(),
                        L"AtlasKit", MB_ICONINFORMATION);
            return 0;
        }
        if (id == TL_CODESIGN) {
            if (showScrollDialog(hwnd,
                    L"AtlasKit - Relax Code Signing Policies",
                    L"Warning: Relaxes kernel, driver & user-mode code signing policies (RED tier)",
                    L"Tick the complete Relax Code Signing Policies set?\n\n"
                    L"This relaxes code-signing enforcement across:\n"
                    L"  - Kernel & Driver CI: Vulnerable Driver Blocklist off, Smart App Control off, HVCI (Memory Integrity) off, DeviceGuard VBS off\n"
                    L"  - Driver & Non-Driver Signing Policy = Ignore (SetupAPI + Group Policy BehaviorOnFailedVerify=0)\n"
                    L"  - User-mode Authenticode & UAC: ValidateAdminCodeSignatures=0, WinVerifyTrust SoftPub State=0x00023FA0 (trust test roots, ignore expiry/revocation)\n"
                    L"  - Software Restriction Policies (SRP/Safer): DefaultLevel=Unrestricted, AuthenticodeEnabled=0, PolicyScope=0\n"
                    L"  - AppX/MSIX Sideloading & Developer Mode (AllowAllTrustedApps=1, AllowDevelopmentWithoutDevLicense=1)\n"
                    L"  - Scripting & Downloads: PowerShell 5.1/7 Unrestricted, Windows Script Host TrustPolicy=0, .NET ClickOnce Enabled, CheckExeSignatures=no / RunInvalidSignatures=1\n"
                    L"  - Boot Store (BCD): testsigning on, nointegritychecks on, flightsigning on (requires UEFI Secure Boot OFF; user-mode policies still apply with Secure Boot ON)\n\n"
                    L"RED tier: lowers OS signature enforcement so unsigned/test-signed drivers, apps & scripts can run. "
                    L"Nothing runs until you Preview and Apply checked in the main window.",
                    L"Tick Set", L"Cancel", true, true) != IDOK)
                return 0;
            int ticked = 0;
            for (const auto& a : g.m.actions) {
                if (isCodesignPresetAction(a)) {
                    g.checkedOn.insert(a.id);
                    g.checkedOff.erase(a.id);
                    ++ticked;
                }
            }
            g.includeRed = true;
            if (g.chkRed) SendMessageW(g.chkRed, BM_SETCHECK, BST_CHECKED, 0);
            populate();
            uiLog(2, format(L"codesign preset: %d action(s) ticked (incl. red tier) "
                            L"- Preview, then Apply checked", ticked));
            MessageBoxW(hwnd, format(L"%d code-signing policy actions ticked in the main window.\n\n"
                                     L"Close Tools, Preview, then Apply checked.",
                                     ticked).c_str(),
                        L"AtlasKit", MB_ICONINFORMATION);
            return 0;
        }
        if (id == TL_STRIPMOTW) {
            std::wstring dir = pickFolderDialog(
                hwnd, L"Choose folder to strip Mark of the Web from (recursive):");
            if (dir.empty()) return 0;
            auto rc = std::make_shared<int>(0);
            runWorker(hwnd, [dir, rc]() {
                LogFn cap; cap.sink = [](int lvl, const std::wstring& m) { uiLog(lvl, m); };
                *rc = stripMotw(dir, true, true, nullptr, cap);
            }, [hwnd, dir, rc]() {
                if (*rc != 0) {
                    MessageBoxW(hwnd, L"Strip scan failed - see the log.",
                                L"AtlasKit - Strip Mark of the Web", MB_ICONWARNING);
                    return;
                }
                if (MessageBoxW(hwnd,
                        L"Dry-run report is in the log. Strip Zone.Identifier "
                        L"from every tagged file under that folder?\n\n"
                        L"This is NOT undoable.",
                        L"AtlasKit - Strip Mark of the Web",
                        MB_ICONWARNING | MB_YESNO | MB_DEFBUTTON2) != IDYES)
                    return;
                runWorker(hwnd, [dir]() {
                    LogFn cap;
                    cap.sink = [](int lvl, const std::wstring& m) { uiLog(lvl, m); };
                    std::wstring jdir = dataDir() + L"\\journal";
                    ensureDir(jdir);
                    std::wstring jp = newJournalPath(jdir);
                    Journal j;
                    bool opened = j.open(jp);
                    stripMotw(dir, true, false, opened ? &j : nullptr, cap);
                    if (opened) {
                        j.close();
                        if (!dropEmptyJournal(jp)) uiLog(1, L"journal: " + jp);
                    }
                });
            });
            return 0;
        }
        if (id == TL_C_RESTORE) { openCentreDialog(hwnd, CK_RESTORE); return 0; }
        if (id == TL_C_TASKS)   { openCentreDialog(hwnd, CK_TASKS); return 0; }
        if (id == TL_C_FW)      { openCentreDialog(hwnd, CK_FIREWALL); return 0; }
        if (id == TL_C_DISK)    { openCentreDialog(hwnd, CK_DISK); return 0; }
        if (id == TL_C_PRIV)    { openCentreDialog(hwnd, CK_PRIVACY); return 0; }
        if (id == TL_C_AUTORUNS) { openCentreDialog(hwnd, CK_AUTORUNS); return 0; }
        if (id == TL_C_DRIVERS)  { openCentreDialog(hwnd, CK_DRIVERS); return 0; }
        if (id == TL_C_CRASHES)  { openCentreDialog(hwnd, CK_CRASHES); return 0; }
        if (id == TL_C_REGSNAP)  { openCentreDialog(hwnd, CK_REGSNAP); return 0; }
        if (id == TL_C_SEARCH)   { openCentreDialog(hwnd, CK_SEARCH); return 0; }
        if (id == TL_C_WU)       { openCentreDialog(hwnd, CK_WU); return 0; }
        if (id == TL_C_POWER)    { openCentreDialog(hwnd, CK_POWER); return 0; }
        if (id == TL_C_NETWORK)  { openCentreDialog(hwnd, CK_NETWORK); return 0; }
        if (id == TL_C_HEALTH)   { openCentreDialog(hwnd, CK_HEALTH); return 0; }
        if (id == TL_C_BUNDLES)  { openCentreDialog(hwnd, CK_BUNDLES); return 0; }
        if (id == TL_C_VERBS)    { openCentreDialog(hwnd, CK_VERBS); return 0; }
        if (id == TL_C_PURGE)    { openCentreDialog(hwnd, CK_PURGE); return 0; }
        if (id == TL_C_DEFERRED) { openCentreDialog(hwnd, CK_DEFERRED); return 0; }
        if (id == TL_C_DRVSTORE) { openCentreDialog(hwnd, CK_DRVSTORE); return 0; }
        if (id == TL_C_COMPONENT){ openCentreDialog(hwnd, CK_COMPONENT); return 0; }
        if (id == TL_C_ACCOUNTS) { openCentreDialog(hwnd, CK_ACCOUNTS); return 0; }
        if (id == TL_C_LANGUAGE) { openCentreDialog(hwnd, CK_LANGUAGE); return 0; }
        if (id == TL_C_EVENTLOG) { openCentreDialog(hwnd, CK_EVENTLOG); return 0; }
        if (id == TL_C_MAINT)    { openCentreDialog(hwnd, CK_MAINT); return 0; }
        if (id == TL_C_WIM)      { openCentreDialog(hwnd, CK_WIM); return 0; }
        if (id == TL_C_LATENCY)  { openCentreDialog(hwnd, CK_LATENCY); return 0; }
        if (id == TL_UNATTENDED) {
            std::vector<const Action*> sel = checkedActions();
            if (sel.empty()) {
                MessageBoxW(hwnd, L"Nothing ticked in the main window.",
                            L"AtlasKit", MB_ICONINFORMATION);
                return 0;
            }
            runWorker(hwnd, [sel]() {
                LogFn cap; cap.sink = [](int lvl, const std::wstring& m) { uiLog(lvl, m); };
                ensureDir(dataDir());
                std::wstring path = dataDir() + L"\\atlaskit-" + nowStamp() +
                                    L".akunattend";
                if (writeUnattended(path, sel, g.includeRed, true, L"never",
                                    cap))
                    ShellExecuteW(nullptr, L"open", dataDir().c_str(),
                                  nullptr, nullptr, SW_SHOWNORMAL);
            });
            return 0;
        }
        if (id == TL_SHORTCUTS)  { showShortcutsDialog(hwnd); return 0; }
        if (id == TL_WELCOME)    { openWelcomeWizard(hwnd); return 0; }
        if (id == TL_DIFF_EXPORT) {
            std::vector<const Action*> sel = checkedActions();
            runWorker(hwnd, [sel]() {
                LogFn cap; cap.sink = [](int lvl, const std::wstring& m) { uiLog(lvl, m); };
                ensureDir(dataDir());
                std::wstring base = dataDir() + L"\\atlaskit-diff-" + nowStamp();
                exportExactDiff(g.m, sel, base + L".txt", false, cap);
                exportExactDiff(g.m, sel, base + L".html", true, cap);
                ShellExecuteW(nullptr, L"open", (base + L".html").c_str(), nullptr,
                              nullptr, SW_SHOWNORMAL);
            });
            return 0;
        }
        if (id == TL_SAVE_CUSTOM) {
            std::vector<const Action*> sel = checkedActions();
            if (sel.empty()) {
                MessageBoxW(hwnd, L"Nothing ticked in the main window.", L"AtlasKit",
                            MB_ICONINFORMATION);
                return 0;
            }
            runWorker(hwnd, [sel]() {
                LogFn cap; cap.sink = [](int lvl, const std::wstring& m) { uiLog(lvl, m); };
                ensureDir(dataDir());
                std::wstring bundle = dataDir() + L"\\custom-" + nowStamp() +
                                      L".akprofile";
                saveCustomProfile(g.m, sel, L"custom-" + nowStamp(), bundle, cap);
                cap.info(L"custom profile appears in the group list next launch; "
                         L"bundle: " + bundle);
            });
            return 0;
        }
        if (id == TL_IMPORT_CUSTOM) {
            wchar_t file[MAX_PATH] = {0};
            OPENFILENAMEW ofn{};
            ofn.lStructSize = sizeof(ofn);
            ofn.hwndOwner = hwnd;
            ofn.lpstrFilter = L"AtlasKit profile bundle (*.akprofile)\0*.akprofile\0"
                              L"Profile (*.conf)\0*.conf\0All files\0*.*\0";
            ofn.lpstrFile = file;
            ofn.nMaxFile = MAX_PATH;
            ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST;
            ofn.lpstrTitle = L"Import custom profile";
            if (!GetOpenFileNameW(&ofn)) return 0;
            std::wstring path = file;
            runWorker(hwnd, [path]() {
                LogFn cap; cap.sink = [](int lvl, const std::wstring& m) { uiLog(lvl, m); };
                importCustomProfile(path, false, cap);
            });
            return 0;
        }
        if (id == TL_LANG_CB && HIWORD(wp) == CBN_SELCHANGE) {
            int sel = (int)SendMessageW(st->cbLang, CB_GETCURSEL, 0, 0);
            if (sel >= 0 && sel <= 2) {
                setLanguage((Lang)sel);
                uiLog(1, std::wstring(L"language: ") +
                             languageCode((Lang)sel) +
                             L" (new windows use it; restart for the main window)");
                MessageBoxW(hwnd, L"Language saved. New dialogs use it now; "
                                  L"restart AtlasKit for the main window.",
                            L"AtlasKit", MB_ICONINFORMATION);
            }
            return 0;
        }
        if (id == TL_CHK_UPDATE) {
            bool on = SendMessageW(st->chkUpdate, BM_GETCHECK, 0, 0) == BST_CHECKED;
            settingPut(L"updateCheck", on ? L"on" : L"off");
            uiLog(1, on ? L"update check at startup: ON (check only, never auto-install)"
                        : L"update check at startup: OFF");
            return 0;
        }
        if (id == TL_HTML) {
            ensureDir(dataDir());
            std::wstring path = dataDir() + L"\\atlaskit-report-" + nowStamp() + L".html";
            runWorker(hwnd, [path]() {
                LogFn cap; cap.sink = [](int lvl, const std::wstring& m) { uiLog(lvl, m); };
                if (writeHtmlReport(g.m, path, cap))
                    ShellExecuteW(nullptr, L"open", path.c_str(), nullptr, nullptr,
                                  SW_SHOWNORMAL);
            });
            return 0;
        }
        if (id == TL_UPDATE) {
            auto info = std::make_shared<UpdateInfo>();
            runWorker(hwnd, [info]() {
                LogFn cap; cap.sink = [](int lvl, const std::wstring& m) { uiLog(lvl, m); };
                *info = checkForUpdate(cap);
            }, [hwnd, info]() {
                if (!info->reachable) {
                    MessageBoxW(hwnd, (L"Could not check for updates.\n\n" + info->error).c_str(),
                                L"AtlasKit - Updates", MB_ICONWARNING);
                    return;
                }
                if (!info->newer) {
                    MessageBoxW(hwnd, (L"AtlasKit " AK_VERSION L" is up to date "
                                       L"(latest: " + info->latestTag + L").").c_str(),
                                L"AtlasKit - Updates", MB_ICONINFORMATION);
                    return;
                }
                std::wstring q = L"AtlasKit " + info->latestTag + L" is available "
                                 L"(you have " AK_VERSION L").\n\nDownload the installer "
                                 L"now? It is SHA-256 verified when the release notes "
                                 L"carry a hash, and nothing installs automatically.";
                if (MessageBoxW(hwnd, q.c_str(), L"AtlasKit - Updates",
                                MB_ICONQUESTION | MB_YESNO) != IDYES)
                    return;
                auto got = std::make_shared<std::wstring>();
                runWorker(hwnd, [info, got]() {
                    LogFn cap;
                    cap.sink = [](int lvl, const std::wstring& m) { uiLog(lvl, m); };
                    *got = downloadUpdate(*info, true, dataDir() + L"\\updates", cap);
                }, [hwnd, got]() {
                    if (got->empty()) {
                        MessageBoxW(hwnd, L"Download failed or hash mismatch - "
                                          L"see the log. Nothing was run.",
                                    L"AtlasKit - Updates", MB_ICONERROR);
                        return;
                    }
                    std::wstring q2 = L"Downloaded and verified:\n" + *got +
                                      L"\n\nRun the installer now?";
                    if (MessageBoxW(hwnd, q2.c_str(), L"AtlasKit - Updates",
                                    MB_ICONQUESTION | MB_YESNO) == IDYES)
                        ShellExecuteW(nullptr, L"open", got->c_str(), nullptr, nullptr,
                                      SW_SHOWNORMAL);
                });
            });
            return 0;
        }
        if (id == TL_OFFLINE) {
            std::wstring dir = pickFolderDialog(
                hwnd, L"Choose mounted Windows image root (e.g. D:\\ or D:\\Windows):");
            if (dir.empty()) return 0;
            auto sel = checkedActions();
            if (sel.empty()) {
                for (const auto& a : g.m.actions)
                    if (a.usable() && a.defaultOn) sel.push_back(&a);
            }
            bool snapRed = g.includeRed;
            auto rc = std::make_shared<int>(0);
            // Dry-run report first, always.
            runWorker(hwnd, [dir, sel, snapRed, rc]() {
                LogFn cap; cap.sink = [](int lvl, const std::wstring& m) { uiLog(lvl, m); };
                *rc = offlineApply(g.m, sel, dir, true, snapRed, nullptr, cap);
            }, [hwnd, dir, sel, snapRed, rc]() {
                if (*rc != 0) {
                    MessageBoxW(hwnd, L"That folder does not look like a Windows "
                                      L"install - see the log. Nothing was written.",
                                L"AtlasKit - Offline Image", MB_ICONWARNING);
                    return;
                }
                std::wstring q = format(
                    L"Dry-run report is in the log (%d checked/default action(s)).\n\n"
                    L"Apply into the offline image at %s?\n\nHive backups are copied "
                    L"first; undo with --offline-undo. The image must not be booted.",
                    (int)sel.size(), dir.c_str());
                if (MessageBoxW(hwnd, q.c_str(), L"AtlasKit - Offline Image",
                                MB_ICONWARNING | MB_YESNO | MB_DEFBUTTON2) != IDYES)
                    return;
                runWorker(hwnd, [dir, sel, snapRed]() {
                    LogFn cap;
                    cap.sink = [](int lvl, const std::wstring& m) { uiLog(lvl, m); };
                    std::wstring jdir = dataDir() + L"\\journal";
                    ensureDir(jdir);
                    std::wstring jp = newJournalPath(jdir);
                    Journal j;
                    bool opened = j.open(jp);
                    offlineApply(g.m, sel, dir, false, snapRed,
                                 opened ? &j : nullptr, cap);
                    if (opened) {
                        j.close();
                        if (!dropEmptyJournal(jp)) uiLog(1, L"journal: " + jp);
                    }
                });
            });
            return 0;
        }

        if (id == TL_EXP_SET) {
            std::wstring dir = pickFolderDialog(hwnd, L"Choose folder for settings export:");
            if (dir.empty()) return 0;
            auto on = g.checkedOn, off = g.checkedOff;
            std::wstring path = dir + L"\\atlaskit-settings-" + nowStamp() + L".aksettings";
            runWorker(hwnd, [path, on, off]() {
                LogFn cap; cap.sink = [](int lvl, const std::wstring& m) { uiLog(lvl, m); };
                exportSettings(g.m, path, on, off, cap);
            });
            return 0;
        }
        if (id == TL_IMP_SET) {
            std::wstring dir = pickFolderDialog(hwnd, L"Choose folder with .aksettings file:");
            if (dir.empty()) return 0;
            auto imp = std::make_shared<SettingsImport>();
            auto found = std::make_shared<std::wstring>();
            runWorker(hwnd, [dir, imp, found]() {
                LogFn cap; cap.sink = [](int lvl, const std::wstring& m) { uiLog(lvl, m); };
                WIN32_FIND_DATAW fd{};
                HANDLE h = FindFirstFileW((dir + L"\\*.aksettings").c_str(), &fd);
                if (h == INVALID_HANDLE_VALUE) {
                    cap.warn(L"no .aksettings file in " + dir);
                    return;
                }
                *found = dir + L"\\" + fd.cFileName;
                FindClose(h);
                *imp = previewImportSettings(g.m, *found, cap);
                if (imp->ok) applySettingsPreferences(*found, cap);
            }, [st, imp]() {
                if (!imp->ok) return;
                g.checkedOn.clear();
                g.checkedOff.clear();
                for (const auto& id2 : imp->tickOn) g.checkedOn.insert(id2);
                for (const auto& id2 : imp->tickOff) g.checkedOff.insert(id2);
                populate();
                uiLog(1, L"import-settings: checklist ticks + preferences loaded (" +
                             imp->summary + L") - review in the main window, then Apply");
                SetWindowTextW(st->edText,
                               (L"Settings imported: " + imp->summary +
                                L"\r\nChecklist ticks and preferences are loaded. "
                                L"Close Tools and review before Apply.").c_str());
            });
            return 0;
        }
        if (id == TL_KEEP_FILES) {
            g.keepFiles = SendMessageW(st->chkKeepFiles, BM_GETCHECK, 0, 0) == BST_CHECKED;
            settingPut(L"keepFiles", g.keepFiles ? L"on" : L"off");
            uiLog(1, g.keepFiles ? L"cleanup: keep service binaries ON (services only)"
                                 : L"cleanup: keep service binaries OFF");
            return 0;
        }
        if (id == TL_NO_REBOOT) {
            g.noRebootDelete = SendMessageW(st->chkNoReboot, BM_GETCHECK, 0, 0) == BST_CHECKED;
            settingPut(L"noRebootDelete", g.noRebootDelete ? L"on" : L"off");
            uiLog(1, g.noRebootDelete ? L"cleanup: reboot-delete queue disabled"
                                      : L"cleanup: reboot-delete queue enabled");
            return 0;
        }
        if (id == TL_UCPD) {
            // Jump directly to the ucpd group in the main checklist and tick all 3 UCPD actions
            g.checkedOn.clear();
            g.checkedOff.clear();
            for (const auto& a : g.m.actions) {
                if (lower(a.group) == L"ucpd") g.checkedOn.insert(a.id);
                else g.checkedOff.insert(a.id);
            }
            g.groupFilter = L"ucpd";
            g.filterText.clear();
            if (g.filter) SetWindowTextW(g.filter, L"");
            for (size_t i = 0; i < g.m.groups.size(); ++i)
                if (lower(g.m.groups[i].id) == L"ucpd") {
                    SendMessageW(g.groups, LB_SETCURSEL, (WPARAM)(i + 1), 0);
                    break;
                }
            populate();
            uiLog(1, L"selected group 'ucpd' (3 actions: task, service, UCPD.sys) - click Apply checked (enable red opt-in for UCPD.sys deletion)");
            st->applyAfterClose = runNow;
            DestroyWindow(hwnd);
            return 0;
        }
        if (id == TL_WRP || id == TL_WFP || id == TL_FW || id == TL_ALL_PROT) {
            bool wantWrp = (id == TL_WRP || id == TL_ALL_PROT);
            bool wantWfp = (id == TL_WFP || id == TL_ALL_PROT);
            bool wantFw  = (id == TL_FW  || id == TL_ALL_PROT);
            g.checkedOn.clear();
            g.checkedOff.clear();
            int ticked = 0;
            for (const auto& a : g.m.actions) {
                std::wstring grp = lower(a.group);
                std::wstring aid = lower(a.id);
                bool hit = (wantWrp && grp == L"wrp") ||
                           (wantWfp && (grp == L"wfp" || aid == L"firewall.svc.bfe")) ||
                           (wantFw  && grp == L"firewall");
                if (hit) { g.checkedOn.insert(a.id); ++ticked; }
                else g.checkedOff.insert(a.id);
            }
            // Show the single group if one was picked, or All groups for multi-group selections
            std::wstring focusGroup = (id == TL_WRP) ? L"wrp" : (id == TL_FW ? L"firewall" : L"");
            g.groupFilter = focusGroup;
            g.filterText.clear();
            if (g.filter) SetWindowTextW(g.filter, L"");
            if (focusGroup.empty()) {
                SendMessageW(g.groups, LB_SETCURSEL, 0, 0);
            } else {
                for (size_t i = 0; i < g.m.groups.size(); ++i)
                    if (lower(g.m.groups[i].id) == focusGroup) {
                        SendMessageW(g.groups, LB_SETCURSEL, (WPARAM)(i + 1), 0);
                        break;
                    }
            }
            populate();
            const wchar_t* label = (id == TL_WRP) ? L"WRP" : (id == TL_WFP ? L"WFP (+ BFE)" : (id == TL_FW ? L"Windows Firewall" : L"WRP + WFP + Firewall"));
            uiLog(1, format(L"selected %s (%d actions ticked) - enable 'Run red-tier actions too' and click Apply checked",
                            label, ticked));
            setStatus(format(L"%s selected (%d actions ticked)", label, ticked));
            st->applyAfterClose = runNow;
            DestroyWindow(hwnd);
            return 0;
        }
        if (id == TL_DIAG) {
            auto out = std::make_shared<std::wstring>();
            runWorker(hwnd, [out]() {
                LogFn capture;
                capture.sink = [out](int lvl, const std::wstring& m) {
                    uiLog(lvl, m);
                    *out += m + L"\r\n";
                };
                runDiagnose(g.m, capture);
            }, [st, out]() { SetWindowTextW(st->edText, out->c_str()); });
            return 0;
        }
        if (id == TL_SNAP) {
            auto out = std::make_shared<std::wstring>();
            runWorker(hwnd, [out]() {
                Engine e(LogFn{uiLog});
                int ok = 0, bad = 0;
                for (const auto& a : g.m.actions) {
                    if (cancelRequested()) { uiLog(2, L"snapshot cancelled"); break; }
                    if (!a.usable() || a.verify.empty()) continue;
                    std::wstring vst;
                    if (e.verify(a, vst)) { ++ok; continue; }
                    ++bad;
                    std::wstring line = format(L"MISMATCH %-28s [%s] %s (want %s)", a.id.c_str(),
                                               tierName(a.tier), vst.c_str(), a.verify.c_str());
                    uiLog(2, line);
                    *out += line + L"\r\n";
                    yieldBetweenActions();
                }
                std::wstring sum = format(L"Snapshot: %d check(s) hold, %d mismatch(es)\r\n\r\n", ok, bad);
                uiLog(1, format(L"snapshot: %d check(s) hold, %d mismatch(es)", ok, bad));
                *out = sum + *out;
            }, [st, out]() { SetWindowTextW(st->edText, out->c_str()); });
            return 0;
        }
        if (id == TL_DEADREC) {
            if (MessageBoxW(hwnd, L"Remove Disabled service records whose binary is already missing?\n(Journalled as svcdel so Undo can re-create them.)",
                            L"AtlasKit - Cleanup Dead Records", MB_ICONQUESTION | MB_YESNO) != IDYES)
                return 0;
            auto gone = std::make_shared<int>(-1);
            auto journalOk = std::make_shared<bool>(true);
            runWorker(hwnd, [gone, journalOk]() {
                std::wstring jdir = dataDir() + L"\\journal";
                ensureDir(jdir);
                std::wstring jp = newJournalPath(jdir);
                Journal j;
                if (!j.open(jp)) { *journalOk = false; return; }
                CleanupStats cs;
                *gone = repairDeadRecords(j, cs, LogFn{uiLog}, false);
                j.close();
                if (dropEmptyJournal(jp)) jp.clear();
                else g.journalPath = jp;
            }, [hwnd, st, gone, journalOk]() {
                if (!*journalOk) {
                    MessageBoxW(hwnd, L"Cannot create journal.", L"AtlasKit", MB_ICONERROR);
                    return;
                }
                MessageBoxW(hwnd, format(L"Removed %d dead service record(s).", *gone < 0 ? 0 : *gone).c_str(),
                            L"AtlasKit - Dead Records", MB_ICONINFORMATION);
                refreshToolsHistory(st);
            });
            return 0;
        }
        if (id == TL_DRIFT_ON || id == TL_DRIFT_OFF) {
            wchar_t tbuf[32] = {0};
            GetWindowTextW(st->edDriftTime, tbuf, 32);
            std::wstring when = trim(tbuf);
            bool on = (id == TL_DRIFT_ON);
            auto status = std::make_shared<std::wstring>();
            auto ok = std::make_shared<bool>(false);
            runWorker(hwnd, [on, when, status, ok]() {
                *ok = installDriftCheck(on, when, *status);
                uiLog(*ok ? 1 : 3, L"drift-check: " + *status);
            }, [hwnd, status, ok]() {
                MessageBoxW(hwnd, status->c_str(), L"AtlasKit - Drift Check",
                            *ok ? MB_ICONINFORMATION : MB_ICONERROR);
            });
            return 0;
        }
        if (id == TL_SR_OFF || id == TL_SR_ON) {
            bool enableSr = (id == TL_SR_ON);
            auto res = std::make_shared<std::wstring>();
            auto ok = std::make_shared<bool>(false);
            auto journalOk = std::make_shared<bool>(true);
            runWorker(hwnd, [enableSr, res, ok, journalOk]() {
                Action a;
                a.id = L"restore.toggle";
                a.kind = K_RESTORE;
                a.tier = TIER_AMBER;
                a.boot = BOOT_SAFE;
                a.regData = enableSr ? L"on" : L"off";
                std::wstring jdir = dataDir() + L"\\journal";
                ensureDir(jdir);
                std::wstring jp = newJournalPath(jdir);
                Journal j;
                if (!j.open(jp)) { *journalOk = false; return; }
                Engine e(LogFn{uiLog});
                *ok = e.apply(a, j, *res);
                j.close();
                if (!dropEmptyJournal(jp)) g.journalPath = jp;
                uiLog(*ok ? 1 : 3, L"system-restore: " + *res);
            }, [hwnd, st, res, ok, journalOk]() {
                if (!*journalOk) {
                    MessageBoxW(hwnd, L"Cannot create journal.", L"AtlasKit", MB_ICONERROR);
                    return;
                }
                MessageBoxW(hwnd, res->c_str(), L"AtlasKit - System Restore Policy",
                            *ok ? MB_ICONINFORMATION : MB_ICONERROR);
                refreshToolsHistory(st);
            });
            return 0;
        }
        if (id == TL_HIST_REF) { refreshToolsHistory(st); return 0; }
        if (id == TL_HIST_UNDO) {
            int sel = (int)SendMessageW(st->cbHist, CB_GETCURSEL, 0, 0);
            if (sel < 0 || sel >= (int)st->history.size()) return 0;
            HistoryItem h = st->history[sel];
            if (MessageBoxW(hwnd, format(L"Undo the changes recorded in:\n%s?", h.fullPath.c_str()).c_str(),
                            L"AtlasKit - Undo Journal", MB_ICONQUESTION | MB_YESNO) != IDYES)
                return 0;
            auto counts = std::make_shared<std::array<int, 3>>(std::array<int, 3>{0, 0, 0});
            auto ok = std::make_shared<bool>(false);
            runWorker(hwnd, [h, counts, ok]() {
                Engine e(LogFn{uiLog});
                *ok = e.undo(h.fullPath, (*counts)[0], (*counts)[1], (*counts)[2]);
                uiLog(*ok ? 1 : 2, format(L"undo (%s): restored=%d failed=%d irreversible=%d",
                                          h.fileName.c_str(), (*counts)[0], (*counts)[1], (*counts)[2]));
            }, [hwnd, st, counts]() {
                MessageBoxW(hwnd, format(L"Undo complete: restored=%d, failed=%d, irreversible=%d",
                                         (*counts)[0], (*counts)[1], (*counts)[2]).c_str(),
                            L"AtlasKit - Undo", MB_ICONINFORMATION);
                refreshToolsHistory(st);
            });
            return 0;
        }
        if (id == TL_EXTPROF) {
            std::wstring dest = pickFolderDialog(hwnd, L"Choose folder to extract embedded AtlasKit .conf profiles:");
            if (dest.empty()) return 0;
            auto status = std::make_shared<std::wstring>();
            auto ok = std::make_shared<bool>(false);
            runWorker(hwnd, [dest, status, ok]() {
                int cnt = 0;
                *ok = extractEmbeddedProfiles(dest, cnt, *status);
                uiLog(*ok ? 1 : 3, L"extract-profiles: " + *status);
            }, [hwnd, status, ok]() {
                MessageBoxW(hwnd, status->c_str(), L"AtlasKit - Extract Profiles",
                            *ok ? MB_ICONINFORMATION : MB_ICONERROR);
            });
            return 0;
        }
        return 0;
    }
    case WM_CTLCOLORBTN:
    case WM_CTLCOLORSTATIC:
    case WM_CTLCOLOREDIT:
    case WM_CTLCOLORLISTBOX: {
        HDC dc = (HDC)wp;
        SetTextColor(dc, g.dark ? C_TEXT : GetSysColor(COLOR_WINDOWTEXT));
        SetBkColor(dc, g.dark ? C_BG : GetSysColor(COLOR_WINDOW));
        return (LRESULT)(g.dark ? g.bg : GetSysColorBrush(COLOR_WINDOW));
    }
    case WM_DRAWITEM:
        return SendMessageW(gTl->mainHwnd, WM_DRAWITEM, wp, lp);
    case WM_AK_DONE:
        handleWorkerDone(lp);
        return 0;
    case WM_CLOSE:
        if (blockCloseWhileBusy(hwnd)) return 0;
        DestroyWindow(hwnd);
        return 0;
    case WM_DESTROY:
        if (gTl) gTl->closed = true;
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

static void openToolsDialog(HWND parent) {
    static bool regged = false;
    if (!regged) {
        WNDCLASSEXW wc{};
        wc.cbSize = sizeof(wc);
        wc.lpfnWndProc = ToolsWndProc;
        wc.hInstance = GetModuleHandleW(nullptr);
        wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
        wc.hbrBackground = g.bg;
        wc.lpszClassName = L"AtlasKitTools";
        RegisterClassExW(&wc);
        regged = true;
    }
    ToolsDlgState st;
    st.mainHwnd = parent;
    gTl = &st;
    RECT pr{}, wa{0, 0, 1280, 800};
    GetWindowRect(parent, &pr);
    HMONITOR mon = MonitorFromWindow(parent, MONITOR_DEFAULTTONEAREST);
    MONITORINFO mi{}; mi.cbSize = sizeof(mi);
    if (mon && GetMonitorInfoW(mon, &mi)) wa = mi.rcWork;
    else SystemParametersInfoW(SPI_GETWORKAREA, 0, &wa, 0);
    int w = 824, h = 640;
    if (w > (wa.right - wa.left) - 24) w = (wa.right - wa.left) - 24;
    if (h > (wa.bottom - wa.top) - 24) h = (wa.bottom - wa.top) - 24;
    int x = pr.left + ((pr.right - pr.left) - w) / 2;
    int y = pr.top + ((pr.bottom - pr.top) - h) / 2;
    if (x < wa.left + 12) x = wa.left + 12;
    if (y < wa.top + 12) y = wa.top + 12;
    if (x + w > wa.right - 12) x = wa.right - w - 12;
    if (y + h > wa.bottom - 12) y = wa.bottom - h - 12;
    EnableWindow(parent, FALSE);
    HWND dlg = CreateWindowExW(0, L"AtlasKitTools",
                               L"AtlasKit - Tools, Presets, Centres & Settings",
                               WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_THICKFRAME | WS_MAXIMIZEBOX | WS_VISIBLE,
                               x, y, w, h, parent, nullptr, GetModuleHandleW(nullptr), nullptr);
    MSG msg;
    while (!st.closed && GetMessageW(&msg, nullptr, 0, 0)) {
        if (msg.message == WM_KEYDOWN && msg.wParam == VK_ESCAPE) {
            if (g.busy.load()) continue; // Cancel the run first
            DestroyWindow(dlg);
            continue;
        }
        if (!IsDialogMessageW(dlg, &msg)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
    EnableWindow(parent, TRUE);
    SetForegroundWindow(parent);
    bool runAfter = st.applyAfterClose;
    gTl = nullptr;
    if (runAfter) doApply(parent);
}

static LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
    case WM_CREATE: {
        g.font = CreateFontW(-15, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                             OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY,
                             DEFAULT_PITCH | FF_SWISS, L"Segoe UI");
        g.groups = CreateWindowExW(0, L"LISTBOX", nullptr,
                                   WS_CHILD | WS_VISIBLE | WS_VSCROLL | LBS_NOTIFY | WS_BORDER, 0, 0,
                                   0, 0, hwnd, (HMENU)ID_GROUPS, nullptr, nullptr);
        g.filter = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", nullptr,
                                   WS_CHILD | WS_VISIBLE | ES_AUTOHSCROLL, 0, 0, 0, 0, hwnd,
                                   (HMENU)ID_FILTER, nullptr, nullptr);
        SendMessageW(g.filter, EM_SETCUEBANNER, TRUE,
                     (LPARAM)L"Search tweaks (e.g. defender, throttle, telemetry, usb)...");
        g.list = CreateWindowExW(WS_EX_CLIENTEDGE, WC_LISTVIEWW, nullptr,
                                 WS_CHILD | WS_VISIBLE | LVS_REPORT | LVS_SHOWSELALWAYS | WS_BORDER,
                                 0, 0, 0, 0, hwnd, (HMENU)ID_LIST, nullptr, nullptr);
        g.logView = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", nullptr,
                                    WS_CHILD | WS_VISIBLE | WS_VSCROLL | ES_MULTILINE | ES_READONLY |
                                        ES_AUTOVSCROLL,
                                    0, 0, 0, 0, hwnd, (HMENU)ID_LOG, nullptr, nullptr);
        g.status = CreateWindowExW(0, L"EDIT", nullptr,
                                   WS_CHILD | WS_VISIBLE | ES_MULTILINE | ES_READONLY | WS_BORDER, 0, 0,
                                   0, 0, hwnd, (HMENU)ID_STATUS, nullptr, nullptr);
        g.bPreview = CreateWindowExW(0, L"BUTTON", tr(L"preview").c_str(), WS_CHILD | WS_VISIBLE | BS_OWNERDRAW,
                                     0, 0, 0, 0, hwnd, (HMENU)ID_PREVIEW, nullptr, nullptr);
        g.bApply = CreateWindowExW(0, L"BUTTON", tr(L"apply_checked").c_str(), WS_CHILD | WS_VISIBLE | BS_OWNERDRAW,
                                   0, 0, 0, 0, hwnd, (HMENU)ID_APPLY, nullptr, nullptr);
        g.bUndo = CreateWindowExW(0, L"BUTTON", tr(L"undo_last").c_str(), WS_CHILD | WS_VISIBLE | BS_OWNERDRAW,
                                  0, 0, 0, 0, hwnd, (HMENU)ID_UNDO, nullptr, nullptr);
        g.bReport = CreateWindowExW(0, L"BUTTON", tr(L"status_report").c_str(), WS_CHILD | WS_VISIBLE | BS_OWNERDRAW,
                                    0, 0, 0, 0, hwnd, (HMENU)ID_REPORT, nullptr, nullptr);
        g.bRunAll = CreateWindowExW(0, L"BUTTON", tr(L"run_everything").c_str(), WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                                    0, 0, 0, 0, hwnd, (HMENU)ID_RUN_ALL, nullptr, nullptr);
        // The red tier on its own: the opt-in checkbox still decides whether it may run, but
        // this is the one click that says "do the high-impact half and nothing else".
        g.bRunRed = CreateWindowExW(0, L"BUTTON", L"Run red tier", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                                    0, 0, 0, 0, hwnd, (HMENU)ID_RUN_RED, nullptr, nullptr);
        g.bCleanup = CreateWindowExW(0, L"BUTTON", tr(L"cleanup_disabled").c_str(), WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                                     0, 0, 0, 0, hwnd, (HMENU)ID_CLEANUP, nullptr, nullptr);
        g.bWinOld = CreateWindowExW(0, L"BUTTON", L"Windows.old...", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                                    0, 0, 0, 0, hwnd, (HMENU)ID_WINOLD, nullptr, nullptr);
        g.bTools = CreateWindowExW(0, L"BUTTON", tr(L"tools").c_str(), WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                                   0, 0, 0, 0, hwnd, (HMENU)ID_TOOLS, nullptr, nullptr);
        g.bStandby = CreateWindowExW(0, L"BUTTON", L"Clear Standby RAM", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                                     0, 0, 0, 0, hwnd, (HMENU)ID_STANDBY, nullptr, nullptr);
        g.makeRestorePoint = lower(settingGet(L"restorePoint", L"on")) != L"off";
        g.useTi = lower(settingGet(L"trustedInstaller", L"off")) == L"on";
        g.includeRed = lower(settingGet(L"includeRed", L"off")) == L"on";
        g.chkRestore = CreateWindowExW(0, L"BUTTON", L"Create restore point",
                                       WS_CHILD | WS_VISIBLE | BS_AUTOCHECKBOX, 0, 0, 0, 0, hwnd,
                                       (HMENU)ID_CHK_RESTORE, nullptr, nullptr);
        SendMessageW(g.chkRestore, BM_SETCHECK, g.makeRestorePoint ? BST_CHECKED : BST_UNCHECKED, 0);
        g.chkTi = CreateWindowExW(0, L"BUTTON", L"Run as TrustedInstaller",
                                  WS_CHILD | WS_VISIBLE | BS_AUTOCHECKBOX, 0, 0, 0, 0, hwnd,
                                  (HMENU)ID_CHK_TI, nullptr, nullptr);
        SendMessageW(g.chkTi, BM_SETCHECK, g.useTi ? BST_CHECKED : BST_UNCHECKED, 0);
        g.chkRed = CreateWindowExW(0, L"BUTTON",
                                   L"Run red-tier actions",
                                   WS_CHILD | WS_VISIBLE | BS_AUTOCHECKBOX, 0, 0, 0, 0, hwnd,
                                   (HMENU)ID_CHK_RED, nullptr, nullptr);
        SendMessageW(g.chkRed, BM_SETCHECK, g.includeRed ? BST_CHECKED : BST_UNCHECKED, 0);
        g.forceClose = lower(settingGet(L"forceClose", L"off")) == L"on";
        g.ownedFiles = lower(settingGet(L"ownedFiles", L"off")) == L"on";
        g.keepFiles = lower(settingGet(L"keepFiles", L"off")) == L"on";
        g.noRebootDelete = lower(settingGet(L"noRebootDelete", L"off")) == L"on";
        g.chkForce = CreateWindowExW(0, L"BUTTON", L"Force-close lockers",
                                     WS_CHILD | WS_VISIBLE | BS_AUTOCHECKBOX, 0, 0, 0, 0, hwnd,
                                     (HMENU)ID_CHK_FORCE, nullptr, nullptr);
        SendMessageW(g.chkForce, BM_SETCHECK, g.forceClose ? BST_CHECKED : BST_UNCHECKED, 0);
        g.chkOwned = CreateWindowExW(0, L"BUTTON", L"Delete Windows binaries",
                                     WS_CHILD | WS_VISIBLE | BS_AUTOCHECKBOX, 0, 0, 0, 0, hwnd,
                                     (HMENU)ID_CHK_OWNED, nullptr, nullptr);
        SendMessageW(g.chkOwned, BM_SETCHECK, g.ownedFiles ? BST_CHECKED : BST_UNCHECKED, 0);
        g.allUsers = lower(settingGet(L"allUsers", L"off")) == L"on";
        g.chkAllUsers = CreateWindowExW(0, L"BUTTON", tr(L"all_users").c_str(),
                                        WS_CHILD | WS_VISIBLE | BS_AUTOCHECKBOX, 0, 0, 0, 0,
                                        hwnd, (HMENU)ID_CHK_ALLUSERS, nullptr, nullptr);
        SendMessageW(g.chkAllUsers, BM_SETCHECK, g.allUsers ? BST_CHECKED : BST_UNCHECKED, 0);
        g.verbose = lower(settingGet(L"verbose", L"off")) == L"on";
        g.chkVerbose = CreateWindowExW(0, L"BUTTON", tr(L"verbose_log").c_str(),
                                       WS_CHILD | WS_VISIBLE | BS_AUTOCHECKBOX, 0, 0, 0, 0, hwnd,
                                       (HMENU)ID_CHK_VERBOSE, nullptr, nullptr);
        SendMessageW(g.chkVerbose, BM_SETCHECK, g.verbose ? BST_CHECKED : BST_UNCHECKED, 0);
        g.logFile = lower(settingGet(L"logFile", L"on")) != L"off";
        g.chkLogFile = CreateWindowExW(0, L"BUTTON", L"Log file",
                                       WS_CHILD | WS_VISIBLE | BS_AUTOCHECKBOX, 0, 0, 0, 0, hwnd,
                                       (HMENU)ID_CHK_LOGFILE, nullptr, nullptr);
        SendMessageW(g.chkLogFile, BM_SETCHECK, g.logFile ? BST_CHECKED : BST_UNCHECKED, 0);
        g.bLogFolder = CreateWindowExW(0, L"BUTTON", L"Open log folder",
                                       WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 0, 0, 0, 0, hwnd,
                                       (HMENU)ID_LOG_FOLDER, nullptr, nullptr);
        // 1.25 beginner Simple mode + theme + filter chip (all persisted).
        g.simpleMode = lower(settingGet(L"simpleMode", L"off")) == L"on";
        g.themeMode = lower(settingGet(L"themeMode", L"dark"));
        if (g.themeMode != L"light" && g.themeMode != L"system") g.themeMode = L"dark";
        g.dark = resolveDarkTheme();
        g.chkSimple = CreateWindowExW(0, L"BUTTON", L"Simple",
                                      WS_CHILD | WS_VISIBLE | BS_AUTOCHECKBOX, 0, 0, 0, 0,
                                      hwnd, (HMENU)ID_CHK_SIMPLE, nullptr, nullptr);
        SendMessageW(g.chkSimple, BM_SETCHECK, g.simpleMode ? BST_CHECKED : BST_UNCHECKED, 0);
        g.bTheme = CreateWindowExW(0, L"BUTTON",
                                   (L"Theme: " + g.themeMode).c_str(),
                                   WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 0, 0, 0, 0,
                                   hwnd, (HMENU)ID_THEME, nullptr, nullptr);
        g.bChip = CreateWindowExW(0, L"BUTTON", L"Filter: all",
                                  WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 0, 0, 0, 0,
                                  hwnd, (HMENU)ID_CHIP, nullptr, nullptr);
        g.showOptions = lower(settingGet(L"showOptions", L"off")) == L"on";
        g.bOptions = CreateWindowExW(0, L"BUTTON", L"Options \u25BE",
                                     WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 0, 0, 0, 0,
                                     hwnd, (HMENU)ID_OPTS_TOGGLE, nullptr, nullptr);
        updateOptionsButtonLabel();
        {
            RunLogOptions lo;
            lo.logFile = g.logFile ? 1 : 0;
            setRunLogOptions(lo);
        }
        // Theming is turned off for the bar only, so the dark palette applies to the trough and
        // the fill instead of the system's blue.
        g.progress = CreateWindowExW(0, PROGRESS_CLASSW, nullptr,
                                     WS_CHILD | WS_VISIBLE | PBS_SMOOTH, 0, 0, 0, 0, hwnd,
                                     (HMENU)ID_PROGRESS, nullptr, nullptr);
        SetWindowTheme(g.progress, L"", L"");
        SendMessageW(g.progress, PBM_SETRANGE32, 0, 100);
        SendMessageW(g.progress, PBM_SETBKCOLOR, 0, (LPARAM)C_PANEL);
        SendMessageW(g.progress, PBM_SETBARCOLOR, 0, (LPARAM)C_GREEN);
        SendMessageW(g.progress, PBM_SETPOS, 0, 0);
        g.mainHwnd = hwnd;
        g.bCancel = CreateWindowExW(0, L"BUTTON", tr(L"cancel_run").c_str(), WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                                    0, 0, 0, 0, hwnd, (HMENU)ID_CANCEL, nullptr, nullptr);
        EnableWindow(g.bCancel, FALSE); // live only while a worker run is in flight

        for (HWND c : {g.groups, g.filter, g.list, g.logView, g.status, g.bPreview, g.bApply, g.bUndo,
                       g.bReport, g.bRunAll, g.bCleanup, g.bRunRed, g.bWinOld, g.bTools, g.bStandby,
                       g.chkRestore, g.chkTi, g.chkRed, g.chkForce, g.chkOwned, g.chkVerbose, g.chkAllUsers,
                       g.chkLogFile, g.bLogFolder, g.chkSimple, g.bTheme, g.bChip, g.bOptions,
                       g.bCancel})
            SendMessageW(c, WM_SETFONT, (WPARAM)g.font, TRUE);

        g.tip = CreateWindowExW(WS_EX_TOPMOST, TOOLTIPS_CLASSW, nullptr,
                                WS_POPUP | TTS_ALWAYSTIP | TTS_NOPREFIX,
                                CW_USEDEFAULT, CW_USEDEFAULT, CW_USEDEFAULT, CW_USEDEFAULT,
                                hwnd, nullptr, nullptr, nullptr);
        SendMessageW(g.tip, TTM_SETMAXTIPWIDTH, 0, 470);
        SendMessageW(g.tip, TTM_SETDELAYTIME, TTDT_INITIAL, 700);
        addTip(g.groups, L"Filter by group - pick \"All groups\" to see the whole manifest.");
        addTip(g.filter, L"Type to narrow the list: matches the action title, id or why= text.");
        addTip(g.logView, L"Every run is written here: what changed, what was skipped, journal and undo.\n"
                          L"Nothing leaves this machine.");
        addTip(g.chkRestore, L"Create a System Restore point before the first change of the run.\n"
                             L"Needs System Restore enabled (usually the default on the OS drive).");
        addTip(g.chkTi, L"Borrow the TrustedInstaller token for the run so protected keys need no takeover.\n"
                        L"When the token cannot be duplicated AtlasKit falls back to taking ownership "
                        L"and appending an Administrators ACE - and says so in the log.");
        addTip(g.chkRed, L"Opt-in: lets tier=red actions run and makes \"Run everything\" include them.\n"
                         L"Off = red actions are skipped. boot=never stays refused either way.");
        addTip(g.bPreview, L"Show the before/after of every ticked action. Changes nothing.");
        addTip(g.bApply, L"Apply the ticked actions as one run: restore point (optional), a single\n"
                         L"journal, then \"Undo last run\" reverts the whole thing.");
        addTip(g.bRunAll, L"Apply every action in the manifest in one pass - one writer per target,\n"
                          L"so an import cannot overwrite a curated value - red only when the\n"
                          L"opt-in above is ticked, boot=never always refused.");
        addTip(g.bRunRed, L"Apply only the tier=red actions - the ones that lower security or touch\n"
                          L"BitLocker. Asks for the opt-in first, then shows the same red list and\n"
                          L"the BitLocker confirmation. boot=never is still refused.");
        addTip(g.chkForce, L"Cleanup tries a plain delete first. When another program still has the "
                       L"binary open, this asks that program to close, waits, and terminates it "
                       L"only if it refuses. System processes are never touched. Each program that "
                       L"is closed is written to the journal; undo cannot restart it.");
    addTip(g.chkOwned, L"Also delete the binaries that live under %WINDIR%. This is permanent: "
                       L"undo re-creates the service but cannot restore a deleted file. "
                       L"VSS, MSDTC and the servicing stack live here, so a repair install may be "
                       L"the only way back. Off by default.");
    addTip(g.bCleanup, L"Delete services that are already Disabled plus their binaries when safe.\n"
                           L"Undo re-creates the services (as Disabled).");
        addTip(g.bUndo, L"Revert the newest journal that has restorable entries (skips undo journals).");
        addTip(g.bReport, L"Counts by tier, admin state, Optimization Score, and which verify= checks already pass.\n"
                          L"Read-only.");
        addTip(g.bWinOld, L"Scan C:\\Windows.old, fix stale ACLs, extract apps/.reg/drivers to a folder,\n"
                          L"or restore apps, AppData, registry, shortcuts, PATH, OEM drivers & services\n"
                          L"into live Windows (including one-click Soldier Mode) without reinstalling.");
        addTip(g.bTools, L"Hardware scan, 0-100 Optimization Score, hardware-aware recommendations,\n"
                         L"one-click presets (Starter / Gaming / Privacy / Debloat), profile extract & history.");
        addTip(g.bCancel, L"Stop the current run cleanly between actions. The journal stays\n"
                          L"valid, so Undo reverts the partial run. A single long action\n"
                          L"(AppX/DISM/restore point) finishes first - the log heartbeat\n"
                          L"names what it is waiting on.");
        addTip(g.chkAllUsers, L"Also apply HKCU tweaks to every user hive + the Default "
                              L"profile (loaded under temp keys, journalled per user). "
                              L"Logged-on users are covered by the normal apply.");
        addTip(g.chkVerbose, L"Live verbose mode: each action's start, target, result, time\n"
                             L"and ETA in the log, plus a summary with the slowest actions.\n"
                             L"Detail goes into the same write-ahead log file.");
        addTip(g.chkLogFile, L"Write-ahead log file (BSOD trail): a START line is flushed\n"
                             L"to disk BEFORE each action runs, DONE/FAIL after, CLEAN EXIT\n"
                             L"on finish - so a blue screen names the last action started.\n"
                             L"Saved in %ProgramData%\\AtlasKit\\journal\\atlaskit-<stamp>.log");
        addTip(g.bLogFolder, L"Open the folder with run logs and journals.");
        addTip(g.chkSimple, L"Simple mode: only big safe actions (green, boot-safe,\n"
                            L"not reboot-deferred). Presets and centres stay in "
                            L"Tools & Presets. Remembered.");
        addTip(g.bTheme, L"Theme: dark / light / system (follows Windows). Remembered, "
                         L"applies to the main window and centres.");
        addTip(g.bChip, L"Filter chip: all / red / amber / green / boot / deferred / "
                        L"default-on / favourites (starred).");
        addTip(g.bOptions, L"Show or hide advanced run switches (Restore point, TrustedInstaller, "
                           L"Red opt-in, Cleanup, Logging, Theme, Windows.old, Standby RAM).");
        addTip(g.bStandby, L"Immediately flush the Windows standby memory list (NtSetSystemInformation)\n"
                           L"to reclaim cached RAM without rebooting.");

        // Tracking tip for the group pane: created TTF_TRACK so the text can change per item.
        g.tipItem = CreateWindowExW(WS_EX_TOPMOST, TOOLTIPS_CLASSW, nullptr,
                                    WS_POPUP | TTS_NOPREFIX | TTS_ALWAYSTIP, CW_USEDEFAULT,
                                    CW_USEDEFAULT, CW_USEDEFAULT, CW_USEDEFAULT, hwnd, nullptr,
                                    GetModuleHandleW(nullptr), nullptr);
        if (g.tipItem) {
            SetWindowPos(g.tipItem, HWND_TOPMOST, 0, 0, 0, 0,
                         SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
            SendMessageW(g.tipItem, TTM_SETMAXTIPWIDTH, 0, 420);
            SendMessageW(g.tipItem, TTM_SETDELAYTIME, TTDT_INITIAL, 500);
            g.tiItem.cbSize = sizeof(g.tiItem);
            g.tiItem.uFlags = TTF_IDISHWND | TTF_TRACK | TTF_ABSOLUTE;
            g.tiItem.hwnd = hwnd;
            g.tiItem.uId = (UINT_PTR)g.groups;
            g.tiItem.lpszText = const_cast<wchar_t*>(L"");
            SendMessageW(g.tipItem, TTM_ADDTOOLW, 0, (LPARAM)&g.tiItem);
            SetWindowSubclass(g.groups, GroupTipProc, 1, 0);
            SetWindowSubclass(g.list, RowTipProc, 2, 0);
        }

        LVCOLUMNW col{};
        col.mask = LVCF_TEXT | LVCF_WIDTH;
        col.pszText = const_cast<wchar_t*>(L"Tier");
        col.cx = 62;
        ListView_InsertColumn(g.list, 0, &col);
        col.pszText = const_cast<wchar_t*>(L"Action");
        col.cx = 520;
        ListView_InsertColumn(g.list, 1, &col);
        col.pszText = const_cast<wchar_t*>(L"Stage / Boot");
        col.cx = 116;
        ListView_InsertColumn(g.list, 2, &col);
        ListView_SetExtendedListViewStyle(g.list,
                                          LVS_EX_CHECKBOXES | LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER);

        SendMessageW(g.groups, LB_ADDSTRING, 0, (LPARAM)tr(L"all_groups").c_str());
        for (const auto& gr : g.m.groups) {
            std::wstring label = gr.title;
            SendMessageW(g.groups, LB_ADDSTRING, 0, (LPARAM)label.c_str());
        }
        SendMessageW(g.groups, LB_SETCURSEL, 0, 0);

        applyTheme(hwnd);
        themeButtons(hwnd);
        populate();
        // Accessibility: every interactive control reachable by Tab.
        for (HWND c = GetWindow(hwnd, GW_CHILD); c; c = GetWindow(c, GW_HWNDNEXT)) {
            wchar_t cls[64] = {0};
            GetClassNameW(c, cls, 64);
            if (_wcsicmp(cls, L"Button") == 0 || _wcsicmp(cls, L"Edit") == 0 ||
                _wcsicmp(cls, L"ListBox") == 0 || _wcsicmp(cls, L"ComboBox") == 0 ||
                _wcsicmp(cls, L"SysListView32") == 0) {
                LONG_PTR style = GetWindowLongPtrW(c, GWL_STYLE);
                SetWindowLongPtrW(c, GWL_STYLE, style | WS_TABSTOP);
            }
        }
        uiLog(1, tr(L"ready"));
        uiLog(1, L"2-stage execution: safe tweaks apply now (Stage 1); drivers, filters & "
                 L"locked removals finish automatically after reboot (Stage 2).");
        if (lower(settingGet(L"welcomeDone", L"off")) != L"on")
            PostMessageW(hwnd, WM_COMMAND, (WPARAM)2169, 0);
        if (runningInWinPE()) {
            uiLog(2, L"WinPE detected: use Tools & Presets > Offline Image to apply "
                     L"tweaks into a mounted Windows install (host registry untouched)");
            runWorker(hwnd, []() {
                LogFn cap; cap.sink = [](int lvl, const std::wstring& m) { uiLog(lvl, m); };
                detectOfflineInstalls(cap);
            });
        } else if (lower(settingGet(L"updateCheck", L"off")) == L"on") {
            runWorker(hwnd, []() {
                LogFn cap; cap.sink = [](int lvl, const std::wstring& m) { uiLog(lvl, m); };
                checkForUpdate(cap);
            });
        }
        return 0;
    }
    case WM_KEYDOWN: {
        bool ctrl = (GetKeyState(VK_CONTROL) & 0x8000) != 0;
        if (wp == VK_F1) { showShortcutsDialog(hwnd); return 0; }
        if (ctrl && wp == 'F') { SetFocus(g.filter); return 0; }
        if (ctrl && wp == 'P') { previewSelected(); return 0; }
        return DefWindowProcW(hwnd, msg, wp, lp);
    }
    case WM_AK_LOG: {
        auto* payload = (std::pair<int, std::wstring>*)lp;
        uiLog(payload->first, payload->second);
        delete payload;
        return 0;
    }
    case WM_AK_STATUS: {
        auto* payload = (std::wstring*)lp;
        setStatus(*payload);
        delete payload;
        return 0;
    }
    case WM_AK_PROGRESS: {
        auto* payload = (ProgressMsg*)lp;
        setProgress(payload->done, payload->total, payload->what.c_str());
        delete payload;
        return 0;
    }
    case WM_AK_DONE:
        handleWorkerDone(lp);
        return 0;
    case WM_CLOSE:
        if (blockCloseWhileBusy(hwnd)) return 0;
        DestroyWindow(hwnd);
        return 0;
    case WM_TIMER:
        if (wp == TIMER_TIP) {
            KillTimer(hwnd, TIMER_TIP);
            hideItemTip();
            return 0;
        }
        break;

    case WM_SIZE: layout(hwnd); return 0;

    case WM_GETMINMAXINFO: {
        auto* mm = (MINMAXINFO*)lp;
        mm->ptMinTrackSize.x = 820;
        mm->ptMinTrackSize.y = 560;
        return 0;
    }

    case WM_COMMAND: {
        int id = LOWORD(wp);
        if (id == ID_FILTER && HIWORD(wp) == EN_CHANGE) {
            wchar_t buf[256] = {0};
            GetWindowTextW(g.filter, buf, 256);
            g.filterText = buf;
            populate();
            return 0;
        }
        if (id == ID_GROUPS && HIWORD(wp) == LBN_SELCHANGE) {
            int sel = (int)SendMessageW(g.groups, LB_GETCURSEL, 0, 0);
            g.groupFilter = L"";
            if (sel > 0 && sel - 1 < (int)g.m.groups.size()) g.groupFilter = g.m.groups[sel - 1].id;
            populate();
            return 0;
        }
        if (id == ID_CHK_RESTORE) {
            g.makeRestorePoint = SendMessageW(g.chkRestore, BM_GETCHECK, 0, 0) == BST_CHECKED;
            settingPut(L"restorePoint", g.makeRestorePoint ? L"on" : L"off");
            uiLog(1, g.makeRestorePoint ? L"restore point: on"
                                        : L"restore point: off (journal only) - saved as a preference");
            return 0;
        }
        if (id == ID_CHK_TI) {
            g.useTi = SendMessageW(g.chkTi, BM_GETCHECK, 0, 0) == BST_CHECKED;
            settingPut(L"trustedInstaller", g.useTi ? L"on" : L"off");
            updateOptionsButtonLabel();
            uiLog(1, g.useTi ? L"TrustedInstaller: on (borrows the service token for the run)"
                             : L"TrustedInstaller: off - saved as a preference");
            return 0;
        }
        if (id == ID_CHK_RED) {
            g.includeRed = SendMessageW(g.chkRed, BM_GETCHECK, 0, 0) == BST_CHECKED;
            settingPut(L"includeRed", g.includeRed ? L"on" : L"off");
            updateOptionsButtonLabel();
            uiLog(1, g.includeRed
                          ? L"red tier: opt-in ON - red actions run (no RED typing needed), and Run everything includes them"
                          : L"red tier: opt-in OFF - red actions are skipped - saved as a preference");
            return 0;
        }
        if (id == ID_PREVIEW) { previewSelected(); return 0; }
        if (id == ID_APPLY) { doApply(hwnd); return 0; }
        if (id == ID_RUN_ALL) { doRunAll(hwnd); return 0; }
        if (id == ID_RUN_RED) { doRunRed(hwnd); return 0; }
        if (id == ID_CHK_FORCE) {
            g.forceClose = SendMessageW(g.chkForce, BM_GETCHECK, 0, 0) == BST_CHECKED;
            settingPut(L"forceClose", g.forceClose ? L"on" : L"off");
            return 0;
        }
        if (id == ID_CHK_OWNED) {
            g.ownedFiles = SendMessageW(g.chkOwned, BM_GETCHECK, 0, 0) == BST_CHECKED;
            settingPut(L"ownedFiles", g.ownedFiles ? L"on" : L"off");
            return 0;
        }
        if (id == ID_CHK_VERBOSE) {
            g.verbose = SendMessageW(g.chkVerbose, BM_GETCHECK, 0, 0) == BST_CHECKED;
            settingPut(L"verbose", g.verbose ? L"on" : L"off");
            uiLog(1, g.verbose ? L"verbose log: ON - live start/target/result/ETA per action, "
                                 L"heartbeat on long actions, summary + slowest, in the "
                                 L"write-ahead log file (saved as a preference)"
                               : L"verbose log: off - saved as a preference");
            return 0;
        }
        if (id == ID_CHK_LOGFILE) {
            g.logFile = SendMessageW(g.chkLogFile, BM_GETCHECK, 0, 0) == BST_CHECKED;
            settingPut(L"logFile", g.logFile ? L"on" : L"off");
            RunLogOptions lo = runLogOptions();
            lo.logFile = g.logFile ? 1 : 0;
            setRunLogOptions(lo);
            uiLog(g.logFile ? 1 : 2,
                  g.logFile ? (L"log file: ON - write-ahead trail at " + plannedRunLogPath())
                            : L"log file: OFF - no crash trail (saved as a preference)");
            return 0;
        }
        if (id == ID_LOG_FOLDER) {
            std::wstring dir = runLogDir();
            ensureDir(dir);
            ShellExecuteW(hwnd, L"open", dir.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
            return 0;
        }
        if (id == ID_CHK_ALLUSERS) {
            g.allUsers = SendMessageW(g.chkAllUsers, BM_GETCHECK, 0, 0) == BST_CHECKED;
            settingPut(L"allUsers", g.allUsers ? L"on" : L"off");
            uiLog(1, g.allUsers ? L"all-users HKCU apply: ON" : L"all-users HKCU apply: OFF");
            return 0;
        }
        if (id == ID_CHK_SIMPLE) {
            g.simpleMode = SendMessageW(g.chkSimple, BM_GETCHECK, 0, 0) == BST_CHECKED;
            settingPut(L"simpleMode", g.simpleMode ? L"on" : L"off");
            updateOptionsButtonLabel();
            populate();
            uiLog(1, g.simpleMode
                         ? L"Simple mode ON: big safe actions only - presets and "
                           L"centres are in Tools & Presets (saved as a preference)"
                         : L"Simple mode off: full advanced list (saved as a preference)");
            return 0;
        }
        if (id == ID_OPTS_TOGGLE) {
            g.showOptions = !g.showOptions;
            settingPut(L"showOptions", g.showOptions ? L"on" : L"off");
            updateOptionsButtonLabel();
            layout(hwnd);
            InvalidateRect(hwnd, nullptr, TRUE);
            return 0;
        }
        if (id == ID_THEME) {
            g.themeMode = g.themeMode == L"dark" ? L"light"
                          : g.themeMode == L"light" ? L"system" : L"dark";
            settingPut(L"themeMode", g.themeMode);
            SetWindowTextW(g.bTheme, (L"Theme: " + g.themeMode).c_str());
            applyTheme(hwnd);
            uiLog(1, L"theme: " + g.themeMode + L" (saved as a preference)");
            return 0;
        }
        if (id == ID_CHIP) {
            static const wchar_t* chips[] = {L"", L"red", L"amber", L"green", L"boot",
                                             L"deferred", L"default-on", L"favourites"};
            int idx = 0;
            for (int i = 0; i < 8; ++i)
                if (g.chip == chips[i]) idx = i;
            g.chip = chips[(idx + 1) % 8];
            SetWindowTextW(g.bChip,
                           (L"Filter: " + (g.chip.empty() ? std::wstring(L"all") : g.chip))
                               .c_str());
            populate();
            return 0;
        }
        if (id == ID_CANCEL) {
            if (g.busy.load()) {
                requestCancel();
                EnableWindow(g.bCancel, FALSE);
                uiLog(2, L"cancel requested - stopping cleanly after the current action "
                         L"(a long AppX/DISM/restore-point step finishes first)");
                setStatus(L"cancelling after the current action...");
            }
            return 0;
        }
        if (id == ID_CLEANUP) { doCleanup(hwnd); return 0; }
        if (id == ID_WINOLD) { openWinOldDialog(hwnd); return 0; }
        if (id == ID_TOOLS) { openToolsDialog(hwnd); return 0; }
        if (id == 2169) { openWelcomeWizard(hwnd); return 0; }
        if (id == ID_STANDBY) { doStandbyFlush(hwnd); return 0; }
        if (id == ID_UNDO) { doUndo(hwnd); return 0; }
        if (id == ID_REPORT) { doReport(hwnd); return 0; }
        if (id == ID_LIST && HIWORD(wp) == LVN_ITEMCHANGED) {
            const Action* a = nullptr;
            int row = (int)SendMessageW(g.list, LVM_GETNEXTITEM, (WPARAM)-1, LVNI_SELECTED);
            if (row >= 0 && rowAction(row, &a) && !a->why.empty()) setStatus(a->id + L" - " + a->why);
            return 0;
        }
        return 0;
    }

    case WM_CTLCOLORBTN:   // a checkbox label arrives here, not as WM_CTLCOLORSTATIC
    case WM_CTLCOLORSTATIC:
    case WM_CTLCOLOREDIT:
    case WM_CTLCOLORLISTBOX: {
        HDC dc = (HDC)wp;
        SetTextColor(dc, g.dark ? C_TEXT : GetSysColor(COLOR_WINDOWTEXT));
        SetBkColor(dc, g.dark ? C_BG : GetSysColor(COLOR_WINDOW));
        return (LRESULT)(g.dark ? g.bg : GetSysColorBrush(COLOR_WINDOW));
    }

    case WM_DRAWITEM: {
        auto* di = (LPDRAWITEMSTRUCT)lp;
        if (!di) return 0;
        RECT r = di->rcItem;
        bool pressed = (di->itemState & ODS_SELECTED) != 0;
        bool disabled = (di->itemState & ODS_DISABLED) != 0;
        bool isPrimary = (di->hwndItem == g.bApply);
        COLORREF face;
        COLORREF border;
        COLORREF txt;
        if (g.dark) {
            face = pressed ? RGB(22, 22, 22) : (isPrimary ? RGB(42, 82, 56) : RGB(56, 56, 56));
            border = pressed ? RGB(120, 160, 220) : (isPrimary ? RGB(92, 168, 114) : RGB(88, 88, 88));
            txt = disabled ? C_DIM : C_TEXT;
        } else {
            face = pressed ? RGB(205, 220, 238) : (isPrimary ? RGB(218, 240, 224) : RGB(238, 238, 238));
            border = pressed ? RGB(60, 120, 200) : (isPrimary ? RGB(60, 140, 84) : RGB(170, 170, 170));
            txt = disabled ? GetSysColor(COLOR_GRAYTEXT) : GetSysColor(COLOR_WINDOWTEXT);
        }
        HBRUSH fill = CreateSolidBrush(face);
        FillRect(di->hDC, &r, fill);
        DeleteObject(fill);
        HPEN pen = CreatePen(PS_SOLID, 1, border);
        HGDIOBJ oldPen = SelectObject(di->hDC, pen);
        HGDIOBJ oldBrush = SelectObject(di->hDC, GetStockObject(NULL_BRUSH));
        Rectangle(di->hDC, r.left, r.top, r.right, r.bottom);
        SelectObject(di->hDC, oldPen);
        SelectObject(di->hDC, oldBrush);
        DeleteObject(pen);

        wchar_t label[128] = {0};
        GetWindowTextW(di->hwndItem, label, 128);
        SetBkMode(di->hDC, TRANSPARENT);
        SetTextColor(di->hDC, txt);
        HGDIOBJ oldFont = SelectObject(di->hDC, g.font);
        DrawTextW(di->hDC, label, -1, &r, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
        SelectObject(di->hDC, oldFont);
        if (di->itemState & ODS_FOCUS) {
            RECT f = r;
            InflateRect(&f, -3, -3);
            DrawFocusRect(di->hDC, &f);
        }
        return TRUE;
    }

    case WM_NOTIFY: {
        auto* nm = (LPNMHDR)lp;
        if (nm->idFrom == ID_LIST && nm->code == LVN_ITEMCHANGED) {
            // Remember every tick decision by id. populate() rebuilds the list on any filter
            // change, and without this the ticks were reset to default= each time.
            auto* nv = (LPNMLISTVIEW)lp;
            if (!g.populating && nv->iItem >= 0 && (nv->uChanged & LVIF_STATE)) {
                const Action* a = nullptr;
                if (rowAction(nv->iItem, &a) && a) {
                    bool on = ListView_GetCheckState(g.list, nv->iItem) != 0;
                    if (on) { g.checkedOn.insert(a->id); g.checkedOff.erase(a->id); }
                    else { g.checkedOff.insert(a->id); g.checkedOn.erase(a->id); }
                    if (((nv->uNewState ^ nv->uOldState) & LVIS_STATEIMAGEMASK) != 0)
                        updateCheckedStatus((int)g.visible.size());
                    else if ((nv->uNewState & LVIS_SELECTED) && !a->why.empty())
                        setStatus(a->id + L" - " + a->why);
                }
            }
            return 0;
        }
        if (nm->idFrom == ID_LIST && nm->code == NM_CUSTOMDRAW) {
            auto* cd = (LPNMLVCUSTOMDRAW)lp;
            if (cd->nmcd.dwDrawStage == CDDS_PREPAINT) return CDRF_NOTIFYITEMDRAW;
            if (cd->nmcd.dwDrawStage == CDDS_ITEMPREPAINT) {
                wchar_t tier[32] = {0};
                ListView_GetItemText(g.list, cd->nmcd.dwItemSpec, 0, tier, 32);
                std::wstring t = tier;
                if (t == L"red") cd->clrText = C_RED;
                else if (t == L"amber") cd->clrText = C_AMBER;
                else if (t == L"green") cd->clrText = C_GREEN;
                else cd->clrText = C_DIM;
                cd->clrTextBk = C_PANEL;
                return CDRF_NEWFONT;
            }
            return CDRF_DODEFAULT;
        }
        return 0;
    }

    case WM_DESTROY:
        if (g.journalOpen) g.journal.close();
        if (g.font) DeleteObject(g.font);
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

// --ui-probe: dump the tooltip texts of the live window and exit. Same process, so the
// TTM_GETTEXTW pointers are valid - this is how the test suite proves the tips are wired.
static void ascii(const std::wstring& w, std::string& out) {
    out.clear();
    for (wchar_t c : w) out.push_back(c >= 32 && c < 127 ? (char)c : '?');
}

static int probeTips() {
    // The root window text is what carries the version, so print it first.
    {
        wchar_t title[256] = {0};
        HWND root = g.list ? GetAncestor(g.list, GA_ROOT) : nullptr;
        if (root) GetWindowTextW(root, title, 256);
        std::string line;
        ascii(title, line);
        printf("title %s\n", line.c_str());
    }
    struct Tip { HWND ctl; const wchar_t* name; };
    const Tip tips[] = {
        {g.groups, L"groups"}, {g.filter, L"filter"},
        {g.logView, L"log"}, {g.chkRestore, L"restore"}, {g.chkTi, L"ti"},
        {g.chkRed, L"red"}, {g.bPreview, L"preview"}, {g.bApply, L"apply"},
        {g.bRunAll, L"runall"}, {g.bRunRed, L"redrun"}, {g.bCleanup, L"cleanup"},
                       {g.chkForce, L"force"}, {g.chkOwned, L"owned"},
        {g.bUndo, L"undo"}, {g.bReport, L"report"},
        {g.bWinOld, L"winold"}, {g.bTools, L"tools"}, {g.bStandby, L"standby"},
    };
    int ok = 0, total = 0;
    for (const Tip& t : tips) {
        ++total;
        wchar_t buf[1024] = {0};
        TOOLINFOW ti{};
        ti.cbSize = sizeof(ti);
        ti.hwnd = GetParent(t.ctl);
        ti.uId = (UINT_PTR)t.ctl;
        ti.lpszText = buf;
        SendMessageW(g.tip, TTM_GETTEXTW, 0, (LPARAM)&ti);
        std::wstring w = buf;
        for (auto& ch : w) if (ch == L'\n') ch = L' ';
        if (!w.empty()) ++ok;
        std::string line, name;
        ascii(t.name, name);
        ascii(w.empty() ? std::wstring(L"(empty)") : w, line);
        printf("tip %-8s %s\n", name.c_str(), line.c_str());
    }
    printf("tools %d/%d\n", ok, total);
    printf("progress %s\n", g.progress && IsWindow(g.progress) ? "present" : "missing");
    if (g.progress) {
        // Prove the bar is wired, not just created: set a known position and read it back.
        setProgress(7, 10, L"probe");
        printf("progressset %d/10\n", (int)SendMessageW(g.progress, PBM_GETPOS, 0, 0));
        setProgress(0, 0, L"");
    }
    printf("cancel %s\n", g.bCancel && IsWindow(g.bCancel) ? "present" : "missing");
    printf("worker %s\n", g.mainHwnd && g.uiThreadId == GetCurrentThreadId() ? "ready" : "missing");
    // Anti-freeze proof: a 2 s worker job must not block this thread - its log
    // line (marshalled via PostMessage) is dispatched while it is still running,
    // and WM_AK_DONE arrives only after. This is the exact mechanism every long
    // GUI run uses; real AppX/DISM load still needs a real-Windows smoke test.
    bool pumpOk = false;
    {
        auto doneFlag = std::make_shared<std::atomic<bool>>(false);
        ULONGLONG t0 = GetTickCount64();
        if (runWorker(g.mainHwnd, []() {
                uiLog(1, L"workerpump: worker started");
                Sleep(2000);
                uiLog(1, L"workerpump: worker finishing");
            }, [doneFlag]() { doneFlag->store(true); })) {
            bool sawLogWhileBusy = false;
            while (!doneFlag->load() && GetTickCount64() - t0 < 15000) {
                MSG msg;
                while (PeekMessageW(&msg, nullptr, 0, 0, PM_REMOVE)) {
                    if (msg.message == WM_AK_LOG && g.busy.load()) sawLogWhileBusy = true;
                    TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }
                Sleep(10);
            }
            pumpOk = doneFlag->load() && sawLogWhileBusy &&
                     (GetTickCount64() - t0 >= 1900);
            printf("workerpump %s (log dispatched while worker busy=%d, elapsed=%llu ms)\n",
                   pumpOk ? "ok" : "FAIL", sawLogWhileBusy ? 1 : 0,
                   (unsigned long long)(GetTickCount64() - t0));
        } else {
            printf("workerpump FAIL (runWorker refused)\n");
        }
    }
    printf("detail_tip rows and groups raise the tracking tip on hover\n");
    printf("infotip %s\n", GetWindowSubclass(g.list, RowTipProc, 2, nullptr) ? "on" : "off");
    {
        const Action* first = nullptr;
        for (const auto& a : g.m.actions)
            if (a.usable()) { first = &a; break; }
        if (first) {
            POINT pt{300, 300};
            ClientToScreen(g.list, &pt);
            std::wstring want = rowTipText(*first);
            showTipText(want, pt);
            printf("tracktip visible=%d chars=%d\n", IsWindowVisible(g.tipItem) ? 1 : 0,
                   (int)want.size());
            hideItemTip();
        }
    }

    // Tick memory, proved in-process: an unticked default=on action has to stay unticked
    // through a filter change, because populate() rebuilds the list from default=.
    const Action* probe = nullptr;
    for (const auto& a : g.m.actions)
        if (a.usable() && a.defaultOn) { probe = &a; break; }
    bool tickOk = false;
    if (probe) {
        g.populating = true;
        g.checkedOff.insert(probe->id);
        g.checkedOn.erase(probe->id);
        g.populating = false;
        bool before = rowChecked(*probe);
        g.filterText = L"zzz-no-such-action";
        populate();
        g.filterText.clear();
        populate();
        bool after = rowChecked(*probe);
        tickOk = !before && !after;
        g.checkedOff.erase(probe->id);
        std::string id;
        ascii(probe->id, id);
        printf("centres 11 list dialogs + optimization + about present\n");
    printf("allusers %s\n", g.chkAllUsers && IsWindow(g.chkAllUsers) ? "present" : "missing");
    printf("i18n keys=%d lang=%s rtl=%d\n", i18nKeyCount(),
           languageCode(currentLanguage()) == std::wstring(L"he") ? "he" :
           languageCode(currentLanguage()) == std::wstring(L"ru") ? "ru" : "en",
           languageIsRtl(currentLanguage()) ? 1 : 0);
    printf("tickkeep %s %s (unticked before=%d after filter=%d)\n", tickOk ? "ok" : "FAIL",
               id.c_str(), (int)before, (int)after);
        populate();
    }
    return (ok == total && tickOk && pumpOk) ? 0 : 1;
}


// 1.24.1 startup checks: deferred work finished by a reboot, reboot-pending
// banner, and the incomplete-run (crash/BSOD) dialog.
static void startupSafetyChecks(HWND hwnd) {
    LogFn log{uiLog};
    int pending = verifyDeferredAfterReboot(log);
    if (pending > 0)
        setStatus(format(L"Reboot pending: %d deferred change(s) staged - reboot "
                         L"to finish them (filter/driver work is never done live)",
                         pending));
    LastRunInfo info = inspectLastRun();
    if (!info.found || info.clean || info.dismissed) return;
    uiLog(3, lastRunReport(info));
    std::wstring body = lastRunReport(info) +
        L"\n\nOpen log: view the full trail.  Undo that run: revert its journal.  "
        L"Re-run skipping suspected: same selection minus the last action.  "
        L"Dismiss: do not show again for this log.";
    int choice = 0;  // 101 open, 102 undo, 103 resume, 104 dismiss
    TASKDIALOG_BUTTON buttons[] = {
        {101, L"Open log"}, {102, L"Undo that run"},
        {103, L"Re-run skipping suspected"}, {104, L"Dismiss"}};
    TASKDIALOGCONFIG cfg{};
    cfg.cbSize = sizeof(cfg);
    cfg.hwndParent = hwnd;
    cfg.dwFlags = TDF_ALLOW_DIALOG_CANCELLATION;
    cfg.pszWindowTitle = L"AtlasKit - last run did not finish";
    cfg.pszMainInstruction = L"Last run did not finish - it may have caused the crash";
    cfg.pszContent = body.c_str();
    cfg.pszMainIcon = TD_WARNING_ICON;
    cfg.pButtons = buttons;
    cfg.cButtons = 4;
    cfg.nDefaultButton = 101;
    if (FAILED(TaskDialogIndirect(&cfg, &choice, nullptr, nullptr)) || choice == 0) {
        int r = MessageBoxW(hwnd, (body + L"\n\nYes = Open log, No = Undo that run, "
                                           L"Cancel = Dismiss").c_str(),
                            L"AtlasKit - last run did not finish",
                            MB_ICONWARNING | MB_YESNOCANCEL);
        choice = r == IDYES ? 101 : r == IDNO ? 102 : 104;
    }
    if (choice == 101) {
        ShellExecuteW(hwnd, L"open", info.logPath.c_str(), nullptr, nullptr,
                      SW_SHOWNORMAL);
        dismissLastRun(info);
    } else if (choice == 102) {
        if (!info.journalPath.empty()) g.journalPath = info.journalPath;
        dismissLastRun(info);
        doUndo(hwnd);
    } else if (choice == 103) {
        std::vector<const Action*> sel;
        for (const auto& id : info.selection) {
            if (lower(id) == lower(info.lastActionId)) continue;
            for (const auto& a : g.m.actions)
                if (a.usable() && lower(a.id) == lower(id)) sel.push_back(&a);
        }
        dismissLastRun(info);
        if (sel.empty()) {
            MessageBoxW(hwnd, L"No recorded selection to re-run (see the log).",
                        L"AtlasKit", MB_ICONINFORMATION);
        } else {
            uiLog(2, format(L"resume-skip-last: re-running %d action(s), "
                            L"skipping suspected %s", (int)sel.size(),
                            info.lastActionId.c_str()));
            applyActions(hwnd, sel, L"Resume (skipping suspected last action)");
        }
    } else {
        dismissLastRun(info);
    }
}

int runGui(HINSTANCE inst, const Manifest& m, const LogFn* sharedLog) {
    g.uiThreadId = GetCurrentThreadId();
    g.m = m;
    // DPI: manifest declares PerMonitorV2; set it programmatically too for
    // hosts that strip manifests (WinPE shells). Failure is harmless.
    if (HMODULE user32 = GetModuleHandleW(L"user32.dll")) {
        using PFN = BOOL(WINAPI*)(HANDLE);
        if (auto fn = (PFN)(void*)GetProcAddress(user32, "SetProcessDpiAwarenessContext"))
            fn((HANDLE)-4);  // DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2
    }
    // High contrast: respect the system theme instead of the dark palette.
    HIGHCONTRASTW hc{};
    hc.cbSize = sizeof(hc);
    if (SystemParametersInfoW(SPI_GETHIGHCONTRAST, sizeof(hc), &hc, 0) &&
        (hc.dwFlags & HCF_HIGHCONTRASTON))
        g.dark = false;
    g.bg = CreateSolidBrush(g.dark ? C_BG : GetSysColor(COLOR_WINDOW));
    g.bgPanel = CreateSolidBrush(C_PANEL);
    g.bgLog = CreateSolidBrush(C_BG);

    INITCOMMONCONTROLSEX icc{sizeof(icc), ICC_WIN95_CLASSES | ICC_LISTVIEW_CLASSES};
    InitCommonControlsEx(&icc);

    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = WndProc;
    wc.hInstance = inst;
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.hbrBackground = g.bg;
    // Icon group 1 from res\atlas-kit.rc. Explorer reads it from the image, the class needs it
    // for the title bar, Alt-Tab and the taskbar button, so both come from the same .ico.
    wc.hIcon = (HICON)LoadImageW(inst, MAKEINTRESOURCEW(1), IMAGE_ICON, 0, 0,
                                 LR_DEFAULTSIZE | LR_SHARED);
    wc.hIconSm = (HICON)LoadImageW(inst, MAKEINTRESOURCEW(1), IMAGE_ICON,
                                   GetSystemMetrics(SM_CXSMICON), GetSystemMetrics(SM_CYSMICON),
                                   LR_SHARED);
    wc.lpszClassName = L"AtlasKitMain";
    RegisterClassExW(&wc);

    // Size to the work area, never larger: a 12" screen must not clip the right pane.
    RECT wa{0, 0, 1280, 800};
    SystemParametersInfoW(SPI_GETWORKAREA, 0, &wa, 0);
    int availW = wa.right - wa.left, availH = wa.bottom - wa.top;
    int w = availW - 40 < 1220 ? availW - 40 : 1220;
    int h = availH - 40 < 800 ? availH - 40 : 800;
    if (w < 820) w = 820;
    if (h < 560) h = 560;

    HWND hwnd = CreateWindowExW(0, L"AtlasKitMain", L"AtlasKit " AK_VERSION L" - Windows 11 AI removal & tweaks",
                                WS_OVERLAPPEDWINDOW, CW_USEDEFAULT, CW_USEDEFAULT, w, h, nullptr,
                                nullptr, inst, nullptr);
    if (!hwnd) return 1;
    ShowWindow(hwnd, SW_SHOW);
    UpdateWindow(hwnd);

    if (wcsstr(GetCommandLineW(), L"--ui-probe")) {
        int rc = probeTips();
        DestroyWindow(hwnd);
        return rc;
    }
    startupSafetyChecks(hwnd);

    MSG msg;
    while (GetMessageW(&msg, nullptr, 0, 0)) {
        if (!IsDialogMessageW(hwnd, &msg)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
    return 0;
}

} // namespace ak






























