// CLI surface: same engine as the GUI, so anything provable headlessly is provable in the UI.
#include "atlas.h"
#include "arbitrate.h"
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
#include <shellapi.h>

namespace {
using namespace ak;

bool hasFlag(int argc, wchar_t** argv, const wchar_t* flag) {
    for (int i = 1; i < argc; ++i)
        if (_wcsicmp(argv[i], flag) == 0) return true;
    return false;
}

std::wstring flagValue(int argc, wchar_t** argv, const wchar_t* flag) {
    for (int i = 1; i + 1 < argc; ++i)
        if (_wcsicmp(argv[i], flag) == 0) return argv[i + 1];
    return L"";
}

// Every --group value, in order, with commas treated as separators so both
// "--group a --group b" and "--group a,b" select two groups.
std::vector<std::wstring> flagValues(int argc, wchar_t** argv, const wchar_t* flag) {
    std::vector<std::wstring> out;
    for (int i = 1; i + 1 < argc; ++i) {
        if (_wcsicmp(argv[i], flag) != 0) continue;
        std::wstring v = argv[i + 1], cur;
        for (wchar_t c : v) {
            if (c == L',') {
                if (!trim(cur).empty()) out.push_back(trim(cur));
                cur.clear();
            } else {
                cur += c;
            }
        }
        if (!trim(cur).empty()) out.push_back(trim(cur));
    }
    return out;
}

// includeNonDefault: --all keeps the profile's default= flags, --apply-all ignores them.
// An empty selector list means "no restriction"; otherwise a group id or an action id matches.
std::vector<const Action*> selectActions(const Manifest& m, const std::vector<std::wstring>& groups,
                                         bool includeNonDefault) {
    std::vector<const Action*> out;
    for (const auto& a : m.actions) {
        if (!a.usable()) continue;
        if (!groups.empty()) {
            bool hit = false;
            for (const auto& g : groups)
                if (lower(a.group) == lower(g) || lower(a.id) == lower(g)) { hit = true; break; }
            if (!hit) continue;
        }
        if (!includeNonDefault && !a.defaultOn) continue;
        out.push_back(&a);
    }
    return out;
}

// A misspelled group or action id used to select nothing at all - and --snapshot then
// reported "0 checks, 0 mismatch", which reads as a clean machine for the wrong reason.
// Callers check this before doing anything else.
bool knownSelector(const Manifest& m, const std::wstring& sel) {
    const std::wstring want = lower(sel);
    for (const auto& g : m.groups)
        if (lower(g.id) == want) return true;
    for (const auto& a : m.actions)
        if (lower(a.id) == want) return true;
    return false;
}

// Proves the whole loop in HKCU, where nothing needs administrator rights.
int selftest(const LogFn& log) {
    log.info(L"selftest: registry apply -> verify -> journal -> undo in an HKCU sandbox");
    std::wstring jpath = exeDir() + L"\\selftest-" + nowStamp() + L".tsv";

    Action a;
    a.id = L"selftest.reg";
    a.kind = K_REG;
    a.regPath = L"HKCU\\Software\\AtlasKit\\SelfTest";
    a.regValue = L"Probe";
    a.regType = L"dword";
    a.regData = L"4242";
    a.verify = L"read:4242";
    a.tier = TIER_GREEN;
    a.boot = BOOT_SAFE;

    Journal j;
    if (!j.open(jpath)) {
        log.err(L"selftest: cannot open journal " + jpath);
        return 2;
    }
    Engine e(log);
    std::wstring status;
    bool applied = e.apply(a, j, status);
    j.close();
    log.info(format(L"selftest: apply=%s (%s)", applied ? L"ok" : L"FAIL", status.c_str()));
    if (!applied) return 3;

    std::wstring vst;
    bool verified = e.verify(a, vst);
    log.info(format(L"selftest: verify=%s (%s)", verified ? L"ok" : L"FAIL", vst.c_str()));
    if (!verified) return 4;

    int restored = 0, failed = 0, irr = 0;
    bool undone = e.undo(jpath, restored, failed, irr);
    log.info(format(L"selftest: undo=%s restored=%d failed=%d irreversible=%d",
                    undone ? L"ok" : L"FAIL", restored, failed, irr));

    bool present = false;
    regReadString(a.regPath, a.regValue, present);
    log.info(format(L"selftest: value present after undo = %s (expected False)",
                    present ? L"True" : L"False"));
    if (!undone || present) return 5;

    bool refused = false;
    {
        Action never;
        never.kind = K_REG;
        never.boot = BOOT_NEVER;
        never.tier = TIER_RED;
        never.regPath = a.regPath;
        never.regValue = L"Nope";
        never.regType = L"dword";
        never.regData = L"1";
        Journal j2;
        std::wstring st2;
        refused = !e.apply(never, j2, st2);
    }
    log.info(format(L"selftest: boot=never refused = %s", refused ? L"True (expected)" : L"FAIL"));
    // Leave no half-finished journal behind: the test undid everything already. The undo
    // retires the journal under an undo- prefix, so that name has to go as well.
    dropEmptyJournal(jpath);
    if (!journalIsEmpty(jpath)) DeleteFileW(jpath.c_str());
    {
        size_t slash = jpath.find_last_of(L"\\/");
        std::wstring retired = (slash == std::wstring::npos ? std::wstring() : jpath.substr(0, slash + 1)) +
                               L"undo-" + (slash == std::wstring::npos ? jpath : jpath.substr(slash + 1));
        DeleteFileW(retired.c_str());
    }
    return refused ? 0 : 6;
}


// 1.24.1 hidden self-test: proves the write-ahead log writer, incomplete-run
// inspection and deferred-plan classification against a temp folder WITHOUT
// applying any system change and without admin rights (Wine-provable). It
// never touches the registry, services or drivers.
int selftestLog(const Manifest& m, const LogFn& log) {
    std::wstring dir = exeDir() + L"\\selftest-log-" + nowStamp();
    ensureDir(dir);
    RunLogOptions prev = runLogOptions();
    RunLogOptions lo; lo.logFile = 1; lo.explicitPath = dir + L"\\";
    lo.context = L"selftest-log"; setRunLogOptions(lo);
    Action a; a.id = L"selftest.logprobe"; a.title = L"Log probe";
    a.kind = K_REG; a.regPath = L"HKCU\\Software\\AtlasKit\\SelfTest";
    a.regValue = L"Probe"; a.regType = L"dword"; a.regData = L"1";
    a.tier = TIER_GREEN; a.boot = BOOT_SAFE;
    Action b; b.id = L"selftest.filterprobe"; b.title = L"Filter probe";
    b.kind = K_SVC; b.svcName = L"WdFilter"; b.svcStart = L"disabled";
    b.tier = TIER_RED; b.boot = BOOT_RISKY;
    std::vector<const Action*> sel = {&a, &b};
    std::wstring logPath;
    {
        VerboseRun vr;
        vr.beginEx(false, 2, log, dir, L"selftest-log", dir + L"\\journal.tsv", sel, true);
        logPath = vr.teePath();
        vr.actionStart(a, 1); vr.actionDone(a, true, 3, L"probe");
        vr.actionStart(b, 2); vr.actionDone(b, true, 4, L"probe");
        vr.summary(2, 0, 0, false);
    }
    setRunLogOptions(prev);
    auto slurp = [](const std::wstring& path) {
        HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                               OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (h == INVALID_HANDLE_VALUE) return std::string();
        LARGE_INTEGER sz{}; GetFileSizeEx(h, &sz);
        std::string buf((size_t)sz.QuadPart, '\0'); DWORD got = 0;
        ReadFile(h, buf.empty() ? nullptr : &buf[0], (DWORD)buf.size(), &got, nullptr);
        CloseHandle(h); buf.resize(got); return buf;
    };
    std::string body = slurp(logPath);
    bool hasStart = body.find("START 1/2 id=selftest.logprobe") != std::string::npos;
    bool hasDone = body.find("DONE 2/2 id=selftest.filterprobe") != std::string::npos;
    bool hasClean = body.find("CLEAN EXIT") != std::string::npos;
    log.info(format(L"selftest-log: log=%s START=%s DONE=%s CLEAN EXIT=%s",
                    logPath.c_str(), hasStart ? L"ok" : L"FAIL",
                    hasDone ? L"ok" : L"FAIL", hasClean ? L"ok" : L"FAIL"));
    if (!hasStart || !hasDone || !hasClean) return 3;
    // Truncated copy (footer + last DONE removed = BSOD mid-action shape).
    std::string trunc = body;
    size_t cut = trunc.find("DONE 2/2");
    if (cut != std::string::npos) {
        size_t ls = trunc.rfind('\n', cut);
        trunc.resize(ls == std::string::npos ? cut : ls + 1);
    }
    std::wstring truncPath = dir + L"\\atlaskit-truncated.log";
    HANDLE h = CreateFileW(truncPath.c_str(), GENERIC_WRITE, 0, nullptr,
                           CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return 4;
    DWORD wrote = 0; WriteFile(h, trunc.data(), (DWORD)trunc.size(), &wrote, nullptr);
    FlushFileBuffers(h); CloseHandle(h);
    LastRunInfo info = inspectLastRun(truncPath);
    bool named = info.found && !info.clean &&
                 info.lastActionId == L"selftest.filterprobe";
    log.info(format(L"selftest-log: truncated log incomplete=%s last action=%s (%s)",
                    named ? L"ok" : L"FAIL", info.lastActionId.c_str(),
                    info.lastTarget.c_str()));
    if (!named) return 5;
    // Deferred classification over the whole manifest (plan only, no staging).
    std::vector<const Action*> all;
    for (const auto& x : m.actions) if (x.usable()) all.push_back(&x);
    int risky = 0;
    for (const Action* x : all) if (bsodRiskyAction(*x)) ++risky;
    log.info(format(L"selftest-log: manifest audit bsod-risky=%d deferred=%d "
                    L"cannot-defer=%d of %d usable actions",
                    risky, deferredCount(all), cannotDeferCount(all),
                    (int)all.size()));
    std::wstring plan = deferredPlanText(sel);
    log.info(L"selftest-log: deferred plan for probe selection:\n" +
             (plan.empty() ? std::wstring(L"(empty)") : plan));
    log.info(L"selftest-log: OK (no system change was applied)");
    return 0;
}

void printReport(const Manifest& m, const LogFn& log) {
    int green = 0, amber = 0, red = 0, never = 0, dropped = 0;
    for (const auto& a : m.actions) {
        if (!a.dropped.empty()) { dropped++; continue; }
        if (a.boot == BOOT_NEVER) never++;
        if (a.tier == TIER_GREEN) green++;
        else if (a.tier == TIER_AMBER) amber++;
        else red++;
    }
    log.info(format(L"actions: %d green / %d amber / %d red, %d boot=never (refused), %d dropped",
                    green, amber, red, never, dropped));
    log.info(format(L"AtlasKit %s (%s)", AK_VERSION, (int)sizeof(void*) == 8 ? L"x64" : L"x86"));
    log.info(format(L"groups: %d, admin: %s", (int)m.groups.size(), isAdmin() ? L"yes" : L"NO"));
    log.info(format(L"settings: %s (restorePoint=%s)", settingsPath().c_str(),
                    settingGet(L"restorePoint", L"on").c_str()));
    Engine e(log);
    std::wstring detail;
    bool re = e.winReAvailable(detail);
    log.info(format(L"Windows Recovery Environment: %s", re ? L"available" : L"NOT available"));
}

// Shared tail of --apply / --apply-all: journal, restore point, loop, summary.
int runApply(const std::vector<const Action*>& selIn, bool dry, bool expert, bool wantPoint,
             bool wantTi, bool assumeYes, bool verbose, Engine& e, const LogFn& log) {
    // 1.24.1 BSOD audit: driver/filter/boot-class actions run LAST, behind a
    // flushed checkpoint, so everything else is journalled + logged first.
    std::vector<const Action*> sel = selIn;
    int riskyCount = orderRiskyLast(sel);
    if (riskyCount > 0) {
        log.warn(format(L"BSOD-risk audit: %d action(s) are driver/filter/boot-class "
                        L"(0x7E SYSTEM_THREAD_EXCEPTION_NOT_HANDLED class) - they run "
                        L"LAST, after a flushed log checkpoint:", riskyCount));
        int shown = 0;
        for (const Action* a : sel) {
            std::wstring why;
            if (!bsodRiskyAction(*a, &why)) continue;
            if (++shown <= 12)
                log.warn(format(L"  risky %-34s %s", a->id.c_str(), why.c_str()));
        }
        if (riskyCount > 12) log.warn(format(L"  ...and %d more", riskyCount - 12));
        log.warn(L"  A restore point is strongly recommended before this batch; "
                 L"the write-ahead log names each one before it runs.");
    }
    int okCount = 0, failCount = 0, skipCount = 0, notUndoableDone = 0;
    // Say out loud what the red ones do, and make the unrecoverable ones a separate decision.
    for (const Action* a : sel) {
        if (a->tier != TIER_RED || a->boot == BOOT_NEVER) continue;
        if (!expert) continue;
        log.warn(format(L"RED  %-34s %s", a->id.c_str(),
                        a->why.empty() ? a->title.c_str() : a->why.c_str()));
        if (needsYesGate(*a) && !assumeYes)
            log.warn(iStartsWith(a->id, L"bitlocker.")
                         ? L"     needs --yes: back up the recovery key first "
                           L"(manage-bde -protectors -get C:) — an encrypted volume without it is "
                           L"unrecoverable"
                         : L"     needs --yes: this changes the boot store — on a BitLocker "
                           L"volume the next boot asks for the recovery key, and a wrong boot "
                           L"entry means a rescue disk");
    }

    if (dry) {
        int plain = 0;
        for (const Action* a : sel) {
            if (a->boot == BOOT_NEVER) {
                log.warn(format(L"SKIP %-34s boot=never — refused by policy", a->id.c_str()));
                ++skipCount;
                continue;
            }
            if (a->tier == TIER_RED && !expert) {
                log.warn(format(L"SKIP %-34s tier=red needs --include-red", a->id.c_str()));
                ++skipCount;
                continue;
            }
            if (needsYesGate(*a) && !assumeYes) {
                log.warn(format(L"SKIP %-34s %s needs --yes", a->id.c_str(),
                                iStartsWith(a->id, L"bitlocker.") ? L"BitLocker" : L"BCD"));
                ++skipCount;
                continue;
            }
            log.info(format(L"%s  [%s/%s]\n  %s", a->id.c_str(), tierName(a->tier), bootName(a->boot),
                            e.preview(*a).c_str()));
            if (verbose)
                log.info(format(L"     [v] default=%s verify=%s", a->defaultOn ? L"on" : L"off",
                                a->verify.empty() ? L"none" : a->verify.c_str()));
            if (!isUndoable(*a)) ++plain;
        }
        log.info(format(L"dry-run: %d previewed, %d skipped", (int)sel.size() - skipCount, skipCount));
        {
            std::wstring plan = deferredPlanText(sel);
            if (!plan.empty()) log.info(plan);
            int cannot = cannotDeferCount(sel);
            if (cannot > 0)
                log.warn(format(L"%d action(s) CANNOT be deferred to reboot "
                                L"(live driver/memory commands) - they need "
                                L"explicit --yes confirmation and run live", cannot));
        }
        if (runLogWanted(riskyCount > 0))
            log.info(L"log file (real run): " + plannedRunLogPath() +
                     L" - write-ahead START/DONE per action, flushed; --no-log turns it off");
        if (plain)
            log.warn(format(L"%d of those cannot be undone (command/removal only) - see the '! NOT undoable' lines", plain));
        return 0;
    }

    if (!isAdmin()) {
        log.err(L"apply needs administrator rights (right-click > Run as administrator, or use the GUI)");
        return 2;
    }

    std::wstring jdir = dataDir() + L"\\journal";
    ensureDir(jdir);
    std::wstring jpath = newJournalPath(jdir);
    Journal j;
    if (!j.open(jpath)) {
        log.err(L"cannot create journal: " + jpath);
        return 2;
    }
    log.info(L"journal: " + jpath);

    int total = 0;
    for (const Action* a : sel) {
        bool skipId = false;
        for (const auto& s : runLogOptions().skipIds)
            if (lower(s) == lower(a->id)) skipId = true;
        if (!skipId && a->boot != BOOT_NEVER && !(a->tier == TIER_RED && !expert) &&
            !(needsYesGate(*a) && !assumeYes))
            ++total;
    }
    bool anyRed = false;
    for (const Action* a : sel) if (a->tier == TIER_RED) anyRed = true;
    // Write-ahead log opens BEFORE the restore point / TI / any action, so
    // even a crash in those steps leaves a header naming the run.
    VerboseRun vrun;
    vrun.beginEx(verbose, total, log, jdir, L"apply", jpath, sel,
                 riskyCount > 0 || anyRed,
                 format(L"restorePoint=%s riskyActions=%d",
                        wantPoint ? L"requested" : L"skipped-by-user", riskyCount));
    if (!vrun.teePath().empty()) log.info(L"log file: " + vrun.teePath());
    else log.warn(L"log file: OFF (--no-log) - no crash trail for this run");

    bool rpOk = false;
    if (wantPoint) {
        vrun.stepStart(L"restore-point", L"Create System Restore point", L"VSS");
        ULONGLONG rpStart = GetTickCount64();
        rpOk = e.createRestorePoint(L"AtlasKit: before applying tweaks");
        vrun.stepDone(L"restore-point", rpOk, GetTickCount64() - rpStart,
                      rpOk ? L"created" : L"FAILED - System Restore may be off");
        bool hasRisky = false;
        for (const Action* a : sel)
            if (a->boot == BOOT_RISKY || iStartsWith(a->id, L"bcd.")) { hasRisky = true; break; }
        if (hasRisky) {
            log.info(L"pre-risky safety backup: exporting BCD & key registry subtrees...");
            createSafetyBackup(L"", false, log);
        }
        if (!rpOk && riskyCount > 0 && !assumeYes) {
            log.err(L"restore point FAILED and this run contains BSOD-risk "
                    L"driver/filter/boot actions - refusing to apply them without "
                    L"a restore point. Fix System Restore, or re-run with --yes "
                    L"to accept the risk, or --no-restore-point to skip the point "
                    L"deliberately. Nothing was applied.");
            vrun.summary(0, 0, (int)sel.size(), false);
            j.close();
            dropEmptyJournal(jpath);
            return 3;
        }
        if (!rpOk && riskyCount > 0)
            log.warn(L"restore point failed but --yes given: proceeding into the "
                     L"BSOD-risk batch WITHOUT a restore point");
    } else {
        log.warn(L"restore point skipped (--no-restore-point or restorePoint=off) — "
                 L"the journal still records every change");
        if (riskyCount > 0)
            log.warn(L"WARNING: BSOD-risk driver/filter/boot actions will run with "
                     L"NO restore point (your explicit choice). The log file is "
                     L"the trail if it blue-screens.");
        vrun.note(L"restore point skipped by user");
    }

    // Borrow TrustedInstaller only for the mutation phase: the journal and the restore
    // point must be created with the administrator token.
    bool tiHeld = false;
    if (wantTi) {
        std::wstring detail;
        if (acquireTrustedInstaller(detail)) {
            tiHeld = true;
            log.info(L"running as TrustedInstaller: " + detail);
        } else {
            log.warn(L"TrustedInstaller unavailable (" + detail + L") — continuing as administrator; protected keys fall back to taking ownership");
        }
    }

    // Non-undoable actions are allowed on purpose (some tweaks only exist as a command),
    // but the user gets told exactly which ones will not come back with --undo.
    int notUndoableSel = 0;
    for (const Action* a : sel)
        if (!isUndoable(*a)) ++notUndoableSel;
    if (notUndoableSel)
        log.warn(format(L"%d of %d selected actions cannot be fully undone - the journal logs them, "
                        L"--undo restores what it can", notUndoableSel, (int)sel.size()));

    // --verbose: one line of detail per action and a progress bar. The bar is drawn only on a
    // console (carriage returns in a redirected log are unreadable), so a scheduled task or the
    // test harness gets one plain line per 10% instead.
    // The denominator is the work that will actually run, the same rule the GUI bar uses. Using
    // sel.size() meant a pass with skipped actions stopped at 4/8 and never filled.
    int step = 0;
    int lastBand = -1;
    bool cancelled = false;
    bool stage2CheckpointDone = false;
    bool riskyCheckpointDone = false;
    ULONGLONG runStart = GetTickCount64();
    DWORD cmode = 0;
    const bool barOnConsole = verbose && GetConsoleMode(GetStdHandle(STD_OUTPUT_HANDLE), &cmode);
    // A log line printed while the bar is on screen would start in the middle of it, so the bar
    // is rubbed out before anything is logged and drawn again after the action.
    auto clearBar = [&]() {
        if (!barOnConsole) return;
        fwprintf(stdout, L"\r%-79ls\r", L"");
        fflush(stdout);
    };
    auto progress = [&](int done) {
        if (!verbose || total <= 0) return;
        int pct = (int)((long long)done * 100 / total);
        if (barOnConsole) {
            std::wstring row = L"[";
            int fill = (int)((long long)done * 28 / total);
            for (int i = 0; i < 28; ++i) row += (i < fill ? L'#' : L'.');
            row += format(L"] %d/%d (%d%%)", done, total, pct);
            fwprintf(stdout, L"\r%-79ls", row.c_str());
            fflush(stdout);
        } else if (pct / 10 != lastBand) {
            lastBand = pct / 10;
            log.info(format(L"progress %d/%d (%d%%)", done, total, pct));
        }
    };

    for (const Action* a : sel) {
        clearBar();
        if (cancelRequested()) {
            cancelled = true;
            skipCount += (int)sel.size() - (okCount + failCount + skipCount);
            log.warn(L"cancelled (Ctrl+C) - stopping cleanly between actions; "
                     L"the journal is valid and --undo reverts this partial run");
            break;
        }
        {
            bool skipId = false;
            for (const auto& s : runLogOptions().skipIds)
                if (lower(s) == lower(a->id)) skipId = true;
            if (skipId) {
                log.warn(format(L"SKIP %-34s --skip-action / resume-skip-last", a->id.c_str()));
                vrun.note(L"skipped by --skip-action: " + a->id);
                ++skipCount;
                continue;
            }
        }
        if (a->boot == BOOT_NEVER) { log.warn(format(L"SKIP %-34s boot=never", a->id.c_str())); ++skipCount; continue; }
        if (a->tier == TIER_RED && !expert) { log.warn(format(L"SKIP %-34s tier=red needs --include-red", a->id.c_str())); ++skipCount; continue; }
        if (needsYesGate(*a) && !assumeYes) {
            log.warn(format(L"SKIP %-34s %s needs --yes (%s)", a->id.c_str(),
                            iStartsWith(a->id, L"bitlocker.") ? L"BitLocker" : L"BCD",
                            iStartsWith(a->id, L"bitlocker.")
                                ? L"recovery key backed up?"
                                : L"boot store change — recovery key and a rescue disk ready?"));
            ++skipCount;
            continue;
        }
        if (deferClass(*a) == DEFER_CANNOT && !assumeYes) {
            log.warn(format(L"SKIP %-34s cannot defer to reboot (live driver/"
                            L"memory command) - needs explicit --yes", a->id.c_str()));
            ++skipCount;
            continue;
        }
        if (a->boot == BOOT_RISKY) {
            std::wstring d;
            if (!e.winReAvailable(d)) {
                log.warn(format(L"SKIP %-34s boot=risky and WinRE unavailable", a->id.c_str()));
                ++skipCount;
                continue;
            }
        }
        if (!stage2CheckpointDone && (deferClass(*a) != DEFER_LIVE || bsodRiskyAction(*a))) {
            stage2CheckpointDone = true;
            j.flush();
            vrun.checkpoint(format(
                L"Stage 1 complete (%d non-BSOD live action(s) applied) - "
                L"staging post-reboot Stage 2 batch (reboot finishes deferred removals/actions)",
                okCount));
        }
        if (!riskyCheckpointDone && bsodRiskyAction(*a)) {
            riskyCheckpointDone = true;
            j.flush();
            vrun.checkpoint(format(
                L"entering post-reboot/driver-adjacent Stage 2 batch (%d action(s)) "
                L"- journal flushed, log flushed, restore point %s",
                riskyCount, rpOk ? L"created" : L"NOT created"));
        }
        // Read the link state before the action runs: afterwards the path is gone.
        bool linkTarget = targetIsLink(*a);
        std::wstring st;
        ULONGLONG actionStart = GetTickCount64();
        clearBar();
        vrun.actionStart(*a, step + 1);
        bool ok = applyOrStageDeferred(e, *a, j, jpath, st);
        ULONGLONG took = GetTickCount64() - actionStart;
        if (ok) {
            ++okCount;
            if (!isUndoable(*a)) ++notUndoableDone;
            std::wstring note = undoNote(*a, linkTarget);
            log.info(format(L"OK   %-34s%-17s %s", a->id.c_str(),
                            note.empty() ? L"" : (L"(" + note + L")").c_str(), st.c_str()));
        } else {
            ++failCount;
            log.err(format(L"FAIL %-34s %s", a->id.c_str(), st.c_str()));
        }
        clearBar();
        vrun.actionDone(*a, ok, took, st);
        progress(++step);
        yieldBetweenActions(); // keep the machine usable during long runs
    }
    progress(total); // a boot=risky skip can leave step short; the pass is still over
    clearBar();
    vrun.summary(okCount, failCount, skipCount, cancelled);
    if (verbose)
        log.info(format(L"elapsed: %llu ms for %d action(s) (%llu ms each on average)",
                        GetTickCount64() - runStart, total,
                        total ? (GetTickCount64() - runStart) / (ULONGLONG)total : 0));
    j.close();
    if (tiHeld) {
        releaseTrustedInstaller();
        log.info(L"reverted to the administrator token");
    }
    if (dropEmptyJournal(jpath))
        log.info(L"nothing was journalled — empty journal removed, 'undo last run' still points at the previous run");
    {
        auto pending = deferredEntries();
        if (!pending.empty())
            log.warn(format(L"Reboot pending: %d deferred change(s) staged - "
                            L"reboot to finish them; running drivers/filters "
                            L"untouched until then (--deferred list, "
                            L"--deferred cancel to undo staging)",
                            (int)pending.size()));
    }
    if (okCount > 0) broadcastShellRefresh(true, &log);
    log.info(format(L"applied=%d failed=%d skipped=%d%s", okCount, failCount, skipCount,
                    cancelled ? L" (CANCELLED - partial run, journal is undoable)" : L""));
    if (notUndoableDone)
        log.warn(format(L"%d of the applied changes cannot be fully undone (folders come back "
                        L"empty, links are gone) - the log says which", notUndoableDone));
    return (failCount == 0 && !cancelled) ? 0 : 3;
}

// --cleanup: services that are already Disabled get removed, and their binaries with them
// unless --keep-service-files is given. Windows-owned binaries need --delete-system-files.
// Whatever still holds a binary open is reported, and --close-lockers / --force-close deal
// with it; a file that stays locked is queued for deletion at the next boot.
int runCleanup(bool dry, const CleanupOptions& opt, bool wantPoint, bool wantTi, bool verbose,
               Engine& e, const LogFn& log) {
    std::vector<DisabledService> items;
    std::wstring status;
    if (!listDisabledServices(items, status)) {
        log.err(status);
        return 2;
    }
    if (items.empty()) {
        log.info(L"cleanup: no services are in the Disabled state — nothing to remove");
        return 0;
    }

    int files_removable = 0, files_held = 0;
    std::vector<std::wstring> targets;
    for (const DisabledService& d : items) {
        bool del = d.fileExists && !d.fileBusy &&
                   (opt.files == CLEANUP_FILES_ALL ||
                    (opt.files == CLEANUP_FILES_SAFE && !d.systemFile));
        if (del) ++files_removable;
        else if (d.fileExists) ++files_held;
        if (del) targets.push_back(d.imageFile);
        log.info(format(L"%-32s %s%s", d.name.c_str(),
                        d.imageFile.empty() ? L"(no binary path)" : d.imageFile.c_str(),
                        d.fileBusy ? L"  [shared, kept]"
                                   : (del ? L"  [delete]" : (d.fileExists ? L"  [kept]" : L"  [binary gone]"))));
    }

    // Who is holding those binaries? Named up front, because closing an app is the user's
    // call, not something a delete should do behind their back.
    std::vector<Locker> lockers;
    std::wstring lockStatus;
    if (!targets.empty() && findLockers(targets, lockers, lockStatus) && !lockers.empty()) {
        for (const Locker& l : lockers) {
            bool refused = false;
            std::wstring exe = lower(l.exe);
            (void)exe;
            log.info(format(L"cleanup: %s (pid %lu)%s holds one of those files%s",
                            (l.app.empty() ? l.exe : l.app).c_str(), l.pid,
                            l.critical ? L" [system process]" : L"",
                            refused ? L"" : L""));
        }
        if (!opt.closeLockers && !opt.forceClose)
            log.warn(L"cleanup: those hold their file open — add --close-lockers (ask) or "
                     L"--force-close (terminate) to delete the files anyway");
        else if (!opt.forceClose)
            log.info(L"cleanup: they will be asked to close; add --force-close to terminate "
                     L"whatever refuses");
        else
            log.info(L"cleanup: they will be asked to close, then terminated if they refuse");
    }

    log.info(format(L"cleanup: %d disabled service(s), %d binary file(s) %s, %d kept",
                    (int)items.size(), files_removable, dry ? L"would be removed" : L"to remove",
                    files_held));
    if (files_removable == 0 && files_held > 0)
        log.info(L"cleanup: Windows-owned binaries are held back — add --delete-system-files to "
                 L"remove them too");
    if (opt.deferReboot)
        log.info(L"cleanup: a file that stays locked is queued for deletion at the next reboot "
                 L"(--no-reboot-delete turns that off)");

    if (dry) {
        for (const DisabledService& d : items)
            log.info(format(L"DRY  service %-28s delete", d.name.c_str()));
        return 0;
    }
    if (!isAdmin()) {
        log.err(L"cleanup needs administrator rights");
        return 2;
    }

    std::wstring jdir = dataDir() + L"\\journal";
    ensureDir(jdir);
    std::wstring jpath = newJournalPath(jdir);
    Journal j;
    if (!j.open(jpath)) {
        log.err(L"cannot create journal: " + jpath);
        return 2;
    }
    log.info(L"journal: " + jpath);
    if (wantPoint) e.createRestorePoint(L"AtlasKit: before removing disabled services");

    bool tiHeld = false;
    if (wantTi) {
        std::wstring detail;
        if (acquireTrustedInstaller(detail)) {
            tiHeld = true;
            log.info(L"running as TrustedInstaller: " + detail);
        } else {
            log.warn(L"TrustedInstaller unavailable (" + detail + L") — continuing as administrator; protected keys fall back to taking ownership");
        }
    }

    CleanupStats st;
    VerboseRun vrun;
    vrun.beginEx(verbose, (int)items.size(), log, jdir, L"cleanup", jpath, {},
                 true, L"service deletion is driver/filter-adjacent (0x7E class)");
    if (!vrun.teePath().empty()) log.info(L"log file: " + vrun.teePath());
    int lastPercent = -1;
    e.deleteDisabledServices(j, opt, st, [&](int done, int total) {
        if (!verbose || total <= 0) return;
        int pct = done * 100 / total;
        // lastPercent starts at -1; -1/10 is 0 in C++, which used to swallow the first band.
        if (lastPercent >= 0 && pct / 10 == lastPercent / 10) return;
        lastPercent = pct;
        log.info(format(L"cleanup progress %d/%d (%d%%)", done, total, pct));
    });
    j.close();
    if (tiHeld) {
        releaseTrustedInstaller();
        log.info(L"reverted to the administrator token");
    }
    vrun.summary(st.deleted, st.failed, st.skipped, cancelRequested());
    log.info(format(L"cleanup done: services removed=%d failed=%d skipped=%d, files deleted=%d "
                    L"kept=%d locked=%d deferred=%d, processes closed=%d",
                    st.deleted, st.failed, st.skipped, st.filesDeleted, st.filesKept,
                    st.filesLocked, st.filesDeferred, st.lockersClosed));
    return st.failed == 0 ? 0 : 3;
}

// --cleanup-records: the repair half of --cleanup on its own. A Disabled service whose binary is
// gone can never start, and Windows writes some of those records back after the binary was
// deleted, so this is the one step that can be run again and again without touching a service
// that still works.
int runCleanupRecords(bool dry, const LogFn& log) {
    CleanupStats st;
    if (dry) {
        Journal j; // never opened: a dry run writes nothing
        if (repairDeadRecords(j, st, log, true) < 0) return 2;
        return 0;
    }
    if (!isAdmin()) {
        log.err(L"--cleanup-records needs administrator rights");
        return 2;
    }
    std::wstring jdir = dataDir() + L"\\journal";
    ensureDir(jdir);
    std::wstring jpath = newJournalPath(jdir);
    Journal j;
    if (!j.open(jpath)) {
        log.err(L"cannot create journal: " + jpath);
        return 2;
    }
    log.info(L"journal: " + jpath);
    int gone = repairDeadRecords(j, st, log, false);
    j.close();
    if (gone < 0) return 2;
    if (gone == 0) log.info(L"records: no dead service records - nothing to do");
    return 0;
}

} // namespace
namespace ak {
// --hold-file <path> <seconds>: the child side of --locktest. It opens the file with no
// sharing, so it is a genuine locker, and goes away by itself.
static int holdFile(const std::wstring& path, int seconds) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, 0, nullptr, OPEN_EXISTING,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return 1;
    Sleep((DWORD)(seconds > 0 ? seconds * 1000 : 10000));
    CloseHandle(h);
    return 0;
}

static BOOL WINAPI cliCtrlHandler(DWORD type) {
    if (type == CTRL_C_EVENT || type == CTRL_BREAK_EVENT) {
        requestCancel();
        return TRUE; // loops stop cleanly between actions; journal stays valid
    }
    return FALSE;
}

int runCli(int argc, wchar_t** argv, const Manifest& m, const LogFn& log) {
    // Automation switches /clean and /kill (Win10Tweaker-style): normalize slash
    // tokens to --flags BEFORE validation. An unknown slash token used to be
    // silently ignored and fall through to the default apply path.
    static std::vector<std::wstring> argStore;
    static std::vector<wchar_t*> argPtrs;
    argStore.clear(); argPtrs.clear();
    for (int i = 0; i < argc; ++i) {
        std::wstring t = argv[i];
        if (i > 0 && t.size() > 1 && t[0] == L'/' &&
            t.find(L'\\') == std::wstring::npos && t.find(L':') == std::wstring::npos)
            t = L"--" + t.substr(1);
        argStore.push_back(t);
    }
    for (auto& t : argStore) argPtrs.push_back(t.data());
    argc = (int)argPtrs.size();
    argv = argPtrs.data();
    clearCancel();
    SetConsoleCtrlHandler(cliCtrlHandler, TRUE);
    lowerThreadPriority(); // CLI runs must not saturate the machine either
    bool dry = hasFlag(argc, argv, L"--dry-run");
    bool verbose = hasFlag(argc, argv, L"--verbose");
    // 1.24.1 write-ahead log file (BSOD trail). --log / --log-file [PATH]
    // force it on, --no-log forces it off, otherwise auto: saved preference
    // (default on), always on for red/risky/preset runs.
    {
        RunLogOptions lo;
        if (hasFlag(argc, argv, L"--no-log")) lo.logFile = 0;
        if (hasFlag(argc, argv, L"--log")) lo.logFile = 1;
        if (hasFlag(argc, argv, L"--log-file")) {
            lo.logFile = 1;
            std::wstring v = flagValue(argc, argv, L"--log-file");
            if (!v.empty() && v[0] != L'-') lo.explicitPath = v;
        }
        lo.skipIds = flagValues(argc, argv, L"--skip-action");
        setRunLogOptions(lo);
    }
    // Red-tier actions run only on an explicit opt-in: --include-red (--expert is the old
    // spelling, kept so existing scripts keep working). Without a flag the saved preference
    // from the GUI checkbox decides, which is what makes "Run everything" an opt-in there.
    bool redFlag = hasFlag(argc, argv, L"--include-red") || hasFlag(argc, argv, L"--expert");
    bool redFromSettings = false;
    bool expert = redFlag;
    if (!redFlag && lower(settingGet(L"includeRed", L"off")) == L"on") {
        expert = true;
        redFromSettings = true;
    }
    bool wantAll = hasFlag(argc, argv, L"--all");
    bool applyAll = hasFlag(argc, argv, L"--apply-all") || hasFlag(argc, argv, L"--everything");
    bool wantTi = hasFlag(argc, argv, L"--ti") || hasFlag(argc, argv, L"--trustedinstaller");
    bool wantCleanup = hasFlag(argc, argv, L"--cleanup");
    // The hard stop for changes that cannot be walked back (BitLocker today). Scripts opt in
    // with --yes; a human in the GUI gets a Yes/No dialog instead.
    bool assumeYes = hasFlag(argc, argv, L"--yes") || hasFlag(argc, argv, L"-y");
    CleanupOptions cleanupOpt;
    // --keep-service-files and --delete-system-files contradict each other; silently letting
    // the later one win made "--cleanup --keep-service-files --delete-system-files" delete
    // binaries the caller had just asked to keep.
    bool keepFiles = hasFlag(argc, argv, L"--keep-service-files");
    bool allFiles = hasFlag(argc, argv, L"--delete-system-files");
    if (keepFiles && allFiles) {
        log.err(L"--keep-service-files and --delete-system-files contradict each other "
                L"(pick one; nothing was done)");
        return 2;
    }
    if (keepFiles) cleanupOpt.files = CLEANUP_SERVICES_ONLY;
    if (allFiles) cleanupOpt.files = CLEANUP_FILES_ALL;
    // Force-closing an application is a bigger step than deleting a service, so it is its own
    // switch and the preview always names the processes it would close.
    cleanupOpt.forceClose = hasFlag(argc, argv, L"--force-close");
    cleanupOpt.closeLockers = cleanupOpt.forceClose || hasFlag(argc, argv, L"--close-lockers");
    cleanupOpt.deferReboot = !hasFlag(argc, argv, L"--no-reboot-delete");
    if (hasFlag(argc, argv, L"--no-reboot-delete") && allFiles)
        log.warn(L"--no-reboot-delete: a Windows-owned binary that stays locked is left in place");
    std::vector<std::wstring> groups = flagValues(argc, argv, L"--group");
    if (hasFlag(argc, argv, L"--disable-wrp")) groups.push_back(L"wrp");
    if (hasFlag(argc, argv, L"--disable-wfp")) {
        groups.push_back(L"wfp");
        groups.push_back(L"firewall.svc.bfe");
    }
    if (hasFlag(argc, argv, L"--disable-firewall")) groups.push_back(L"firewall");

    // Refuse unknown flags before anything runs. A typo used to fall through to the apply
    // path and run the default set -- "--status" did exactly that once. Now an unrecognised
    // token is an error and nothing is touched.
    {
        static const wchar_t* kKnown[] = {
            L"--all", L"--all-apps", L"--apply", L"--apply-all", L"--cleanup", L"--cleanup-records",
            L"--clear-standby", L"--close-lockers",
            L"--delete-system-files", L"--diagnose",
            L"--dio-8dot3", L"--dio-ahci-lpm", L"--dio-cloud-filters", L"--dio-compression",
            L"--autoruns", L"--backup-safety", L"--check-spying", L"--clean-caches", L"--dism-cleanup",
            L"--etw-disable-all", L"--eventlog-disable",
            L"--gpu-audit", L"--include-ubpm", L"--latency-audit", L"--net-audit", L"--net-bench",
            L"--power-audit", L"--power-restore", L"--power-tune", L"--privacy-verify", L"--reapply-drifted",
            L"--telemetry-audit", L"--telemetry-nuke", L"--trigger-list", L"--trigger-watch",
            L"--dio-defender", L"--dio-defrag-task", L"--dio-diskperf", L"--dio-encryption",
            L"--dio-hags", L"--dio-irq-affinity", L"--dio-last-access", L"--dio-lock-memory",
            L"--dio-manage-volume", L"--dio-mem-compression", L"--dio-msi-mode", L"--dio-nic-latency",
            L"--dio-no-flush", L"--dio-ntfs-mem-mft", L"--dio-nvme-idle", L"--dio-paging-exec",
            L"--dio-pcie-aspm", L"--dio-rsc", L"--dio-rss", L"--dio-smb", L"--dio-sysmain",
            L"--dio-trim", L"--dio-usb-power", L"--dio-usn-journal", L"--dio-vss",
            L"--dio-write-cache", L"--dio-wsearch",
            L"--directio-apply", L"--directio-audit", L"--directio-bench", L"--directio-bypass",
            L"--directio-max", L"--directio-pci", L"--directio-recommended", L"--directio-restore",
            L"--directio-status", L"--directio-trim",
            L"--disable-firewall", L"--disable-restore",
            L"--disable-wfp", L"--disable-wrp", L"--drift-check",
            L"--dry-run", L"--enable-restore", L"--everything", L"--expert", L"--force-close",
            L"--help", L"--history", L"--hold-file", L"--hwscan", L"--include-red", L"--json",
            L"--keep-service-files", L"--list", L"--locktest", L"--no-audit", L"--no-reboot-delete",
            L"--no-restore-point", L"--recommend", L"--report", L"--restore-point", L"--score",
            L"--selftest", L"--selftest-log", L"--snapshot", L"--soldier", L"--status", L"--ti",
            L"--trustedinstaller", L"--ui-plan", L"--ui-probe", L"--undo", L"--verbose",
            L"--version", L"--winold-fix-acl", L"--winold-restore", L"--winold-scan", L"--yes",
            L"--wu-cleanup", L"--dup-drivers", L"--hardlink-dupes", L"--ram-trim", L"--gpedit-home",
            L"--apps-list", L"--store-recovery", L"--cleanup-scan", L"--reg-orphans",
            L"--svc-auto", L"--context-menu", L"--ram-watch-loop", L"--clean", L"--kill",
            L"--startup-elevated",
            L"--all-users", L"--offline-detect", L"--check-update", L"--download-update",
            L"--log", L"--no-log", L"--last-run", L"--resume-skip-last", L"--deferred",
            L"--privacy-dashboard", L"--hosts-audit", L"--i18n-test", L"--keep-newest",
            L"--drivers", L"--crashes", L"--diff", L"--recent", L"--favourites",
            L"--include-dumps", L"--autoruns-live", L"--wu", L"--power", L"--network",
            L"--health", L"--bundles", L"--verb", L"--offline-autoruns",
            L"--purge-disabled", L"--drivers-only", L"--services-only", L"--include-microsoft",
            L"--wim", L"--driverstore", L"--component", L"--accounts", L"--language",
            L"--eventlog", L"--unattended", L"--unattended-write", L"--maintenance", L"--latency",
            L"--recursive",
            L"--restart-explorer", L"--edge-redirect-install", L"--edge-redirect-remove",
            L"--edge-redirect-status", L"--auto-heal", L"--skip-tpm", L"--no-skip-tpm",
            L"--self-update",
            L"-h", L"-v", L"-y",
        };
        static const wchar_t* kValued[] = {
            L"--group", L"--undo", L"--drift-check", L"--hold-file",
            L"--winold", L"--winold-extract", L"--winold-target", L"--winold-regtest",
            L"--user", L"--only", L"--app", L"--conflict",
            L"--preset", L"--extract-profiles",
            L"--scratch-drive", L"--skip", L"--bench-dir", L"--bench-mb",
            L"--autoruns-disable", L"--autoruns-restore", L"--autoruns-test",
            L"--export-diff", L"--export-profile",
            L"--boost", L"--park", L"--hetero", L"--cache-dir",
            L"--net-dns", L"--net-adapter", L"--net-tcp", L"--net-host", L"--net-port", L"--net-samples",
            L"--import-profile", L"--backup-dir",
            L"--test-autologger", L"--test-channels",
            L"--trigger-fire", L"--trigger-register", L"--trigger-test-reg", L"--watch-secs",
            L"--compactos", L"--driver-export", L"--driver-import",
            L"--dup-files", L"--ram-ceiling-mb", L"--ram-watch-secs", L"--svc-preset",
            L"--app-restore", L"--startup", L"--startup-name", L"--startup-cmd",
            L"--startup-delay", L"--startup-jump", L"--cleanup-clean",
            L"--reg-orphans-clean", L"--context-menu-on", L"--context-menu-off",
            L"--export-settings", L"--import-settings", L"--ram-watcher",
            L"--auto-cleanup",
            L"--offline", L"--offline-undo", L"--undo-all-users",
            L"--restore-points", L"--restore-name", L"--restore-delete",
            L"--restore-max", L"--protection", L"--tasks",
            L"--firewall", L"--firewall-block", L"--firewall-remove",
            L"--hosts", L"--hosts-remove", L"--disk-analyze", L"--disk-delete",
            L"--disk-report", L"--report-html", L"--download-dir", L"--strip-motw",
            L"--log-file", L"--skip-action",
            L"--autoruns", L"--autoruns-enable", L"--autoruns-jump",
            L"--drivers-disable", L"--drivers-enable", L"--drivers-export",
            L"--crash-bundle", L"--stop-code", L"--reg-snapshot",
            L"--diff-export", L"--search", L"--chip", L"--favourite",
            L"--save-custom", L"--custom-bundle", L"--import-custom",
            L"--wu", L"--power", L"--network", L"--health", L"--bundles",
            L"--verb", L"--offline-autoruns", L"--offline-autorun-disable",
            L"--offline-autorun-enable", L"--health-report",
            L"--wim", L"--driverstore", L"--component", L"--accounts", L"--language",
            L"--eventlog", L"--unattended", L"--unattended-write", L"--reboot-policy",
            L"--maintenance", L"--latency",
            L"--edge-redirect", L"--autounattend", L"--local-user", L"--stage-usb",
            L"--update-guard", L"--perf-options", L"--cpu-prio", L"--io-prio", L"--page-prio",
            L"--bundle-export", L"--bundle-import",
        };
        for (int i = 1; i < argc; ++i) {
            std::wstring t = argv[i];
            if (t.size() < 2 || t[0] != L'-') continue;
            bool known = false;
            for (const wchar_t* k : kKnown) if (t == k) { known = true; break; }
            bool valued = false;
            for (const wchar_t* v : kValued) if (t == v) { valued = true; break; }
            if (!known && !valued) {
                log.err(L"unknown flag: " + t + L"  (--help lists every flag; nothing was done)");
                return 2;
            }
            if (valued && i + 1 < argc && argv[i + 1][0] != L'-') ++i;
        }
    }

    for (const auto& sel : groups) {
        if (!knownSelector(m, sel)) {
            log.err(L"unknown group or action: " + sel + L"  (--list prints every id; nothing was done)");
            return 2;
        }
    }
    Engine e(log);

    // The GUI's "Run everything" button, headless: the same selection function, the same rule,
    // and nothing touched. The suite runs this to prove a click cannot overwrite a curated value.
    if (hasFlag(argc, argv, L"--ui-plan")) {
        if (!groups.empty()) {
            log.err(L"--ui-plan plans the whole manifest - that is what the button does. "
                    L"Use --apply-all --group <id> for a subset (nothing was done)");
            return 2;
        }
        std::wstring why;
        RunAllPlan plan = planRunEverything(m, guiRunGates(expert, e.winReAvailable(why)));
        for (const auto& h : plan.held) log.warn(conflictLine(h));
        // Only on the explicit flag: a saved verbose=on must not turn a diagnostic into 1,500 lines.
        if (hasFlag(argc, argv, L"--verbose"))
            for (const Action* a : plan.actions)
                log.info(format(L"SELECT %-34s [%s/%s]%s", a->id.c_str(), tierName(a->tier),
                                bootName(a->boot), a->defaultOn ? L" default=on" : L""));
        log.info(format(L"ui-plan: selected=%d total=%d held=%d red=%d never=%d curatedLost=%d",
                        (int)plan.actions.size(), plan.total, (int)plan.held.size(), plan.redHeld,
                        plan.neverHeld, plan.heldByImport));
        if (plan.heldByImport)
            log.err(format(L"ui-plan: %d curated action(s) would be overwritten by an import",
                           plan.heldByImport));
        return plan.heldByImport == 0 ? 0 : 3;
    }

    if (hasFlag(argc, argv, L"--ui-probe")) {
        // Creates the real window, dumps every tooltip text, exits. Used by build\functest.ps1.
        return runGui(GetModuleHandleW(nullptr), m, &log);
    }

    if (hasFlag(argc, argv, L"--version") || hasFlag(argc, argv, L"-v")) {
        log.info(format(L"AtlasKit %s (%s)", AK_VERSION,
                        (int)sizeof(void*) == 8 ? L"x64" : L"x86"));
        return 0;
    }

    if (hasFlag(argc, argv, L"--help") || hasFlag(argc, argv, L"-h")) {
        log.info(L"AtlasKit " AK_VERSION L" by Shternware by Merkosoft - Software that shines.");
        log.info(L"Windows 11 AI removal and tweaks (no third-party dependencies)");
        log.info(L"  --list                       print every action with its tier and boot class");
        log.info(L"  --report                     counts plus which checks already pass (--status is the same)");
        log.info(L"  --snapshot [--group G]       re-run every verify= check, print only the mismatches");
        log.info(L"  --diagnose                   read-only: autostart services with a missing binary,");
        log.info(L"                               failed starts, drivers that will not load, DCOM timeouts,");
        log.info(L"                               and how far the manifest has drifted — change nothing");
        log.info(L"  --drift-check on|off|HH:MM  install/remove a daily task that runs --snapshot into");
        log.info(L"                               %ProgramData%\\AtlasKit\\drift.log (exit 3 = drift found)");
        log.info(L"  --dry-run [--all|--group G]  show before/after for each action, change nothing");
        log.info(L"  --apply [--all|--group G]    apply; journal always, restore point unless skipped");
        log.info(L"  --apply-all                  everything at once; one writer per target, curated wins");
        log.info(L"  --include-red                opt in to tier=red actions (--expert is the same flag)");
        log.info(L"  --verbose                    live verbose mode: action start/target before it runs,");
        log.info(L"                               result+ms+ETA after, heartbeat on long actions, summary");
        log.info(L"                               with slowest actions, teed to verbose-<stamp>.log next");
        log.info(L"                               to the journal. Ctrl+C cancels cleanly between actions;");
        log.info(L"                               runs are below-normal priority so the PC stays usable");
        log.info(L"  --log / --no-log             write-ahead log file on/off (default: on,");
        log.info(L"                               always on for red/risky/preset runs; saved");
        log.info(L"                               GUI 'Log file' checkbox is the preference)");
        log.info(L"  --log-file [PATH]            log to PATH (file or folder; default");
        log.info(L"                               %ProgramData%\\AtlasKit\\journal\\atlaskit-<stamp>.log).");
        log.info(L"                               A START line is flushed to disk BEFORE each");
        log.info(L"                               action, DONE/FAIL after; CLEAN EXIT footer");
        log.info(L"                               on finish. No footer = crash/BSOD trail.");
        log.info(L"  --last-run [PATH]            report the newest run log: clean exit, or");
        log.info(L"                               the last action started before a crash/BSOD");
        log.info(L"                               (exit 3 when incomplete) + minidump guidance");
        log.info(L"  --resume-skip-last           re-run the incomplete run's selection,");
        log.info(L"                               skipping the suspected last action");
        log.info(L"  --skip-action ID             skip one action id (repeatable, comma ok)");
        log.info(L"  --deferred list|cancel|run-now  two-phase filter/driver removal:");
        log.info(L"  --purge-disabled [--dry-run|--yes] [--drivers-only|--services-only] [--include-microsoft]");
        log.info(L"                               preview disabled services/drivers; two-phase post-boot verified removal");
        log.info(L"                               list them, or cancel staging before reboot");
        log.info(L"                               (filter/driver work is NEVER done live:");
        log.info(L"                               Start staged, driver file pending-delete,");
        log.info(L"                               then deletes key+file, quarantine kept)");
        log.info(L"  --yes                        also allow unrecoverable red actions (BitLocker,");
        log.info(L"                               boot store / bcd.*) — read the warning first");
        log.info(L"                               without it, red actions are skipped; the GUI checkbox");
        log.info(L"                               'Run red-tier actions too' saves the same preference");
        log.info(L"  --ti                         run the whole pass as TrustedInstaller");
        log.info(L"  --cleanup                    delete services that are already Disabled (+ binaries)");
        log.info(L"  --cleanup-records            remove Disabled service records whose binary is gone");
        log.info(L"  --keep-service-files         with --cleanup: remove services, keep the files");
        log.info(L"  --delete-system-files        with --cleanup: also delete Windows-owned binaries");
    log.info(L"  --close-lockers              with --cleanup: ask programs holding a binary to close");
    log.info(L"  --force-close                with --cleanup: terminate whatever refuses to close");
    log.info(L"  --no-reboot-delete           with --cleanup: never queue a locked file for reboot");
    log.info(L"  --locktest                   prove the locker handling with a child process holding a file");
        log.info(L"  --no-restore-point           apply without creating a System Restore point");
        log.info(L"  --restore-point              force a restore point even if settings say off");
        log.info(L"  --undo [journal.tsv]         revert a journal (defaults to the newest)");
        log.info(L"  --disable-restore            turn System Restore off (journaled, undoable)");
        log.info(L"  --enable-restore             turn System Restore back on");
        log.info(L"  --disable-wrp                disable WRP/TrustedInstaller/SFC (needs --include-red; --dry-run ok)");
        log.info(L"  --disable-wfp                disable WFP stack + BFE (needs --include-red; leaves boot WFPLWFS safe)");
        log.info(L"  --disable-firewall           disable Windows Firewall profiles, mpssvc & BFE (needs --include-red)");
        log.info(L"  --selftest                   prove apply -> verify -> journal -> undo in HKCU");
        log.info(L"  --version                    print the build version");
        log.info(L"  --ui-probe                   create the GUI, dump the tooltip texts, exit");
        log.info(L"  --ui-plan                    print what the GUI's Run everything would apply");
        log.info(L"                               (same one-writer rule, nothing is changed)");
        log.info(L"  --winold-scan [--winold P]   read-only scan of C:\\Windows.old (apps, hives, drivers, env)");
        log.info(L"  --winold-fix-acl             repair stale ACLs/ownership on C:\\Windows.old");
        log.info(L"  --winold-extract DEST        extract apps, AppData, .reg exports, shortcuts & OEM drivers");
        log.info(L"  --winold-restore             migrate Windows.old apps/settings/drivers into live Windows");
        log.info(L"  --soldier                    with --winold-restore: one-click ACL fix + restore all (backup conflicts)");
        log.info(L"  --only LIST                  subset: apps,appdata,reg,shortcuts,env,drivers,services");
        log.info(L"  --app LIST                   filter by app name(s) (comma-separated)");
        log.info(L"  --conflict MODE              skip (default) | backup | overwrite");
        log.info(L"  --hwscan                     hardware & OS snapshot (CPU, RAM, GPU, SSD, VBS/HAGS/UCPD)");
        log.info(L"  --score                      0-100 optimization score across 5 categories");
        log.info(L"  --recommend                  hardware-aware tweak recommendations");
        log.info(L"  --preset NAME                starter | gaming | privacy | debloat | nothrottle | win11-annoyances | browsers | office | gpu-clean | openfile | noscan | motw | codesign");
        log.info(L"                               win11-annoyances = disable Win11 ads/nags/Explorer/Edge/AI/popup annoyances (+ openfile with --include-red),");
        log.info(L"                               browsers = Chrome/Brave/Firefox/Edge policy debloat, office = M365 Copilot/telemetry/nags, gpu-clean = NV/AMD/Intel bloat,");
        log.info(L"                               openfile / motw = Disable Open File Security Warning, Office Protected View & MOTW blocking,");
        log.info(L"                               noscan = Remove all scanning & logging (Windows + browsers),");
        log.info(L"                               codesign = Relax Code Signing Policies (driver CI/HVCI/VBS/SetupAPI, Authenticode/SRP/AppX/WSH/PS, BCD signing);");
        log.info(L"                               noscan, openfile/motw, and codesign dry-run unless --apply --include-red --yes");
        log.info(L"  --restart-explorer           restart explorer.exe and broadcast WM_SETTINGCHANGE/SHChangeNotify");
        log.info(L"  --edge-redirect-install|remove|status  redirect microsoft-edge: links to your real default browser");
        log.info(L"  --autounattend PATH [--preset P] [--local-user U] [--stage-usb E:]  generate Win11 zero-bloat autounattend.xml (+ USB $OEM$)");
        log.info(L"  --update-guard status|on|off|run-now [--auto-heal]  post-Windows-Update build/UBR drift guard");
        log.info(L"  --perf-options list|set|remove [--app X.exe --cpu-prio 3 --io-prio 3]  persistent IFEO PerfOptions");
        log.info(L"  --bundle-export DIR / --bundle-import DIR [--apply]  portable .akbackup machine migration bundle");
        log.info(L"  --self-update [--apply]      check GitHub/GitLab latest release, verify SHA-256 & launch update");
        log.info(L"  --clear-standby              flush standby memory list natively (NtSetSystemInformation)");
        log.info(L"  --history                    list all active and undone change journals");
        log.info(L"  --extract-profiles DIR       dump all embedded .conf profile files to DIR");
        log.info(L"  --directio-status [--json]   inspect 30 live Direct I/O settings, drives & PCI MSI-X (read-only)");
        log.info(L"  --directio-audit             run active minifilter audit (fltmc filters)");
        log.info(L"  --directio-bypass            audit Windows 11 BypassIO / DirectStorage readiness per drive");
        log.info(L"  --directio-pci               list PCI Storage/GPU/NIC/USB MSI-X & IRQ Affinity state");
        log.info(L"  --directio-trim              run manual SSD/NVMe ReTrim (defrag /L /O) on NTFS drives");
        log.info(L"  --directio-bench [--bench-dir D:] [--bench-mb N]  native unbuffered/Q32 Direct I/O benchmark");
        log.info(L"  --directio-recommended       apply recommended Direct I/O tweaks (NTFS, NVMe/AHCI/PCIe power,");
        log.info(L"                               SysMain/WSearch/Defrag, HAGS, LSA Large Pages + IFI, SMB/RSS/RSC,");
        log.info(L"                               PCI MSI-X + IRQ off Core 0, USB power, fltmc + BypassIO audit)");
        log.info(L"  --directio-max               apply all Direct I/O tweaks including VSS, Defender, cldflt/bindflt");
        log.info(L"  --directio-apply             apply explicitly selected --dio-* granular options");
        log.info(L"  --directio-restore           restore Windows defaults for Direct I/O tweaks");
        log.info(L"  --dio-*                      --dio-last-access, --dio-8dot3, --dio-compression, --dio-encryption,");
        log.info(L"                               --dio-ntfs-mem-mft, --dio-trim, --dio-nvme-idle, --dio-ahci-lpm,");
        log.info(L"                               --dio-pcie-aspm, --dio-diskperf, --dio-write-cache, --dio-no-flush,");
        log.info(L"                               --dio-sysmain, --dio-wsearch, --dio-defrag-task, --dio-vss,");
        log.info(L"                               --dio-defender, --dio-cloud-filters, --dio-usn-journal, --dio-hags,");
        log.info(L"                               --dio-paging-exec, --dio-lock-memory, --dio-manage-volume,");
        log.info(L"                               --dio-mem-compression, --dio-smb, --dio-rss, --dio-rsc,");
        log.info(L"                               --dio-nic-latency, --dio-msi-mode, --dio-irq-affinity, --dio-usb-power");
        log.info(L"  --scratch-drive D:           clear & cap VSS shadow storage to 401MB on D: (repeatable)");
        log.info(L"  --skip NAME / --no-audit     exclude a Direct I/O tweak from --directio-recommended/--directio-max");
        log.info(L"  --latency-audit              live timer resolution (NtQueryTimerResolution), BCD clocks & drivers");
        log.info(L"  --autoruns                   list Run/RunOnce, Startup folders & Shell Extension entries");
        log.info(L"  --autoruns-disable ID        reversibly move a Run/RunOnce entry to AutorunsDisabled (--dry-run ok)");
        log.info(L"  --autoruns-restore ID        restore a previously disabled Autoruns entry");
        log.info(L"  --export-diff FILE.json      export live snapshot verification & drifted actions as JSON");
        log.info(L"  --export-profile FILE.conf   export currently holding curated actions as a portable .conf");
        log.info(L"  --reapply-drifted [--group G] re-apply only drifted verified tweaks (supports --dry-run)");
        log.info(L"  --power-audit                detect CPU hybrid P/E-core topology & hidden power scheme settings");
        log.info(L"  --power-tune [--park off|default] [--boost aggressive|efficient|off] [--hetero perf|default]");
        log.info(L"  --power-restore              restore Windows default core parking, boost & hetero policy");
        log.info(L"  --clean-caches [--dism-cleanup] [--dry-run]  clean DX/NVIDIA/AMD shader, Temp & WU caches");
        log.info(L"  --net-audit                  inspect active NICs, DNS, Auto-DoH, TCP congestion & Teredo");
        log.info(L"  --net-dns cloudflare|quad9|nextdns|dhcp [--net-adapter NAME] [--dry-run]");
        log.info(L"  --net-tcp bbr2|cubic|ctcp    set TCP congestion provider (--dry-run ok)");
        log.info(L"  --net-bench [--net-host H] [--net-port P] [--net-samples N]  TCP latency & jitter benchmark");
        log.info(L"  --gpu-audit                  live GPU/display audit (MPO, HAGS, FSO, VRR, NV telemetry, AMD ULPS)");
        log.info(L"  --import-profile FILE.conf [--apply]  statically audit external .conf safety & conflicts");
        log.info(L"  --backup-safety [--backup-dir DIR] [--dry-run]  export BCD store & key registry subtrees");
        log.info(L"  --telemetry-audit            live ETW traces (QueryAllTracesW), AutoLoggers, WINEVT channels, hosts & services");
        log.info(L"  --check-spying [--json]      full pass/fail check if ALL telemetry, spying, AI, ETW, EventLog & hosts are gone");
        log.info(L"  --privacy-verify [--json]    alias for --check-spying (exit 0 = CLEAN, exit 3 = LEAKS FOUND)");
        log.info(L"  --etw-disable-all [--include-ubpm] [--dry-run]  stop live ETW traces & set all WMI\\Autologger\\* Start=0");
        log.info(L"  --eventlog-disable [--dry-run]  disable WINEVT\\Channels\\* and EventLog service (journalled)");
        log.info(L"  --telemetry-nuke [--include-ubpm] [--dry-run]  total native ETW + EventLog + AutoLogger wipe (journalled)");
        log.info(L"  --trigger-list               enumerate Windows SERVICE_CONFIG_TRIGGER_INFO triggers");
        log.info(L"  --trigger-fire NAME|\\Task    start a service or scheduled task on demand without UBPM");
        log.info(L"  --trigger-watch [--watch-secs N]  lightweight zero-ETW/zero-UBPM Win32 IP & device trigger watcher");
        log.info(L"  --trigger-register on|off    auto-register/unregister --trigger-watch under HKLM\\...\\Run");
        log.info(L"  --compactos status|on|off    CompactOS system-file compression (status is read-only;");
        log.info(L"                               on/off need admin, --dry-run previews)");
        log.info(L"  --wu-cleanup [--dry-run]     Windows Update + Delivery Optimization cache cleanup");
        log.info(L"  --dup-drivers [--dry-run]    report superseded duplicate driver packages;");
        log.info(L"                               --apply --yes deletes superseded ones (never newest,");
        log.info(L"                               never boot-critical classes)");
        log.info(L"  --driver-export DIR          export all third-party drivers (pnputil)");
        log.info(L"  --driver-import DIR          import drivers from DIR (--dry-run previews)");
        log.info(L"  --dup-files DIR              duplicate-file report (size+SHA-256); add");
        log.info(L"                               --hardlink-dupes --yes to replace copies with hardlinks");
        log.info(L"  --ram-trim [--ram-ceiling-mb N] [--ram-watch-secs S] [--dry-run]");
        log.info(L"                               purge standby RAM, only above the ceiling if given;");
        log.info(L"                               watch mode re-checks every 5 s (off unless invoked)");
        log.info(L"  --svc-preset gaming|office|maximum [--apply] [--dry-run]");
        log.info(L"                               services configurator by usage character, built from");
        log.info(L"                               existing service actions (journalled, undoable)");
        log.info(L"  --gpedit-home [--dry-run]    enable gpedit.msc on Home editions from inbox packages");
        log.info(L"  --apps-list                  tile apps: installed / staged / provisioned / gone");
        log.info(L"  --app-restore NAME|all       re-register staged tile app(s) [--dry-run]");
        log.info(L"  --store-recovery [--dry-run] Microsoft Store / winget recovery path");
        log.info(L"  --startup list               startup manager: Run keys, folders, logon tasks,");
        log.info(L"                               auto-start services (with publisher + missing-exe flags)");
        log.info(L"  --startup disable|enable ID  reversible startup toggle (registry/folder/task)");
        log.info(L"  --startup add --startup-name N --startup-cmd CMD [--startup-elevated]");
        log.info(L"                               [--startup-delay SECS]  add entry (elevated = logon task)");
        log.info(L"  --startup-jump ID            open the entry's location (Explorer/regedit/tasks)");
        log.info(L"  --cleanup-scan               cleanup centre: per-category reclaimable sizes");
        log.info(L"  --cleanup-clean ID[,ID]      delete only those categories [--dry-run]");
        log.info(L"  --reg-orphans                registry orphan report (uninstall/App Paths/MUI/COM/");
        log.info(L"                               SharedDLLs) - report only, nothing deleted");
        log.info(L"  --reg-orphans-clean ID|all   delete ticked orphans after .reg backup [--dry-run]");
        log.info(L"  --svc-auto [--apply]         detect usage (games/Office/dev/printer/BT/Hyper-V),");
        log.info(L"                               recommend a services preset, show the diff, apply journalled");
        log.info(L"  --svc-preset dev             dev preset also available (search/Hyper-V/printing stay)");
        log.info(L"  --context-menu               context-menu manager: live ON/OFF state per verb");
        log.info(L"  --context-menu-on ID[,ID]    turn verb group(s) on [--dry-run]");
        log.info(L"  --context-menu-off ID[,ID]   turn verb group(s) off / revert [--dry-run]");
        log.info(L"  --export-settings FILE       portable settings: selections + applied-state + prefs");
        log.info(L"  --import-settings FILE       preview import diff; --apply also applies ticked-on");
        log.info(L"  --ram-watcher on|off         tray-less RAM watcher at logon [--ram-ceiling-mb N]");
        log.info(L"  --auto-cleanup on|off        weekly scheduled silent /clean task");
        log.info(L"  /clean  /kill                automation switches: silent safe cleanup / RAM trim");
        log.info(L"                               (--clean / --kill spellings work too; --dry-run previews)");
        log.info(L"  --offline DIR [--group G]    apply into a mounted Windows image (hives loaded");
        log.info(L"                               under temp keys; dry-run unless --apply; backup first)");
        log.info(L"  --offline-detect             list other Windows installs (WinPE rescue)");
        log.info(L"  --offline-undo BACKUPDIR     restore offline hive backups");
        log.info(L"  --all-users [--group G]      HKCU tweaks to every user hive + Default [--dry-run]");
        log.info(L"  --undo-all-users [JOURNAL]   undo an all-users journal (hives reloaded)");
        log.info(L"  --check-update               latest GitLab release vs this version (no download)");
        log.info(L"  --download-update            check + download setup (explicit; SHA-256 verified)");
        log.info(L"  --restore-points list|create|delete|storage");
        log.info(L"                               restore point manager [--restore-name N]");
        log.info(L"                               [--restore-delete ID[,ID]] [--keep-newest] [--dry-run]");
        log.info(L"  --restore-max SIZE           max shadow storage, e.g. 10GB [--dry-run]");
        log.info(L"  --protection on|off          System Protection on the OS drive [--dry-run]");
        log.info(L"  --tasks list|disable|enable|run [ID...]");
        log.info(L"                               scheduled-tasks centre; telemetry tasks flagged,");
        log.info(L"                               XML backup before changes [--dry-run]");
        log.info(L"  --firewall list              AtlasKit block rules + outbound allow/block summary");
        log.info(L"  --firewall-block EXE         add outbound block rule [--dry-run]");
        log.info(L"  --firewall-remove NAME       delete block rule [--dry-run]");
        log.info(L"  --hosts list                 hosts entries (managed block marked)");
        log.info(L"  --hosts-audit                duplicates/conflicts + telemetry block state");
        log.info(L"  --hosts-remove DOMAIN        remove hosts entry (backup first) [--dry-run]");
        log.info(L"  --disk-analyze DIR           biggest folders/files + extension totals");
        log.info(L"  --disk-delete PATH           recycle one analyzed item [--dry-run]");
        log.info(L"  --disk-report FILE           with --disk-analyze: also write a text report");
        log.info(L"  --privacy-dashboard          privacy score + per-check PASS/LEAK rows");
        log.info(L"  --report-html FILE           self-contained HTML privacy + applied-state report");
        log.info(L"  --strip-motw PATH            remove Zone.Identifier (Mark of the Web) from file/folder");
        log.info(L"                               [--recursive] [--dry-run]  NOT undoable");
        log.info(L"  --autoruns [CATEGORY]        Autoruns centre (live): logon|tasks|services|drivers|ifeo|wmi|browser|all");
        log.info(L"  --autoruns-disable ID        disable entry (journalled; drivers/services reboot-deferred)");
        log.info(L"  --autoruns-enable ID         re-enable entry [--dry-run]");
        log.info(L"  --autoruns-jump ID           open entry location (Explorer/regedit/tasks/services)");
        log.info(L"  --drivers                    driver & filter centre: start/state/altitude/version/signer");
        log.info(L"  --drivers-disable NAME       stage driver/filter disable for reboot (never live) [--dry-run]");
        log.info(L"  --drivers-enable NAME        stage driver/filter enable for reboot [--dry-run]");
        log.info(L"  --drivers-export FILE        export driver list (.csv or .html by extension)");
        log.info(L"  --crashes                    crash centre: bugchecks, minidumps, last AtlasKit log");
        log.info(L"  --stop-code 0x7E             plain-language stop-code explanation");
        log.info(L"  --crash-bundle FILE.zip      send-this bundle (summary + logs; --include-dumps adds dumps)");
        log.info(L"  --reg-snapshot list|create [NAME]|restore ID|delete ID|verify");
        log.info(L"                               ERUNT-style hive snapshot; restore staged for reboot, --yes required");
        log.info(L"  --dry-run --diff [--group G] exact before -> after diff preview");
        log.info(L"  --diff-export FILE [--group G] export exact diff (.txt or .html)");
        log.info(L"  --search TEXT [--chip red|amber|green|boot|deferred|default-on|favourites]");
        log.info(L"  --favourite ACTION-ID        star/unstar an action (persisted)");
        log.info(L"  --recent                     recently applied actions from AtlasKit logs");
        log.info(L"  --save-custom NAME [--group G] [--custom-bundle FILE.akprofile]");
        log.info(L"                               save selection as custom profile (appears next launch)");
        log.info(L"  --import-custom FILE         import .akprofile bundle or .conf [--dry-run]");
        log.info(L"  --wu [pause WEEKS|resume|defer-feature DAYS|pin VER|drivers exclude|include|");
        log.info(L"        metered PROFILE on|off|cleanup]   Windows Update centre [--dry-run]");
        log.info(L"  --power [activate|duplicate|delete GUID|ultimate|hibernate on|off|");
        log.info(L"        hibernate-size PCT|fast-startup on|off|sleep-ac MIN|sleep-dc MIN|");
        log.info(L"        display-ac MIN|display-dc MIN|usb-suspend on|off|pcie-aspm off|moderate|max|");
        log.info(L"        cpu-min PCT|cpu-max PCT]   power centre [--dry-run] [--yes]");
        log.info(L"  --network [dns PRESET [ADAPTER]|flush|winsock-reset|tcpip-reset|ping HOST|trace HOST]");
        log.info(L"                               network centre (resets need --yes, reboot to finish)");
        log.info(L"  --health [sfc|dism-check|dism-scan|dism-restore|component-cleanup|chkdsk [DRIVE]|memdiag]");
        log.info(L"                               health centre [--dry-run] [--yes]; --health-report FILE.html");
        log.info(L"  --bundles [install|uninstall BUNDLE-or-id]   winget bundles [--dry-run] [--yes]");
        log.info(L"  --verb [list|add NAME COMMAND SCOPE [ICON] [admin]|preview ...|delete ID]");
        log.info(L"                               context-menu verb builder (per-user) [--dry-run]");
        log.info(L"  --offline-autoruns DIR       autoruns report on a mounted Windows image");
        log.info(L"  --offline-autorun-disable ID with --offline-autoruns DIR [--dry-run]");
        log.info(L"  --offline-autorun-enable ID  re-enable an offline autorun entry [--dry-run]");
        log.info(L"  --wim list WIM | mount WIM INDEX DIR | apply DIR [ids...] | unmount DIR commit|discard | export WIM INDEX OUT");
        log.info(L"                               install.wim servicing via DISM + offline engine [--dry-run] [--yes]");
        log.info(L"  --driverstore [list|export DIR|delete-old oemXX.inf ...]  driver store [--dry-run] [--yes]");
        log.info(L"  --component [analyze|cleanup|resetbase]  component store / WinSxS [--dry-run] [--yes]");
        log.info(L"  --accounts [list|enable NAME|disable NAME|uac 0-4|autologon-off] [--dry-run] [--yes]");
        log.info(L"  --language [list|add-layout KLID|remove-layout KLID|locale NAME|remap FROM TO|remap-clear]");
        log.info(L"  --eventlog [list|CHANNEL|export CHANNEL FILE|clear CHANNEL] [--dry-run] [--yes]");
        log.info(L"  --unattended FILE.akunattend [--dry-run] [--yes]   headless answer-file run (exit 0/2/3)");
        log.info(L"  --unattended-write FILE [--group G] [--reboot-policy never|if-needed|always]");
        log.info(L"  --maintenance [on [HH:MM]|off|status|run-now]  weekly maintenance task (opt-in, scans only)");
        log.info(L"  --latency [scan|suggest|apply [id...]|export FILE]  latency/lag suggestions [--dry-run] [--yes]");
        log.info(L"  --i18n-test                  UI string table evidence (EN/RU/HE, CLI stays EN)");
        return 0;
    }

    bool wantPoint = !hasFlag(argc, argv, L"--no-restore-point");
    if (!hasFlag(argc, argv, L"--restore-point") && lower(settingGet(L"restorePoint", L"on")) == L"off")
        wantPoint = false;

    if (hasFlag(argc, argv, L"--disable-restore") || hasFlag(argc, argv, L"--enable-restore")) {
        Action a;
        a.id = L"restore.toggle";
        a.kind = K_RESTORE;
        a.tier = TIER_AMBER;
        a.boot = BOOT_SAFE;
        a.regData = hasFlag(argc, argv, L"--enable-restore") ? L"on" : L"off";
        if (dry) {
            log.info(L"restore.toggle\n  " + e.preview(a));
            return 0;
        }
        if (!isAdmin()) {
            log.err(L"changing System Restore needs administrator rights");
            return 2;
        }
        std::wstring jdir = dataDir() + L"\\journal";
        ensureDir(jdir);
        // undo- prefix: these journals record what an undo put back, and "undo last run"
        // must never chase its own tail.
        std::wstring jpath = newJournalPath(jdir, L"undo-");
        Journal j;
        if (!j.open(jpath)) {
            log.err(L"cannot create journal: " + jpath);
            return 2;
        }
        std::wstring st;
        bool ok = e.apply(a, j, st);
        j.close();
        if (dropEmptyJournal(jpath)) jpath.clear();
        log.info(format(L"%s (%s) — journal: %s", st.c_str(), ok ? L"ok" : L"FAILED",
                        jpath.empty() ? L"none (nothing changed)" : jpath.c_str()));
        return ok ? 0 : 3;
    }

    if (hasFlag(argc, argv, L"--selftest")) return selftest(log);
    if (hasFlag(argc, argv, L"--selftest-log")) return selftestLog(m, log);

    // ---- Native ElevateTweaks-style utilities ----
    if (hasFlag(argc, argv, L"--hwscan")) {
        HardwareInfo hw = scanHardware();
        printHardwareScan(hw, log);
        return 0;
    }
    if (hasFlag(argc, argv, L"--score")) {
        OptScore sc = computeOptScore(m, e);
        printOptScore(sc, log);
        return 0;
    }
    if (hasFlag(argc, argv, L"--recommend")) {
        HardwareInfo hw = scanHardware();
        OptScore sc = computeOptScore(m, e);
        printHardwareScan(hw, log);
        printOptScore(sc, log);
        auto recs = buildRecommendations(hw, m, e);
        log.info(format(L"recommendations: %d item(s)", (int)recs.size()));
        for (const auto& r : recs)
            log.info(format(L"  [%-5s] %-28s %-18s %s", tierName(r.tier), r.target.c_str(),
                            r.category.c_str(), r.reason.c_str()));
        return 0;
    }
    if (hasFlag(argc, argv, L"--clear-standby")) {
        ULONGLONG freed = 0;
        std::wstring st;
        bool ok = clearStandbyMemory(freed, st);
        if (ok) log.info(L"standby: " + st);
        else log.err(L"standby: " + st);
        return ok ? 0 : 3;
    }
    if (hasFlag(argc, argv, L"--history")) {
        auto hist = listChangeHistory();
        log.info(format(L"history: %d journal(s) in %s\\journal", (int)hist.size(), dataDir().c_str()));
        for (const auto& h : hist)
            log.info(format(L"  %-32s %-8s %4d entries", h.fileName.c_str(),
                            h.undone ? L"[undone]" : L"[active]", h.entries));
        return 0;
    }
    if (hasFlag(argc, argv, L"--extract-profiles")) {
        std::wstring outDir = trim(flagValue(argc, argv, L"--extract-profiles"));
        if (outDir.empty()) {
            log.err(L"--extract-profiles requires a destination directory");
            return 2;
        }
        int cnt = 0;
        std::wstring st;
        bool ok = extractEmbeddedProfiles(outDir, cnt, st);
        if (ok) log.info(L"extract-profiles: " + st);
        else log.err(L"extract-profiles: " + st);
        return ok ? 0 : 3;
    }
    // 1.24.1: centre mutations get the same write-ahead trail. One command
    // per process, so a static VerboseRun begun here covers the branch that
    // runs; its destructor writes CLEAN EXIT on normal return, and a BSOD
    // leaves the header + mirrored screen lines with no footer. Apply-owned
    // paths (preset/apply/cleanup/undo above and below) open their own log
    // with the full selection, so they are excluded here.
    {
        static VerboseRun centreLog;
        static bool centreLogBegun = false;
        static const wchar_t* kMutating[] = {
            L"--app-restore", L"--store-recovery", L"--startup",
            L"--cleanup-clean", L"--reg-orphans-clean", L"--context-menu-on",
            L"--context-menu-off", L"--ram-watcher", L"--auto-cleanup",
            L"--strip-motw", L"--offline", L"--offline-undo", L"--all-users",
            L"--undo-all-users", L"--restore-points", L"--restore-max",
            L"--protection", L"--tasks", L"--firewall-block",
            L"--firewall-remove", L"--hosts-remove", L"--disk-delete",
            L"--compactos", L"--wu-cleanup", L"--dup-drivers",
            L"--driver-import", L"--dup-files", L"--gpedit-home",
            L"--clean", L"--etw-disable-all", L"--eventlog-disable",
            L"--telemetry-nuke", L"--directio-apply", L"--directio-recommended",
            L"--directio-max", L"--directio-restore", L"--winold-fix-acl",
            L"--winold-extract", L"--winold-restore", L"--cleanup-records",
            L"--autoruns-disable", L"--autoruns-restore", L"--reapply-drifted",
            L"--power-tune", L"--power-restore", L"--net-dns", L"--net-tcp",
            L"--autoruns-enable", L"--drivers-disable", L"--drivers-enable",
            L"--reg-snapshot", L"--save-custom", L"--import-custom",
            L"--wim", L"--driverstore", L"--component", L"--accounts",
            L"--language", L"--eventlog", L"--maintenance", L"--latency",
        };
        std::wstring mutating;
        for (const wchar_t* f : kMutating)
            if (hasFlag(argc, argv, f)) { mutating = f; break; }
        bool centreDry = dry || (hasFlag(argc, argv, L"--strip-motw") &&
                                 !hasFlag(argc, argv, L"--apply")) ||
                         (hasFlag(argc, argv, L"--offline") &&
                          !hasFlag(argc, argv, L"--apply"));
        // Read-only list modes of mutating centres are not mutations.
        for (const wchar_t* f : {L"--startup", L"--tasks", L"--firewall",
                                 L"--hosts", L"--restore-points"}) {
            std::wstring mode = lower(trim(flagValue(argc, argv, f)));
            if (hasFlag(argc, argv, f) && (mode.empty() || mode == L"list" ||
                                           mode == L"storage"))
                mutating.clear();
        }
        if (!mutating.empty() && !centreDry && !centreLogBegun) {
            centreLogBegun = true;
            RunLogOptions lo = runLogOptions();
            if (lo.context.empty()) lo.context = mutating;
            setRunLogOptions(lo);
            centreLog.beginEx(verbose, 0, log, dataDir() + L"\\journal",
                              L"centre " + mutating, L"", {}, true,
                              L"centre mutation; screen lines mirrored below, "
                              L"journal path logged by the centre");
            if (!centreLog.teePath().empty())
                log.info(L"log file: " + centreLog.teePath());
        }
    }


    verifyDeferredAfterReboot(log);  // report staged work finished by a reboot
    if (hasFlag(argc, argv, L"--purge-disabled")) {
        return runPurgeDisabled(hasFlag(argc, argv, L"--dry-run"),
                                hasFlag(argc, argv, L"--yes"),
                                hasFlag(argc, argv, L"--drivers-only"),
                                hasFlag(argc, argv, L"--services-only"),
                                hasFlag(argc, argv, L"--include-microsoft"), log);
    }
    if (hasFlag(argc, argv, L"--deferred")) {
        std::wstring mode = lower(trim(flagValue(argc, argv, L"--deferred")));
        if (mode.empty() || mode[0] == L'-') mode = L"list";
        return runDeferredCommand(mode, log);
    }
    if (hasFlag(argc, argv, L"--last-run")) {
        std::wstring v = flagValue(argc, argv, L"--last-run");
        if (!v.empty() && v[0] == L'-') v.clear();
        LastRunInfo info = inspectLastRun(v);
        log.info(lastRunReport(info));
        if (info.found && !info.clean && !info.selection.empty())
            log.info(L"resume safely: --resume-skip-last re-runs that selection "
                     L"skipping " + info.lastActionId +
                     L"; --undo reverts the journal instead");
        return !info.found ? 2 : info.clean ? 0 : 3;
    }
    if (hasFlag(argc, argv, L"--resume-skip-last")) {
        LastRunInfo info = inspectLastRun();
        if (!info.found || info.clean || info.selection.empty()) {
            log.err(L"resume-skip-last: no incomplete run with a recorded "
                    L"selection (see --last-run)");
            return 2;
        }
        std::vector<const Action*> sel;
        for (const auto& id : info.selection) {
            if (lower(id) == lower(info.lastActionId)) continue;
            for (const auto& a : m.actions)
                if (a.usable() && lower(a.id) == lower(id)) sel.push_back(&a);
        }
        log.warn(format(L"resume-skip-last: re-running %d action(s) from %s, "
                        L"SKIPPING suspected %s (last started before the crash)",
                        (int)sel.size(), info.logPath.c_str(),
                        info.lastActionId.c_str()));
        RunLogOptions lo = runLogOptions();
        lo.context = L"resume-skip-last after " + info.logPath +
                     L" skipping " + info.lastActionId;
        lo.presetRun = true;
        setRunLogOptions(lo);
        bool runDry = dry || !hasFlag(argc, argv, L"--apply");
        if (runDry)
            log.info(L"resume-skip-last: dry-run (add --apply --include-red --yes "
                     L"to run for real)");
        return runApply(sel, runDry, expert, wantPoint, wantTi, assumeYes,
                        verbose, e, log);
    }
    if (hasFlag(argc, argv, L"--preset")) {
        std::wstring pname = trim(flagValue(argc, argv, L"--preset"));
        std::wstring pl = lower(pname);
        if (pl == L"noscan" || pl == L"motw" || pl == L"openfile" || pl == L"open-file" ||
            pl == L"codesign" || pl == L"code-signing" || pl == L"signing") {
            bool isNoscan = (pl == L"noscan");
            bool isCodesign = (pl == L"codesign" || pl == L"code-signing" || pl == L"signing");
            std::vector<const Action*> raw;
            for (const auto& a : m.actions) {
                bool hit = isNoscan ? isNoscanPresetAction(a)
                         : isCodesign ? isCodesignPresetAction(a)
                         : isMotwToggleAction(a);
                if (hit) raw.push_back(&a);
            }
            RunGates gates;
            gates.redAllowed = true;
            gates.assumeYes = assumeYes;
            { std::wstring why; gates.winreOk = e.winReAvailable(why); }
            std::vector<HeldBack> held;
            auto sel = arbitrateByTarget(raw, held, gates);
            for (const auto& h : held) log.warn(conflictLine(h));
            const wchar_t* pdesc = isNoscan
                ? L"Remove all scanning & logging (Windows + browsers)"
                : isCodesign
                    ? L"Relax Code Signing Policies (kernel/driver CI, HVCI/VBS, SetupAPI, Authenticode/SRP/AppX/WSH/PowerShell & BCD signing)"
                    : L"Disable Open File Security Warning & Mark of the Web blocking (Winaero-style)";
            log.info(format(L"preset '%s': %s (%d action(s), %d held back)",
                            pname.c_str(), pdesc,
                            (int)sel.size(), (int)held.size()));
            bool runDry = dry || !hasFlag(argc, argv, L"--apply");
            {
                RunLogOptions lo = runLogOptions();
                lo.context = L"preset " + pname;
                lo.presetRun = true;
                setRunLogOptions(lo);
            }
            if (!runDry && !(expert && assumeYes)) {
                log.err(L"preset contains red-tier actions: add --include-red --yes "
                        L"to apply for real (dry-run is the default)");
                return 2;
            }
            return runApply(sel, runDry, true, wantPoint, wantTi, assumeYes,
                            verbose, e, log);
        }
        HardwareInfo hw = scanHardware();
        std::wstring desc;
        std::wstring winreWhy;
        auto sel = selectPreset(m, pname, hw, expert, desc,
                                e.winReAvailable(winreWhy));
        if (desc.empty()) {
            log.err(L"unknown preset: " + pname + L" (use starter | gaming | privacy | debloat | nothrottle | win11-annoyances | browsers | office | gpu-clean | openfile | noscan | motw | codesign)");
            return 2;
        }
        log.info(format(L"preset '%s': %s (%d action(s))", pname.c_str(), desc.c_str(),
                        (int)sel.size()));
        {
            RunLogOptions lo = runLogOptions();
            lo.context = L"preset " + pname;
            lo.presetRun = true;
            setRunLogOptions(lo);
        }
        bool runDry = dry || !hasFlag(argc, argv, L"--apply");
        return runApply(sel, runDry, expert, wantPoint, wantTi, assumeYes, verbose, e, log);
    }

    // ---- Native Direct I/O Optimizer (integrated from DirectIOOptimizer + extended I/O suite) ----
    {
        bool dioStatus = hasFlag(argc, argv, L"--directio-status");
        bool dioAudit  = hasFlag(argc, argv, L"--directio-audit");
        bool dioBypass = hasFlag(argc, argv, L"--directio-bypass");
        bool dioPci    = hasFlag(argc, argv, L"--directio-pci");
        bool dioTrim   = hasFlag(argc, argv, L"--directio-trim");
        bool dioBench  = hasFlag(argc, argv, L"--directio-bench");
        bool dioRec    = hasFlag(argc, argv, L"--directio-recommended");
        bool dioMax    = hasFlag(argc, argv, L"--directio-max");
        bool dioApply  = hasFlag(argc, argv, L"--directio-apply");
        bool dioRest   = hasFlag(argc, argv, L"--directio-restore");

        DirectIoOptions explicitDio;
        bool anyDioFlag = false;
        if (hasFlag(argc, argv, L"--dio-last-access"))     { explicitDio.ntfsLastAccess = true; anyDioFlag = true; }
        if (hasFlag(argc, argv, L"--dio-8dot3"))           { explicitDio.ntfs8Dot3 = true; anyDioFlag = true; }
        if (hasFlag(argc, argv, L"--dio-compression"))     { explicitDio.ntfsCompression = true; anyDioFlag = true; }
        if (hasFlag(argc, argv, L"--dio-encryption"))      { explicitDio.ntfsEncryption = true; anyDioFlag = true; }
        if (hasFlag(argc, argv, L"--dio-ntfs-mem-mft"))    { explicitDio.ntfsMemMft = true; anyDioFlag = true; }
        if (hasFlag(argc, argv, L"--dio-trim"))            { explicitDio.trimEnable = true; anyDioFlag = true; }
        if (hasFlag(argc, argv, L"--dio-nvme-idle"))       { explicitDio.nvmeIdleOff = true; anyDioFlag = true; }
        if (hasFlag(argc, argv, L"--dio-ahci-lpm"))        { explicitDio.ahciLpmOff = true; anyDioFlag = true; }
        if (hasFlag(argc, argv, L"--dio-pcie-aspm"))       { explicitDio.pcieAspmOff = true; anyDioFlag = true; }
        if (hasFlag(argc, argv, L"--dio-diskperf"))        { explicitDio.diskPerfOff = true; anyDioFlag = true; }
        if (hasFlag(argc, argv, L"--dio-write-cache"))     { explicitDio.writeCacheOn = true; anyDioFlag = true; }
        if (hasFlag(argc, argv, L"--dio-no-flush"))        { explicitDio.noFlushBarrier = true; anyDioFlag = true; }
        if (hasFlag(argc, argv, L"--dio-sysmain"))         { explicitDio.disableSysMain = true; anyDioFlag = true; }
        if (hasFlag(argc, argv, L"--dio-wsearch"))         { explicitDio.disableWSearch = true; anyDioFlag = true; }
        if (hasFlag(argc, argv, L"--dio-defrag-task"))     { explicitDio.disableScheduledDefrag = true; anyDioFlag = true; }
        if (hasFlag(argc, argv, L"--dio-vss"))             { explicitDio.disableVssService = true; anyDioFlag = true; }
        if (hasFlag(argc, argv, L"--dio-defender"))        { explicitDio.disableDefenderRealtime = true; anyDioFlag = true; }
        if (hasFlag(argc, argv, L"--dio-cloud-filters"))   { explicitDio.disableCloudFilters = true; anyDioFlag = true; }
        if (hasFlag(argc, argv, L"--dio-usn-journal"))     { explicitDio.deleteUsnJournal = true; anyDioFlag = true; }
        if (hasFlag(argc, argv, L"--dio-hags"))            { explicitDio.enableHags = true; anyDioFlag = true; }
        if (hasFlag(argc, argv, L"--dio-paging-exec"))     { explicitDio.disablePagingExecutive = true; anyDioFlag = true; }
        if (hasFlag(argc, argv, L"--dio-lock-memory"))     { explicitDio.grantLockMemoryPrivilege = true; anyDioFlag = true; }
        if (hasFlag(argc, argv, L"--dio-manage-volume"))   { explicitDio.grantManageVolumePrivilege = true; anyDioFlag = true; }
        if (hasFlag(argc, argv, L"--dio-mem-compression")) { explicitDio.disableMemCompression = true; anyDioFlag = true; }
        if (hasFlag(argc, argv, L"--dio-smb"))             { explicitDio.optimizeSmb = true; anyDioFlag = true; }
        if (hasFlag(argc, argv, L"--dio-rss"))             { explicitDio.enableRss = true; anyDioFlag = true; }
        if (hasFlag(argc, argv, L"--dio-rsc"))             { explicitDio.disableRsc = true; anyDioFlag = true; }
        if (hasFlag(argc, argv, L"--dio-nic-latency"))     { explicitDio.nicLowLatency = true; anyDioFlag = true; }
        if (hasFlag(argc, argv, L"--dio-msi-mode"))        { explicitDio.enableMsiMode = true; anyDioFlag = true; }
        if (hasFlag(argc, argv, L"--dio-irq-affinity"))    { explicitDio.steerIrqOffCore0 = true; anyDioFlag = true; }
        if (hasFlag(argc, argv, L"--dio-usb-power"))       { explicitDio.usbPowerOff = true; anyDioFlag = true; }
        auto scratches = flagValues(argc, argv, L"--scratch-drive");
        for (const auto& sd : scratches) {
            std::wstring nd = normalizeDriveSpec(sd);
            if (nd.empty()) {
                log.err(L"invalid --scratch-drive letter: " + sd);
                return 2;
            }
            explicitDio.scratchDrives.push_back(nd);
            anyDioFlag = true;
        }

        if (dioStatus) {
            DirectIoStatus st = queryDirectIoStatus(true);
            if (hasFlag(argc, argv, L"--json")) {
                std::wstring js = formatDirectIoStatusJson(st);
                fwprintf(stdout, L"%ls\n", js.c_str());
                fflush(stdout);
            } else {
                printDirectIoStatus(st, log);
            }
            return 0;
        }
        if (dioAudit)  return runDirectIoFilterAudit(log) == 0 ? 0 : 3;
        if (dioBypass) return runDirectIoBypassAudit(log) == 0 ? 0 : 3;
        if (dioPci)    return runDirectIoPciAudit(log);
        if (dioTrim)   return runDirectIoTrimNow(explicitDio.scratchDrives, dry, log) == 0 ? 0 : 3;
        if (dioBench) {
            std::wstring bdir = trim(flagValue(argc, argv, L"--bench-dir"));
            std::wstring bmb = trim(flagValue(argc, argv, L"--bench-mb"));
            int sz = bmb.empty() ? 32 : _wtoi(bmb.c_str());
            auto br = runDirectIoBenchmark(bdir, sz, log);
            return br.ok ? 0 : 3;
        }
        if (dioRec || dioMax || dioApply || dioRest || anyDioFlag) {
            DirectIoOptions opts;
            if (dioMax) opts = DirectIoOptions::Maximum();
            else if (dioRec) opts = DirectIoOptions::Recommended();
            else if (dioRest && !anyDioFlag) {
                opts = DirectIoOptions::Recommended();
                opts.auditFilters = false;
            }
            if (explicitDio.ntfsLastAccess)             opts.ntfsLastAccess = true;
            if (explicitDio.ntfs8Dot3)                  opts.ntfs8Dot3 = true;
            if (explicitDio.ntfsCompression)            opts.ntfsCompression = true;
            if (explicitDio.ntfsEncryption)             opts.ntfsEncryption = true;
            if (explicitDio.ntfsMemMft)                 opts.ntfsMemMft = true;
            if (explicitDio.trimEnable)                 opts.trimEnable = true;
            if (explicitDio.nvmeIdleOff)                opts.nvmeIdleOff = true;
            if (explicitDio.ahciLpmOff)                 opts.ahciLpmOff = true;
            if (explicitDio.pcieAspmOff)                opts.pcieAspmOff = true;
            if (explicitDio.diskPerfOff)                opts.diskPerfOff = true;
            if (explicitDio.writeCacheOn)               opts.writeCacheOn = true;
            if (explicitDio.noFlushBarrier)             opts.noFlushBarrier = true;
            if (explicitDio.disableSysMain)             opts.disableSysMain = true;
            if (explicitDio.disableWSearch)             opts.disableWSearch = true;
            if (explicitDio.disableScheduledDefrag)     opts.disableScheduledDefrag = true;
            if (explicitDio.disableVssService)          opts.disableVssService = true;
            if (explicitDio.disableDefenderRealtime)    opts.disableDefenderRealtime = true;
            if (explicitDio.disableCloudFilters)        opts.disableCloudFilters = true;
            if (explicitDio.deleteUsnJournal)           opts.deleteUsnJournal = true;
            if (explicitDio.enableHags)                 opts.enableHags = true;
            if (explicitDio.disablePagingExecutive)     opts.disablePagingExecutive = true;
            if (explicitDio.grantLockMemoryPrivilege)   opts.grantLockMemoryPrivilege = true;
            if (explicitDio.grantManageVolumePrivilege) opts.grantManageVolumePrivilege = true;
            if (explicitDio.disableMemCompression)      opts.disableMemCompression = true;
            if (explicitDio.optimizeSmb)                opts.optimizeSmb = true;
            if (explicitDio.enableRss)                  opts.enableRss = true;
            if (explicitDio.disableRsc)                 opts.disableRsc = true;
            if (explicitDio.nicLowLatency)              opts.nicLowLatency = true;
            if (explicitDio.enableMsiMode)              opts.enableMsiMode = true;
            if (explicitDio.steerIrqOffCore0)           opts.steerIrqOffCore0 = true;
            if (explicitDio.usbPowerOff)                opts.usbPowerOff = true;
            for (const auto& d : explicitDio.scratchDrives) opts.scratchDrives.push_back(d);
            if (hasFlag(argc, argv, L"--no-audit")) opts.auditFilters = false;
            opts.dryRun = dry;

            auto skips = flagValues(argc, argv, L"--skip");
            for (const auto& sk : skips) {
                if (!applyDirectIoSkip(opts, sk)) {
                    log.err(L"unknown --skip target: " + sk);
                    return 2;
                }
            }
            if (!opts.hasAnyAction()) {
                log.warn(L"directio: no options selected");
                return 2;
            }
            DirectIoSummary sum = dioRest ? restoreDirectIo(opts, log) : applyDirectIo(opts, log);
            return sum.errors == 0 ? 0 : 3;
        }
    }

    // ---- 1.19.0 Native Total Telemetry/ETW/EventLog Engine & C++ Trigger Replacement ----
    if (hasFlag(argc, argv, L"--check-spying") || hasFlag(argc, argv, L"--privacy-verify")) {
        SpyVerifyReport rep = runSpyVerify(hasFlag(argc, argv, L"--json"), log);
        return rep.allClean() ? 0 : 3;
    }
    if (hasFlag(argc, argv, L"--telemetry-audit")) {
        runTelemetryAudit(log);
        return 0;
    }
    if (hasFlag(argc, argv, L"--telemetry-nuke") || hasFlag(argc, argv, L"--etw-disable-all") ||
        hasFlag(argc, argv, L"--eventlog-disable")) {
        bool isNuke = hasFlag(argc, argv, L"--telemetry-nuke");
        bool isEtw = hasFlag(argc, argv, L"--etw-disable-all");
        bool isEv = hasFlag(argc, argv, L"--eventlog-disable");

        TelemetryNukeOptions no;
        no.stopLiveTraces = isNuke || isEtw;
        no.disableAllAutoLoggers = isNuke || isEtw;
        no.includeUbpm = hasFlag(argc, argv, L"--include-ubpm");
        no.disableEventLogChannels = isNuke || isEv;
        no.disableEventLogService = isNuke || isEv;
        no.dryRun = dry;
        no.testAutoLoggerRoot = trim(flagValue(argc, argv, L"--test-autologger"));
        no.testChannelRoot = trim(flagValue(argc, argv, L"--test-channels"));

        bool sandboxed = !no.testAutoLoggerRoot.empty() || !no.testChannelRoot.empty();
        if (!dry && !sandboxed && !expert) {
            log.err(L"telemetry-nuke / etw-disable-all / eventlog-disable is tier=red: pass --include-red (or --dry-run to preview)");
            return 2;
        }
        if (!dry && !sandboxed && !isAdmin()) {
            log.err(L"requires administrator rights");
            return 2;
        }
        Journal j;
        std::wstring jpath;
        if (!dry) {
            std::wstring jdir = dataDir() + L"\\journal";
            ensureDir(jdir);
            jpath = newJournalPath(jdir);
            if (!j.open(jpath)) {
                log.err(L"cannot create journal: " + jpath);
                return 2;
            }
            log.info(L"journal: " + jpath);
        }
        bool tiHeld = false;
        if (!dry && !sandboxed && wantTi) {
            std::wstring det;
            if (acquireTrustedInstaller(det)) { tiHeld = true; log.info(L"running as TrustedInstaller: " + det); }
        }
        TelemetryNukeStats ns = runTelemetryNuke(no, dry ? nullptr : &j, log);
        if (tiHeld) releaseTrustedInstaller();
        if (!dry) {
            j.close();
            if (dropEmptyJournal(jpath)) log.info(L"journal: empty (nothing changed)");
        }
        return ns.errors == 0 ? 0 : 3;
    }
    if (hasFlag(argc, argv, L"--trigger-list")) {
        auto trs = enumerateServiceTriggers();
        printServiceTriggers(trs, log);
        return 0;
    }
    if (hasFlag(argc, argv, L"--trigger-fire")) {
        std::wstring target = trim(flagValue(argc, argv, L"--trigger-fire"));
        return fireTriggerTarget(target, dry, log) ? 0 : 3;
    }
    if (hasFlag(argc, argv, L"--trigger-watch")) {
        std::wstring secsS = trim(flagValue(argc, argv, L"--watch-secs"));
        int secs = secsS.empty() ? 0 : _wtoi(secsS.c_str());
        return runTriggerWatcher(secs, dry, log);
    }
    if (hasFlag(argc, argv, L"--trigger-register")) {
        std::wstring mode = lower(trim(flagValue(argc, argv, L"--trigger-register")));
        std::wstring testReg = trim(flagValue(argc, argv, L"--trigger-test-reg"));
        if (mode != L"on" && mode != L"off") {
            log.err(L"--trigger-register requires 'on' or 'off'");
            return 2;
        }
        Journal j;
        std::wstring jpath;
        if (!dry) {
            std::wstring jdir = dataDir() + L"\\journal";
            ensureDir(jdir);
            jpath = newJournalPath(jdir);
            j.open(jpath);
        }
        std::wstring st;
        bool ok = registerTriggerWatcher(mode == L"on", dry, testReg, dry ? nullptr : &j, st);
        if (!dry) { j.close(); dropEmptyJournal(jpath); }
        if (ok) log.info(L"trigger-register: " + st);
        else log.err(L"trigger-register: " + st);
        return ok ? 0 : 3;
    }

    // ---- 1.18.0 Native Suites (Latency, Autoruns, Export/Drift, Power, Caches, Network, GPU, Import/Backup) ----
    if (hasFlag(argc, argv, L"--latency-audit")) {
        runLatencyAudit(log);
        return 0;
    }
    if (hasFlag(argc, argv, L"--autoruns") || hasFlag(argc, argv, L"--autoruns-live")) {
        std::wstring testKey = trim(flagValue(argc, argv, L"--autoruns-test"));
        if (!testKey.empty()) {
            auto items = scanAutoruns(testKey);
            printAutoruns(items, log);
            return 0;
        }
        std::wstring cat = trim(flagValue(argc, argv, L"--autoruns"));
        if (cat.empty() || cat[0] == L'-') cat = L"all";
        for (const auto& r : scanAutorunsLive(cat, log))
            log.info(format(L"  [%-10s] %-34s %-30s %s", r.c1.c_str(), r.c2.c_str(),
                            r.c3.c_str(), r.c4.c_str()));
        return 0;
    }
    if (hasFlag(argc, argv, L"--autoruns-enable") || hasFlag(argc, argv, L"--autoruns-jump")) {
        bool jump = hasFlag(argc, argv, L"--autoruns-jump");
        std::wstring target = trim(flagValue(argc, argv,
            jump ? L"--autoruns-jump" : L"--autoruns-enable"));
        if (target.empty()) { log.err(L"--autoruns-enable/--autoruns-jump requires an entry id"); return 2; }
        if (jump) {
            std::wstring st;
            bool ok = jumpToAutorunLocation(target, st);
            log.info(L"autoruns-jump: " + st);
            return ok ? 0 : 3;
        }
        Journal j; std::wstring jpath;
        if (!dry) {
            std::wstring jdir = dataDir() + L"\\journal";
            ensureDir(jdir); jpath = newJournalPath(jdir); j.open(jpath);
        }
        int rc = setAutorunsLive({target}, true, dry, dry ? nullptr : &j, log);
        if (!dry) { j.close(); dropEmptyJournal(jpath); }
        return rc;
    }
    if (hasFlag(argc, argv, L"--autoruns-disable")) {
        std::wstring target = trim(flagValue(argc, argv, L"--autoruns-disable"));
        std::wstring testKey = trim(flagValue(argc, argv, L"--autoruns-test"));
        if (target.empty()) { log.err(L"--autoruns-disable requires an entry id or name"); return 2; }
        Journal j;
        std::wstring jpath;
        if (!dry) {
            std::wstring jdir = dataDir() + L"\\journal";
            ensureDir(jdir);
            jpath = newJournalPath(jdir);
            j.open(jpath);
        }
        if (target.find(L'|') != std::wstring::npos) {
            int rc = setAutorunsLive({target}, false, dry, dry ? nullptr : &j, log);
            if (!dry) { j.close(); dropEmptyJournal(jpath); }
            return rc;
        }
        std::wstring st;
        bool ok = disableAutorun(target, dry, testKey, dry ? nullptr : &j, st);
        if (!dry) { j.close(); dropEmptyJournal(jpath); }
        if (ok) log.info(L"autoruns-disable: " + st);
        else log.err(L"autoruns-disable: " + st);
        return ok ? 0 : 3;
    }
    if (hasFlag(argc, argv, L"--autoruns-restore")) {
        std::wstring target = trim(flagValue(argc, argv, L"--autoruns-restore"));
        std::wstring testKey = trim(flagValue(argc, argv, L"--autoruns-test"));
        if (target.empty()) { log.err(L"--autoruns-restore requires an entry id or name"); return 2; }
        std::wstring st;
        bool ok = restoreAutorun(target, dry, testKey, st);
        if (ok) log.info(L"autoruns-restore: " + st);
        else log.err(L"autoruns-restore: " + st);
        return ok ? 0 : 3;
    }
    if (hasFlag(argc, argv, L"--export-diff")) {
        std::wstring out = trim(flagValue(argc, argv, L"--export-diff"));
        if (out.empty()) { log.err(L"--export-diff requires a file path"); return 2; }
        DiffExportStats ds;
        return exportDiffJson(m, out, ds, log) ? 0 : 3;
    }
    if (hasFlag(argc, argv, L"--export-profile")) {
        std::wstring out = trim(flagValue(argc, argv, L"--export-profile"));
        if (out.empty()) { log.err(L"--export-profile requires a file path"); return 2; }
        int cnt = 0;
        return exportCurrentProfile(m, out, cnt, log) ? 0 : 3;
    }
    if (hasFlag(argc, argv, L"--reapply-drifted")) {
        return reapplyDrifted(m, groups, dry, expert, wantPoint, log);
    }
    if (hasFlag(argc, argv, L"--power-audit")) {
        scanPowerTopology(log);
        return 0;
    }
    if (hasFlag(argc, argv, L"--power-tune") || hasFlag(argc, argv, L"--power-restore")) {
        PowerTuneOptions po;
        po.boostMode = trim(flagValue(argc, argv, L"--boost"));
        po.parkMode = trim(flagValue(argc, argv, L"--park"));
        po.heteroMode = trim(flagValue(argc, argv, L"--hetero"));
        po.restoreDefaults = hasFlag(argc, argv, L"--power-restore");
        po.dryRun = dry;
        return tunePowerPlan(po, log) ? 0 : 3;
    }
    if (hasFlag(argc, argv, L"--clean-caches")) {
        bool doDism = hasFlag(argc, argv, L"--dism-cleanup");
        std::wstring extra = trim(flagValue(argc, argv, L"--cache-dir"));
        cleanSystemCaches(dry, doDism, extra, log);
        return 0;
    }
    if (hasFlag(argc, argv, L"--net-audit")) {
        runNetworkAudit(log);
        return 0;
    }
    if (hasFlag(argc, argv, L"--net-dns")) {
        std::wstring preset = trim(flagValue(argc, argv, L"--net-dns"));
        std::wstring adapter = trim(flagValue(argc, argv, L"--net-adapter"));
        return configureNetworkDns(preset, adapter, dry, log) ? 0 : 3;
    }
    if (hasFlag(argc, argv, L"--net-tcp")) {
        std::wstring prov = trim(flagValue(argc, argv, L"--net-tcp"));
        return configureTcpCongestion(prov, dry, log) ? 0 : 3;
    }
    if (hasFlag(argc, argv, L"--net-bench")) {
        std::wstring host = trim(flagValue(argc, argv, L"--net-host"));
        std::wstring portS = trim(flagValue(argc, argv, L"--net-port"));
        std::wstring sampS = trim(flagValue(argc, argv, L"--net-samples"));
        int port = portS.empty() ? 443 : _wtoi(portS.c_str());
        int samples = sampS.empty() ? 5 : _wtoi(sampS.c_str());
        NetBenchResult nb = runNetworkBenchmark(host, port, samples, log);
        return nb.ok ? 0 : 3;
    }
    if (hasFlag(argc, argv, L"--gpu-audit")) {
        runGpuDisplayAudit(log);
        return 0;
    }
    if (hasFlag(argc, argv, L"--import-profile")) {
        std::wstring p = trim(flagValue(argc, argv, L"--import-profile"));
        if (p.empty()) { log.err(L"--import-profile requires a .conf file path"); return 2; }
        ImportAuditReport rep = validateImportProfile(p, m, log);
        if (!rep.parsedOk) return 3;
        if (hasFlag(argc, argv, L"--apply")) {
            std::vector<const Action*> safeSel;
            for (const auto& a : rep.imported.actions) if (a.usable()) safeSel.push_back(&a);
            if (safeSel.empty()) { log.warn(L"import-profile: no safe actions to apply"); return 1; }
            return runApply(safeSel, dry, expert, wantPoint, wantTi, assumeYes, verbose, e, log);
        }
        return (rep.refusedBootCritical + rep.refusedAllowList + rep.refusedBootNever) == 0 ? 0 : 4;
    }
    if (hasFlag(argc, argv, L"--backup-safety")) {
        std::wstring dir = trim(flagValue(argc, argv, L"--backup-dir"));
        SafetyBackupResult br = createSafetyBackup(dir, dry, log);
        return br.ok ? 0 : 3;
    }


    // ---- 1.23.0 centres ----
    auto openCentreJournal = [&]() {
        std::wstring jdir = dataDir() + L"\\journal";
        ensureDir(jdir);
        return newJournalPath(jdir);
    };
    auto printRows = [&](const std::vector<CentreRow>& rows) {
        for (const auto& r : rows)
            log.info(format(L"  [%-24s] %-34s %-22s %s", r.id.c_str(), r.c1.c_str(),
                            r.c2.c_str(), r.c3.c_str()));
    };
    if (hasFlag(argc, argv, L"--clean")) return automationClean(dry, log);
    if (hasFlag(argc, argv, L"--kill")) return automationKill(dry, log);
    if (hasFlag(argc, argv, L"--apps-list")) { printRows(scanAppRestore(m, log)); return 0; }
    if (hasFlag(argc, argv, L"--app-restore")) {
        std::wstring v = trim(flagValue(argc, argv, L"--app-restore"));
        bool all = lower(v) == L"all";
        std::vector<std::wstring> ids;
        if (!all) for (const auto& x : split(v, L',')) if (!trim(x).empty()) ids.push_back(trim(x));
        if (!all && ids.empty()) { log.err(L"--app-restore needs NAME or all"); return 2; }
        Journal j; std::wstring jp = openCentreJournal();
        bool opened = !dry && j.open(jp);
        int rc = restoreApps(m, ids, all, dry, opened ? &j : nullptr, log);
        if (opened) { j.close(); if (!dropEmptyJournal(jp)) log.info(L"journal: " + jp); }
        return rc;
    }
    if (hasFlag(argc, argv, L"--store-recovery")) return storeRecovery(dry, log);
    if (hasFlag(argc, argv, L"--startup-jump")) {
        std::wstring st;
        bool ok = jumpToStartupLocation(trim(flagValue(argc, argv, L"--startup-jump")), st);
        log.info(L"startup-jump: " + st);
        return ok ? 0 : 3;
    }
    if (hasFlag(argc, argv, L"--startup")) {
        std::wstring mode = lower(trim(flagValue(argc, argv, L"--startup")));
        if (mode.empty() || mode == L"list") { printRows(scanStartup(log)); return 0; }
        if (mode == L"add") {
            std::wstring name = trim(flagValue(argc, argv, L"--startup-name"));
            std::wstring cmd = trim(flagValue(argc, argv, L"--startup-cmd"));
            bool elev = hasFlag(argc, argv, L"--startup-elevated");
            int delay = _wtoi(trim(flagValue(argc, argv, L"--startup-delay")).c_str());
            Journal j; std::wstring jp = openCentreJournal();
            bool opened = !dry && j.open(jp);
            std::wstring st;
            bool ok = addStartupEntry(name, cmd, elev, delay, dry, opened ? &j : nullptr, st);
            if (opened) { j.close(); dropEmptyJournal(jp); }
            log.info(L"startup add: " + st);
            return ok ? 0 : 3;
        }
        if (mode == L"disable" || mode == L"enable") {
            // Selector is the token after the mode value.
            std::wstring sel;
            for (int i = 1; i + 2 < argc; ++i)
                if (_wcsicmp(argv[i], L"--startup") == 0) { sel = argv[i + 2]; break; }
            if (sel.empty() || sel[0] == L'-') {
                log.err(L"--startup " + mode + L" needs an entry id (see --startup list)");
                return 2;
            }
            Journal j; std::wstring jp = openCentreJournal();
            bool opened = !dry && j.open(jp);
            std::wstring st;
            bool ok = setStartupEnabled(sel, mode == L"enable", dry, opened ? &j : nullptr, st);
            if (opened) { j.close(); dropEmptyJournal(jp); }
            log.info(L"startup " + mode + L": " + st);
            return ok ? 0 : 3;
        }
        log.err(L"unknown --startup mode: " + mode + L" (list|add|disable|enable)");
        return 2;
    }
    if (hasFlag(argc, argv, L"--cleanup-scan")) { scanCleanupCentre(log); return 0; }
    if (hasFlag(argc, argv, L"--cleanup-clean")) {
        auto ids = flagValues(argc, argv, L"--cleanup-clean");
        if (ids.empty()) { log.err(L"--cleanup-clean needs category id(s), see --cleanup-scan"); return 2; }
        Journal j; std::wstring jp = openCentreJournal();
        bool opened = !dry && j.open(jp);
        int rc = cleanCleanupCentre(ids, dry, opened ? &j : nullptr, log);
        if (opened) { j.close(); dropEmptyJournal(jp); }
        return rc;
    }
    if (hasFlag(argc, argv, L"--reg-orphans")) { printRows(scanRegOrphans(log)); return 0; }
    if (hasFlag(argc, argv, L"--reg-orphans-clean")) {
        std::wstring v = trim(flagValue(argc, argv, L"--reg-orphans-clean"));
        std::vector<std::wstring> ids;
        if (lower(v) == L"all") {
            for (const auto& r : scanRegOrphans(log)) ids.push_back(r.id);
        } else {
            // Ids contain '|' and backslashes but no commas: split on ';' or take whole.
            for (const auto& x : split(v, L';')) if (!trim(x).empty()) ids.push_back(trim(x));
        }
        if (ids.empty()) { log.err(L"--reg-orphans-clean needs id(s) or all"); return 2; }
        if (!dry && !assumeYes) {
            log.err(L"--reg-orphans-clean deletes registry items (after a .reg backup); "
                    L"add --yes to confirm, or --dry-run to preview");
            return 2;
        }
        Journal j; std::wstring jp = openCentreJournal();
        bool opened = !dry && j.open(jp);
        std::wstring backup;
        int rc = cleanRegOrphans(ids, dry, opened ? &j : nullptr, backup, log);
        if (opened) { j.close(); if (!dropEmptyJournal(jp)) log.info(L"journal: " + jp); }
        return rc;
    }
    if (hasFlag(argc, argv, L"--svc-auto")) {
        SvcAutoResult rec = svcAutoRecommend(m, log);
        bool runDry = dry || !hasFlag(argc, argv, L"--apply");
        if (rec.actions.empty()) { log.warn(L"svc-auto: nothing to apply"); return 0; }
        return runApply(rec.actions, runDry, expert, wantPoint, wantTi, assumeYes, verbose,
                        e, log);
    }
    if (hasFlag(argc, argv, L"--context-menu")) { printRows(scanContextMenu(m, log)); return 0; }
    if (hasFlag(argc, argv, L"--context-menu-on") || hasFlag(argc, argv, L"--context-menu-off")) {
        bool on = hasFlag(argc, argv, L"--context-menu-on");
        auto ids = flagValues(argc, argv, on ? L"--context-menu-on" : L"--context-menu-off");
        if (ids.empty()) { log.err(L"context-menu toggle needs verb group id(s)"); return 2; }
        Journal j; std::wstring jp = openCentreJournal();
        bool opened = !dry && j.open(jp);
        int rc = setContextMenu(m, ids, on, dry, opened ? &j : nullptr, log);
        if (opened) { j.close(); dropEmptyJournal(jp); }
        return rc;
    }
    if (hasFlag(argc, argv, L"--export-settings")) {
        std::wstring path = trim(flagValue(argc, argv, L"--export-settings"));
        if (path.empty()) { log.err(L"--export-settings needs a file path"); return 2; }
        std::set<std::wstring> on, off;
        return exportSettings(m, path, on, off, log) ? 0 : 3;
    }
    if (hasFlag(argc, argv, L"--import-settings")) {
        std::wstring path = trim(flagValue(argc, argv, L"--import-settings"));
        if (path.empty()) { log.err(L"--import-settings needs a file path"); return 2; }
        SettingsImport imp = previewImportSettings(m, path, log);
        if (!imp.ok) return 3;
        // Preferences are applied on import (whitelisted keys only).
        {
            std::wstring text;
            HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                                   OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
            if (h != INVALID_HANDLE_VALUE) {
                char buf[65536]; DWORD got = 0;
                while (ReadFile(h, buf, sizeof(buf), &got, nullptr) && got)
                    for (DWORD i = 0; i < got; ++i) text += (wchar_t)(unsigned char)buf[i];
                CloseHandle(h);
            }
            static const wchar_t* kKeys[] = {L"restorePoint", L"trustedInstaller",
                L"includeRed", L"forceClose", L"ownedFiles", L"keepFiles",
                L"noRebootDelete", L"verbose"};
            for (const auto& line0 : split(text, L'\n')) {
                std::wstring line = trim(line0);
                if (!iStartsWith(line, L"setting.")) continue;
                size_t eq = line.find(L'=');
                if (eq == std::wstring::npos) continue;
                std::wstring key = line.substr(8, eq - 8), val = trim(line.substr(eq + 1));
                for (const wchar_t* k : kKeys)
                    if (lower(key) == lower(k) && (val == L"on" || val == L"off")) {
                        settingPut(k, val);
                        log.info(L"  preference " + std::wstring(k) + L" = " + val);
                    }
            }
        }
        if (hasFlag(argc, argv, L"--apply") && !imp.tickOn.empty()) {
            std::vector<const Action*> sel;
            std::set<std::wstring> want;
            for (const auto& id : imp.tickOn) want.insert(lower(id));
            for (const auto& a : m.actions)
                if (a.usable() && want.count(lower(a.id))) sel.push_back(&a);
            log.info(format(L"import-settings: applying %d ticked-on action(s)",
                            (int)sel.size()));
            return runApply(sel, dry, expert, wantPoint, wantTi, assumeYes, verbose, e, log);
        }
        log.info(L"import-settings: preview only (add --apply to apply ticked-on actions)");
        return 0;
    }
    if (hasFlag(argc, argv, L"--ram-watcher")) {
        std::wstring mode = lower(trim(flagValue(argc, argv, L"--ram-watcher")));
        std::wstring ceilS = trim(flagValue(argc, argv, L"--ram-ceiling-mb"));
        Journal j; std::wstring jp = openCentreJournal();
        bool opened = !dry && j.open(jp);
        std::wstring st;
        bool ok = setRamWatcher(mode == L"on",
                                ceilS.empty() ? 1024 : (ULONGLONG)_wtoi64(ceilS.c_str()),
                                dry, opened ? &j : nullptr, st);
        if (opened) { j.close(); dropEmptyJournal(jp); }
        log.info(L"ram-watcher: " + st);
        return ok ? 0 : 3;
    }
    if (hasFlag(argc, argv, L"--ram-watch-loop")) {
        std::wstring ceilS = trim(flagValue(argc, argv, L"--ram-ceiling-mb"));
        return ramWatchLoop(ceilS.empty() ? 1024 : (ULONGLONG)_wtoi64(ceilS.c_str()), log);
    }
    if (hasFlag(argc, argv, L"--auto-cleanup")) {
        std::wstring mode = lower(trim(flagValue(argc, argv, L"--auto-cleanup")));
        Journal j; std::wstring jp = openCentreJournal();
        bool opened = !dry && j.open(jp);
        std::wstring st;
        bool ok = setAutoCleanupTask(mode == L"on", L"03:30", dry, opened ? &j : nullptr, st);
        if (opened) { j.close(); dropEmptyJournal(jp); }
        log.info(L"auto-cleanup: " + st);
        return ok ? 0 : 3;
    }

    // ---- 1.24.0 centres round 2 ----
    if (hasFlag(argc, argv, L"--strip-motw")) {
        std::wstring path = trim(flagValue(argc, argv, L"--strip-motw"));
        if (path.empty()) { log.err(L"--strip-motw needs a file or folder path"); return 2; }
        bool runDry = dry || !hasFlag(argc, argv, L"--apply");
        Journal j; std::wstring jp = openCentreJournal();
        bool opened = !runDry && j.open(jp);
        int rc = stripMotw(path, hasFlag(argc, argv, L"--recursive"), runDry,
                           opened ? &j : nullptr, log);
        if (opened) { j.close(); if (!dropEmptyJournal(jp)) log.info(L"journal: " + jp); }
        if (runDry) log.info(L"strip-motw: dry-run only - add --apply to strip for real");
        return rc;
    }
    if (hasFlag(argc, argv, L"--i18n-test")) {
        log.info(format(L"i18n: %d keys, language=%s (CLI stays EN)", i18nKeyCount(),
                        languageCode(currentLanguage())));
        log.info(L"i18n en: " + trIn(Lang::EN, L"apply_checked") + L" / " +
                 trIn(Lang::EN, L"privacy_dash"));
        log.info(L"i18n ru: " + trIn(Lang::RU, L"apply_checked") + L" / " +
                 trIn(Lang::RU, L"privacy_dash"));
        log.info(L"i18n he: " + trIn(Lang::HE, L"apply_checked") + L" / " +
                 trIn(Lang::HE, L"privacy_dash") + L" (rtl=" +
                 (languageIsRtl(Lang::HE) ? L"yes" : L"no") + L")");
        return 0;
    }
    if (hasFlag(argc, argv, L"--offline-detect")) {
        log.info(std::wstring(L"offline-detect: WinPE=") +
                 (runningInWinPE() ? L"yes" : L"no"));
        auto found = detectOfflineInstalls(log);
        log.info(format(L"offline-detect: %d candidate install(s)", (int)found.size()));
        return 0;
    }
    if (hasFlag(argc, argv, L"--offline-undo")) {
        std::wstring dir = trim(flagValue(argc, argv, L"--offline-undo"));
        if (dir.empty()) { log.err(L"--offline-undo needs a backup directory"); return 2; }
        return offlineUndo(dir, log);
    }
    if (hasFlag(argc, argv, L"--offline")) {
        std::wstring dir = trim(flagValue(argc, argv, L"--offline"));
        if (dir.empty()) { log.err(L"--offline needs a mounted Windows directory"); return 2; }
        auto sel = selectActions(m, groups, applyAll || wantAll || !groups.empty());
        if (applyAll) {
            RunGates gates;
            gates.redAllowed = expert;
            gates.assumeYes = assumeYes;
            gates.winreOk = true;  // offline image: host WinRE is irrelevant
            std::vector<HeldBack> held;
            sel = arbitrateByTarget(sel, held, gates);
            for (const auto& h : held) log.warn(conflictLine(h));
        }
        bool runDry = dry || !hasFlag(argc, argv, L"--apply");
        Journal j; std::wstring jp = openCentreJournal();
        bool opened = !runDry && j.open(jp);
        int rc = offlineApply(m, sel, dir, runDry, expert, opened ? &j : nullptr, log);
        if (opened) { j.close(); if (!dropEmptyJournal(jp)) log.info(L"journal: " + jp); }
        return rc;
    }
    if (hasFlag(argc, argv, L"--undo-all-users")) {
        std::wstring jp = trim(flagValue(argc, argv, L"--undo-all-users"));
        if (jp.empty()) jp = Journal::latestPath();
        if (jp.empty()) { log.err(L"no journal found"); return 2; }
        return undoAllUsers(jp, log);
    }
    if (hasFlag(argc, argv, L"--all-users")) {
        auto sel = selectActions(m, groups, applyAll || wantAll || !groups.empty());
        Journal j; std::wstring jp = openCentreJournal();
        bool opened = !dry && j.open(jp);
        int rc = applyAllUsers(m, sel, dry, opened ? &j : nullptr, log);
        if (opened) { j.close(); if (!dropEmptyJournal(jp)) log.info(L"journal: " + jp); }
        return rc;
    }
    if (hasFlag(argc, argv, L"--check-update") || hasFlag(argc, argv, L"--download-update") ||
        hasFlag(argc, argv, L"--self-update")) {
        UpdateInfo info = checkForUpdate(log);
        if (!info.reachable) return 3;
        bool wantDl = hasFlag(argc, argv, L"--download-update") || hasFlag(argc, argv, L"--self-update");
        if (wantDl) {
            if (!info.newer && !assumeYes) {
                log.info(L"update download: already up to date (add --yes to download anyway)");
                return 0;
            }
            if (hasFlag(argc, argv, L"--self-update") && (dry || !hasFlag(argc, argv, L"--apply"))) {
                log.info(L"self-update [dry-run]: verified newer release " + info.latestTag +
                         L" - add --apply to download, SHA-256 verify, and launch installer");
                return 0;
            }
            std::wstring destDir = trim(flagValue(argc, argv, L"--download-dir"));
            if (destDir.empty()) destDir = dataDir() + L"\\updates";
            std::wstring got = downloadUpdate(info, true, destDir, log);
            if (got.empty()) return 3;
            if (hasFlag(argc, argv, L"--self-update") && hasFlag(argc, argv, L"--apply")) {
                log.info(L"self-update: launching verified installer " + got);
                ShellExecuteW(nullptr, L"open", got.c_str(), L"/SILENT", nullptr, SW_SHOWNORMAL);
            } else {
                log.info(L"update download: ready at " + got +
                         L" - run it yourself when ready (never auto-installed)");
            }
        }
        return 0;
    }
    if (hasFlag(argc, argv, L"--restart-explorer")) {
        if (dry) { log.info(L"restart-explorer [dry-run]: would restart explorer.exe and broadcast WM_SETTINGCHANGE"); return 0; }
        return restartExplorerShell(log) ? 0 : 1;
    }
    if (hasFlag(argc, argv, L"--edge-redirect")) {
        return handleEdgeRedirectUrl(flagValue(argc, argv, L"--edge-redirect"), log);
    }
    if (hasFlag(argc, argv, L"--edge-redirect-status")) {
        log.info(std::wstring(L"edge-redirect: ") + (isEdgeRedirectInstalled() ? L"INSTALLED (HKCU microsoft-edge -> default browser)" : L"not installed"));
        return 0;
    }
    if (hasFlag(argc, argv, L"--edge-redirect-install")) {
        return installEdgeRedirect(dry, log);
    }
    if (hasFlag(argc, argv, L"--edge-redirect-remove")) {
        return removeEdgeRedirect(dry, log);
    }
    if (hasFlag(argc, argv, L"--autounattend")) {
        AutoUnattendOptions opt;
        opt.outPath = trim(flagValue(argc, argv, L"--autounattend"));
        std::wstring pr = trim(flagValue(argc, argv, L"--preset"));
        if (!pr.empty()) opt.preset = pr;
        opt.localUser = trim(flagValue(argc, argv, L"--local-user"));
        opt.stageUsbDrive = trim(flagValue(argc, argv, L"--stage-usb"));
        opt.skipTpm = !hasFlag(argc, argv, L"--no-skip-tpm");
        return writeAutoUnattendAndStage(opt, dry, log);
    }
    if (hasFlag(argc, argv, L"--update-guard")) {
        std::wstring sub = trim(flagValue(argc, argv, L"--update-guard"));
        return runUpdateGuard(m, sub, hasFlag(argc, argv, L"--auto-heal"), dry, log);
    }
    if (hasFlag(argc, argv, L"--perf-options")) {
        std::wstring mode = lower(trim(flagValue(argc, argv, L"--perf-options")));
        if (mode.empty() || mode == L"list") {
            auto rows = listPerfOptions();
            log.info(format(L"perf-options: %d configured executable(s)", (int)rows.size()));
            for (const auto& r : rows)
                log.info(format(L"  %-28s CPU=%-16s IO=%-12s Page=%d",
                                r.exeName.c_str(), cpuPriorityLabel(r.cpuPriority),
                                ioPriorityLabel(r.ioPriority), r.pagePriority));
            return 0;
        }
        if (mode == L"set") {
            std::wstring exe = trim(flagValue(argc, argv, L"--app"));
            if (exe.empty()) { log.err(L"--perf-options set requires --app NAME.exe"); return 2; }
            int cpu = 3, io = -1, page = 0;
            std::wstring sc = trim(flagValue(argc, argv, L"--cpu-prio"));
            std::wstring si = trim(flagValue(argc, argv, L"--io-prio"));
            std::wstring sp = trim(flagValue(argc, argv, L"--page-prio"));
            if (!sc.empty()) cpu = (int)wcstol(sc.c_str(), nullptr, 10);
            if (!si.empty()) io = (int)wcstol(si.c_str(), nullptr, 10);
            if (!sp.empty()) page = (int)wcstol(sp.c_str(), nullptr, 10);
            return setPerfOptions(exe, cpu, io, page, dry, log);
        }
        if (mode == L"remove") {
            std::wstring exe = trim(flagValue(argc, argv, L"--app"));
            if (exe.empty()) { log.err(L"--perf-options remove requires --app NAME.exe"); return 2; }
            return removePerfOptions(exe, dry, log);
        }
        log.err(L"--perf-options: use list | set --app X.exe [--cpu-prio 3] [--io-prio 3] | remove --app X.exe");
        return 2;
    }
    if (hasFlag(argc, argv, L"--bundle-export")) {
        return exportMigrationBundle(m, flagValue(argc, argv, L"--bundle-export"), dry, log);
    }
    if (hasFlag(argc, argv, L"--bundle-import")) {
        return importMigrationBundle(m, flagValue(argc, argv, L"--bundle-import"),
                                     hasFlag(argc, argv, L"--apply") && !dry, expert, log);
    }
    if (hasFlag(argc, argv, L"--restore-points")) {
        std::wstring mode = lower(trim(flagValue(argc, argv, L"--restore-points")));
        if (mode.empty() || mode == L"list") { printRows(scanRestorePoints(log)); return 0; }
        if (mode == L"create")
            return createNamedRestorePoint(trim(flagValue(argc, argv, L"--restore-name")),
                                           dry, log);
        if (mode == L"storage") return restoreStorageReport(log);
        if (mode == L"delete") {
            auto ids = flagValues(argc, argv, L"--restore-delete");
            if (ids.empty()) {
                log.err(L"--restore-points delete needs --restore-delete ID[,ID] "
                        L"(see --restore-points list)");
                return 2;
            }
            if (!dry && !assumeYes) {
                log.err(L"deleting restore points is permanent; add --yes to confirm, "
                        L"or --dry-run to preview");
                return 2;
            }
            Journal j; std::wstring jp = openCentreJournal();
            bool opened = !dry && j.open(jp);
            int rc = deleteRestorePoints(ids, hasFlag(argc, argv, L"--keep-newest"),
                                         dry, opened ? &j : nullptr, log);
            if (opened) { j.close(); dropEmptyJournal(jp); }
            return rc;
        }
        log.err(L"unknown --restore-points mode: " + mode + L" (list|create|delete|storage)");
        return 2;
    }
    if (hasFlag(argc, argv, L"--restore-max")) {
        std::wstring sz = trim(flagValue(argc, argv, L"--restore-max"));
        if (sz.empty()) { log.err(L"--restore-max needs a size, e.g. 10GB"); return 2; }
        return setRestoreMaxStorage(L"", sz, dry, log);
    }
    if (hasFlag(argc, argv, L"--protection")) {
        std::wstring mode = lower(trim(flagValue(argc, argv, L"--protection")));
        if (mode != L"on" && mode != L"off") {
            log.err(L"--protection takes on|off");
            return 2;
        }
        return setSystemProtection(L"", mode == L"on", dry, log);
    }
    if (hasFlag(argc, argv, L"--tasks")) {
        std::wstring mode = lower(trim(flagValue(argc, argv, L"--tasks")));
        if (mode.empty() || mode == L"list") { printRows(scanTasksCentre(log)); return 0; }
        if (mode == L"telemetry") {
            std::vector<std::wstring> ids;
            for (const auto& r : scanTasksCentre(log))
                if (r.checked) ids.push_back(r.id);
            Journal j; std::wstring jp = openCentreJournal();
            bool opened = !dry && j.open(jp);
            int rc = setTasksState(ids, L"disable", dry, opened ? &j : nullptr, log);
            if (opened) { j.close(); dropEmptyJournal(jp); }
            return rc;
        }
        // Remaining bare tokens after the mode are task ids.
        std::vector<std::wstring> ids;
        for (int i = 1; i < argc; ++i)
            if (_wcsicmp(argv[i], L"--tasks") == 0) {
                for (int k = i + 2; k < argc; ++k)
                    if (argv[k][0] != L'-') ids.push_back(argv[k]);
                break;
            }
        if (ids.empty()) {
            log.err(L"--tasks " + mode + L" needs task id(s) (see --tasks list), "
                    L"or use --tasks telemetry for the flagged set");
            return 2;
        }
        Journal j; std::wstring jp = openCentreJournal();
        bool opened = !dry && j.open(jp);
        int rc = setTasksState(ids, mode, dry, opened ? &j : nullptr, log);
        if (opened) { j.close(); if (!dropEmptyJournal(jp)) log.info(L"journal: " + jp); }
        return rc;
    }
    if (hasFlag(argc, argv, L"--firewall")) {
        std::wstring mode = lower(trim(flagValue(argc, argv, L"--firewall")));
        if (mode.empty() || mode == L"list") { printRows(scanFirewallHosts(log)); return 0; }
        log.err(L"--firewall takes list (use --firewall-block EXE / --firewall-remove NAME)");
        return 2;
    }
    if (hasFlag(argc, argv, L"--firewall-block")) {
        Journal j; std::wstring jp = openCentreJournal();
        bool opened = !dry && j.open(jp);
        int rc = addFirewallBlock(trim(flagValue(argc, argv, L"--firewall-block")), dry,
                                  opened ? &j : nullptr, log);
        if (opened) { j.close(); dropEmptyJournal(jp); }
        return rc;
    }
    if (hasFlag(argc, argv, L"--firewall-remove")) {
        Journal j; std::wstring jp = openCentreJournal();
        bool opened = !dry && j.open(jp);
        int rc = removeFirewallRules(
            {trim(flagValue(argc, argv, L"--firewall-remove"))}, dry,
            opened ? &j : nullptr, log);
        if (opened) { j.close(); dropEmptyJournal(jp); }
        return rc;
    }
    if (hasFlag(argc, argv, L"--hosts-audit")) {
        int findings = auditHostsFile(log);
        return findings < 0 ? 3 : 0;
    }
    if (hasFlag(argc, argv, L"--hosts")) {
        std::wstring mode = lower(trim(flagValue(argc, argv, L"--hosts")));
        if (mode.empty() || mode == L"list") { printRows(scanFirewallHosts(log)); return 0; }
        log.err(L"--hosts takes list (use --hosts-audit / --hosts-remove DOMAIN)");
        return 2;
    }
    if (hasFlag(argc, argv, L"--hosts-remove")) {
        Journal j; std::wstring jp = openCentreJournal();
        bool opened = !dry && j.open(jp);
        int rc = removeHostsDomains(
            flagValues(argc, argv, L"--hosts-remove"), dry, opened ? &j : nullptr, log);
        if (opened) { j.close(); dropEmptyJournal(jp); }
        return rc;
    }
    if (hasFlag(argc, argv, L"--disk-analyze")) {
        std::wstring dir = trim(flagValue(argc, argv, L"--disk-analyze"));
        if (dir.empty()) { log.err(L"--disk-analyze needs a folder"); return 2; }
        DiskScan scan = scanDiskUsage(dir, log);
        std::wstring report = trim(flagValue(argc, argv, L"--disk-report"));
        if (!report.empty()) exportDiskReport(scan, dir, report, log);
        return scan.rows.empty() ? 3 : 0;
    }
    if (hasFlag(argc, argv, L"--disk-delete")) {
        std::wstring p = trim(flagValue(argc, argv, L"--disk-delete"));
        if (p.empty()) { log.err(L"--disk-delete needs a path"); return 2; }
        if (!dry && !assumeYes) {
            log.err(L"--disk-delete recycles the item; add --yes to confirm, "
                    L"or --dry-run to preview");
            return 2;
        }
        Journal j; std::wstring jp = openCentreJournal();
        bool opened = !dry && j.open(jp);
        int rc = deleteDiskItems({p}, dry, opened ? &j : nullptr, log);
        if (opened) { j.close(); dropEmptyJournal(jp); }
        return rc;
    }
    if (hasFlag(argc, argv, L"--privacy-dashboard")) {
        int score = 0;
        printRows(scanPrivacyDashboard(log, score));
        return score == 100 ? 0 : 3;
    }
    if (hasFlag(argc, argv, L"--report-html")) {
        std::wstring path = trim(flagValue(argc, argv, L"--report-html"));
        if (path.empty()) { log.err(L"--report-html needs a file path"); return 2; }
        return writeHtmlReport(m, path, log) ? 0 : 3;
    }

    // ---- 1.22.0 Optimization suite (clean-room Win10Tweaker-category equivalents) ----
    if (hasFlag(argc, argv, L"--compactos")) {
        std::wstring mode = lower(trim(flagValue(argc, argv, L"--compactos")));
        if (mode.empty()) mode = L"status";
        return compactOs(mode, dry, log);
    }
    if (hasFlag(argc, argv, L"--wu-cleanup")) return wuStorageCleanup(dry, log);
    if (hasFlag(argc, argv, L"--dup-drivers"))
        return duplicateDrivers(dry || !hasFlag(argc, argv, L"--apply"), assumeYes, log);
    if (hasFlag(argc, argv, L"--driver-export"))
        return driverExport(trim(flagValue(argc, argv, L"--driver-export")), log);
    if (hasFlag(argc, argv, L"--driver-import"))
        return driverImport(trim(flagValue(argc, argv, L"--driver-import")),
                            dry || !hasFlag(argc, argv, L"--apply"), log);
    if (hasFlag(argc, argv, L"--dup-files"))
        return duplicateFiles(trim(flagValue(argc, argv, L"--dup-files")),
                              hasFlag(argc, argv, L"--hardlink-dupes"), assumeYes, log);
    if (hasFlag(argc, argv, L"--ram-trim")) {
        std::wstring ceilS = trim(flagValue(argc, argv, L"--ram-ceiling-mb"));
        std::wstring watchS = trim(flagValue(argc, argv, L"--ram-watch-secs"));
        return ramTrim(ceilS.empty() ? 0 : (ULONGLONG)_wtoi64(ceilS.c_str()),
                       watchS.empty() ? 0 : _wtoi(watchS.c_str()), dry, log);
    }
    if (hasFlag(argc, argv, L"--gpedit-home")) return gpeditHome(dry, log);
    if (hasFlag(argc, argv, L"--svc-preset")) {
        std::wstring pname = trim(flagValue(argc, argv, L"--svc-preset"));
        std::wstring desc;
        auto sel = servicePreset(m, pname, desc);
        if (desc.empty()) {
            log.err(L"unknown service preset: " + pname + L" (use gaming | office | dev | maximum)");
            return 2;
        }
        log.info(format(L"svc-preset '%s': %s (%d service action(s))", pname.c_str(),
                        desc.c_str(), (int)sel.size()));
        for (const Action* a : sel)
            log.info(format(L"  %-28s service %s -> disabled", a->id.c_str(), a->svcName.c_str()));
        bool runDry = dry || !hasFlag(argc, argv, L"--apply");
        return runApply(sel, runDry, expert, wantPoint, wantTi, assumeYes, verbose, e, log);
    }


    // ---- 1.25.0 centres round 3 ----
    {
        auto printRows3 = [&](const std::vector<CentreRow>& rows) {
            for (const auto& r : rows)
                log.info(format(L"  [%-12s] %-34s %-30s %s", r.c1.c_str(), r.c2.c_str(),
                                r.c3.c_str(), r.c4.c_str()));
        };
        auto centreJournal3 = [&](Journal& j, std::wstring& jpath) {
            std::wstring jdir = dataDir() + L"\\journal";
            ensureDir(jdir);
            jpath = newJournalPath(jdir);
            return j.open(jpath);
        };
        if (hasFlag(argc, argv, L"--drivers")) {
            printRows3(scanDrivers(log));
            return 0;
        }
        if (hasFlag(argc, argv, L"--drivers-disable") ||
            hasFlag(argc, argv, L"--drivers-enable")) {
            bool disable = hasFlag(argc, argv, L"--drivers-disable");
            auto names = flagValues(argc, argv,
                                    disable ? L"--drivers-disable" : L"--drivers-enable");
            if (names.empty()) { log.err(L"--drivers-disable/--drivers-enable requires a driver name"); return 2; }
            Journal j; std::wstring jpath;
            if (!dry && !centreJournal3(j, jpath)) { log.err(L"cannot create journal"); return 2; }
            int rc = setDriversDeferred(names, disable, dry, dry ? nullptr : &j, log);
            if (!dry) { j.close(); dropEmptyJournal(jpath); }
            return rc;
        }
        if (hasFlag(argc, argv, L"--drivers-export")) {
            std::wstring out = trim(flagValue(argc, argv, L"--drivers-export"));
            if (out.empty()) { log.err(L"--drivers-export requires a file path"); return 2; }
            return exportDrivers(scanDrivers(log), out, iEndsWith(out, L".html"), log) ? 0 : 3;
        }
        if (hasFlag(argc, argv, L"--crashes")) {
            printRows3(scanCrashes(log));
            return 0;
        }
        if (hasFlag(argc, argv, L"--stop-code")) {
            std::wstring code = trim(flagValue(argc, argv, L"--stop-code"));
            if (code.empty()) { log.err(L"--stop-code requires a code like 0x7E"); return 2; }
            log.info(stopCodeExplanation(code));
            return 0;
        }
        if (hasFlag(argc, argv, L"--crash-bundle")) {
            std::wstring out = trim(flagValue(argc, argv, L"--crash-bundle"));
            if (out.empty()) { log.err(L"--crash-bundle requires a file path"); return 2; }
            return exportCrashBundle(out, hasFlag(argc, argv, L"--include-dumps"), log) ? 0 : 3;
        }
        if (hasFlag(argc, argv, L"--reg-snapshot")) {
            std::wstring mode = lower(trim(flagValue(argc, argv, L"--reg-snapshot")));
            // mode is the first value; a second positional (name/id) follows it.
            std::wstring arg;
            for (int i = 1; i + 2 < argc; ++i)
                if (_wcsicmp(argv[i], L"--reg-snapshot") == 0 && argv[i + 2][0] != L'-')
                    arg = argv[i + 2];
            if (mode.empty() || mode == L"list") {
                printRows3(scanRegSnapshots(log));
                return 0;
            }
            if (mode == L"verify") {
                // One-shot boot task target: report snapshots + deferred state.
                printRows3(scanRegSnapshots(log));
                int pending = verifyDeferredAfterReboot(log);
                log.info(format(L"reg-snapshot verify: %d deferred item(s) still pending", pending));
                return 0;
            }
            Journal j; std::wstring jpath;
            bool mutating = mode == L"create" || mode == L"restore" || mode == L"delete";
            if (mutating && !dry && !centreJournal3(j, jpath)) {
                log.err(L"cannot create journal"); return 2;
            }
            int rc = 2;
            if (mode == L"create") rc = regSnapshotCreate(arg, dry, dry ? nullptr : &j, log);
            else if (mode == L"restore") {
                if (arg.empty()) log.err(L"--reg-snapshot restore requires a snapshot id");
                else rc = regSnapshotRestore(arg, dry, assumeYes, dry ? nullptr : &j, log);
            } else if (mode == L"delete") {
                if (arg.empty()) log.err(L"--reg-snapshot delete requires a snapshot id");
                else rc = regSnapshotDelete({arg}, dry, dry ? nullptr : &j, log);
            } else {
                log.err(L"--reg-snapshot takes list|create|restore|delete|verify");
            }
            if (mutating && !dry) { j.close(); dropEmptyJournal(jpath); }
            return rc;
        }
        if (hasFlag(argc, argv, L"--search") || hasFlag(argc, argv, L"--favourites")) {
            std::wstring q = trim(flagValue(argc, argv, L"--search"));
            std::wstring chip = trim(flagValue(argc, argv, L"--chip"));
            if (hasFlag(argc, argv, L"--favourites") && chip.empty()) chip = L"favourites";
            printRows3(searchActions(m, q, chip, log));
            return 0;
        }
        if (hasFlag(argc, argv, L"--favourite")) {
            std::wstring id = trim(flagValue(argc, argv, L"--favourite"));
            if (id.empty() || !knownSelector(m, id)) {
                log.err(L"--favourite requires a known action id");
                return 2;
            }
            bool now = false;
            bool ok = toggleFavourite(id, now);
            log.info(format(L"favourite: %s %s", id.c_str(),
                            now ? L"starred" : L"unstarred"));
            return ok ? 0 : 3;
        }
        if (hasFlag(argc, argv, L"--recent")) {
            printRows3(recentApplied(m, log));
            return 0;
        }
        if (hasFlag(argc, argv, L"--save-custom")) {
            std::wstring name = trim(flagValue(argc, argv, L"--save-custom"));
            if (name.empty()) { log.err(L"--save-custom requires a profile name"); return 2; }
            auto sel = selectActions(m, groups, applyAll || wantAll || !groups.empty());
            if (sel.empty()) {
                log.err(L"save-custom: nothing selected (use --group G or --all)");
                return 2;
            }
            std::wstring bundle = trim(flagValue(argc, argv, L"--custom-bundle"));
            return saveCustomProfile(m, sel, name, bundle, log) ? 0 : 3;
        }
        if (hasFlag(argc, argv, L"--import-custom")) {
            std::wstring path = trim(flagValue(argc, argv, L"--import-custom"));
            if (path.empty()) { log.err(L"--import-custom requires a bundle/.conf path"); return 2; }
            return importCustomProfile(path, dry, log);
        }
        if (hasFlag(argc, argv, L"--diff-export")) {
            std::wstring out = trim(flagValue(argc, argv, L"--diff-export"));
            if (out.empty()) { log.err(L"--diff-export requires a file path"); return 2; }
            auto sel = selectActions(m, groups, applyAll || wantAll || !groups.empty());
            if (sel.empty()) { log.err(L"diff-export: nothing selected (use --group G or --all)"); return 2; }
            return exportExactDiff(m, sel, out, iEndsWith(out, L".html"), log) ? 0 : 3;
        }
        if (hasFlag(argc, argv, L"--diff")) {
            auto sel = selectActions(m, groups, applyAll || wantAll || !groups.empty());
            if (sel.empty()) { log.err(L"--diff: nothing selected (use --group G or --all)"); return 2; }
            log.info(exactDiffText(m, sel, log));
            log.info(L"exact diff only - nothing was changed (add --apply without --diff to run)");
            return 0;
        }
    }


    // ---- 1.26.0 centres round 4 ----
    {
        auto printRows4 = [&](const std::vector<CentreRow>& rows) {
            for (const auto& r : rows)
                log.info(format(L"  [%-16s] %-34s %-30s %s", r.c1.c_str(), r.c2.c_str(),
                                r.c3.c_str(), r.c4.c_str()));
        };
        auto positionalAfter = [&](const wchar_t* flag) {
            std::vector<std::wstring> out;
            for (int i = 1; i < argc; ++i) {
                if (_wcsicmp(argv[i], flag) != 0) continue;
                for (int k = i + 1; k < argc; ++k) {
                    std::wstring t = argv[k];
                    if (t == L"--dry-run" || t == L"--yes" || t == L"-y" ||
                        t == L"--verbose" || t == L"--log" || t == L"--no-log")
                        continue;
                    if (t.size() > 2 && t[0] == L'-' && t[1] == L'-') break;
                    out.push_back(t);
                }
                break;
            }
            return out;
        };
        auto centreJournal4 = [&](Journal& j, std::wstring& jpath) {
            std::wstring jdir = dataDir() + L"\\journal";
            ensureDir(jdir);
            jpath = newJournalPath(jdir);
            return j.open(jpath);
        };
        struct Centre4Flag { const wchar_t* flag; int which; };
        const Centre4Flag c4flags[] = {
            {L"--wu", 0}, {L"--power", 1}, {L"--network", 2},
            {L"--health", 3}, {L"--bundles", 4}, {L"--verb", 5},
        };
        for (auto cf : c4flags) {
            if (!hasFlag(argc, argv, cf.flag)) continue;
            auto args = positionalAfter(cf.flag);
            std::wstring mode = args.empty() ? L"" : lower(args[0]);
            std::wstring a1 = args.size() > 1 ? args[1] : L"";
            std::wstring a2 = args.size() > 2 ? args[2] : L"";
            bool listOnly = mode.empty() || mode == L"list" || mode == L"status";
            if (listOnly) {
                switch (cf.which) {
                case 0: printRows4(scanWuCentre(log)); break;
                case 1: printRows4(scanPowerCentre(log)); break;
                case 2: printRows4(scanNetworkCentre(log)); break;
                case 3: printRows4(scanHealthCentre(log)); break;
                case 4: printRows4(scanBundlesCentre(log)); break;
                case 5: printRows4(scanVerbsCentre(log)); break;
                }
                return 0;
            }
            Journal j; std::wstring jpath;
            if (!dry && !centreJournal4(j, jpath)) {
                log.err(L"cannot create journal");
                return 2;
            }
            Journal* jp = dry ? nullptr : &j;
            int rc = 2;
            switch (cf.which) {
            case 0: rc = wuCentreAction(mode, a1, a2, dry, assumeYes, jp, log); break;
            case 1: rc = powerCentreAction(mode, a1, dry, assumeYes, jp, log); break;
            case 2: rc = networkCentreAction(mode, a1, a2, dry, assumeYes, jp, log); break;
            case 3: rc = healthCentreAction(mode, a1, dry, assumeYes, jp, log); break;
            case 4: rc = bundlesCentreAction(mode, a1, dry, assumeYes, jp, log); break;
            case 5: {
                std::vector<std::wstring> rest(args.begin() + 1, args.end());
                rc = verbCentreAction(mode, rest, dry, jp, log);
                break;
            }
            }
            if (!dry) { j.close(); dropEmptyJournal(jpath); }
            return rc;
        }
        if (hasFlag(argc, argv, L"--health-report")) {
            std::wstring out = trim(flagValue(argc, argv, L"--health-report"));
            if (out.empty()) { log.err(L"--health-report requires a file path"); return 2; }
            return exportHealthReport(out, log) ? 0 : 3;
        }
        if (hasFlag(argc, argv, L"--offline-autoruns")) {
            std::wstring dir = trim(flagValue(argc, argv, L"--offline-autoruns"));
            if (dir.empty()) { log.err(L"--offline-autoruns needs a mounted Windows directory"); return 2; }
            bool dis = hasFlag(argc, argv, L"--offline-autorun-disable");
            bool en = hasFlag(argc, argv, L"--offline-autorun-enable");
            if (!dis && !en) {
                printRows4(scanOfflineAutoruns(dir, log));
                return 0;
            }
            std::wstring id = trim(flagValue(argc, argv,
                dis ? L"--offline-autorun-disable" : L"--offline-autorun-enable"));
            if (id.empty()) { log.err(L"offline autorun toggle needs an entry id"); return 2; }
            Journal j; std::wstring jpath;
            if (!dry && !centreJournal4(j, jpath)) {
                log.err(L"cannot create journal");
                return 2;
            }
            int rc = setOfflineAutorun(dir, id, en, dry, dry ? nullptr : &j, log);
            if (!dry) { j.close(); dropEmptyJournal(jpath); }
            return rc;
        }
    }


    // ---- 1.27.0 centres round 5 ----
    {
        auto printRows5 = [&](const std::vector<CentreRow>& rows) {
            for (const auto& r : rows)
                log.info(format(L"  [%s] [%-16s] %-34s %-30s %s",
                                r.checked ? L"x" : L" ", r.c1.c_str(),
                                r.c2.c_str(), r.c3.c_str(), r.c4.c_str()));
        };
        auto positional5 = [&](const wchar_t* flag) {
            std::vector<std::wstring> out;
            for (int i = 1; i < argc; ++i) {
                if (_wcsicmp(argv[i], flag) != 0) continue;
                for (int k = i + 1; k < argc; ++k) {
                    std::wstring t = argv[k];
                    if (t == L"--dry-run" || t == L"--yes" || t == L"-y" ||
                        t == L"--verbose" || t == L"--log" || t == L"--no-log" ||
                        t == L"--include-red" || t == L"--expert")
                        continue;
                    if (t.size() > 2 && t[0] == L'-' && t[1] == L'-') break;
                    out.push_back(t);
                }
                break;
            }
            return out;
        };
        auto journal5 = [&](Journal& j, std::wstring& jpath) {
            std::wstring jdir = dataDir() + L"\\journal";
            ensureDir(jdir);
            jpath = newJournalPath(jdir);
            return j.open(jpath);
        };
        struct C5 { const wchar_t* flag; int which; };
        const C5 c5flags[] = {
            {L"--wim", 0}, {L"--driverstore", 1}, {L"--component", 2},
            {L"--accounts", 3}, {L"--language", 4}, {L"--eventlog", 5},
            {L"--maintenance", 6}, {L"--latency", 7},
        };
        for (auto cf : c5flags) {
            if (!hasFlag(argc, argv, cf.flag)) continue;
            auto args = positional5(cf.flag);
            std::wstring mode = args.empty() ? L"" : lower(args[0]);
            std::vector<std::wstring> rest(
                args.begin() + (args.empty() ? 0 : 1), args.end());
            bool listOnly = mode.empty() || mode == L"list" ||
                            mode == L"status" ||
                            (cf.which == 5 && mode != L"export" &&
                             mode != L"clear") ||
                            (cf.which == 7 && mode != L"apply" &&
                             mode != L"export");
            if (listOnly) {
                switch (cf.which) {
                case 0: {
                    std::wstring wim = mode == L"list" && !rest.empty()
                                           ? rest[0]
                                           : (args.empty() ? L"" : args[0]);
                    printRows5(scanWimCentre(wim, log));
                    break;
                }
                case 1: printRows5(scanDriverStore(log)); break;
                case 2: printRows5(scanComponentStore(log)); break;
                case 3: printRows5(scanAccounts(log)); break;
                case 4: printRows5(scanLanguage(log)); break;
                case 5:
                    printRows5(scanEventLog(mode == L"list" ? L"" : args[0],
                                            log));
                    break;
                case 6: printRows5(scanMaintenance(log)); break;
                case 7: printRows5(scanLatency(m, log)); break;
                }
                return 0;
            }
            Journal j; std::wstring jpath;
            if (!dry && !journal5(j, jpath)) {
                log.err(L"cannot create journal");
                return 2;
            }
            Journal* jp = dry ? nullptr : &j;
            int rc = 2;
            switch (cf.which) {
            case 0: rc = wimCentreAction(m, mode, rest, dry, assumeYes, jp, log); break;
            case 1: rc = driverStoreAction(mode, rest, dry, assumeYes, jp, log); break;
            case 2: rc = componentStoreAction(mode, dry, assumeYes, jp, log); break;
            case 3:
                rc = accountsAction(mode, rest.empty() ? L"" : rest[0], dry,
                                    assumeYes, jp, log);
                break;
            case 4: rc = languageAction(mode, rest, dry, jp, log); break;
            case 5: rc = eventLogAction(mode, rest, dry, assumeYes, jp, log); break;
            case 6:
                rc = maintenanceAction(mode, rest.empty() ? L"" : rest[0],
                                       dry, jp, log);
                break;
            case 7:
                rc = latencyAction(m, mode, rest, dry, assumeYes, jp, log);
                break;
            }
            if (!dry) { j.close(); dropEmptyJournal(jpath); }
            return rc;
        }
        if (hasFlag(argc, argv, L"--unattended-write")) {
            std::wstring out = trim(flagValue(argc, argv, L"--unattended-write"));
            if (out.empty()) {
                log.err(L"--unattended-write requires a file path");
                return 2;
            }
            auto sel = selectActions(m, groups,
                                     applyAll || wantAll || !groups.empty());
            if (sel.empty()) {
                log.err(L"unattended-write: nothing selected (use --group G "
                        L"or --all)");
                return 2;
            }
            std::wstring reboot = lower(trim(
                flagValue(argc, argv, L"--reboot-policy")));
            if (reboot.empty()) reboot = L"never";
            return writeUnattended(out, sel, expert,
                                   !hasFlag(argc, argv, L"--no-restore-point"),
                                   reboot, log)
                       ? 0 : 3;
        }
        if (hasFlag(argc, argv, L"--unattended")) {
            std::wstring path = trim(flagValue(argc, argv, L"--unattended"));
            if (path.empty() || path[0] == L'-') {
                log.err(L"--unattended requires an .akunattend file");
                return 2;
            }
            return runUnattended(m, path, dry, assumeYes, log);
        }
    }

    // ---- Windows.old scan / ACL fix / extract / restore ----
    if (hasFlag(argc, argv, L"--winold-scan") || hasFlag(argc, argv, L"--winold-fix-acl") ||
        hasFlag(argc, argv, L"--winold-extract") || hasFlag(argc, argv, L"--winold-restore")) {
        WinOldOptions wo;
        std::wstring src = trim(flagValue(argc, argv, L"--winold"));
        if (!src.empty()) wo.sourceRoot = src;
        wo.userName = trim(flagValue(argc, argv, L"--user"));
        wo.targetRoot = trim(flagValue(argc, argv, L"--winold-target"));
        wo.regTestRoot = trim(flagValue(argc, argv, L"--winold-regtest"));
        wo.appFilter = flagValues(argc, argv, L"--app");
        wo.soldierMode = hasFlag(argc, argv, L"--soldier");
        wo.dryRun = dry;
        wo.verbose = verbose;

        std::wstring conf = lower(trim(flagValue(argc, argv, L"--conflict")));
        if (conf == L"backup") wo.conflict = WO_BACKUP;
        else if (conf == L"overwrite") wo.conflict = WO_OVERWRITE;
        else if (!conf.empty() && conf != L"skip") {
            log.err(L"unknown --conflict mode: " + conf + L" (use skip | backup | overwrite)");
            return 2;
        }

        auto only = flagValues(argc, argv, L"--only");
        if (!only.empty()) {
            wo.wantApps = wo.wantAppData = wo.wantReg = wo.wantShortcuts = false;
            wo.wantEnv = wo.wantDrivers = wo.wantServices = false;
            for (const auto& o : only) {
                std::wstring lo = lower(o);
                if (lo == L"all") {
                    wo.wantApps = wo.wantAppData = wo.wantReg = wo.wantShortcuts = true;
                    wo.wantEnv = wo.wantDrivers = wo.wantServices = true;
                } else if (lo == L"apps") wo.wantApps = true;
                else if (lo == L"appdata") wo.wantAppData = true;
                else if (lo == L"reg") wo.wantReg = true;
                else if (lo == L"shortcuts") wo.wantShortcuts = true;
                else if (lo == L"env") wo.wantEnv = true;
                else if (lo == L"drivers") wo.wantDrivers = true;
                else if (lo == L"services") wo.wantServices = true;
                else {
                    log.err(L"unknown --only item: " + o);
                    return 2;
                }
            }
        }

        if (hasFlag(argc, argv, L"--winold-scan")) {
            WinOldScan sc;
            if (!scanWinOld(wo, sc, log)) return 3;
            log.info(format(L"winold-scan: %s (user=%s) oldOS=%s build=%s hives=[SW:%s SYS:%s USR:%s]",
                            sc.sourceRoot.c_str(), sc.userName.c_str(),
                            sc.oldOsName.empty() ? L"?" : sc.oldOsName.c_str(),
                            sc.oldOsBuild.empty() ? L"?" : sc.oldOsBuild.c_str(),
                            sc.hasSoftwareHive ? L"ok" : L"no", sc.hasSystemHive ? L"ok" : L"no",
                            sc.hasUserHive ? L"ok" : L"no"));
            int missingDrv = 0, missingSvc = 0;
            for (const auto& d : sc.drivers) if (!d.alreadyLive) ++missingDrv;
            for (const auto& s : sc.services) if (!s.existsLive) ++missingSvc;
            log.info(format(L"winold-scan: apps/appdata=%d shortcuts=%d envDiffs=%d drivers=%d (%d missing) "
                            L"services=%d (%d missing) aclBlocked=%d",
                            (int)sc.apps.size(), (int)sc.shortcuts.size(), (int)sc.envDiffs.size(),
                            (int)sc.drivers.size(), missingDrv, (int)sc.services.size(), missingSvc,
                            sc.aclBlockedDirs));
            for (const auto& a : sc.apps)
                log.info(format(L"  [%-19s] %-28s %6d files %7llu KB%s%s",
                                a.sourceArea.c_str(), a.name.c_str(), a.files,
                                (unsigned long long)(a.bytes / 1024),
                                a.existsLive ? L" [live]" : L" [missing]",
                                a.aclBlocked ? L" [ACL-BLOCKED]" : L""));
            return 0;
        }

        if (hasFlag(argc, argv, L"--winold-fix-acl")) {
            int fd = 0, ff = 0, fl = 0;
            return fixWinOldAcls(wo.sourceRoot, wo.dryRun, fd, ff, fl, log) ? 0 : 3;
        }

        if (hasFlag(argc, argv, L"--winold-extract")) {
            std::wstring dest = trim(flagValue(argc, argv, L"--winold-extract"));
            if (dest.empty()) {
                log.err(L"--winold-extract requires a destination folder");
                return 2;
            }
            WinOldStats st;
            return extractWinOld(wo, dest, st, log) ? 0 : 3;
        }

        // --winold-restore
        Journal j;
        std::wstring jpath;
        if (!wo.dryRun) {
            std::wstring jdir = dataDir() + L"\\journal";
            ensureDir(jdir);
            jpath = newJournalPath(jdir);
            if (!j.open(jpath)) {
                log.err(L"cannot create journal: " + jpath);
                return 2;
            }
            log.info(L"journal: " + jpath);
        }
        WinOldStats st;
        bool ok = restoreWinOld(wo, j, st, log);
        if (!wo.dryRun) {
            j.close();
            if (dropEmptyJournal(jpath)) log.info(L"journal: empty (nothing changed)");
        }
        return ok ? 0 : 3;
    }
    if (hasFlag(argc, argv, L"--report") || hasFlag(argc, argv, L"--status")) {
        printReport(m, log);
        return 0;
    }
    if (hasFlag(argc, argv, L"--list")) {
        for (const auto& g : m.groups) log.info(L"[" + g.id + L"] " + g.title);
        for (const auto& a : m.actions) {
            log.info(format(L"%-28s %-6s %-6s %s%s", a.id.c_str(), tierName(a.tier), bootName(a.boot),
                            a.defaultOn ? L"on  " : L"off ",
                            a.dropped.empty() ? a.title.c_str() : (L"DROPPED: " + a.dropped).c_str()));
        }
        return 0;
    }

    // --diagnose: what is actually costing this machine time. Read-only, no journal, so it is
    // safe in a scheduled task or during a slow-morning investigation.
    if (hasFlag(argc, argv, L"--diagnose")) {
        int findings = runDiagnose(m, log);
        (void)findings;
        return 0; // a report, not a verdict: findings are for reading
    }

    // --snapshot: re-run every verify= check in the manifest and print only the ones that do
    // not hold. Quiet when the machine is in the expected state, so it works in a script.
    if (hasFlag(argc, argv, L"--snapshot")) {
        int ok = 0, bad = 0, unknown = 0;
        for (const Action* a : selectActions(m, groups, true)) {
            if (!a->verify.empty()) {
                std::wstring st;
                if (e.verify(*a, st)) {
                    ++ok;
                    continue;
                }
                ++bad;
                log.warn(format(L"MISMATCH %-28s [%s/%s] %s\n    want %s", a->id.c_str(),
                                tierName(a->tier), bootName(a->boot), st.c_str(), a->verify.c_str()));
                if (!a->why.empty()) log.info(L"    why: " + a->why);
                continue;
            }
            if (a->kind == K_TASK || a->kind == K_APPX || a->kind == K_APPX_PROV || a->kind == K_RUN ||
                a->kind == K_PROC)
                ++unknown;
        }
        log.info(format(L"snapshot: %d check(s) hold, %d mismatch, %d without a check", ok, bad, unknown));
        return bad == 0 ? 0 : 3;
    }

    // Drift check: install or remove the daily --snapshot task. Never part of a run - it is
    // housekeeping for AtlasKit itself, not a change to the OS.
    if (hasFlag(argc, argv, L"--drift-check")) {
        std::wstring v = lower(trim(flagValue(argc, argv, L"--drift-check")));
        std::wstring when;
        bool on = true;
        if (v == L"off" || v == L"remove" || v == L"delete") on = false;
        else if (v.empty() || v == L"on" || v == L"install") on = true;
        else if (v.find(L':') != std::wstring::npos) when = v; // "--drift-check 07:30"
        else {
            log.err(L"--drift-check takes on|off (or a daily time like 07:30), not \"" + v + L"\"");
            return 2;
        }
        std::wstring status;
        if (!installDriftCheck(on, when, status)) {
            log.err(status);
            return 3;
        }
        log.info(status);
        return 0;
    }

    if (hasFlag(argc, argv, L"--undo")) {
        std::wstring jp = flagValue(argc, argv, L"--undo");
        if (jp.empty()) jp = Journal::latestPath();
        if (jp.empty()) {
            log.err(L"no journal found");
            return 2;
        }
        if (GetFileAttributesW(jp.c_str()) == INVALID_FILE_ATTRIBUTES) {
            log.err(L"no such journal: " + jp + L"  (nothing was undone)");
            return 2;
        }
        VerboseRun vrun;
        vrun.beginEx(verbose, 1, log, dataDir() + L"\\journal", L"undo", jp, {},
                     true, L"undoing journal " + jp);
        if (!vrun.teePath().empty()) log.info(L"log file: " + vrun.teePath());
        vrun.stepStart(L"undo", L"Undo journal", jp);
        ULONGLONG undoStart = GetTickCount64();
        int restored = 0, failed = 0, irr = 0;
        bool ok = e.undo(jp, restored, failed, irr);
        vrun.stepDone(L"undo", ok, GetTickCount64() - undoStart,
                      format(L"restored=%d failed=%d irreversible=%d",
                             restored, failed, irr));
        vrun.summary(restored, failed, irr, cancelRequested());
        log.info(format(L"undo %s: restored=%d failed=%d irreversible=%d", ok ? L"ok" : L"incomplete",
                        restored, failed, irr));
        return ok ? 0 : 3;
    }

    // TrustedInstaller is borrowed inside runApply/runCleanup, after the journal exists.
    if (hasFlag(argc, argv, L"--cleanup-records")) return runCleanupRecords(dry, log);
    if (wantCleanup) return runCleanup(dry, cleanupOpt, wantPoint, wantTi, verbose, e, log);
    if (hasFlag(argc, argv, L"--locktest"))
        return runLockTest(log, !hasFlag(argc, argv, L"--close-lockers"));
    {
        std::vector<std::wstring> hp = flagValues(argc, argv, L"--hold-file");
        if (hp.size() >= 1) return holdFile(hp[0], hp.size() > 1 ? _wtoi(hp[1].c_str()) : 10);
    }

    // Naming a group (or a single action id) is an explicit request: include the actions
    // that are not on by default, otherwise "--group anc-ntfs" would select nothing at all.
    // Several --group flags (or a comma list) select the union, which is how a run of two
    // or three related groups is asked for.
    std::vector<const Action*> sel =
        selectActions(m, groups, applyAll || wantAll || !groups.empty());

    // --apply-all used to run an imported action and the curated one it contradicts; the later
    // manifest entry won. Hold the loser back and name it, instead of arguing with it later.
    if (applyAll) {
        // A boot=risky action is skipped when WinRE is missing, so it must not take a target
        // from a writer that will run. Ask once, and only if a risky action is in the set.
        RunGates gates;
        gates.redAllowed = expert;
        gates.assumeYes = assumeYes;
        for (const Action* a : sel) {
            if (a->boot == BOOT_RISKY) {
                std::wstring why;
                gates.winreOk = e.winReAvailable(why);
                break;
            }
        }
        std::vector<HeldBack> held;
        sel = arbitrateByTarget(sel, held, gates);
        for (const auto& h : held) log.warn(conflictLine(h));
        if (!held.empty()) log.info(L"apply-all: " + conflictSummary((int)held.size()));
    }
    if (sel.empty()) {
        log.warn(L"nothing selected (try --all or --group <id>)");
        return 1;
    }

    if (applyAll)
        log.info(format(L"apply-all: %d action(s) across %d group(s)%s", (int)sel.size(),
                        (int)m.groups.size(),
                        expert ? (redFromSettings ? L" (red included: opt-in from settings)"
                                                  : L" (red included: opt-in)")
                               : L" (red held back: no opt-in)"));
    else if (redFromSettings)
        log.info(L"red opt-in is on in settings — tier=red actions are allowed for this run");

    {
        RunLogOptions lo = runLogOptions();
        if (lo.context.empty()) {
            lo.context = applyAll ? L"apply-all" : L"apply";
            for (const auto& gsel : groups) lo.context += L" group=" + gsel;
            setRunLogOptions(lo);
        }
    }
    return runApply(sel, dry, expert, wantPoint, wantTi, assumeYes, verbose, e, log);
}

} // namespace ak





