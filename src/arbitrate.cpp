#include "arbitrate.h"
#include "engine.h"   // ifeoKeyPath: an IFEO entry is its registry key
#include <map>
#include <utility>

namespace ak {
namespace {

bool underKey(const std::wstring& key, const std::wstring& path) {
    if (!iStartsWith(path, key)) return false;
    return path.size() == key.size() || path[key.size()] == L'\\';
}

std::wstring joinLower(const std::vector<std::wstring>& v) {
    std::wstring out;
    for (const auto& s : v) out += lower(s) + L"|";
    return out;
}

// Two spellings can name the same registry key. HKCR is a merged view, but every write this
// tool makes runs as admin, so HKCR\X lands in HKLM\SOFTWARE\Classes\X; ControlSet001 and
// CurrentControlSet name the same services subtree at runtime; HKEY_* are long aliases. Without
// this, a pass ran the same key deletion twice (once per spelling) and could still let an
// import delete a key a curated action writes into.
std::wstring normalizeRegPath(const std::wstring& path) {
    std::wstring s = lower(path);
    static const std::vector<std::pair<std::wstring, std::wstring>> aliases = {
        {L"hkey_local_machine", L"hklm"},
        {L"hkey_current_user", L"hkcu"},
        {L"hkey_users", L"hku"},
        {L"hkey_current_config", L"hkcc"},
        {L"hkey_classes_root", L"hkcr"},
    };
    for (const auto& a : aliases) {
        if (s.size() >= a.first.size() && s.compare(0, a.first.size(), a.first) == 0 &&
            (s.size() == a.first.size() || s[a.first.size()] == L'\\')) {
            s = a.second + s.substr(a.first.size());
            break;
        }
    }
    if (iStartsWith(s, L"hkcr") && (s.size() == 4 || s[4] == L'\\'))
        s = L"hklm\\software\\classes" + s.substr(4);
    // Only ControlSet001 is the live set this manifest and the import both mean; a genuine
    // ControlSet002 must not be merged with the current one.
    const std::wstring cs = L"hklm\\system\\controlset";
    if (s.size() > cs.size() && s.compare(0, cs.size(), cs) == 0 &&
        s.compare(cs.size(), 3, L"001") == 0 &&
        (s.size() == cs.size() + 3 || s[cs.size() + 3] == L'\\'))
        s = L"hklm\\system\\currentcontrolset" + s.substr(cs.size() + 3);
    while (!s.empty() && s.back() == L'\\') s.pop_back();
    return s;
}

// A service's record lives in one registry key. An import that deletes that key owns the same
// target as an action that sets the service's start type, so they must not both run.
std::wstring serviceKeyPath(const std::wstring& name) {
    return L"HKLM\\SYSTEM\\CurrentControlSet\\Services\\" + name;
}

// True only for the kind that erases the subtree. A regkey action without type=delete just
// creates the key and must not suppress the values other actions write below it.
bool wholeKeyDelete(const Action& a) {
    return a.kind == K_REGKEY &&
           (lower(a.regType) == L"delete" || lower(a.regData) == L"delete");
}

// A canonical name for the thing an action writes. Empty means "no shared-target semantics".
// Named apart from the GUI's display-only targetOf(): this key is for comparison, not for
// showing a row's target, and the two must not be confused.
std::wstring arbTargetKey(const Action& a) {
    switch (a.kind) {
    case K_REG: return L"reg\\" + normalizeRegPath(a.regPath) + L"\\" + lower(a.regValue);
    case K_REGKEY: return L"key\\" + normalizeRegPath(a.regPath);
    case K_SVC: return L"key\\" + normalizeRegPath(serviceKeyPath(a.svcName));
    case K_IFEO: return L"ifeo\\" + lower(a.procName);
    case K_TASK: return L"task\\" + lower(a.taskPath);
    case K_FILE: return L"file\\" + lower(a.filePath);
    case K_DIR: return L"dir\\" + lower(a.filePath);
    case K_HOSTS: return a.hosts.empty() ? L"" : L"hosts\\" + joinLower(a.hosts);
    case K_APPX: return a.appxMatch.empty() ? L"" : L"appx\\" + joinLower(a.appxMatch);
    case K_APPX_PROV:
        return a.appxMatch.empty() ? L"" : L"appxprov\\" + joinLower(a.appxMatch);
    default: return L"";   // power/proc/run/... have no single shared target
    }
}

bool importedAction(const Action& a) {
    return iStartsWith(a.id, L"elev.") || iStartsWith(a.id, L"dr.");
}

bool betterWriter(const Action& a, size_t ia, const Action& b, size_t ib, const RunGates& gates) {
    int ra = writerRank(a, gates);
    int rb = writerRank(b, gates);
    return ra != rb ? ra < rb : ia < ib;
}

} // namespace

bool needsYesGate(const Action& a) {
    return a.tier == TIER_RED &&
           (iStartsWith(a.id, L"bitlocker.") || iStartsWith(a.id, L"bcd."));
}

bool willRun(const Action& a, const RunGates& gates) {
    if (a.boot == BOOT_NEVER) return false;
    if (a.boot == BOOT_RISKY && !gates.winreOk) return false;
    if (a.tier == TIER_RED && !gates.redAllowed) return false;
    if (needsYesGate(a) && !gates.assumeYes) return false;
    return true;
}

int writerRank(const Action& a, const RunGates& gates) {
    if (a.boot == BOOT_NEVER) return 0;
    if (!willRun(a, gates)) return 5;
    if (!a.verify.empty()) return 1;
    if (a.defaultOn) return 2;
    return importedAction(a) ? 4 : 3;
}

RunGates guiRunGates(bool includeRed, bool winreOk) {
    RunGates g;
    g.redAllowed = includeRed;
    // The GUI asks Yes/No instead of taking --yes, and No cancels the whole run, so a pass that
    // goes ahead carries every gated action's answer.
    g.assumeYes = true;
    g.winreOk = winreOk;
    return g;
}

std::wstring describeTarget(const Action& a) {
    switch (a.kind) {
    case K_REG: return a.regPath + L"\\" + a.regValue;
    case K_REGKEY: return a.regPath + (wholeKeyDelete(a) ? L" (whole key)" : L" (key)");
    case K_SVC: return L"service " + a.svcName;
    case K_IFEO: return L"IFEO entry " + a.procName;
    case K_TASK: return L"task " + a.taskPath;
    case K_FILE: case K_DIR: return a.filePath;
    case K_HOSTS: return L"hosts entry " + (a.hosts.empty() ? a.id : a.hosts[0]);
    case K_APPX: case K_APPX_PROV:
        return L"package " + (a.appxMatch.empty() ? a.id : a.appxMatch[0]);
    default: return a.id;
    }
}

std::wstring conflictLine(const HeldBack& h) {
    if (!h.action || !h.winner) return L"";
    std::wstring s = format(L"CONFLICT %-34s held back: %s is written by %s",
                            h.action->id.c_str(), describeTarget(*h.action).c_str(),
                            h.winner->id.c_str());
    if (!h.winner->verify.empty()) s += L" (verify=" + h.winner->verify + L")";
    return s;
}

std::wstring conflictSummary(int count) {
    return format(L"%d conflicting action(s) held back - one writer per target", count);
}

bool importBeatCurated(const HeldBack& h) {
    if (!h.action || !h.winner) return false;
    return !importedAction(*h.action) && importedAction(*h.winner);
}

std::vector<const Action*> arbitrateByTarget(const std::vector<const Action*>& in,
                                             std::vector<HeldBack>& held, const RunGates& gates) {
    std::vector<bool> keep(in.size(), true);
    std::map<std::wstring, size_t> best;   // exact target -> winning index
    for (size_t i = 0; i < in.size(); ++i) {
        std::wstring key = arbTargetKey(*in[i]);
        if (key.empty()) continue;
        auto it = best.find(key);
        if (it == best.end()) {
            best[key] = i;
            continue;
        }
        size_t j = it->second;
        if (betterWriter(*in[i], i, *in[j], j, gates)) {
            keep[j] = false;
            held.push_back({in[j], in[i]});
            it->second = i;
        } else {
            keep[i] = false;
            held.push_back({in[i], in[j]});
        }
    }

    // A whole-key write also covers values below it. If a kept value under the key outranks
    // the deletion, the deletion is the one held back: the curated writes are the end state.
    auto coveredBy = [](const Action& key, const Action& v) {
        if (!wholeKeyDelete(key)) return false;   // a create-key action writes only the key
        const std::wstring kp = normalizeRegPath(key.regPath);
        if (v.kind == K_REG) return underKey(kp, normalizeRegPath(v.regPath));
        if (v.kind == K_REGKEY) return underKey(kp, normalizeRegPath(v.regPath));
        if (v.kind == K_IFEO) return underKey(kp, normalizeRegPath(ifeoKeyPath(v.procName)));
        if (v.kind == K_SVC) return underKey(kp, normalizeRegPath(serviceKeyPath(v.svcName)));
        return false;
    };
    for (size_t i = 0; i < in.size(); ++i) {
        if (!keep[i] || in[i]->kind != K_REGKEY) continue;
        size_t bestUnder = in.size();
        for (size_t j = 0; j < in.size(); ++j) {
            if (!keep[j] || j == i || !coveredBy(*in[i], *in[j])) continue;
            if (bestUnder == in.size() ||
                betterWriter(*in[j], j, *in[bestUnder], bestUnder, gates))
                bestUnder = j;
        }
        if (bestUnder == in.size()) continue;
        if (betterWriter(*in[i], i, *in[bestUnder], bestUnder, gates)) {
            for (size_t j = 0; j < in.size(); ++j) {
                if (!keep[j] || j == i || !coveredBy(*in[i], *in[j])) continue;
                keep[j] = false;
                held.push_back({in[j], in[i]});
            }
        } else {
            keep[i] = false;
            held.push_back({in[i], in[bestUnder]});
        }
    }

    // A winner can be held back later (a verified writer that arrives after it, or a service
    // record covering a key deletion). Point every held-back action at the writer that really
    // keeps the target, so a CONFLICT line never names an action that will not run.
    std::map<const Action*, const Action*> replacedBy;
    for (const auto& p : held) replacedBy[p.action] = p.winner;
    for (auto& p : held) {
        const Action* w = p.winner;
        for (size_t hop = 0; hop <= held.size(); ++hop) {
            auto it = replacedBy.find(w);
            if (it == replacedBy.end()) break;
            w = it->second;
        }
        p.winner = w;
    }

    std::vector<const Action*> out;
    for (size_t i = 0; i < in.size(); ++i)
        if (keep[i]) out.push_back(in[i]);
    return out;
}

RunAllPlan planRunEverything(const Manifest& m, const RunGates& gates) {
    RunAllPlan plan;
    std::vector<const Action*> sel;
    sel.reserve(m.actions.size());
    for (const auto& a : m.actions) {
        if (!a.usable()) continue;
        ++plan.total;
        if (a.tier == TIER_RED && !gates.redAllowed) {
            ++plan.redHeld;
            continue;
        }
        sel.push_back(&a);
    }
    plan.actions = arbitrateByTarget(sel, plan.held, gates);
    for (const Action* a : plan.actions)
        if (a->boot == BOOT_NEVER) ++plan.neverHeld;
    for (const auto& h : plan.held)
        if (importBeatCurated(h)) ++plan.heldByImport;
    return plan;
}

} // namespace ak
