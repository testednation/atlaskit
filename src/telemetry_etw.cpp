// AtlasKit 1.19.0 — Native Total Telemetry/ETW/EventLog Engine & C++ Service/Task Trigger Watcher.
// Pure Win32/C++17 (-fno-exceptions -fno-rtti), zero external runtimes, journalled for --undo.
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <netioapi.h>
#include <windows.h>
#include <evntrace.h>
#include <dbt.h>

#ifndef SERVICE_CONFIG_TRIGGER_INFO
#define SERVICE_CONFIG_TRIGGER_INFO 8
#endif
#ifndef SERVICE_TRIGGER_ACTION_SERVICE_START
#define SERVICE_TRIGGER_ACTION_SERVICE_START 1
#define SERVICE_TRIGGER_ACTION_SERVICE_STOP  2
#endif
#ifndef SERVICE_TRIGGER_TYPE_DEVICE_INTERFACE_ARRIVAL
#define SERVICE_TRIGGER_TYPE_DEVICE_INTERFACE_ARRIVAL 1
#define SERVICE_TRIGGER_TYPE_IP_ADDRESS_AVAILABILITY  2
#define SERVICE_TRIGGER_TYPE_DOMAIN_JOIN              3
#define SERVICE_TRIGGER_TYPE_FIREWALL_PORT_EVENT      4
#define SERVICE_TRIGGER_TYPE_GROUP_POLICY             5
#define SERVICE_TRIGGER_TYPE_NETWORK_ENDPOINT         6
#define SERVICE_TRIGGER_TYPE_CUSTOM                   20
#endif

struct AK_SERVICE_TRIGGER_SPECIFIC_DATA_ITEM {
    DWORD dwDataType;
    DWORD cbData;
    PBYTE pData;
};
struct AK_SERVICE_TRIGGER {
    DWORD dwTriggerType;
    DWORD dwAction;
    GUID* pTriggerSubtype;
    DWORD cDataItems;
    AK_SERVICE_TRIGGER_SPECIFIC_DATA_ITEM* pDataItems;
};
struct AK_SERVICE_TRIGGER_INFO {
    DWORD cTriggers;
    AK_SERVICE_TRIGGER* pTriggers;
    PBYTE pReserved;
};

#include "telemetry_etw.h"
#include "deferred.h"

#include <algorithm>
#include <atomic>
#include <cstring>
#include <set>
#include <sstream>

namespace ak {
namespace {

bool splitRoot(const std::wstring& full, HKEY& root, std::wstring& rootName, std::wstring& sub) {
    size_t pos = full.find(L'\\');
    if (pos == std::wstring::npos) return false;
    std::wstring r = lower(full.substr(0, pos));
    sub = full.substr(pos + 1);
    if (r == L"hklm" || r == L"hkey_local_machine") { root = HKEY_LOCAL_MACHINE; rootName = L"HKLM"; return true; }
    if (r == L"hkcu" || r == L"hkey_current_user") { root = HKEY_CURRENT_USER; rootName = L"HKCU"; return true; }
    return false;
}

bool readDword(HKEY root, const std::wstring& sub, const wchar_t* val, DWORD& out) {
    HKEY k = nullptr;
    if (RegOpenKeyExW(root, sub.c_str(), 0, KEY_QUERY_VALUE | KEY_WOW64_64KEY, &k) != ERROR_SUCCESS)
        return false;
    DWORD type = 0, data = 0, sz = sizeof(data);
    LONG rc = RegQueryValueExW(k, val, nullptr, &type, (LPBYTE)&data, &sz);
    RegCloseKey(k);
    if (rc != ERROR_SUCCESS || type != REG_DWORD) return false;
    out = data;
    return true;
}

std::wstring guidStr(const GUID& g) {
    return format(L"{%08lx-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x}",
                  (unsigned long)g.Data1, (unsigned)g.Data2, (unsigned)g.Data3,
                  (unsigned)g.Data4[0], (unsigned)g.Data4[1], (unsigned)g.Data4[2],
                  (unsigned)g.Data4[3], (unsigned)g.Data4[4], (unsigned)g.Data4[5],
                  (unsigned)g.Data4[6], (unsigned)g.Data4[7]);
}

// Native ETW QueryAllTracesW enumeration (no logman.exe needed)
std::vector<std::wstring> queryRunningEtwTraces() {
    std::vector<std::wstring> out;
    const ULONG kMaxSessions = 64;
    const size_t kNameBytes = 512 * sizeof(wchar_t);
    const size_t kBufSize = sizeof(EVENT_TRACE_PROPERTIES) + 2 * kNameBytes;
    std::vector<std::vector<BYTE>> storage(kMaxSessions);
    std::vector<PEVENT_TRACE_PROPERTIES> ptrs(kMaxSessions);
    for (ULONG i = 0; i < kMaxSessions; ++i) {
        storage[i].assign(kBufSize, 0);
        auto* p = (PEVENT_TRACE_PROPERTIES)storage[i].data();
        p->Wnode.BufferSize = (ULONG)kBufSize;
        p->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);
        p->LogFileNameOffset = (ULONG)(sizeof(EVENT_TRACE_PROPERTIES) + kNameBytes);
        ptrs[i] = p;
    }
    ULONG count = 0;
    ULONG rc = QueryAllTracesW(ptrs.data(), kMaxSessions, &count);
    if (rc != ERROR_SUCCESS && rc != ERROR_MORE_DATA) return out;
    for (ULONG i = 0; i < count && i < kMaxSessions; ++i) {
        auto* p = ptrs[i];
        if (p->LoggerNameOffset > 0 && p->LoggerNameOffset < kBufSize) {
            const wchar_t* name = (const wchar_t*)(storage[i].data() + p->LoggerNameOffset);
            if (name && name[0]) out.push_back(name);
        }
    }
    return out;
}

bool stopLiveEtwTrace(const std::wstring& sessionName, std::wstring& errOut) {
    const size_t kNameBytes = 512 * sizeof(wchar_t);
    const size_t kBufSize = sizeof(EVENT_TRACE_PROPERTIES) + 2 * kNameBytes;
    std::vector<BYTE> buf(kBufSize, 0);
    auto* p = (PEVENT_TRACE_PROPERTIES)buf.data();
    p->Wnode.BufferSize = (ULONG)kBufSize;
    p->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);
    p->LogFileNameOffset = (ULONG)(sizeof(EVENT_TRACE_PROPERTIES) + kNameBytes);
    ULONG rc = ControlTraceW(0, sessionName.c_str(), p, EVENT_TRACE_CONTROL_STOP);
    if (rc == ERROR_SUCCESS || rc == ERROR_WMI_INSTANCE_NOT_FOUND) return true;
    errOut = strerr(rc);
    return false;
}

std::vector<std::wstring> enumSubKeys(HKEY root, const std::wstring& subPath) {
    std::vector<std::wstring> names;
    HKEY k = nullptr;
    if (RegOpenKeyExW(root, subPath.c_str(), 0, KEY_ENUMERATE_SUB_KEYS | KEY_WOW64_64KEY, &k) != ERROR_SUCCESS)
        return names;
    DWORD idx = 0;
    while (true) {
        wchar_t name[512] = {0};
        DWORD nlen = 512;
        LONG rc = RegEnumKeyExW(k, idx++, name, &nlen, nullptr, nullptr, nullptr, nullptr);
        if (rc == ERROR_NO_MORE_ITEMS) break;
        if (rc == ERROR_SUCCESS && nlen > 0) names.push_back(std::wstring(name, nlen));
    }
    RegCloseKey(k);
    return names;
}

bool runHidden(const std::wstring& cmdLine, std::wstring& outText, DWORD& exitCode, DWORD timeoutMs = 15000) {
    outText.clear();
    exitCode = (DWORD)-1;
    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = TRUE;
    HANDLE rd = nullptr, wr = nullptr;
    if (!CreatePipe(&rd, &wr, &sa, 0)) return false;
    SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    si.hStdOutput = wr;
    si.hStdError = wr;
    si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
    PROCESS_INFORMATION pi{};
    std::wstring mut = cmdLine;
    BOOL ok = CreateProcessW(nullptr, &mut[0], nullptr, nullptr, TRUE, CREATE_NO_WINDOW,
                             nullptr, nullptr, &si, &pi);
    CloseHandle(wr);
    if (!ok) { CloseHandle(rd); return false; }
    std::string raw;
    char buf[4096];
    DWORD got = 0;
    ULONGLONG t0 = GetTickCount64();
    while (true) {
        DWORD avail = 0;
        if (PeekNamedPipe(rd, nullptr, 0, nullptr, &avail, nullptr) && avail > 0) {
            DWORD chunk = avail < sizeof(buf) ? avail : (DWORD)sizeof(buf);
            if (ReadFile(rd, buf, chunk, &got, nullptr) && got > 0) raw.append(buf, got);
            continue;
        }
        if (WaitForSingleObject(pi.hProcess, 40) == WAIT_OBJECT_0) {
            while (ReadFile(rd, buf, sizeof(buf), &got, nullptr) && got > 0) raw.append(buf, got);
            break;
        }
        if (GetTickCount64() - t0 > timeoutMs) { TerminateProcess(pi.hProcess, 1); break; }
    }
    GetExitCodeProcess(pi.hProcess, &exitCode);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    CloseHandle(rd);
    if (!raw.empty()) {
        int n = MultiByteToWideChar(CP_UTF8, 0, raw.c_str(), (int)raw.size(), nullptr, 0);
        UINT cp = CP_UTF8;
        if (n <= 0) { cp = CP_ACP; n = MultiByteToWideChar(CP_ACP, 0, raw.c_str(), (int)raw.size(), nullptr, 0); }
        if (n > 0) {
            outText.resize((size_t)n);
            MultiByteToWideChar(cp, 0, raw.c_str(), (int)raw.size(), &outText[0], n);
        }
    }
    return true;
}

const wchar_t* triggerTypeName(DWORD type) {
    switch (type) {
    case SERVICE_TRIGGER_TYPE_DEVICE_INTERFACE_ARRIVAL: return L"DEVICE_ARRIVAL";
    case SERVICE_TRIGGER_TYPE_IP_ADDRESS_AVAILABILITY:  return L"IP_AVAILABILITY";
    case SERVICE_TRIGGER_TYPE_DOMAIN_JOIN:              return L"DOMAIN_JOIN";
    case SERVICE_TRIGGER_TYPE_FIREWALL_PORT_EVENT:      return L"FIREWALL_PORT";
    case SERVICE_TRIGGER_TYPE_GROUP_POLICY:             return L"GROUP_POLICY";
    case SERVICE_TRIGGER_TYPE_NETWORK_ENDPOINT:         return L"NET_ENDPOINT";
    case SERVICE_TRIGGER_TYPE_CUSTOM:                   return L"CUSTOM_ETW";
    default:                                            return L"OTHER";
    }
}

const wchar_t* startTypeLabel(DWORD st) {
    switch (st) {
    case SERVICE_BOOT_START:   return L"boot";
    case SERVICE_SYSTEM_START: return L"system";
    case SERVICE_AUTO_START:   return L"auto";
    case SERVICE_DEMAND_START: return L"manual";
    case SERVICE_DISABLED:     return L"disabled";
    default:                   return L"unknown";
    }
}

} // namespace

// ============================================================================
// 1. Live Telemetry, ETW AutoLogger, Live Trace & EventLog Audit
// ============================================================================
TelemetryAuditResult runTelemetryAudit(const LogFn& log) {
    TelemetryAuditResult r;
    r.runningTraces = queryRunningEtwTraces();

    const std::wstring alRoot = L"SYSTEM\\CurrentControlSet\\Control\\WMI\\Autologger";
    for (const auto& name : enumSubKeys(HKEY_LOCAL_MACHINE, alRoot)) {
        DWORD st = 0;
        if (readDword(HKEY_LOCAL_MACHINE, alRoot + L"\\" + name, L"Start", st)) {
            if (st != 0) r.enabledAutoLoggers.push_back(name);
            else ++r.disabledAutoLoggers;
        }
    }

    const std::wstring chRoot = L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WINEVT\\Channels";
    for (const auto& name : enumSubKeys(HKEY_LOCAL_MACHINE, chRoot)) {
        DWORD en = 0;
        if (readDword(HKEY_LOCAL_MACHINE, chRoot + L"\\" + name, L"Enabled", en)) {
            if (en != 0) ++r.enabledEventChannels;
            else ++r.disabledEventChannels;
        }
    }

    if (!queryService(L"EventLog", r.eventLogStart, r.eventLogState)) {
        r.eventLogStart = L"absent";
        r.eventLogState = L"absent";
    }

    r.hostsBlocked = hostsHasEntry(L"vortex.data.microsoft.com");

    static const wchar_t* kWatchSvcs[] = {
        L"DiagTrack", L"dmwappushservice", L"DPS", L"WdiServiceHost", L"WdiSystemHost",
        L"diagsvc", L"WerSvc", L"wercplsupport", L"DoSvc", L"CDPSvc", L"EventLog",
        L"Wecsvc", L"PcaSvc", L"MapsBroker", L"lfsvc", L"NVWMI", L"NvTelemetryContainer"
    };
    for (const wchar_t* s : kWatchSvcs) {
        std::wstring st, state;
        if (queryService(s, st, state) && (state == L"running" || st != L"disabled")) {
            r.activeServices.push_back(format(L"%s (%s/%s)", s, st.c_str(), state.c_str()));
        }
    }

    log.info(L"=== AtlasKit Total Telemetry, ETW & EventLog Audit ===");
    log.info(format(L"  Live ETW Traces      : %d running", (int)r.runningTraces.size()));
    if (!r.runningTraces.empty()) {
        std::wstring list;
        for (size_t i = 0; i < r.runningTraces.size(); ++i) {
            if (i) list += L", ";
            list += r.runningTraces[i];
        }
        log.info(L"    Active traces      : " + list);
    }
    log.info(format(L"  Registry AutoLoggers : %d enabled (Start!=0), %d disabled (Start=0)",
                    (int)r.enabledAutoLoggers.size(), r.disabledAutoLoggers));
    if (!r.enabledAutoLoggers.empty()) {
        std::wstring list;
        for (size_t i = 0; i < r.enabledAutoLoggers.size(); ++i) {
            if (i) list += L", ";
            list += r.enabledAutoLoggers[i];
        }
        log.info(L"    Enabled AutoLoggers: " + list);
    }
    log.info(format(L"  EventLog Service     : start=%s state=%s",
                    r.eventLogStart.c_str(), r.eventLogState.c_str()));
    log.info(format(L"  WINEVT Channels      : %d enabled, %d disabled",
                    r.enabledEventChannels, r.disabledEventChannels));
    log.info(format(L"  Hosts Telemetry Block: %s", r.hostsBlocked ? L"ACTIVE" : L"NOT BLOCKED"));
    log.info(format(L"  Non-Disabled Services: %d", (int)r.activeServices.size()));
    if (!r.activeServices.empty()) {
        std::wstring list;
        for (size_t i = 0; i < r.activeServices.size(); ++i) {
            if (i) list += L", ";
            list += r.activeServices[i];
        }
        log.info(L"    Services           : " + list);
    }
    return r;
}

// ============================================================================
// 2. Native ETW / EventLog / Total Telemetry Disable (journalled for --undo)
// ============================================================================
TelemetryNukeStats runTelemetryNuke(const TelemetryNukeOptions& opt, Journal* j, const LogFn& log) {
    TelemetryNukeStats st;
    log.info(format(L"=== AtlasKit Native ETW / EventLog Disable%s ===",
                    opt.dryRun ? L" (dry-run)" : L""));

    // A. Disable Registry AutoLoggers (journalled via regWrite)
    if (opt.disableAllAutoLoggers) {
        HKEY root = HKEY_LOCAL_MACHINE;
        std::wstring rootName = L"HKLM";
        std::wstring subRoot = L"SYSTEM\\CurrentControlSet\\Control\\WMI\\Autologger";
        if (!opt.testAutoLoggerRoot.empty()) {
            if (!splitRoot(opt.testAutoLoggerRoot, root, rootName, subRoot)) {
                log.err(L"telemetry-nuke: invalid test autologger root: " + opt.testAutoLoggerRoot);
                ++st.errors;
                return st;
            }
        }
        auto names = enumSubKeys(root, subRoot);
        for (const auto& name : names) {
            if (!opt.includeUbpm && _wcsicmp(name.c_str(), L"UBPM") == 0) {
                ++st.autoLoggersSkipped;
                log.info(L"  SKIP AutoLogger UBPM (pass --include-ubpm to disable)");
                continue;
            }
            DWORD cur = 0;
            bool hasStart = readDword(root, subRoot + L"\\" + name, L"Start", cur);
            if (hasStart && cur == 0) continue;
            if (!hasStart && opt.testAutoLoggerRoot.empty()) continue; // skip template-only keys without Start
            std::wstring fullKey = rootName + L"\\" + subRoot + L"\\" + name;
            if (opt.dryRun) {
                ++st.autoLoggersDisabled;
                log.info(format(L"  dry-run: AutoLogger '%s' Start=%lu -> 0", name.c_str(), (unsigned long)cur));
            } else {
                std::wstring rst;
                if (regWrite(fullKey, L"Start", L"dword", L"0", j, rst)) {
                    ++st.autoLoggersDisabled;
                    log.info(format(L"  AutoLogger '%s' Start=0 (%s)", name.c_str(), rst.c_str()));
                } else {
                    ++st.errors;
                    log.warn(format(L"  AutoLogger '%s' FAILED: %s", name.c_str(), rst.c_str()));
                }
            }
        }
    }

    // B. Stop live ETW trace sessions via ControlTraceW (skip if running in sandbox test mode)
    if (opt.stopLiveTraces && opt.testAutoLoggerRoot.empty() && opt.testChannelRoot.empty()) {
        auto traces = queryRunningEtwTraces();
        for (const auto& tr : traces) {
            if (!opt.includeUbpm && _wcsicmp(tr.c_str(), L"UBPM") == 0) {
                log.info(L"  SKIP live trace UBPM (pass --include-ubpm to stop)");
                continue;
            }
            if (opt.dryRun) {
                ++st.tracesStopped;
                log.info(L"  dry-run: stop live ETW trace '" + tr + L"'");
            } else {
                std::wstring err;
                if (stopLiveEtwTrace(tr, err)) {
                    ++st.tracesStopped;
                    log.info(L"  stopped live ETW trace: " + tr);
                } else {
                    ++st.tracesFailed;
                    log.warn(L"  could not stop live ETW trace '" + tr + L"': " + err);
                }
            }
        }
    }

    // C. Disable WINEVT Event Log channels (Enabled=0, journalled)
    if (opt.disableEventLogChannels) {
        HKEY root = HKEY_LOCAL_MACHINE;
        std::wstring rootName = L"HKLM";
        std::wstring subRoot = L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WINEVT\\Channels";
        if (!opt.testChannelRoot.empty()) {
            if (!splitRoot(opt.testChannelRoot, root, rootName, subRoot)) {
                log.err(L"telemetry-nuke: invalid test channel root: " + opt.testChannelRoot);
                ++st.errors;
                return st;
            }
        }
        auto channels = enumSubKeys(root, subRoot);
        for (const auto& ch : channels) {
            DWORD en = 0;
            if (!readDword(root, subRoot + L"\\" + ch, L"Enabled", en) || en == 0) continue;
            std::wstring fullKey = rootName + L"\\" + subRoot + L"\\" + ch;
            if (opt.dryRun) {
                ++st.channelsDisabled;
            } else {
                std::wstring rst;
                if (regWrite(fullKey, L"Enabled", L"dword", L"0", j, rst)) {
                    ++st.channelsDisabled;
                } else {
                    ++st.errors;
                }
            }
        }
        log.info(format(L"  WINEVT Channels: %s %d enabled channel(s)",
                        opt.dryRun ? L"dry-run would disable" : L"disabled", st.channelsDisabled));
    }

    // D. Disable EventLog service (Start=4, stopped, journalled)
    if (opt.disableEventLogService && opt.testAutoLoggerRoot.empty() && opt.testChannelRoot.empty()) {
        if (opt.dryRun) {
            st.eventLogSvcDisabled = true;
            log.info(L"  dry-run: EventLog service -> disabled + stopped");
        } else {
            Action a;
            a.id = L"telemetry.nuke.eventlog";
            a.kind = K_SVC;
            a.svcName = L"EventLog";
            a.svcStart = L"disabled";
            a.svcState = L"";  // never stop EventLog live
            a.tier = TIER_RED;
            a.boot = BOOT_SAFE;
            std::wstring rst;
            Journal dummy;
            Engine eng(log); bool ok = applyOrStageDeferred(eng, a, j ? *j : dummy, L"", rst);
            if (!ok) {
                // Fallback: write Start=4 directly (journalled) if SCM refuses
                ok = regWrite(L"HKLM\\SYSTEM\\CurrentControlSet\\Services\\EventLog",
                              L"Start", L"dword", L"4", j, rst);
            }
            st.eventLogSvcDisabled = ok;
            if (ok) log.info(L"  EventLog service: disabled (" + rst + L")");
            else { ++st.errors; log.warn(L"  EventLog service FAILED: " + rst); }
        }
    }

    log.info(format(L"telemetry-nuke summary: autoLoggers=%d (skipped=%d) tracesStopped=%d (failed=%d) channels=%d eventLog=%s errors=%d",
                    st.autoLoggersDisabled, st.autoLoggersSkipped, st.tracesStopped, st.tracesFailed,
                    st.channelsDisabled, st.eventLogSvcDisabled ? L"disabled" : L"unchanged", st.errors));
    return st;
}

// ============================================================================
// 3. Native C++ Service & Task Trigger Replacement (Zero ETW / Zero UBPM)
// ============================================================================
std::vector<ServiceTriggerInfo> enumerateServiceTriggers() {
    std::vector<ServiceTriggerInfo> out;
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ENUMERATE_SERVICE);
    if (!scm) return out;

    DWORD bytesNeeded = 0, svcCount = 0, resume = 0;
    EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_STATE_ALL,
                          nullptr, 0, &bytesNeeded, &svcCount, &resume, nullptr);
    if (bytesNeeded == 0) { CloseServiceHandle(scm); return out; }

    std::vector<BYTE> buf(bytesNeeded);
    if (!EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_STATE_ALL,
                               buf.data(), bytesNeeded, &bytesNeeded, &svcCount, &resume, nullptr)) {
        CloseServiceHandle(scm);
        return out;
    }

    auto* list = (ENUM_SERVICE_STATUS_PROCESSW*)buf.data();
    for (DWORD i = 0; i < svcCount; ++i) {
        SC_HANDLE h = OpenServiceW(scm, list[i].lpServiceName, SERVICE_QUERY_CONFIG);
        if (!h) continue;

        DWORD tneed = 0;
        QueryServiceConfig2W(h, SERVICE_CONFIG_TRIGGER_INFO, nullptr, 0, &tneed);
        if (tneed > 0) {
            std::vector<BYTE> tbuf(tneed);
            if (QueryServiceConfig2W(h, SERVICE_CONFIG_TRIGGER_INFO, tbuf.data(), tneed, &tneed)) {
                auto* ti = (AK_SERVICE_TRIGGER_INFO*)tbuf.data();
                if (ti->cTriggers > 0 && ti->pTriggers) {
                    // Query start type once
                    DWORD cneed = 0;
                    std::wstring startLbl = L"unknown";
                    QueryServiceConfigW(h, nullptr, 0, &cneed);
                    if (cneed > 0) {
                        std::vector<BYTE> cbuf(cneed);
                        auto* cfg = (LPQUERY_SERVICE_CONFIGW)cbuf.data();
                        if (QueryServiceConfigW(h, cfg, cneed, &cneed))
                            startLbl = startTypeLabel(cfg->dwStartType);
                    }
                    std::wstring stateLbl = (list[i].ServiceStatusProcess.dwCurrentState == SERVICE_RUNNING)
                                                ? L"running"
                                                : L"stopped";
                    for (DWORD t = 0; t < ti->cTriggers; ++t) {
                        const AK_SERVICE_TRIGGER& tr = ti->pTriggers[t];
                        ServiceTriggerInfo info;
                        info.serviceName = list[i].lpServiceName;
                        info.startType = startLbl;
                        info.state = stateLbl;
                        info.triggerType = triggerTypeName(tr.dwTriggerType);
                        info.action = (tr.dwAction == SERVICE_TRIGGER_ACTION_SERVICE_START) ? L"START" : L"STOP";
                        info.subtypeGuid = tr.pTriggerSubtype ? guidStr(*tr.pTriggerSubtype) : L"";
                        out.push_back(info);
                    }
                }
            }
        }
        CloseServiceHandle(h);
    }
    CloseServiceHandle(scm);
    return out;
}

void printServiceTriggers(const std::vector<ServiceTriggerInfo>& items, const LogFn& log) {
    std::set<std::wstring> uniqSvcs;
    int ipCount = 0, devCount = 0, customCount = 0;
    for (const auto& it : items) {
        uniqSvcs.insert(lower(it.serviceName));
        if (it.triggerType == L"IP_AVAILABILITY") ++ipCount;
        else if (it.triggerType == L"DEVICE_ARRIVAL") ++devCount;
        else if (it.triggerType == L"CUSTOM_ETW") ++customCount;
    }
    log.info(format(L"=== AtlasKit Native Service Trigger Inventory (%d triggers across %d services) ===",
                    (int)items.size(), (int)uniqSvcs.size()));
    log.info(format(L"  Breakdown: IP_AVAILABILITY=%d  DEVICE_ARRIVAL=%d  CUSTOM_ETW=%d  other=%d",
                    ipCount, devCount, customCount,
                    (int)items.size() - ipCount - devCount - customCount));
    for (const auto& it : items) {
        log.info(format(L"  %-28s [%-8s/%-7s] %-5s %-15s %s",
                        it.serviceName.c_str(), it.startType.c_str(), it.state.c_str(),
                        it.action.c_str(), it.triggerType.c_str(), it.subtypeGuid.c_str()));
    }
}

bool fireTriggerTarget(const std::wstring& target, bool dryRun, const LogFn& log) {
    if (target.empty()) {
        log.err(L"trigger-fire: target name required (service name or \\TaskPath)");
        return false;
    }
    if (target[0] == L'\\') {
        if (dryRun) {
            log.info(L"trigger-fire (dry-run): would run scheduled task " + target);
            return true;
        }
        std::wstring out;
        DWORD ec = 0;
        std::wstring sch = nativeSystemDir() + L"\\schtasks.exe";
        bool ok = runHidden(L"\"" + sch + L"\" /Run /TN \"" + target + L"\"", out, ec, 15000) && ec == 0;
        if (ok) log.info(L"trigger-fire: started task " + target);
        else log.err(L"trigger-fire: task failed: " + trim(out));
        return ok;
    }

    if (dryRun) {
        std::wstring st, state;
        queryService(target, st, state);
        log.info(format(L"trigger-fire (dry-run): would start service '%s' (current: %s/%s)",
                        target.c_str(), st.c_str(), state.c_str()));
        return true;
    }
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) { log.err(L"trigger-fire: OpenSCManager failed: " + strerr(GetLastError())); return false; }
    SC_HANDLE h = OpenServiceW(scm, target.c_str(), SERVICE_START | SERVICE_QUERY_STATUS);
    if (!h) {
        DWORD e = GetLastError();
        CloseServiceHandle(scm);
        log.err(L"trigger-fire: OpenService '" + target + L"' failed: " + strerr(e));
        return false;
    }
    SERVICE_STATUS_PROCESS ssp{};
    DWORD need = 0;
    bool ok = false;
    if (QueryServiceStatusEx(h, SC_STATUS_PROCESS_INFO, (LPBYTE)&ssp, sizeof(ssp), &need) &&
        ssp.dwCurrentState == SERVICE_RUNNING) {
        log.info(L"trigger-fire: service '" + target + L"' is already running");
        ok = true;
    } else if (StartServiceW(h, 0, nullptr)) {
        log.info(L"trigger-fire: started service '" + target + L"'");
        ok = true;
    } else {
        DWORD e = GetLastError();
        if (e == ERROR_SERVICE_ALREADY_RUNNING) {
            log.info(L"trigger-fire: service '" + target + L"' is already running");
            ok = true;
        } else {
            log.err(L"trigger-fire: StartService '" + target + L"' failed: " + strerr(e));
        }
    }
    CloseServiceHandle(h);
    CloseServiceHandle(scm);
    return ok;
}

// Lightweight zero-ETW/zero-UBPM trigger watcher state
struct TriggerWatcherCtx {
    LogFn log;
    bool dryRun = false;
    std::vector<std::wstring> ipTriggerSvcs;
    std::vector<std::wstring> devTriggerSvcs;
    std::atomic<int> ipEvents{0};
    std::atomic<int> devEvents{0};
};

static TriggerWatcherCtx* gWatchCtx = nullptr;

static void fireManualBatch(const std::vector<std::wstring>& svcs, const wchar_t* reason,
                            bool dryRun, const LogFn& log) {
    for (const auto& s : svcs) {
        std::wstring st, state;
        if (!queryService(s, st, state)) continue;
        if (st == L"disabled" || state == L"running") continue;
        log.info(format(L"trigger-watch [%s]: firing '%s'", reason, s.c_str()));
        fireTriggerTarget(s, dryRun, log);
    }
}

static VOID NETIOAPI_API_ onIpInterfaceChange(PVOID callerCtx, PMIB_IPINTERFACE_ROW,
                                              MIB_NOTIFICATION_TYPE notifType) {
    auto* ctx = (TriggerWatcherCtx*)callerCtx;
    if (!ctx) return;
    if (notifType == MibAddInstance || notifType == MibParameterNotification) {
        ctx->ipEvents.fetch_add(1);
        fireManualBatch(ctx->ipTriggerSvcs, L"IP_CHANGE", ctx->dryRun, ctx->log);
    }
}

static LRESULT CALLBACK triggerHiddenWndProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    if (msg == WM_DEVICECHANGE && (wp == DBT_DEVICEARRIVAL || wp == DBT_DEVNODES_CHANGED)) {
        if (gWatchCtx) {
            gWatchCtx->devEvents.fetch_add(1);
            fireManualBatch(gWatchCtx->devTriggerSvcs, L"DEVICE_ARRIVAL", gWatchCtx->dryRun, gWatchCtx->log);
        }
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

int runTriggerWatcher(int maxSeconds, bool dryRun, const LogFn& log) {
    auto all = enumerateServiceTriggers();
    TriggerWatcherCtx ctx;
    ctx.log = log;
    ctx.dryRun = dryRun;

    std::set<std::wstring> seenIp, seenDev;
    for (const auto& it : all) {
        if (it.action != L"START" || it.startType == L"disabled") continue;
        if (it.triggerType == L"IP_AVAILABILITY" && seenIp.insert(lower(it.serviceName)).second)
            ctx.ipTriggerSvcs.push_back(it.serviceName);
        if (it.triggerType == L"DEVICE_ARRIVAL" && seenDev.insert(lower(it.serviceName)).second)
            ctx.devTriggerSvcs.push_back(it.serviceName);
    }

    log.info(format(L"=== AtlasKit Native C++ Trigger Watcher (zero ETW / zero UBPM)%s ===",
                    dryRun ? L" [dry-run]" : L""));
    log.info(format(L"  Tracking %d IP-triggered service(s) and %d Device-triggered service(s)",
                    (int)ctx.ipTriggerSvcs.size(), (int)ctx.devTriggerSvcs.size()));

    gWatchCtx = &ctx;

    // 1. Register IP interface change hook (iphlpapi — zero ETW)
    HANDLE ipNotify = nullptr;
    DWORD ipRc = NotifyIpInterfaceChange(AF_UNSPEC, onIpInterfaceChange, &ctx, FALSE, &ipNotify);
    log.info(format(L"  NotifyIpInterfaceChange : %s", ipRc == NO_ERROR ? L"active" : strerr(ipRc).c_str()));

    // 2. Hidden Win32 message-only window for WM_DEVICECHANGE (zero ETW)
    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = triggerHiddenWndProc;
    wc.hInstance = GetModuleHandleW(nullptr);
    wc.lpszClassName = L"AtlasKitTriggerWatchWnd";
    RegisterClassExW(&wc);
    HWND hwnd = CreateWindowExW(0, L"AtlasKitTriggerWatchWnd", L"AtlasKitTriggerWatch",
                                0, 0, 0, 0, 0, HWND_MESSAGE, nullptr, wc.hInstance, nullptr);
    HDEVNOTIFY devNotify = nullptr;
    if (hwnd) {
        DEV_BROADCAST_DEVICEINTERFACE_W filter{};
        filter.dbcc_size = sizeof(filter);
        filter.dbcc_devicetype = DBT_DEVTYP_DEVICEINTERFACE;
        devNotify = RegisterDeviceNotificationW(hwnd, &filter,
                                                DEVICE_NOTIFY_WINDOW_HANDLE | DEVICE_NOTIFY_ALL_INTERFACE_CLASSES);
    }
    log.info(format(L"  RegisterDeviceNotification: %s", devNotify ? L"active" : L"unavailable"));

    ULONGLONG startTick = GetTickCount64();
    ULONGLONG limitMs = (maxSeconds > 0) ? ((ULONGLONG)maxSeconds * 1000ULL) : 0ULL;
    if (limitMs > 0) log.info(format(L"  Running bounded watch loop for %d second(s)...", maxSeconds));
    else log.info(L"  Watching for IP & Device trigger events (Ctrl+C to stop)...");

    while (true) {
        MSG msg{};
        while (PeekMessageW(&msg, nullptr, 0, 0, PM_REMOVE)) {
            if (msg.message == WM_QUIT) goto done;
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        if (limitMs > 0 && (GetTickCount64() - startTick) >= limitMs) break;
        Sleep(100);
    }

done:
    if (devNotify) UnregisterDeviceNotification(devNotify);
    if (hwnd) DestroyWindow(hwnd);
    if (ipNotify) CancelMibChangeNotify2(ipNotify);
    gWatchCtx = nullptr;

    log.info(format(L"trigger-watch stopped (ipEvents=%d devEvents=%d)",
                    ctx.ipEvents.load(), ctx.devEvents.load()));
    return 0;
}

bool registerTriggerWatcher(bool enable, bool dryRun, const std::wstring& testRegPath,
                            Journal* j, std::wstring& status) {
    std::wstring regPath = testRegPath.empty()
                               ? L"HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run"
                               : testRegPath;
    const std::wstring valName = L"AtlasKitTriggerWatch";
    wchar_t selfPath[MAX_PATH] = {0};
    GetModuleFileNameW(nullptr, selfPath, MAX_PATH);
    std::wstring cmd = format(L"\"%s\" --trigger-watch", selfPath);

    if (dryRun) {
        status = enable ? (L"dry-run: would register " + regPath + L"\\" + valName + L" = " + cmd)
                        : (L"dry-run: would remove " + regPath + L"\\" + valName);
        return true;
    }

    if (enable) {
        bool ok = regWrite(regPath, valName, L"sz", cmd, j, status);
        if (ok) status = L"registered auto-start trigger watcher at " + regPath + L"\\" + valName;
        return ok;
    } else {
        HKEY root = nullptr;
        std::wstring rn, sub;
        if (!splitRoot(regPath, root, rn, sub)) { status = L"invalid registry path"; return false; }
        HKEY k = nullptr;
        LONG rc = RegOpenKeyExW(root, sub.c_str(), 0, KEY_SET_VALUE | KEY_QUERY_VALUE | KEY_WOW64_64KEY, &k);
        if (rc != ERROR_SUCCESS) { status = L"already absent"; return true; }
        bool present = false;
        std::wstring prev = regReadString(regPath, valName, present);
        rc = RegDeleteValueW(k, valName.c_str());
        RegCloseKey(k);
        if (rc == ERROR_FILE_NOT_FOUND) { status = L"already unregistered"; return true; }
        if (rc != ERROR_SUCCESS) { status = L"unregister failed: " + strerr((DWORD)rc); return false; }
        if (j && present) j->add({L"reg", regPath, valName, L"sz", prev});
        status = L"unregistered auto-start trigger watcher from " + regPath + L"\\" + valName;
        return true;
    }
}

// ============================================================================
// 4. Comprehensive "Is ALL Telemetry / Spying Gone?" Verifier
// ============================================================================
static std::wstring spyJsonEsc(const std::wstring& s) {
    std::wstring out;
    out.reserve(s.size() + 8);
    for (wchar_t c : s) {
        if (c == L'"') out += L"\\\"";
        else if (c == L'\\') out += L"\\\\";
        else if (c == L'\n') out += L"\\n";
        else if (c == L'\r') out += L"\\r";
        else if (c < 0x20) out += format(L"\\u%04x", (unsigned)c);
        else out += c;
    }
    return out;
}

SpyVerifyReport runSpyVerify(bool emitJson, const LogFn& log) {
    SpyVerifyReport rep;
    auto addItem = [&](const wchar_t* cat, const std::wstring& name, bool clean,
                       const std::wstring& detail, const std::wstring& fix, bool pending = false) {
        SpyCheckItem it;
        it.category = cat;
        it.name = name;
        it.clean = clean;
        it.pendingReboot = pending;
        it.detail = detail;
        it.fixHint = fix;
        rep.items.push_back(it);
        if (clean) ++rep.passed;
        else if (pending) ++rep.pendingReboot;
        else ++rep.leaks;
    };

    // A. OS Diagnostic & Telemetry Policies
    struct RegCheck {
        const wchar_t* cat;
        const wchar_t* name;
        HKEY root;
        const wchar_t* sub;
        const wchar_t* val;
        DWORD want;
        const wchar_t* fix;
    };
    static const RegCheck kChecks[] = {
        {L"Policy",    L"AllowTelemetry (Policy)",       HKEY_LOCAL_MACHINE, L"SOFTWARE\\Policies\\Microsoft\\Windows\\DataCollection", L"AllowTelemetry", 0, L"--apply --group telemetry-policy"},
        {L"Policy",    L"AllowTelemetry (Legacy)",       HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\DataCollection", L"AllowTelemetry", 0, L"--apply --group telemetry-policy"},
        {L"Policy",    L"DisableOneSettingsDownloads",   HKEY_LOCAL_MACHINE, L"SOFTWARE\\Policies\\Microsoft\\Windows\\DataCollection", L"DisableOneSettingsDownloads", 1, L"--apply --group telemetry-policy"},
        {L"Policy",    L"DoNotShowFeedbackNotifications",HKEY_LOCAL_MACHINE, L"SOFTWARE\\Policies\\Microsoft\\Windows\\DataCollection", L"DoNotShowFeedbackNotifications", 1, L"--apply --group telemetry-policy"},
        {L"Policy",    L"AllowDeviceNameInTelemetry",    HKEY_LOCAL_MACHINE, L"SOFTWARE\\Policies\\Microsoft\\Windows\\DataCollection", L"AllowDeviceNameInTelemetry", 0, L"--apply --group telemetry-policy"},
        {L"Policy",    L"CEIP Disabled (Policy)",        HKEY_LOCAL_MACHINE, L"SOFTWARE\\Policies\\Microsoft\\SQMClient\\Windows", L"CEIPEnable", 0, L"--apply --group telemetry-policy"},
        {L"Policy",    L"WER Disabled (Policy)",         HKEY_LOCAL_MACHINE, L"SOFTWARE\\Policies\\Microsoft\\Windows\\Windows Error Reporting", L"Disabled", 1, L"--apply --group telemetry-policy"},
        {L"Policy",    L"Tailored Experiences Off",      HKEY_CURRENT_USER,  L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Privacy", L"TailoredExperiencesWithDiagnosticDataEnabled", 0, L"--apply --group telemetry-policy"},
        {L"AI/Spying", L"Windows Copilot Policy Off",    HKEY_LOCAL_MACHINE, L"SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsCopilot", L"TurnOffWindowsCopilot", 1, L"--apply --group ai-copilot"},
        {L"AI/Spying", L"Recall Snapshots Off",          HKEY_LOCAL_MACHINE, L"SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsAI", L"DisableAIDataAnalysis", 1, L"--apply --group ai-recall"},
        {L"AI/Spying", L"Click to Do Off",               HKEY_LOCAL_MACHINE, L"SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsAI", L"DisableClickToDo", 1, L"--apply --group ai-recall"},
        {L"AI/Spying", L"Generative AI Force Deny",      HKEY_LOCAL_MACHINE, L"SOFTWARE\\Policies\\Microsoft\\Windows\\AppPrivacy", L"LetAppsAccessGenerativeAI", 2, L"--apply --group ai-recall"},
        {L"AI/Spying", L"Advertising ID Off",            HKEY_CURRENT_USER,  L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\AdvertisingInfo", L"Enabled", 0, L"--apply --group anc-privacy"},
        {L"AI/Spying", L"Activity Feed / Timeline Off",  HKEY_LOCAL_MACHINE, L"SOFTWARE\\Policies\\Microsoft\\Windows\\System", L"EnableActivityFeed", 0, L"--apply --group anc-privacy"},
        {L"AI/Spying", L"Upload User Activities Off",    HKEY_LOCAL_MACHINE, L"SOFTWARE\\Policies\\Microsoft\\Windows\\System", L"UploadUserActivities", 0, L"--apply --group anc-privacy"},
        {L"AI/Spying", L"Typing/Input Telemetry Off",    HKEY_CURRENT_USER,  L"SOFTWARE\\Microsoft\\InputPersonalization", L"RestrictImplicitTextCollection", 1, L"--apply --group anc-privacy"},
        {L"Scanning",  L"Defender Real-Time Monitoring Off", HKEY_LOCAL_MACHINE, L"SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Real-Time Protection", L"DisableRealtimeMonitoring", 1, L"--apply --group noscan-defender (red)"},
        {L"Scanning",  L"Defender Cloud Reporting Off",      HKEY_LOCAL_MACHINE, L"SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Spynet", L"SpynetReporting", 0, L"--apply --group noscan-defender (red)"},
        {L"Scanning",  L"SmartScreen App Policy Off",       HKEY_LOCAL_MACHINE, L"SOFTWARE\\Policies\\Microsoft\\Windows\\System", L"EnableSmartScreen", 0, L"--apply --group noscan-windows (red)"},
        {L"Browser",   L"Edge DiagnosticData Off",          HKEY_LOCAL_MACHINE, L"SOFTWARE\\Policies\\Microsoft\\Edge", L"DiagnosticData", 0, L"--apply --group noscan-edge"},
        {L"Browser",   L"Edge SmartScreen Off",             HKEY_LOCAL_MACHINE, L"SOFTWARE\\Policies\\Microsoft\\Edge", L"SmartScreenEnabled", 0, L"--apply --group noscan-edge (red)"},
        {L"Browser",   L"Edge Shopping Assistant Off",      HKEY_LOCAL_MACHINE, L"SOFTWARE\\Policies\\Microsoft\\Edge", L"EdgeShoppingAssistantEnabled", 0, L"--apply --group noscan-edge"},
        {L"Browser",   L"Chrome Metrics Reporting Off",     HKEY_LOCAL_MACHINE, L"SOFTWARE\\Policies\\Google\\Chrome", L"MetricsReportingEnabled", 0, L"--apply --group noscan-chrome"},
        {L"Browser",   L"Chrome Safe Browsing Level 0",     HKEY_LOCAL_MACHINE, L"SOFTWARE\\Policies\\Google\\Chrome", L"SafeBrowsingProtectionLevel", 0, L"--apply --group noscan-chrome (red)"},
        {L"Browser",   L"Chrome Password Leak Detection Off",HKEY_LOCAL_MACHINE, L"SOFTWARE\\Policies\\Google\\Chrome", L"PasswordLeakDetectionEnabled", 0, L"--apply --group noscan-chrome"},
        {L"Browser",   L"Firefox Telemetry Off",            HKEY_LOCAL_MACHINE, L"SOFTWARE\\Policies\\Mozilla\\Firefox", L"DisableTelemetry", 1, L"--apply --group noscan-firefox"},
        {L"Browser",   L"Firefox Studies Off",              HKEY_LOCAL_MACHINE, L"SOFTWARE\\Policies\\Mozilla\\Firefox", L"DisableFirefoxStudies", 1, L"--apply --group noscan-firefox"},
        {L"Browser",   L"Firefox Safe Browsing Lookups Off",HKEY_LOCAL_MACHINE, L"SOFTWARE\\Policies\\Mozilla\\Firefox", L"DisableSafeBrowsing", 1, L"--apply --group noscan-firefox (red)"},
    };
    for (const auto& c : kChecks) {
        DWORD v = 0;
        bool ok = readDword(c.root, c.sub, c.val, v) && v == c.want;
        addItem(c.cat, c.name, ok,
                ok ? format(L"ok (%lu)", (unsigned long)v)
                   : (readDword(c.root, c.sub, c.val, v) ? format(L"LEAK: value=%lu (want %lu)", (unsigned long)v, (unsigned long)c.want)
                                                         : format(L"LEAK: not set (want %lu)", (unsigned long)c.want)),
                c.fix);
    }

    // B. ETW AutoLoggers & Live Traces
    const std::wstring alRoot = L"SYSTEM\\CurrentControlSet\\Control\\WMI\\Autologger";
    std::vector<std::wstring> enabledAL;
    int disabledAL = 0;
    for (const auto& name : enumSubKeys(HKEY_LOCAL_MACHINE, alRoot)) {
        DWORD st = 0;
        if (readDword(HKEY_LOCAL_MACHINE, alRoot + L"\\" + name, L"Start", st)) {
            if (st != 0) enabledAL.push_back(name);
            else ++disabledAL;
        }
    }
    if (enabledAL.empty()) {
        addItem(L"ETW", L"Registry WMI\\Autologger\\*", true,
                format(L"0 enabled, %d disabled (Start=0)", disabledAL), L"");
    } else {
        std::wstring joined;
        for (size_t i = 0; i < enabledAL.size(); ++i) { if (i) joined += L", "; joined += enabledAL[i]; }
        addItem(L"ETW", L"Registry WMI\\Autologger\\*", false,
                format(L"%d still enabled: %s", (int)enabledAL.size(), joined.c_str()),
                L"--telemetry-nuke --include-red --include-ubpm --ti");
    }

    auto running = queryRunningEtwTraces();
    if (running.empty()) {
        addItem(L"ETW", L"Live ETW Trace Sessions", true, L"0 running", L"");
    } else {
        // Distinguish traces whose AutoLogger is ALREADY Start=0 (pending reboot) vs active non-disabled traces
        std::vector<std::wstring> activeLeaks, bootPending;
        for (const auto& tr : running) {
            DWORD st = 1;
            bool hasKey = readDword(HKEY_LOCAL_MACHINE, alRoot + L"\\" + tr, L"Start", st);
            if (hasKey && st == 0) bootPending.push_back(tr);
            else activeLeaks.push_back(tr);
        }
        if (activeLeaks.empty()) {
            std::wstring joined;
            for (size_t i = 0; i < bootPending.size(); ++i) { if (i) joined += L", "; joined += bootPending[i]; }
            addItem(L"ETW", L"Live ETW Trace Sessions", false,
                    format(L"%d kernel-boot trace(s) pending reboot (Start=0 set): %s",
                           (int)bootPending.size(), joined.c_str()),
                    L"Reboot Windows to clear kernel-locked boot traces", true);
        } else {
            std::wstring joined;
            for (size_t i = 0; i < activeLeaks.size(); ++i) { if (i) joined += L", "; joined += activeLeaks[i]; }
            addItem(L"ETW", L"Live ETW Trace Sessions", false,
                    format(L"%d active trace(s): %s", (int)activeLeaks.size(), joined.c_str()),
                    L"--telemetry-nuke --include-red --include-ubpm --ti");
        }
    }

    // C. EventLog Service & WINEVT Channels
    std::wstring evStart, evState;
    bool evAbsent = !queryService(L"EventLog", evStart, evState);
    bool evClean = evAbsent || (evStart == L"disabled" && evState != L"running");
    addItem(L"EventLog", L"EventLog Service", evClean,
            evAbsent ? L"removed" : format(L"start=%s state=%s", evStart.c_str(), evState.c_str()),
            L"--eventlog-disable --include-red --ti");

    const std::wstring chRoot = L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WINEVT\\Channels";
    int chEn = 0, chDis = 0;
    for (const auto& ch : enumSubKeys(HKEY_LOCAL_MACHINE, chRoot)) {
        DWORD en = 0;
        if (readDword(HKEY_LOCAL_MACHINE, chRoot + L"\\" + ch, L"Enabled", en)) {
            if (en != 0) ++chEn; else ++chDis;
        }
    }
    addItem(L"EventLog", L"WINEVT Channels", chEn == 0,
            format(L"%d enabled, %d disabled", chEn, chDis),
            L"--eventlog-disable --include-red --ti");

    // D. Telemetry / Spying Services
    static const wchar_t* kSpySvcs[] = {
        L"DiagTrack", L"dmwappushservice", L"DPS", L"WdiServiceHost", L"WdiSystemHost",
        L"diagsvc", L"WerSvc", L"wercplsupport", L"DoSvc", L"CDPSvc", L"Wecsvc",
        L"PcaSvc", L"MapsBroker", L"lfsvc", L"RemoteRegistry", L"NVWMI", L"NvTelemetryContainer"
    };
    std::vector<std::wstring> leakySvcs;
    for (const wchar_t* s : kSpySvcs) {
        std::wstring st, state;
        if (queryService(s, st, state) && (state == L"running" || st != L"disabled")) {
            leakySvcs.push_back(format(L"%s(%s/%s)", s, st.c_str(), state.c_str()));
        }
    }
    if (leakySvcs.empty()) {
        addItem(L"Service", L"Telemetry & Spying Services (17 checked)", true,
                L"all disabled or removed", L"");
    } else {
        std::wstring joined;
        for (size_t i = 0; i < leakySvcs.size(); ++i) { if (i) joined += L", "; joined += leakySvcs[i]; }
        addItem(L"Service", L"Telemetry & Spying Services (17 checked)", false,
                format(L"%d active/non-disabled: %s", (int)leakySvcs.size(), joined.c_str()),
                L"--apply --include-red --ti --group telemetry-services,telemetry-extra,gpu-display");
    }

    // E. Telemetry Scheduled Tasks (read-only schtasks check)
    std::wstring schOut;
    DWORD schEc = 0;
    std::wstring schExe = nativeSystemDir() + L"\\schtasks.exe";
    std::vector<std::wstring> leakyTasks;
    if (runHidden(L"\"" + schExe + L"\" /query /fo CSV /nh", schOut, schEc, 15000) && schEc == 0) {
        static const wchar_t* kTaskPats[] = {
            L"application experience", L"customer experience", L"device information",
            L"diskdiagnostic", L"feedback\\siuf", L"flighting\\onesettings",
            L"windows error reporting", L"autochk\\proxy", L"cloudexperiencehost\\createobjecttask",
            L"updateorchestrator\\report policies"
        };
        std::wistringstream ss(schOut);
        std::wstring line;
        while (std::getline(ss, line)) {
            std::wstring lo = lower(line);
            if (lo.find(L"\"disabled\"") != std::wstring::npos) continue;
            for (const wchar_t* pat : kTaskPats) {
                if (lo.find(pat) != std::wstring::npos) {
                    // Extract first quoted CSV field (task path)
                    size_t q1 = line.find(L'"');
                    size_t q2 = (q1 != std::wstring::npos) ? line.find(L'"', q1 + 1) : std::wstring::npos;
                    std::wstring tn = (q1 != std::wstring::npos && q2 != std::wstring::npos)
                                          ? line.substr(q1 + 1, q2 - q1 - 1)
                                          : trim(line);
                    leakyTasks.push_back(tn);
                    break;
                }
            }
        }
    }
    if (leakyTasks.empty()) {
        addItem(L"Task", L"Telemetry & CEIP Scheduled Tasks", true, L"0 active telemetry tasks", L"");
    } else {
        std::wstring joined;
        for (size_t i = 0; i < leakyTasks.size(); ++i) { if (i) joined += L", "; joined += leakyTasks[i]; }
        addItem(L"Task", L"Telemetry & CEIP Scheduled Tasks", false,
                format(L"%d active: %s", (int)leakyTasks.size(), joined.c_str()),
                L"--apply --group telemetry-tasks,telemetry-extra");
    }

    // F. Hosts Block (key telemetry endpoints)
    static const wchar_t* kKeyHosts[] = {
        L"vortex.data.microsoft.com",
        L"settings-win.data.microsoft.com",
        L"watson.telemetry.microsoft.com",
        L"events.data.microsoft.com",
        L"functional.events.data.microsoft.com",
        L"edge.activity.windows.com",
    };
    int hostsHit = 0;
    std::vector<std::wstring> missingHosts;
    for (const wchar_t* h : kKeyHosts) {
        if (hostsHasEntry(h)) ++hostsHit;
        else missingHosts.push_back(h);
    }
    if (missingHosts.empty()) {
        addItem(L"Hosts", L"Telemetry Endpoints Blocked", true,
                format(L"%d/%d core endpoints blocked in hosts", hostsHit, (int)(sizeof(kKeyHosts) / sizeof(kKeyHosts[0]))), L"");
    } else {
        std::wstring joined;
        for (size_t i = 0; i < missingHosts.size(); ++i) { if (i) joined += L", "; joined += missingHosts[i]; }
        addItem(L"Hosts", L"Telemetry Endpoints Blocked", false,
                format(L"missing %d endpoint(s): %s", (int)missingHosts.size(), joined.c_str()),
                L"--apply --group telemetry-hosts");
    }

    // Output report
    if (emitJson) {
        std::wostringstream js;
        js << L"{\n";
        js << L"  \"verdict\": \"" << (rep.allClean() ? (rep.pendingReboot > 0 ? L"CLEAN_PENDING_REBOOT" : L"CLEAN") : L"LEAKS_FOUND") << L"\",\n";
        js << L"  \"passed\": " << rep.passed << L",\n";
        js << L"  \"leaks\": " << rep.leaks << L",\n";
        js << L"  \"pendingReboot\": " << rep.pendingReboot << L",\n";
        js << L"  \"checks\": [\n";
        for (size_t i = 0; i < rep.items.size(); ++i) {
            const auto& it = rep.items[i];
            js << L"    {\"category\":\"" << spyJsonEsc(it.category)
               << L"\",\"name\":\"" << spyJsonEsc(it.name)
               << L"\",\"status\":\"" << (it.clean ? L"CLEAN" : (it.pendingReboot ? L"PENDING_REBOOT" : L"LEAK"))
               << L"\",\"detail\":\"" << spyJsonEsc(it.detail)
               << L"\",\"fix\":\"" << spyJsonEsc(it.fixHint) << L"\"}"
               << (i + 1 < rep.items.size() ? L"," : L"") << L"\n";
        }
        js << L"  ]\n}";
        log.info(js.str());
    } else {
        log.info(L"=== AtlasKit Zero-Telemetry & Spying Verification ===");
        for (const auto& it : rep.items) {
            const wchar_t* tag = it.clean ? L"CLEAN  " : (it.pendingReboot ? L"REBOOT " : L"LEAK   ");
            std::wstring line = format(L"  [%s] [%-9s] %-36s %s",
                                       tag, it.category.c_str(), it.name.c_str(), it.detail.c_str());
            if (it.clean) log.info(line);
            else if (it.pendingReboot) log.warn(line + L"  (" + it.fixHint + L")");
            else log.err(line + L"  -> fix: AtlasKit.exe " + it.fixHint);
        }
        if (rep.allClean() && rep.pendingReboot == 0) {
            log.info(format(L"VERDICT: CLEAN - 0 telemetry/spying leaks (%d/%d checks passed)",
                            rep.passed, (int)rep.items.size()));
        } else if (rep.allClean()) {
            log.warn(format(L"VERDICT: CLEAN (REBOOT PENDING) - 0 active leaks, %d kernel trace(s) cleared on next reboot (%d passed)",
                            rep.pendingReboot, rep.passed));
        } else {
            log.err(format(L"VERDICT: LEAKS FOUND - %d leak(s), %d pending reboot, %d passed",
                           rep.leaks, rep.pendingReboot, rep.passed));
        }
    }
    return rep;
}

} // namespace ak
