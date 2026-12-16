// AtlasKit 1.19.0 — Native Total Telemetry/ETW/EventLog Engine & C++ Service/Task Trigger Watcher.
// Zero external dependencies, pure Win32/C++17 (-fno-exceptions -fno-rtti), journalled for --undo.
#pragma once
#include "atlas.h"
#include "engine.h"

namespace ak {

// ---- Live Telemetry, ETW AutoLogger, Live Trace & EventLog Audit ----
struct TelemetryAuditResult {
    std::vector<std::wstring> runningTraces;
    std::vector<std::wstring> enabledAutoLoggers;
    int disabledAutoLoggers = 0;
    int enabledEventChannels = 0;
    int disabledEventChannels = 0;
    std::wstring eventLogStart;
    std::wstring eventLogState;
    bool hostsBlocked = false;
    std::vector<std::wstring> activeServices;
    std::vector<std::wstring> activeTasks;
};
TelemetryAuditResult runTelemetryAudit(const LogFn& log);

// ---- Native ETW / EventLog / Total Telemetry Disable (journalled for --undo) ----
struct TelemetryNukeOptions {
    bool stopLiveTraces = true;
    bool disableAllAutoLoggers = true;
    bool includeUbpm = false;          // explicit opt-in: disabling UBPM breaks Windows service/task triggers
    bool disableEventLogChannels = false;
    bool disableEventLogService = false;
    bool dryRun = false;
    std::wstring testAutoLoggerRoot;   // optional HKCU sandbox key for functest.ps1
    std::wstring testChannelRoot;      // optional HKCU sandbox key for functest.ps1
};
struct TelemetryNukeStats {
    int tracesStopped = 0;
    int tracesFailed = 0;
    int autoLoggersDisabled = 0;
    int autoLoggersSkipped = 0;
    int channelsDisabled = 0;
    bool eventLogSvcDisabled = false;
    int errors = 0;
};
TelemetryNukeStats runTelemetryNuke(const TelemetryNukeOptions& opt, Journal* j, const LogFn& log);

// ---- Native C++ Service & Task Trigger Replacement (Zero ETW / Zero UBPM) ----
struct ServiceTriggerInfo {
    std::wstring serviceName;
    std::wstring startType;    // auto | manual | disabled
    std::wstring state;        // running | stopped
    std::wstring triggerType;  // IP_AVAILABILITY | DEVICE_ARRIVAL | DOMAIN_JOIN | FIREWALL | GP | NET_ENDPOINT | CUSTOM
    std::wstring action;       // START | STOP
    std::wstring subtypeGuid;
};
std::vector<ServiceTriggerInfo> enumerateServiceTriggers();
void printServiceTriggers(const std::vector<ServiceTriggerInfo>& items, const LogFn& log);

// On-demand trigger firing (starts a service or runs a \TaskPath without UBPM)
bool fireTriggerTarget(const std::wstring& target, bool dryRun, const LogFn& log);

// Lightweight Win32 event loop (NotifyIpInterfaceChange + RegisterDeviceNotificationW WM_DEVICECHANGE)
// Runs until Ctrl+C / WM_QUIT or `maxSeconds > 0` elapses. Zero ETW, zero UBPM dependency.
int runTriggerWatcher(int maxSeconds, bool dryRun, const LogFn& log);

// Auto-register / unregister `"<exe>" --trigger-watch` under HKLM\...\Run (works even with UBPM off)
bool registerTriggerWatcher(bool enable, bool dryRun, const std::wstring& testRegPath,
                            Journal* j, std::wstring& status);

// ---- Comprehensive "Is ALL Telemetry / Spying Gone?" Verifier (--check-spying / --privacy-verify) ----
struct SpyCheckItem {
    std::wstring category;    // Policy | AI/Spying | ETW | EventLog | Service | Task | Hosts
    std::wstring name;
    bool clean = false;       // true = disabled/removed/blocked, false = active leak
    bool pendingReboot = false; // true = kernel-protected live trace whose AutoLogger is already Start=0
    std::wstring detail;
    std::wstring fixHint;
};
struct SpyVerifyReport {
    std::vector<SpyCheckItem> items;
    int passed = 0;
    int leaks = 0;
    int pendingReboot = 0;
    bool allClean() const { return leaks == 0; }
};
SpyVerifyReport runSpyVerify(bool emitJson, const LogFn& log);

} // namespace ak
