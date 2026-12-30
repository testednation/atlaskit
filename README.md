<p align="left"><img src="res/shternware-logo.png" width="96" alt="atlaskit icon"></p>

# AtlasKit

**by Shternware by Merkosoft — Software that shines.**

Windows 11 AI removal, telemetry removal and Ancels-style performance tweaks in one
dependency-free Win32 executable. Every change is journalled, and the journal is the
product: if AtlasKit cannot put something back, it says so before it runs.

Built with MinGW-w64 and nothing else. No MSVC, no CMake, no external libraries, no
bundled third-party binaries. The release ships twice out of one staging step: a portable
zip whose `install.cmd` wraps Windows' own `Copy-Item`, and an Inno Setup
`-setup.exe` that installs the same staged tree. Neither bundles a runtime.

```
build\AtlasKit-1.33.0-x64.exe        # 64-bit
build\AtlasKit-1.33.0-x86.exe        # 32-bit (same manifest, same behaviour)
build\AtlasKit.exe                   # stable alias for the 64-bit build
build\AtlasKit32.exe                 # stable alias for the 32-bit build
build\dist\AtlasKit-1.33.0.zip       # portable: both exes, profiles, install/uninstall
build\dist\AtlasKit-1.33.0-setup.exe # Inno Setup installer for the same staged tree
```

## Changelog

### 1.33.0

**Relax Code Signing Policies + Full BSOD Removal & Runtime Avoidance Guards** — adds a
comprehensive curated code-signing relaxation profile (`profiles/codesign.conf`) with CLI
preset (`--preset codesign`) and GUI button, removes the remaining 51 BSOD-prone tweaks
across all profiles, and adds runtime BSOD-avoidance guards across the registry, command,
DirectIO, and service-cleanup executors.
Manifest: **32 profiles, 312 groups, 2,965 actions** (`curatedLost=0` under both
`redAllowed=false` and `redAllowed=true`):

- **New Relax Code Signing Policies (`profiles/codesign.conf`, `profiles/bcd.conf`, `--preset codesign`, GUI Tools -> *Relax Code Signing Policies*)**:
  - `[group codesign-driver]` (7 journalled actions): Microsoft Vulnerable Driver Blocklist
    off (`VulnerableDriverBlocklistEnable=0`), Smart App Control off
    (`VerifiedAndReputablePolicyState=0`), Memory Integrity / HVCI off
    (`HypervisorEnforcedCodeIntegrity\Enabled=0`), DeviceGuard VBS off
    (`Control\DeviceGuard\EnableVirtualizationBasedSecurity=0`), SetupAPI Driver &
    Non-Driver Signing policies set to Ignore (`Policy=00`), and Group Policy
    `BehaviorOnFailedVerify=0`.
  - `[group codesign-user]` (11 journalled actions — work even with UEFI Secure Boot ON):
    UAC unsigned admin elevation (`ValidateAdminCodeSignatures=0`), WinVerifyTrust /
    Authenticode SoftPub state (`0x00023FA0`: `WTPF_TRUSTTEST | WTPF_TESTCANBEVALID |
    WTPF_IGNOREEXPIRATION | WTPF_IGNOREREVOKATION` + offline OK), Software Restriction
    Policies (SRP/Safer `DefaultLevel=0x40000`, `AuthenticodeEnabled=0`, `PolicyScope=0`),
    AppX/MSIX sideloading & Developer Mode (`AllowAllTrustedApps=1`,
    `AllowDevelopmentWithoutDevLicense=1`), Windows Script Host `TrustPolicy=0` (HKLM/HKCU),
    and .NET ClickOnce TrustManager `Internet`/`UntrustedSites=Enabled`.
  - `profiles/bcd.conf`: added `bcd.flightsigning` (`bcdedit /set flightsigning on`) and
    way-back `bcd.flightsigning.off`.
  - `--preset codesign` (aliases `code-signing`, `signing`) & GUI *Relax Code Signing
    Policies* button compose all 30 curated signing actions (referencing existing PowerShell
    Unrestricted, `CheckExeSignatures=no`, `RunInvalidSignatures=1`, `Zones\3 2103=0`, and
    BCD `testsigning`/`nointegritychecks`/`flightsigning` with zero target duplication).
- **Removed remaining un-avoidable BSOD tweaks (51 actions, 3 pure-BSOD groups)**:
  - `profiles/gaming.conf`: removed `gaming.gpu.tdrlevel` (`TdrLevel=0` disables GPU TDR,
    turning GPU hangs into hard-locks / `0x116`/`0x133` BSODs; safe `TdrDelay=10` &
    `TdrDdiDelay=10` kept).
  - `profiles/ancels.conf`: removed `anc.kernel.dxcontiguous` (`DpiMapIommuContiguous=1`,
    `0x119`/`0x50` IOMMU BSOD), `anc.nv.contiguous` (`PreferSystemMemoryContiguous=1`
    hardcoded to `\0000`), `anc.insecure.mitigations` (raw `0x22` `MitigationOptions`
    Windows 11 `0x139`/`0xEF` boot-loop), `anc.insecure.cfg` (`EnableCfg=0`), and
    `anc.insecure.aslr` (`MoveImages=0`).
  - `profiles/defender-remover.conf`: removed `dr.disable-mitigation.2`
    (`MitigationAuditOptions`), `dr.disable-mitigation.3` (`MitigationOptions`), and
    `dr.disable-mitigation.5` (`EnableSvchostMitigationPolicy=0`).
  - `profiles/elevate.conf`: removed `[group elev.disable-dma-remapping]`
    (`DmaRemappingCompatible=0` blanket loop -> `0xE6`/`0x1C8` DMA BSOD),
    `[group elev.disable-service-host-split]` (`SvcHostSplitThresholdInKB=4294967295` ->
    `0xEF`) & `elev.core.performance.svchost-group`, `[group elev.gpu.nvidia-power-features]`
    + the 65+ NVIDIA RM (`elev.gpu.nvidia-driver.1395`) and 250+ AMD KMD/SMU/thermal-protection-off
    (`elev.gpu.amd-driver.1400-1404`) undocumented GPU register dumps (`0x116`/`0x7E` BSODs),
    `elev.ntfs.164` (`fsutil usn deletejournal /d C:`) & `elev.ntfs.163`, `elev.bcd-edit.21`
    (`recoveryenabled no`, which destroyed WinRE), `elev.hyperv.48` (`bcdedit /set vm no`),
    0ms kernel power watchdogs (`elev.tweaks.89-93,117-120`), `SkipHibernateMemoryMapValidation=1`,
    `DisableInboxPepGeneratedConstraints=1`, `IgnoreCsComplianceCheck=1`, undocumented kernel
    timer/scheduler flags (`elev.tweaks.100,103-108`), `Configuration Manager`
    `SelfHealingEnabled=0`/`BugcheckRecoveryEnabled=0` (`0x51` unbootable hive risk),
    `IoAllowLoadCrashDumpDriver=0`, `Beep` (`SYSTEM_START`), `mobsync.exe` rename, and
    `msiexec` kill.
- **Runtime BSOD-avoidance guards (protect keepable tweaks & custom profiles)**:
  - `src/act_reg.cpp` & `src/directio.cpp`: added `>= 16 GB` physical RAM floor guard for
    `DisablePagingExecutive=1` and `IoPageLockLimit` (safe on >= 16 GB systems; refused on
    < 16 GB to avoid non-paged pool exhaustion BSODs), plus forward-apply registry guards
    refusing `Services\*\Start=4` or key deletion on boot/system-start or `kBootCritical`
    drivers, `TdrLevel=0`, `DpiMapIommuContiguous=1`, blanket `MitigationOptions 0x22`,
    `SelfHealingEnabled=0`, `DmaRemappingCompatible=0`, and 0ms power watchdogs (never
    blocking `--undo` replay).
  - `src/act_misc.cpp`: `execRun()` now refuses OS-drive `fsutil usn deletejournal`,
    `bcdedit recoveryenabled no`, live `Disable-PnpDevice`, and blanket
    `DmaRemappingCompatible` loops, and runs a UEFI Secure Boot pre-flight check before
    `bcdedit` `testsigning`/`nointegritychecks`/`flightsigning` to give actionable guidance
    when Secure Boot is enabled.
  - `src/act_cleanup.cpp` & `src/winold.cpp`: hardened `removeDisabledServices()` and
    `removeMigratedService()` to refuse stopping/deleting kernel or filesystem drivers and
    boot-critical services.
  - `src/runner.cpp` & `src/deferred.cpp`: expanded `bsodRiskyAction()` and `deferClass()`
    to classify `Control\CI\*` as reboot-deferred and catch all newly audited BSOD targets.

### 1.32.1

**0x7E BSOD Removal & Kernel-Safety Hardening** — full audit of all 31 profiles and native
executors to remove every un-avoidable `0x0000007E` (`SYSTEM_THREAD_EXCEPTION_NOT_HANDLED`)
/ `0x7B` BSOD trigger and harden every keepable tweak with safe avoidance guards.
Manifest: **31 profiles, 313 groups, 2,996 actions** (removed 3 pure-BSOD groups and 55
un-avoidable 0x7E actions):

- **Removed un-avoidable 0x7E / 0x7B BSOD tweaks**:
  - `profiles/elevate.conf`: removed `[group elev.desktop-exc]` (PowerShell `Disable-PnpDevice`
    on PCI standard ISA bridge / WmiAcpi + `Set-Service msisadrv/WmiAcpi Disabled` which
    bypassed `kBootCritical`), `[group elev.disable-useless-devices]` (live `Disable-PnpDevice`
    on ACPI Processor Aggregator / Thermal Zone / Wake Alarm / Intel PMT), `[group elev.power-savings]`
    (all 7 ACPI/power/system-start kernel drivers: `acpipagr`, `GpuEnergyDrv`, `AcpiPmi`, `PRM`,
    `acpitime`, `bam`, `dam`), Hyper-V kernel drivers & live root-bus `Disable-PnpDevice`
    (`vmbushid`, `storflt`, `Vid`, `hvservice`, `HyperVideo`, `gencounter`, `hyperkbd`, `bttflt`,
    `vmgid`, `vpci`, `umbus`, `ndisvirtualbus`, `elev.hyperv.51-54`), telemetry kernel drivers
    (`Telemetry`, `intelpmt`, `kdnic`, `ndu`), AMD kernel driver `amdfendr`, Defender live
    process kills (`elev.defender.1311-1314,1316,1318`) and kernel/PPL service deletions
    (`MsSecCore`, `wtd`).
  - `profiles/defender-remover.conf`: removed kernel/PPL/Pluton drivers (`MsSecCore`,
    `SgrmAgent`, `PlutonHsp2`, `PlutonHeci`, `hsp`).
  - `profiles/ancels.conf`: removed `anc.latency.gpuenergydrv` (`SYSTEM_START` kernel driver).
  - `profiles/io.conf`: removed `io.mem.largepagedrivers` (wrong type / driver fault risk),
    `io.svc.rdyboost` (`BOOT_START` volume upper filter; safe user-mode `EMDMgmt` kept), and
    `io.svc.usbstor.manual`.
  - `profiles/win10tweaker.conf`: removed `netbt` (`SYSTEM_START`), `lltdio`, and `rspndr`
    NDIS kernel drivers.
  - `profiles/wrp-wfp.conf`: removed `wfp.svc.mpsdrv` (`mpsdrv.sys` kernel callout driver;
    firewall disable works cleanly via user-mode `mpssvc`/`IKEEXT`/`PolicyAgent`/`SharedAccess`).
  - `profiles/telemetry.conf`: removed `telemetry.etw.eventlog.disabled` (`EventLog Start=4`;
    safe `Start=manual` + ETW AutoLogger tweaks kept).
- **Hardened & safely avoided 0x7E BSODs (kept tweaks + engine guards)**:
  - `src/act_svc.cpp`: `execSvc` now enforces `isBootCriticalService()` and **never** calls
    `ControlService(SERVICE_CONTROL_STOP)` live on `SERVICE_KERNEL_DRIVER` or
    `SERVICE_FILE_SYSTEM_DRIVER` (start-type staged for next boot only).
  - `src/deferred.cpp` & `src/runner.cpp`: synced `kFilterSvc`, expanded `kBootCritical` with
    all 29 newly audited kernel/ACPI/Pluton/Hyper-V/filter drivers, and added `Disable-PnpDevice`,
    `Set-Service`, and `LargePageDrivers` to `bsodRiskyAction()`.
  - `profiles/io.conf` (`io.msi.storage`) & `src/directio.cpp`: MSI mode now only sets
    `MSISupported=1` on PCI devices whose driver already exposes `MessageSignaledInterruptProperties`
    (never forces MSI onto non-MSI hardware, avoiding 0x7E/0xD1); DirectIO `stopAndDisableSvc()`
    now refuses `isBootCriticalService()` (`cldflt`/`bindflt`) and `DirectIoOptions::Maximum()`
    keeps `disableCloudFilters = false`.

### 1.32.0

Mega feature & polish release — Office/Browser/GPU vendor debloat profiles, native
`microsoft-edge:` protocol redirector, Zero-Bloat Windows 11 `autounattend.xml` + USB
`$OEM$` builder, Post-Windows-Update Self-Healing Drift Guard, Persistent IFEO Process
Priority (`PerfOptions`), Portable `.akbackup` Machine Migration Bundles, Instant Shell
Refresh + Explorer Restart, Composable Presets, Curated-Only filter, Dual-Remote Update
Checker (GitHub + GitLab), and zero-warning `-Wall -Wextra` builds.
Manifest: **31 profiles, 316 groups, 3,051 actions** (was 28/310/2,972 — **79 new
curated, verified, reversible actions across 6 groups**, 0 duplicate curated targets,
`curatedLost=0`):

- **`profiles/office-debloat.conf`** (2 groups, 28 actions):
  - `office-debloat` (16 actions): disables Microsoft 365 / Office Copilot, Connected
    Experiences, Content Analysis, Online Content Downloads, ClientTelemetry, OSM
    Telemetry Agent logging/upload, First-Run / Start Screen / Opt-In nags, Feedback /
    Surveys / Screenshots, and LinkedIn prompts.
  - `office-openfile` (12 actions, RED tier, integrated into `--preset openfile`):
    disables Word / Excel / PowerPoint Protected View for Internet files, Outlook
    attachments, unsafe locations, and hard Internet macro blocks.
- **`profiles/browser-debloat.conf`** (3 groups, 39 actions):
  - `browser-chrome-debloat` (18 actions): disables Chrome GenAI (`GenAiDefaultSettings`,
    Help Me Write, Tab Compare, History AI, DevTools GenAI, AI Themes), Privacy Sandbox
    (Prompts, Topics, Ad Measurement, FLEDGE), Background Mode, Software Reporter,
    Shopping List, Lens Overlay, Promotions, Feedback, and Default Browser nagging.
  - `browser-brave-debloat` (11 actions): disables Brave Rewards, Crypto Wallet, VPN,
    Leo AI, News, Speedreader, Stats Ping, P3A analytics, Tor, Background Mode & promos.
  - `browser-firefox-debloat` (10 actions): disables Firefox Generative AI chatbot,
    Sponsored Top Sites / Pocket, WhatsNew / Extension / Feature / MoreFromMozilla nags,
    Onboarding, and Default Bookmarks via official `HKLM\SOFTWARE\Policies\Mozilla\Firefox`.
- **`profiles/gpu-vendor-clean.conf`** (1 group, 12 actions): disables NVIDIA FTS
  telemetry (`RID44231`/`64640`/`66610`), `nvlddmkm` startup telemetry, NVIDIA Tray
  auto-start, ShadowPlay overlay hook, AMD Adrenalin auto-update / telemetry / Issue
  Detection / ReLive auto-start, and Intel SUR / DSA telemetry.
- **Instant Shell Refresh & Explorer Restart**: live applies automatically broadcast
  `WM_SETTINGCHANGE` (`Environment`, `Policy`, `ShellState`) + `SHChangeNotify`; added
  `--restart-explorer` and one-click **Restart Explorer** button in *Tools & Presets*.
- **Native `microsoft-edge:` Protocol Redirector**: `--edge-redirect-install|remove|status`
  (+ **Edge Redirect** button in Tools) redirects `microsoft-edge:` links from Start
  Search / Widgets / Help to your real default browser with strict `http://`/`https://`
  validation.
- **Zero-Bloat Windows 11 `autounattend.xml` & USB Stager**: `--autounattend PATH
  [--preset P] [--local-user U] [--stage-usb E:]` (+ **Win11 AutoUnattend / USB...** in
  Tools) generates TPM/SecureBoot/RAM/CPU + MSA/OOBE bypass XML and optionally stages
  `AtlasKit.exe` + all 31 profiles into `sources\$OEM$\$1\AtlasKit\` for hands-free
  debloated installs.
- **Post-Windows-Update Self-Healing Drift Guard**: `--update-guard
  status|on|off|run-now [--auto-heal]` tracks `CurrentBuild.UBR`, detects tweaks
  reverted by Windows Updates, logs drift, and optionally auto-heals drifted green/amber
  curated actions (never auto-touches red tier).
- **Persistent Process Priority (`IFEO PerfOptions`)**: `--perf-options
  list|set|remove [--app X.exe --cpu-prio 3 --io-prio 3]` sets persistent CPU/I/O/Page
  priorities per executable with zero background daemon and critical-OS-process guards.
- **Portable Migration Bundles (`.akbackup`)**: `--bundle-export DIR` / `--bundle-import
  DIR [--apply]` packages `settings.ini`, currently holding curated profile, `hosts`,
  active power plan `.pow`, BCD store, and `winget` app list for fast machine migration.
- **GUI & Updater Polish**: added **Add to current checklist (combine multiple presets)**
  composable preset checkbox, **`Browsers`** / **`Office / M365`** / **`GPU Clean`**
  preset buttons, **`Curated Only`** import-hiding filter (`g.chip = "curated"`),
  dual-remote update checker (GitHub Releases + `SHA256SUMS.txt` first, GitLab fallback)
  + `--self-update`, and fixed all pre-existing `-Wall -Wextra` compiler warnings.

### 1.31.0

Complete Windows 11 Annoyances & Open File Security Warning disable profile
(`profiles/win11-annoyances.conf`) + `--preset win11-annoyances` + `--preset openfile`.
Manifest: **28 profiles, 310 groups, 2,972 actions** (was 27/305/2,824 — **148 new
curated, verified, reversible actions across 5 groups**, 0 duplicate curated targets,
`curatedLost=0`):

- **`win11-ads-nags`** (39 actions): disables "Let's finish setting up your device"
  (SCOOBE), post-update Welcome Experience, Settings/Start/Task View/Lock Screen tips &
  suggested content, silent promoted Store app installs, Windows Consumer Features,
  Cloud-Optimized Content, Consumer Account State nags, Windows Spotlight overlays, lock
  screen Weather/Finance/Sports cards & lock screen app/toast notifications, Settings
  Online Tips & Account notifications, Feedback Hub prompts, Windows Backup nags,
  OneDrive KFM / sync nags, and promotional system toast channels.
- **`win11-explorer-ui`** (43 actions): stops Edge tabs from flooding Alt+Tab
  (`MultiTaskingAltTabFilter=3`), disables Snap Bar/Snap Fill/Joint Resize/Aero Shake,
  hides Taskbar Chat/Widgets/Feeds/Task View/Share/badges/flashing/Store pin & aligns
  left, hides Start Phone Link companion/Recent/Most Used/Web Search, removes File
  Explorer Gallery, Home, Recommended carousel, Graph cloud items, OneDrive sync ads,
  automatic Folder Type switching (`NotSpecified`), "Look in Microsoft Store" / "New app
  installed" / "Use Web service" / Low Disk Space prompts, "- Shortcut" suffix, auto-hiding
  scrollbars (`DynamicScrollbars=0`), logon startup delay, and post-reboot app relaunch
  (`DisableAutomaticRestartSignOn=1`, `RestartApps=0`).
- **`win11-apps-edge-ai`** (21 actions): stops Edge desktop shortcut re-creation,
  First-Run wizard, default-browser nagging, promotional tabs/recommendations, Discover,
  standalone sidebar, Spotlight, sponsored top sites, Split Screen & Web Widget; disables
  Paint Cocreator/Generative Fill/Image Creator AI, Recall snapshot saving, Suggested
  Actions clipboard popups, and Connected Devices / Phone Link / Nearby Share prompts.
- **`win11-popups-input`** (20 actions): disables Sticky Keys (5x Shift), Filter Keys
  (8s Right Shift), and Toggle Keys (5s NumLock) popups, Windows Audio Ducking (80%
  volume drop on calls/mic), Program Compatibility Assistant popups, USB error popups,
  Touch Keyboard auto-popup & Pen icon, AutoPlay toasts, Windows Update restart/latest
  nags, Store auto-downloads, Security enhanced nags, and "Get an app to open
  ms-gamingoverlay" Store popups.
- **`win11-openfile-warning`** (25 actions): completes full "Open File - Security
  Warning" disable alongside `shell-policy.conf` — machine-wide HKLM Attachment Manager
  & Associations (`HideZoneInfoOnProperties=1`, `DefaultFileTypeRisk=6152`, extended
  `LowRiskFileTypes`), verified Internet Zone (`Zones\3\1806=0`), Local Intranet /
  NAS / SMB network share zones (`Zones\1\1806=0` HKCU/HKLM + policy hives), Trusted &
  Local Machine zones (`Zones\2`, `Zones\0`), IFRAME launch (`1800=0`), UNC network share
  Intranet trust (`ZoneMap\UNCAsIntranet=1`, `AutoDetect=0`, `IntranetName=1`,
  `ProxyBypass=1`), downloaded executable signature verification off
  (`CheckExeSignatures=no`, `RunInvalidSignatures=1` HKCU/HKLM), ShellExecuteEx global
  zone-check bypass (`SEE_MASK_NOZONECHECKS=1` HKLM/HKCU), and suppressing the yellow
  security-settings warning banner (`DisableSecuritySettingsCheck=1`).
- **Presets & GUI**: added `--preset win11-annoyances` (aliases `annoyances`, `win11`)
  and `--preset openfile` (alias `open-file` / `motw`), expanded `isMotwToggleAction()` to
  cover all `win11-openfile-warning` actions, added the one-click **`Win11 Annoyances`**
  preset button in `Tools & Presets` (Tab 0), and updated the Open File Warning / Mark of
  the Web toggle button and scrollable warning dialog.

### 1.30.0

Cleaner, decluttered GUI + clear 2-stage (Stage 1 now → Stage 2 after reboot) notifications
+ resizable, scrollable warning & confirmation dialogs:

- **Decluttered main window**: advanced switches (`Restore point`, `TrustedInstaller`,
  `Run red-tier actions`, cleanup switches, `Simple`, `Log file`, `Verbose`, `Theme`, and
  secondary utilities) now collapse cleanly behind a top-bar **`Options ▾`** drawer
  (collapsed by default, with live badges like `Options (Red ON) ▾` when safety flags are
  enabled). The main view keeps a spacious checklist, one clean 5-button primary action row
  (`Preview`, `Apply checked`, `Run everything`, `Undo last run`, `Tools & Presets`), and a
  wide progress bar + `Cancel` button.
- **Tabbed, resizable `Tools & Presets` dialog**: reorganized from an overflowing 1,058 px
  fixed window into a work-area-fitted, resizable 4-tab dialog (*Presets & Quick Actions*,
  *System Centres*, *Maintenance & History*, *Profiles & Settings*) and added the one-click
  **`Preset: No Throttle`** button.
- **Resizable & scrollable warning / confirmation screens (`showScrollDialog`)**: replaced
  giant fixed `MessageBoxW` walls of text (pre-apply review, BitLocker, BCD, cannot-defer,
  red-tier, cleanup, undo, noscan, shortcuts) with a themed, resizable
  (`WS_THICKFRAME | WS_MAXIMIZEBOX`) modal dialog capped to ~68% of monitor height with a
  word-wrapped scrollable body (`Ctrl+A` copyable).
- **Clear 2-stage (Stage 1 now → Stage 2 reboot) visibility**:
  - Checklist column 2 (`Stage / Boot`) labels reboot-deferred driver/filter/service items as
    `Stage 2 (reboot)` and row hover tooltips explain Stage 1 vs Stage 2 execution.
  - Status bar live-tracks Stage 1 vs Stage 2 checked counts.
  - Pre-apply dialog opens with a **HOW THIS RUN WORKS (2 STAGES)** summary showing exact
    Stage 1 (now) vs Stage 2 (after reboot) counts.
  - Post-run **Stage 1 Complete — Reboot to Finish Stage 2** scrollable dialog lists all
    queued post-reboot driver/service/locked removals so reboot requirements are never missed.

### 1.29.0

Complete throttling-removal profile (`profiles/nothrottle.conf`) + `--preset nothrottle`.
Manifest: **27 profiles, 305 groups, 2,824 actions** (was 26/302/2,806 — **18 new
no-throttling actions across 3 groups**, 0 duplicate curated targets):

- **`nothrottle-cpu`** (5 actions): processor min/max state 100% on AC & DC (P+E cores) +
  DC Aggressive boost, Energy Performance Preference (`PERFEPP`/`PERFEPP1 = 0`), Active
  cooling policy (`SYSCOOLPOL = 1` AC & DC), disable ACPI processor throttle states
  (`THROTTLING = 0` AC & DC), and Explorer BAM background window throttling off
  (`DisableWindowHinting = 1`).
- **`nothrottle-io`** (6 actions): remove QoS 20% reserved bandwidth cap
  (`NonBestEffortLimit = 0`), disable NVMe DST I/O throttling (`DisableDSTThrottle = 1`),
  disable NVMe idle power-state throttling (AC & DC), unlimited Delivery Optimization
  foreground/background bandwidth (`DOMaxForegroundDownloadBandwidth = 0`,
  `DOMaxBackgroundDownloadBandwidth = 0`), and disable BITS bandwidth throttling
  (`EnableBITSMaxBandwidth = 0`).
- **`nothrottle-apps`** (7 actions): disable raw mouse input throttling
  (`RawMouseThrottleEnabled = 0`, `RawMouseThrottleForced = 0`), disable Microsoft Edge
  Efficiency Mode, Sleeping Tabs, and intensive wake-up timer throttling, and disable
  Google Chrome Memory Saver / High Efficiency and intensive wake-up timer throttling.
- **`--preset nothrottle`**: combines `nothrottle-cpu`, `nothrottle-io`, `nothrottle-apps`,
  `gaming-power`, `anc-latency`, `anc-network`, and `io-smb` into a single arbitrated preset.

### 1.28.0

BSOD entry removal + Stage 1 / post-reboot Stage 2 engine + journal-audit bug fixes +
desktop/power/SMB performance tweaks. Manifest: **26 profiles, 302 groups, 2,806 actions**
(was 26/302/2,820 — **18 BSOD / boot-critical kernel-driver entries removed, 4 new tweaks
added**):

- **Desktop / Power / SMB tweaks**:
  - `anc.kernel.largesyscache`: set `LargeSystemCache = 0` (desktop default, `default=on`, `verify=read:0`).
  - `gaming.power.usb.suspend.off` & `gaming.power.pcie.aspm.dc.off`: disable USB Selective Suspend (AC & DC) and battery/AC PCIe ASPM on the active power plan.
  - `io.smb.throttle.off` (`DisableBandwidthThrottling = 1`) and `io.smb.signing.relax` (`RequireSecuritySignature = 0`, tier=red, opt-in for trusted private LAN only).

- **All BSOD / boot-critical kernel-driver entries removed** from shipped profiles
  (`defender.driver.{wdboot,wdfilter,wdnisdrv}`, `dr.removeservices.{3,5,6,11,12}`,
  `elev.defender.{1331,1332,1333,1335,1336,1360}`, `elev.user-account-control.1377`
  (`luafv`), `elev.hyperv.{30,45}` (`vmbus`, `storqosflt`), `elev.services.650`
  (`CldFlt`)) and added `wdfilter`, `wdnisdrv`, `mssecflt`, `mssecwfp` to the engine's
  hard `kBootCritical` denylist alongside `SERVICE_BOOT_START`/`SERVICE_SYSTEM_START`
  guards in `stageStartCore`.
- **Two-stage execution (Stage 1 non-BSOD → reboot → Stage 2 finish)**: `orderRiskyLast`
  now strictly partitions all live non-BSOD actions into Stage 1 first, flushes the
  journal + write-ahead log at an explicit Stage 1 → Stage 2 checkpoint, and stages all
  deferred / post-reboot work into `deferred.tsv` for `AtlasKit-DeferredCleanup`
  (`--deferred run-now`) to finish automatically after reboot.
- **`stage2-action` post-reboot continuation queue**: actions blocked live in Stage 1 by
  running components (`0x000000B7` on `WinDefend`/`WdNisSvc` or recreated registry keys
  such as `HKCR\WindowsDefender`) automatically defer to `stage2-action` instead of
  failing in Stage 1, and finish cleanly after reboot under a Stage-2 journal.
- **Critical `EventLog` misclassification fix**: `deferClass`, `stageDeferred`, and
  `bsodRiskyAction` now require `type=delete` AND an exact `\Services\<name>` root key
  before treating a `kind=regkey` action as `remove-service` — fixing the bug where
  `elev.microsoft-edge.367..369` (harmless subkey creates under
  `Services\EventLog\Application\*`) disabled and queued deletion of `EventLog`.
- **Journal & phase-2 cleanup fixes**: `stageStartCore` only records `deferred` journal
  entries after `regWrite` succeeds (no bogus journal rows on `0xB7` failures); deleting
  an already-absent service key reports `absent (n/a)` instead of `FAIL`; phase-2
  `deleteTreePath` / `deleteServiceKeyTree` now use ACL ownership fallback
  (`grantAdminFileAccess` / `grantAdminRegAccessTree`) on `ERROR_ACCESS_DENIED`, and
  clear `remove-service` entries when the service key is already gone; fixed `%ls`
  wide-printf formatting in `deferred.tsv` under UCRT and fixed a same-thread mutex
  deadlock in `VerboseRun::emit` during CLI checkpoints.

### 1.27.0

Gaming profile + centres round 5 + BSOD-audit mediums. Manifest:
**26 profiles, 302 groups, 2,820 actions** (was 25/294/2,795):
`profiles/gaming.conf` 25 new actions / 8 groups (capture, services,
GPU/TDR, input curves, scheduling, power/core-parking, network,
notifications), script-diffed against every existing profile target,
0 duplicates, all `default=off`. Game Bar/DVR, Game Mode, FSO, HAGS,
MPO, mouse-accel, MMCSS, Nagle, VBS/HVCI and BCD timer items already
existed elsewhere and were diffed out, not duplicated. No
CiPolicies/CodeIntegrity option.

- **GUI purge-disabled tick-list** (Microsoft unticked, boot-critical
  excluded and shown) + **deferred queue manager** (phases, cancel,
  run phase 2 now with not-loaded verification, log folder).
- **install.wim servicing** (`--wim list|mount|apply|unmount|export`):
  DISM where available, profiles applied into the mounted image via
  the offline engine, commit/discard explicit, dry-run first; honest
  DISM-missing message under Wine/minimal images.
- **Driver store** (`--driverstore`): pnputil inventory grouped by
  original name/version, export all, delete-old ticked packages gated
  (never `/force`, in-use refused). **Component store**
  (`--component`): WinSxS size, DISM analyze/cleanup, ResetBase red
  and gated.
- **User accounts** (`--accounts`): local users/groups, enable/disable,
  UAC level 0-4 journalled, autologon status/off (passwords never
  read or stored). **Language/keyboard** (`--language`): layouts,
  locale, Scancode Map remap builder (CapsLock->Esc etc., reboot).
  **Event log viewer** (`--eventlog`): channels, recent
  errors/warnings, export .evtx, clear gated.
- **Unattended mode**: `--unattended-write` generates an
  `.akunattend` answer file from the ticked selection;
  `--unattended FILE [--dry-run] [--yes]` runs it headless with
  write-ahead log, journal, restore-point policy, risky-last and
  exit codes 0/2/3. AtlasKit never reboots for you.
- **Latency centre** (`--latency scan|suggest|apply|export` + GUI):
  configuration-state scan (timer resolution, BCD dynamic tick/HPET,
  power plan/core parking/throttling, HAGS, Game Bar/DVR, FSO, mouse
  accel, Nagle per adapter, MSI state, SysMain/search, Defender
  state, startup load, RAM/pagefile) with ranked suggestions
  (expected gain, risk, exact change), one-click apply of ticked
  suggestions via journalled manifest actions (driver/MSI two-phase,
  BCD next-boot labelled), HTML/txt export. Honest: no fake DPC
  numbers - real DPC/ISR measurement needs xperf/WPR or LatencyMon.
- **Weekly maintenance scheduler** (`--maintenance on|off|status|
  run-now`, opt-in): cleanup scan + deferred verify + update check,
  logged; scans only, deletes/installs nothing.
- **Audit mediums**: deferred directory staging recursive,
  pathBootCritical guard in staging, cleanup-task recreation +
  script escaping, verify-after-reboot accuracy, undo re-enable
  staged two-phase (no live filter restart), journal intent before
  mutation, centre log step before mutation, `--no-log` cannot
  override risky-run logging, boot=safe mislabels fixed (mpsdrv,
  BCD testsigning/nointegritychecks/disableelamdrivers/hypervisor
  security-lowering direction now boot=risky), preset WinRE audit.

### 1.26.0

WinUtil-style parity + IO tweaks + centres round 4 + BSOD-audit safety
fixes. Manifest: **25 profiles, 294 groups, 2,795 actions** (was
23/284/2,733): `profiles/winutil.conf` 38 new (151 candidates diffed out
as duplicates) and `profiles/io.conf` 24 IO actions (NTFS, memory,
storage, SMB, TCP, scheduling; storage MSI mode reboot-deferred), all
`default=off`, 0 duplicate targets. No CiPolicies/CodeIntegrity option.

- **Two-phase driver/filter removal**: phase 1 sets `Start=Disabled`
  only — nothing deleted live or queued in
  PendingFileRenameOperations. Phase 2 runs post-boot
  (`AtlasKit-DeferredCleanup`, delayed SYSTEM task), verifies the
  driver/filter is NOT loaded, and only then deletes key + file with a
  quarantined copy kept for undo. Still loaded = abort, keep staged,
  retry next boot (bounded, reported). `--deferred list` shows phase
  per item; `--deferred cancel` undoes staging; `--deferred run-now`
  attempts phase 2 with the same verification.
- **`--purge-disabled`**: preview every disabled service/driver,
  boot-critical excluded, Microsoft not pre-ticked
  (`--include-microsoft` to tick), shared binaries kept, dry-run plan
  by default; `--yes` stages removal through the same two-phase
  post-boot verified path, journalled/logged.
- **Audit fixes**: classification by target (not group name —
  `dr.removeservices.*` key deletions now defer), boot-critical
  denylist guard in staging/centres/cleanup (no phantom keys, no
  guessed Start), `cancelPendingDelete` empty-destination parser bug
  fixed (no false success), bypass centres routed through
  gating/deferred (DirectIO never stops a driver live, EventLog
  staged, cleanup refuses driver DeleteService), custom-profile
  classification preserved on import, ETW false positives
  ("network") fixed, incomplete crash logs kept by pruning.
- **Centres round 4**: Windows Update, Power, Network, Health
  (+HTML report), winget app bundles, context-menu verb builder,
  offline autoruns, WMI consumer + browser-helper disable/enable
  with backup-first. First-run welcome wizard, shortcuts dialog.

### 1.25.0

Centres round 3 + Winaero/ShutUp10++-style parity (clean-room: documented
behaviour and categories only, no proprietary code, text, assets or tweak
databases copied). Manifest: **23 profiles, 284 groups, 2,733 actions**
(was 21/274/2,628). Dedup audit: 191 candidates checked against every
existing profile target, 87 skipped as already covered, 105 new actions
added, 0 duplicate targets.

- **Winaero parity profile** (`profiles/winaero.conf`, 8 groups, 80
  actions, all `default=off`): appearance (Snap Assist flyout/suggestions,
  taskbar search icon-only, Widgets, desktop icons, preview delay,
  classic volume flyout, lock-screen blur, taskbar End task), explorer
  (drive letters first, status bar, thumbnail-cache off, encrypted/
  compressed colour, folder tips, Recycle Bin confirm/bypass, ZIP
  folders), context menu (Command Prompt/PowerShell here as admin for
  folder+background, Copy full path, SHA-256 hash, Permanent delete,
  Save file list, Open with Notepad), behaviour (hooks timeout, error
  reporting UI, update restart deadline, hibernation, USB selective
  suspend), boot/login (NumLock, first-logon animation, fast user
  switching, lock screen, shutdown reason tracker, solid sign-in
  background), privacy (Start recommendations, Settings suggestions,
  Search highlights, notification suggestions), network (SMB1 server,
  DNS-over-HTTPS, TCP task offload, Wi-Fi Sense, firewall
  notifications), user accounts (password reveal, workstation lock,
  inactivity lock, token filtering, Netlogon sign/seal, Guest hide,
  auto-logon, password-expiry warning). Classics already covered
  (Aero Shake, verbose logon, long paths, no-auto-reboot, extensions/
  superhidden, advertising ID, suggestions/ads surfaces) were diffed
  out, not duplicated. Security-removing entries are amber/red with the
  tradeoff named.
- **Privacy+ profile** (`profiles/privacy-plus.conf`, 2 groups, 25
  actions, all `default=off`): ShutUp10++-style AppPrivacy force-deny
  policies for camera, microphone, location, contacts, calendar, call
  history, email, tasks, messaging, radios, account info, motion,
  notifications, spatial perception, diagnostic info, Bluetooth sync,
  document/picture/video libraries and broad file-system access, plus
  background-apps force-deny, language-list access, app-launch-tracking
  user policy, feedback frequency and Edge background mode. Advertising
  ID, tailored experiences, diagnostic viewer, Cortana/Bing and the rest
  were already covered and diffed out.
- **Autoruns centre, live** (Tools > Autoruns; `--autoruns [category]`,
  `--autoruns-disable/--autoruns-enable ID`, `--autoruns-jump ID`):
  Run/RunOnce (+WOW6432), Startup folders, logon tasks, auto services,
  drivers/filters, Winlogon Shell/Userinit/Taskman/AppSetup,
  AppInit_DLLs, IFEO debuggers, Active Setup, WMI consumers and browser
  helpers (last two report-only, stated plainly), with publisher/
  signature/missing-file flags and search. Disable/enable is journalled
  (values move to `AutorunsDisabled`, files to a holding folder);
  service/driver entries stage reboot-deferred, never live.
- **Driver & filter centre** (Tools > Drivers & filters; `--drivers`,
  `--drivers-disable/--drivers-enable NAME`, `--drivers-export FILE`):
  kernel drivers + minifilters with path, file version, signer, start
  type, state and minifilter altitude where readable. Disable/enable is
  reboot-deferred staging with a clear plan; CSV/HTML export.
- **Crash centre** (Tools > Crash centre; `--crashes`,
  `--stop-code 0x7E`, `--crash-bundle FILE.zip [--include-dumps]`):
  bugcheck history from the event log, minidump/MEMORY.DMP inventory,
  last AtlasKit log correlation (incomplete run = prime suspect named),
  plain-language explanations for common stop codes, and a "send this"
  bundle (summary + newest logs; dump contents only when explicitly
  included).
- **Registry snapshot centre** (Tools > Registry snapshots;
  `--reg-snapshot create|list|restore|delete|verify`): ERUNT-style hive
  backups (SYSTEM/SOFTWARE/SAM/SECURITY/DEFAULT + NTUSER) with manifest
  and SHA-256 hashes and space usage. Restore verifies hashes, then
  stages replacement for early boot — loaded hives are never overwritten
  live — with clear warnings; a one-shot verify task reports after
  reboot.
- **Exact diff preview**: Preview in the GUI and `--dry-run --diff`
  show per-action concrete before->after (registry old->new, service
  start old->new, file/task changes, reboot-deferred markers);
  `--diff-export FILE` writes txt/HTML. Changes nothing.
- **Search + favourites + recent**: GUI search now matches id/title/
  group/target/why with multi-term AND; filter chips (all/red/amber/
  green/boot/deferred/default-on/favourites); star favourites persisted
  (Search centre, `--search`, `--favourite`, `--favourites`);
  recently-applied list from run logs (`--recent`).
- **Custom profile builder**: Tools > Save checked as custom profile
  writes a named `.conf` into the drop-in profiles folder plus a
  single-file `.akprofile` bundle; Import custom profile validates and
  installs a `.conf`/bundle (appears next launch). CLI `--save-custom`,
  `--custom-bundle`, `--import-custom`. Custom copies get prefixed ids
  so they coexist with shipped actions; same-target arbitration still
  applies.
- **Beginner Simple mode + theme**: Simple toggle (remembered) shows
  only big safe actions (green, boot-safe, not deferred) with presets
  and centres one click away in Tools; dark/light/system theme for the
  main window and centres, persisted.
- All new mutations go through the write-ahead log and journal;
  filter/driver changes stay reboot-deferred (1.24.1 rule). No
  CiPolicies/CodeIntegrity/SiPolicy option, as always.

### 1.24.1

Hotfix after a reported BSOD (stop code 0x7E,
SYSTEM_THREAD_EXCEPTION_NOT_HANDLED — the driver/filter service-start
fault class) when running AtlasKit 1.25.0. No claim about which action
caused it; this release makes the next run identify itself and stops
touching running drivers live.

- **Filter/driver work is reboot-deferred, never live.** Actions that
  change driver/filter service start types (WdFilter/WdBoot/WdNisDrv
  class), Defender/firewall/EventLog/UCPD services, service-key
  removals, or driver files are staged instead of executed: Start type
  written to the registry (old value journalled), driver file queued in
  PendingFileRenameOperations, service key removed by the labelled
  one-shot `AtlasKit-DeferredCleanup` SYSTEM task at next boot. The
  running driver/filter keeps running until the reboot, then does not
  load. The pre-apply confirm (and `--dry-run`) lists exactly what is
  deferred and what happens at reboot for each item; a persistent
  "Reboot pending: N deferred changes" banner/status and
  `DEFERRED-REBOOT` log lines track it; the next launch after reboot
  verifies each item (Start type, driver file gone, key removed) and
  reports failures plainly. `--deferred list|cancel` shows or cancels
  staging before reboot (restores Start values, removes pending-deletes
  and the task); Undo before reboot cancels staging too. Live
  driver/memory commands that cannot be deferred (fltmc, sc config,
  memory-compression) are named as such and need their own explicit
  confirmation (`--yes` / separate dialog). BCD/HVCI/DISM/ETW changes
  are listed as next-boot-effect.
- **Optional write-ahead log file (the BSOD trail).** GUI "Log file"
  checkbox (persisted, default on) + "Open log folder" button; CLI
  `--log` / `--log-file [PATH]` / `--no-log`. Default location
  `%ProgramData%\AtlasKit\journal\atlaskit-<stamp>.log` (newest 30
  kept), path shown before the run starts. A `START` line (timestamp,
  seq, action id, title, tier, boot class, concrete target, journal) is
  appended and `FlushFileBuffers`-flushed to disk *before* each action
  runs; `DONE`/`FAIL` + elapsed is flushed after. Header records
  version, Windows build, admin/TrustedInstaller state, selection,
  restore-point status; a clean finish writes `CLEAN EXIT`. Verbose
  detail goes into the same file (the old verbose tee is merged);
  verbose off still logs START/DONE. Centres, cleanup, undo,
  offline/multi-user and presets leave the same trail.
- **Incomplete-run detection.** If the newest log has no `CLEAN EXIT`
  (crash/BSOD/power loss), startup shows "Last run did not finish — last
  action started was X (id/target/time), it may have caused the crash"
  with Open log / Undo that run / Re-run skipping suspected / Dismiss
  (dismissal remembered), plus minidump guidance
  (`%SystemRoot%\Minidump`, `MEMORY.DMP`) and what to send. CLI
  `--last-run [PATH]` prints the same (exit 3 when incomplete);
  `--resume-skip-last` re-runs the recorded selection skipping the
  suspected action; `--skip-action ID` skips one action.
- **BSOD-risk gating.** Driver/filter/boot-class actions run last,
  behind a flushed checkpoint line, with an explicit 0x7E-class warning
  in the confirm dialog / CLI output. If a requested restore point
  fails to create and the run contains such actions, the run stops
  before applying anything (CLI: `--yes` overrides deliberately;
  turning the restore point off yourself warns loudly instead).
  `boot=never` is still refused. Manifest unchanged: 21 profiles,
  274 groups, 2,628 actions.

### 1.25.0

- **Offline image mode** (`--offline DIR [--group G]`, `--offline-detect`,
  `--offline-undo BACKUPDIR`, Tools > Offline Image): apply profile actions
  into a mounted Windows image (LiteOS/StarPE ISO work, WinPE rescue) — hives
  loaded under temp keys, HKLM/HKCU targets translated, service Start values,
  task files and hosts written offline, provisioned-app removals emitted as an
  offline DISM manifest. Dry-run report first, hive backup copies before any
  write, host registry never touched, refuses folders that do not look like a
  Windows install. Running in WinPE offers offline mode against detected
  installs.
- **Multi-user apply** (`--all-users [--group G]`, `--undo-all-users`, main
  window checkbox): HKCU actions applied to every user hive plus Default,
  journalled and reported per user.
- **Self-update checker** (`--check-update`, `--download-update`, Tools >
  Check for Updates, opt-in startup check off by default): queries the GitLab
  releases API, shows the changelog summary, downloads only on explicit
  request and verifies size + SHA-256 from the release notes before offering
  to run the installer. Never auto-installs; fails gracefully offline.
- **Restore-point manager** (`--restore-points list|create|delete|storage`,
  `--restore-max`, `--protection on|off`, Tools centre): list/create/delete
  points (keep-newest option), shadow-storage report/limit, System Protection
  per drive.
- **Scheduled-tasks centre** (`--tasks list|disable|enable|run`, Tools
  centre): browse task folders with state/last/next run, telemetry/CEIP tasks
  flagged, XML backup exported before changes, journalled.
- **Firewall + hosts centre** (`--firewall`, `--firewall-block/remove`,
  `--hosts`, `--hosts-audit/remove`, Tools centre): manage AtlasKit block
  rules, outbound summary, hosts viewer/audit with backup, duplicate/conflict
  and telemetry-block detection.
- **Disk space analyzer** (`--disk-analyze DIR [--disk-report FILE]`,
  `--disk-delete PATH`, Tools centre): biggest folders/files (top 100) plus
  extension totals on the worker thread with Cancel; delete ticked items only
  via explicit confirm (Recycle Bin where possible), journalled.
- **Privacy dashboard + HTML report** (`--privacy-dashboard`,
  `--report-html FILE`, Tools centre): visual `--check-spying` score with
  per-category PASS/LEAK rows and fix hints, self-contained HTML report
  (privacy checks + applied-state), no scripts or external assets.
  `--check-spying` gained Scanning/Browser checks (Defender real-time/cloud,
  SmartScreen, Edge/Chrome/Firefox diagnostic + Safe Browsing policies).
- **Remove all scanning & logging (Windows + browsers)** (`--preset noscan`,
  Tools master button, `profiles/noscan.conf` 5 groups / 86 actions, all
  `default=off`): Defender scanning leftovers, Windows SmartScreen/activity/
  clipboard/typing/speech/search/location/diagnostics/WER/Recall/Copilot
  logging, and Edge/Chrome/Firefox diagnostic, Safe Browsing, shopping/
  password-monitor, suggestion and reporting policies — diffed
  target-by-target against all existing profiles (74 candidates were already
  covered elsewhere and are referenced by the preset, not duplicated).
  Red tier where protection is removed, red confirmation before applying.
  Not faked: AMSI provider unregistration, kernel ETW provider removal,
  Defender driver start types (boot=never), Firefox nested Preferences
  policy objects.
- **Disable Open File warning / Mark of the Web blocking, Winaero-style**
  (`--preset motw`, Tools buttons): beginner toggle ticks the shell-policy
  openfile + new motw actions (SaveZoneInformation HKCU+HKLM, ScanWithAntiVirus,
  Zones\3 1806/2103/2300, risk-level/low-risk lists) plus the existing
  elevate.conf low-risk set — referenced, not duplicated. All red,
  `default=off`: without MOTW, SmartScreen/Office lose the origin signal.
  **`--strip-motw PATH [--recursive] [--dry-run|--apply]`** (GUI folder
  picker too) removes the `Zone.Identifier` stream from files already tagged,
  dry-run/report first, journalled for audit, honestly not undoable; new
  **Remove Mark of the Web (Unblock)** context-menu verb for files and
  folders in the context-menu manager.
- **About logo, DPI/high-contrast, i18n:** Shternware logo rendered in About
  (embedded PNG via GDI+), DPI-awareness manifest, high-contrast respect,
  keyboard navigation in new centres, externalized main-UI strings in
  English/Russian/Hebrew with language picker (RTL for Hebrew; CLI stays EN).
- **Manifest:** 21 embedded profiles (`274` groups, `2,628` actions,
  `curatedLost=0`). No CiPolicies/CodeIntegrity option. Clean-room only.

### 1.23.0

- **Shternware co-branding:** AtlasKit is now "by Shternware by Merkosoft —
  Software that shines." (About dialog, README, installer publisher, version-info
  CompanyName). AtlasKit name, icon, AppId and data paths are unchanged, so
  upgrades and undo journals keep working.
- **Tile-app restore** (`--apps-list`, `--app-restore NAME|all`, `--store-recovery`,
  Tools > App Restore): lists known tile apps as installed / staged / provisioned /
  gone; re-registers staged packages natively via
  `IPackageManager::RegisterPackageAsync` (Add-AppxPackage fallback), per-app or
  restore-all, dry-run first, journalled. Packages whose files are truly gone are
  reported honestly as Microsoft Store / winget-only, with a Store/winget recovery
  path (re-register Store/App Installer, wsreset).
- **Startup manager** (`--startup list|add|disable|enable`, `--startup-jump`,
  Tools > Startup Manager): Run/RunOnce (HKLM/HKCU/WOW6432 + disabled), Startup
  folders (reversible move-aside), logon/boot scheduled tasks, auto-start services
  summary; publisher + missing-exe flags, StartupApproved (Task Manager) state,
  search/filter, jump-to-location, add entry including elevated logon task with
  highest privileges and optional delay. All toggles reversible and journalled.
- **Cleanup centre** (`--cleanup-scan`, `--cleanup-clean ID[,ID]`, Tools > Cleanup
  Centre): 18 selectable categories with per-category size preview — user/Windows
  Temp, WU download + Delivery Optimization caches, DirectX/NVIDIA/AMD/Intel shader
  caches, thumbnail/icon caches, font cache, WER reports, crash dumps, Recycle Bin,
  opt-in Edge/Chrome/Firefox caches, Windows.old and WinSxS component store as
  report-only. Scan/delete on the worker thread with Cancel, junction-safe, only
  ticked categories deleted, journalled.
- **Registry orphan cleaner** (`--reg-orphans`, `--reg-orphans-clean ID|all --yes`,
  Tools > Registry Orphans): report-first, conservative scan for invalid uninstall
  entries, stale App Paths, MUI cache for missing binaries, dead COM
  InprocServer32 paths and missing SharedDLLs refcounts. Nothing is pre-ticked; a
  `.reg` backup is exported before any deletion and `--undo` imports it back.
- **Services intelligent configurator** (`--svc-auto [--apply]`, Tools > Services
  Auto): detects usage signals (game launchers, Office, dev tools/WSL, Hyper-V,
  Bluetooth, printers, Server), recommends gaming/office/dev/maximum, protects
  in-use services, shows the exact service-by-service diff vs current state, and
  applies through the journalled service actions. New `dev` preset for
  `--svc-preset` too.
- **Optimization dialog** (Tools > Optimization): dedicated GUI home for the 1.22
  suite — CompactOS status/on/off, WU cleanup, duplicate drivers, driver
  export/import, duplicate files/hardlink, RAM trim with ceiling, gpedit-home —
  each with status, dry-run preview where destructive, progress/Cancel/verbose.
  Optional tray-less **RAM watcher** at logon (`--ram-watcher on|off`, off by
  default), weekly **auto-cleanup task** creator (`--auto-cleanup on|off`), and
  automation switches **`/clean`** (silent safe cleanup) and **`/kill`** (RAM trim)
  for scheduled tasks. Slash tokens are now normalized and validated instead of
  being silently ignored.
- **Context-menu manager** (`--context-menu`, `--context-menu-on/off ID`,
  Tools > Context Menu): live ON/OFF state per verb group (Take Ownership, Block/
  Unblock in Firewall, Open with Notepad, WMP/Photos/Paint/Rotate/Share removals)
  read back from the registry; apply/revert per item, journalled (removed handlers
  recreated best-effort).
- **Settings export/import** (`--export-settings FILE`, `--import-settings FILE
  [--apply]`, Tools buttons): portable `.aksettings` with checklist selections,
  applied-state (verify-holding actions), preferences and Win10Tweaker-category
  grouping; import previews the diff, applies whitelisted preferences and loads
  the ticks for review before Apply.
- **Anti-freeze hardening:** every new dialog scans/applies on the worker thread
  with marshalled log/progress, live Cancel and close-blocking; `--ui-probe` now
  also reports the centres. Fixed the autoruns-disable journal entry format so
  undo restores the exact value.
- **Manifest:** unchanged — 20 embedded profiles (`269` groups, `2,529` actions,
  `curatedLost=0`). No CiPolicies/CodeIntegrity option. Clean-room only; no
  Win 10 Tweaker code, text or assets.

### 1.22.0

- **Anti-freeze: nothing long runs on the UI thread any more.** Apply, cleanup
  (scan + locker check + mutation), undo, verify/status report, preview, restore
  point creation, and every sub-dialog suite (Windows.old scan/fix/extract/restore,
  Direct I/O audit/benchmark/apply/refresh, System Suites, Tools diagnose/snapshot/
  dead-records/drift/System Restore/history-undo/preset scan) now run on a
  below-normal-priority worker thread (background I/O priority where the OS allows
  it), yielding between actions so the machine stays usable. The worker never
  touches a window directly: log lines, progress and status are marshalled to the
  UI thread with `PostMessage`, so the message loop keeps pumping and Windows no
  longer ghosts AtlasKit as "Not Responding" during AppX removals, service-stop
  waits, DISM or restore-point creation. A **Cancel run** button (also in System
  Suites) stops cleanly between actions - the journal stays valid, the partial run
  is reported as partial, and Undo reverts it. Conflicting controls are disabled
  during a run; closing a window mid-run is refused until you cancel. Long single
  actions emit a heartbeat naming what they are waiting on (AppX deployment,
  Service Control Manager, DISM, VSS...). CLI runs get the same treatment:
  below-normal priority, heartbeat lines, and Ctrl+C cancels cleanly between
  actions instead of killing the process mid-journal.
- **Live verbose mode (expanded).** The GUI **Verbose log** checkbox and CLI
  `--verbose` now stream each action's start (id, title, concrete target) *before*
  it runs, its result + elapsed time + running count/percent/ETA after, heartbeat
  lines while one action runs long, and an end-of-run summary (applied/failed/
  skipped, total time, slowest actions). The verbose stream is teed to a
  timestamped `verbose-<stamp>.log` next to the journal and the path is named in
  the log. Verbose off keeps the old concise log (heartbeats still show, so a long
  action never looks hung); the existing `--verbose` flag and saved preference keep
  working, and a saved preference still does not turn diagnostics into thousands
  of lines.
- **Win 10 Tweaker tweaks, clean-room (`profiles/win10tweaker.conf`, 6 groups,
  146 actions, all `default=off`).** Equivalents of the public Win 10 Tweaker
  category descriptions (win10tweaker.ru) that AtlasKit did not already cover,
  diffed target-by-target against all 19 existing profiles so nothing duplicates
  or fights an existing action: `w10t-privacy` (21: telemetry/task-scheduler
  spies, diagnostic-data caps, per-user capability consent), `w10t-context-menu`
  (33: Take Ownership on files, Block/Unblock program in Windows Firewall,
  Open with Notepad, legacy WMP/Paint/Photos/Share/Rotate entry removals),
  `w10t-interface` (20: taskbar transparency, thinner scrollbars, Explorer
  settings, dark theme, notifications), `w10t-system` (22: missing UAC variants,
  Edge SmartScreen/PUA at `tier=red`, USB autorun, warning suppression, useless
  network-protocol services), `w10t-services` (35 safe-to-disable services) and
  `w10t-apps` (15 tile-app removals incl. Windows Store/winget at `tier=red`).
  Every `why=` names its Win10Tweaker category. No Win 10 Tweaker code, text or
  assets were used - clean-room from the public category descriptions only.
  Already covered and deliberately not duplicated: Defender removal
  (`defender-remover.conf`), shortcut arrows, autoruns/startup manager, cache
  cleaner, most telemetry tasks/services and tile apps. Not ported, with reasons
  in the profile header: restoring removed tile apps (AppX actions uninstall
  only), registry cleaning, and anything touching Code Integrity policy files.
- **Native Optimization suite (`src/optimize.cpp`, GUI System Suites row + CLI):**
  `--compactos status|on|off` (CompactOS system-file compression),
  `--wu-cleanup` (Windows Update + Delivery Optimization storage, dry-run first),
  `--dup-drivers` (superseded duplicate driver-package report; `--apply --yes`
  deletes superseded only, never the newest or boot-critical classes),
  `--driver-export DIR` / `--driver-import DIR`, `--dup-files DIR`
  (size + SHA-256 duplicate report; `--hardlink-dupes --yes` replaces extra
  copies with hardlinks, same-volume only, system paths refused),
  `--ram-trim [--ram-ceiling-mb N] [--ram-watch-secs S]` (standby-list trim with
  a user ceiling, optional watcher, off unless invoked),
  `--svc-preset gaming|office|maximum` (services configurator by usage character,
  built from existing service actions so it is journalled/undoable), and
  `--gpedit-home` (Group Policy on Home editions from the inbox servicing
  packages, dry-run first). Everything destructive is report/dry-run first,
  below-normal priority, and cancellable.
- **Manifest:** 20 embedded profiles (`269` groups, `2,529` actions, `curatedLost=0`).

### 1.21.0

- **AtlasOS tweaks (`profiles/atlasos.conf`, 8 groups, 193 actions, all `default=off`):**
  ported from the open-source AtlasOS tweak definitions (atlasos.net /
  github.com/Atlas-OS/Atlas, `docs/catalog/tweaks.md`: 175 category tweaks) and the
  Atlas install app-removal list, diffed target-by-target against the existing
  profiles so only tweaks AtlasKit did not already write were added -
  `atlasos-privacy` (28: app permissions, Office/Paint/Notepad/NVIDIA telemetry,
  speech/PCA/tailored experiences, sync and diagnostic-tracing policies),
  `atlasos-performance` (5), `atlasos-usability` (93: Explorer/taskbar/Start/shell
  defaults, context-menu and annoyance removals, Windows Update pinning/nagging),
  `atlasos-debloat` (12: Content Delivery Manager, Storage Sense, reserved storage),
  `atlasos-networking` (1), `atlasos-security` (3), `atlasos-system` (3: pool.ntp.org
  time servers, performance-counter resync) and `atlasos-apps` (48 installed +
  provisioned removals from the Atlas list that AtlasKit did not already remove,
  including the opt-in Edge families at `tier=red`). Every action's `why=` names its
  Atlas slug. Not ported: Atlas script/toggle-only tweaks (service-host split,
  power-plan/network-adapter defaults, theme/pins, Client.CBS and Defender/NoTelemetry
  component packages, core-isolation/mitigations toggles), values AtlasKit cannot
  express (REG_NONE/MultiString/masked binary), and anything touching Code Integrity
  policy files or permanently removing Smart App Control.
- **CiPolicies option: confirmed absent, nothing to remove.** An exhaustive search of
  `profiles/`, `src/`, `build/`, the README and all git history found no CiPolicies /
  CodeIntegrity / SiPolicy / `.cip` option in AtlasKit (the only match is the separate
  HVCI `HypervisorEnforcedCodeIntegrity` toggle, which stays), and the new AtlasOS
  profile adds nothing of the kind.
- **Manifest:** 19 embedded profiles (`263` groups, `2,383` actions, `curatedLost=0`).

### 1.20.0

- **Zero-Telemetry & Spying Verifier (`--check-spying` / `--privacy-verify` [`--json`] + GUI `Verify Zero Spying`):**
  - Full 23-check pass/fail verifier across 8 OS diagnostic/CEIP/WER/OneSettings/Feedback/Tailored policies, 8 AI & spying policies (Copilot, Recall, Click to Do, Generative AI deny, Advertising ID, Activity Feed/Timeline, Upload User Activities, Typing/Input personalization), Registry `WMI\Autologger\*` & live `QueryAllTracesW` ETW sessions (distinguishing active leaks from kernel-locked boot traces already set `Start=0`), `EventLog` service & all `WINEVT\Channels\*`, 17 telemetry/spying services, CEIP/AppCompat/Feedback scheduled tasks, and core telemetry hosts block.
  - Exits `0` on `VERDICT: CLEAN` (or `CLEAN (REBOOT PENDING)`) and `3` on `VERDICT: LEAKS FOUND`, printing exact remediation commands for every detected leak.
  - Added **Verify Zero Spying** button in **Tools & Presets... -> System Suites...** (`AtlasKitSuites`, keeping `AtlasKitMain` 18/18 tooltips intact).
- **Verified:** **200/200** functional tests passed (`0 failed`) across `x64` & `x86` builds (18 embedded profiles, 255 groups, 2,190 actions, `curatedLost=0`).

### 1.19.0

- **Native Total Telemetry, ETW & EventLog Engine (`src\telemetry_etw.cpp`):**
  - `--check-spying` / `--privacy-verify` (`--json`): full 22-check pass/fail verifier across OS diagnostic policies, AI/Copilot/Recall/Click-to-Do/AdID/Activity/Input spying policies, ETW AutoLoggers & live traces (distinguishing active leaks vs kernel-boot traces pending reboot), `EventLog` + `WINEVT\Channels`, 17 telemetry/spying services, CEIP/AppCompat/Feedback scheduled tasks, and hosts block (`VERDICT: CLEAN` exit 0 / `VERDICT: LEAKS FOUND` exit 3 with exact fix commands).
  - `--telemetry-audit`: live Win32 `QueryAllTracesW` ETW trace session inventory, Registry `WMI\Autologger\*` (`Start != 0`) audit, `WINEVT\Channels\*` enabled/disabled count, `EventLog` service status, hosts block check, and active telemetry/logging service list.
  - `--etw-disable-all [--include-ubpm]` / `--eventlog-disable` / `--telemetry-nuke [--include-ubpm]`: natively stops running ETW trace sessions via `ControlTraceW(..., EVENT_TRACE_CONTROL_STOP)` (zero `logman.exe`), disables all `WMI\Autologger\*` entries (`Start=0`, including `EventLog-*`, Kernel/FS loggers, and optional `UBPM`), disables `WINEVT\Channels\*` (`Enabled=0`), and disables `EventLog` (`Start=4`), all journalled for `--undo` (with `--dry-run` preview and `--ti` TrustedInstaller support).
- **Native C++ Zero-ETW / Zero-UBPM Service & Task Trigger Replacement (`src\telemetry_etw.cpp`):**
  - `--trigger-list`: enumerates Windows `SERVICE_CONFIG_TRIGGER_INFO` triggers via `QueryServiceConfig2W` (IP availability, device arrival, domain, firewall, GP, network endpoint, custom ETW).
  - `--trigger-fire <svc|\TaskPath>`: starts triggered services or tasks on demand without UBPM.
  - `--trigger-watch [--watch-secs N]`: lightweight Win32 event loop using `NotifyIpInterfaceChange` + hidden `WM_DEVICECHANGE` (`RegisterDeviceNotificationW`) with zero ETW/UBPM dependency.
  - `--trigger-register on|off`: auto-registers/unregisters `"<exe>" --trigger-watch` under `HKLM\...\Run` so trigger watching starts automatically even with UBPM/Task Scheduler disabled.
- **Expanded Curated Telemetry Profiles (`profiles\telemetry.conf`):**
  - Expanded Win11 telemetry hosts block (`events.data.microsoft.com`, `functional/self/browser/mobile.events.data.microsoft.com`, `v20.events.data.microsoft.com`, `edge.activity.windows.com`, `pipe.aria.microsoft.com`).
  - Added `[group telemetry-etw-extended]` (14 diagnostic/network/boot AutoLoggers), `[group telemetry-etw-total]` (10 red-tier total ETW/EventLog/Kernel/FS/UBPM actions), and `[group telemetry-extra]` (9 remaining services & residual tasks including `CDPSvc`, `DoSvc`, `diagsvc`, `wercplsupport`, `WdiServiceHost`, `WdiSystemHost`, `NVWMI`, `CloudExperienceHost\CreateObjectTask`, `UpdateOrchestrator\Report policies`).
- **GUI:** Added **Telemetry & ETW Audit**, **Nuke ETW & EventLog**, **List Service Triggers**, and **Auto-Reg TriggerWatch** inside **System Suites...** (`AtlasKitSuites`, preserving `AtlasKitMain` 18/18 tooltips).
- **Manifest:** 18 embedded profiles (`255` groups, `2,190` actions, `curatedLost=0`).

### 1.18.0

- **New Redesigned App Icon (`res\atlas-kit.png` / 7-size `res\atlas-kit.ico`)**: crisp dark-obsidian rounded tile with brushed-metal & cyan geometric "A" compass emblem (`16`–`256` px).
- **10 New Native Suites & Curated Windows 11 Profiles (`src\adv_features.cpp`, `profiles\winupdate.conf`, `profiles\win11-modern.conf`, `profiles\gpu-display.conf`)**:
  1. **Latency, Timer Resolution & DPC/ISR Driver Audit (`--latency-audit`)**: live `NtQueryTimerResolution` (current/min/max in ms), `GlobalTimerResolutionRequests`, BCD clock flags, and tracked kernel drivers (`EnumDeviceDrivers`).
  2. **Startup / Autoruns & Shell Extension Auditor (`--autoruns`, `--autoruns-disable`, `--autoruns-restore`)**: scans `HKLM`/`HKCU` `Run`/`RunOnce`, Startup folders, and Shell Context Menu / Icon Overlay extensions; reversible disable moves entries to `AutorunsDisabled` with journalling.
  3. **Live Diff JSON Export, Portable Profile Export & Drift Auto-Repair (`--export-diff`, `--export-profile`, `--reapply-drifted`)**: exports machine verification state as JSON or a reusable `.conf` profile, and selectively re-applies only drifted verified tweaks.
  4. **Windows Update & Driver Control (`profiles\winupdate.conf`)**: `ExcludeWUDriversInQualityUpdate=1`, `NoAutoRebootWithLoggedOnUsers=1`, `AUOptions=2`, `TargetReleaseVersion` (`Windows 11` / `24H2`), and preview build prompt suppression.
  5. **Windows 11 24H2/25H2 Shell, Ads & Edge Debloat (`profiles\win11-modern.conf`)**: Edge Startup Boost/Shopping/Collections off, Photos AI off, Start Menu Iris/Account notifications off, Settings Home hidden, Taskbar End Task enabled, and reversible classic context menu.
  6. **CPU Hybrid P/E-Core Topology & Deep Power Plan Tuner (`--power-audit`, `--power-tune`, `--power-restore`)**: native `GetLogicalProcessorInformationEx` hybrid detection + `PowrProf` core parking, processor boost mode, heterogeneous thread scheduling, and idle promote/demote tuning.
  7. **Storage, Shader & System Cache Cleaner (`--clean-caches [--dism-cleanup]`)**: safe allow-listed, junction-safe cleaner for DirectX/NVIDIA/AMD shader caches, Temp, WU Downloads, Delivery Optimization cache, and optional `DISM /StartComponentCleanup`.
  8. **Network Stack, DoH DNS, TCP Congestion & Ping Jitter Suite (`--net-audit`, `--net-dns`, `--net-tcp`, `--net-bench`)**: `GetAdaptersAddresses` NIC/DNS/NetBIOS/Auto-DoH/TCP congestion/Teredo audit, Cloudflare/Quad9/NextDNS/DHCP DoH switcher, BBR2/CUBIC/CTCP selector, and native Winsock TCP latency & jitter micro-benchmark.
  9. **GPU & Display Low-Latency Suite (`profiles\gpu-display.conf`, `--gpu-audit`)**: MPO (`OverlayTestMode=5`), Windowed-Game VRR/Flip (`SwapEffectUpgradeEnable=1`), global FSO control, `NvTelemetryContainer` disable, and live adapter/MPO/HAGS/FSO/AMD ULPS audit.
  10. **Safe External Profile Import Validator & Pre-Risky Safety Backup (`--import-profile`, `--backup-safety`)**: statically enforces `pathBootCritical()`, deletion allow-list, `boot=never`, boot/system-start service refusal, and `arbitrateByTarget()` conflict preview before applying third-party `.conf` files; exports BCD store (`bcd.bak`) + key registry subtrees automatically before `boot=risky` / `bcd.*` runs.
- **GUI**: Added **1.18 Suites...** (`AtlasKitSuites` modal dialog) inside **Tools & Presets...** exposing all new audits, power/cache/network/export/import/backup actions without altering `AtlasKitMain`'s 18/18 tooltips.
- **Manifest**: 18 embedded profiles (`252` groups, `2,157` actions, `curatedLost=0`).

### 1.17.0

- **Expanded Native Direct I/O Optimizer (`src/directio.cpp`) — 30 live-inspected settings across 6 categories:**
  - **NTFS & File System Stack**: `disablelastaccess`, `disable8dot3`, `disablecompression`,
    `disableencryption` (EFS), `memoryusage=2` + `mftzone=4`, and NVMe/SSD TRIM (`disabledeletenotify=0`).
  - **NVMe, AHCI, PCIe & Disk Storage**: NVMe APST/NOPPME/idle timeouts + `stornvme` `IdlePowerMode=0`,
    AHCI HIPM/DIPM off, PCIe ASPM off, `diskperf -n` + StorPort telemetry off, internal disk write
    caching on, and explicit opt-in UPS-only write-cache flush bypass (`CacheIsPowerProtected=1`).
  - **Caching, Indexing & Minifilters**: `SysMain`, `WSearch`, `ScheduledDefrag` + Storage Sense,
    `VSS`, Defender Real-Time (`WdFilter`), non-boot `cldflt`/`bindflt` minifilters, per-drive
    scratch VSS shadow cap (401MB), and non-OS scratch USN Change Journal deletion (OS drive refused).
  - **Kernel Memory & GPU Scheduling**: HAGS (`HwSchMode=2`), `DisablePagingExecutive=1` +
    `ClearPageFileAtShutdown=0`, native LSA `SeLockMemoryPrivilege` (Large Pages) &
    `SeManageVolumePrivilege` (Instant File Initialization), and `MMAgent` Memory Compression /
    Page Combining (auto-recommended on >=32 GB RAM).
  - **Direct Network I/O**: SMB throttling off + Large MTU, NIC RSS, NIC RSC off + TCP Fast Open,
    and physical NIC low-latency properties (Interrupt Moderation, EEE, Power Saving, Flow Control).
  - **Hardware Interrupts & USB**: PCI MSI/MSI-X (`MSISupported=1`) and IRQ Affinity off Core 0
    (>=4 CPUs) across Storage/GPU/NIC/USB controllers, plus USB Selective Suspend & USB3 LPM off.
- **Built-in I/O Diagnostics, ReTrim & Native Benchmark**:
  - Windows 11 **BypassIO / DirectStorage audit** (`--directio-bypass` / `fsutil bypassIo state`),
    **PCI MSI-X & IRQ inventory** (`--directio-pci`), **manual SSD/NVMe ReTrim**
    (`--directio-trim` / `defrag /L /O`), and a native Win32
    **`FILE_FLAG_NO_BUFFERING | FILE_FLAG_WRITE_THROUGH` + async `OVERLAPPED` Q32 Direct I/O
    micro-benchmark** (`--directio-bench`).
  - Upgraded **Direct I/O Optimizer...** GUI dialog (`AtlasKitDirectIO`) to a scrollable 30-item
    live checklist with live state & detail columns, BypassIO/fltmc, PCI MSI-X, Run TRIM Now,
    Run I/O Benchmark, scratch-drive + USN journal toggle, and live output log.
- **Suite: 166 checks** (including live BypassIO, PCI MSI-X, ReTrim dry-run, OS-drive USN guard,
  30-setting JSON status, and 16 MB Win32 unbuffered/Q32 benchmark).

### 1.16.0

- **`Windows.old` extract, ACL repair, and in-place restore (+ Soldier Mode).** New native
  module `src/winold.cpp` lets you recover apps, AppData, offline registry keys (`SOFTWARE` /
  `SYSTEM` / `NTUSER.DAT`), Start Menu & Desktop shortcuts, custom `PATH`/environment diffs,
  third-party OEM drivers (`pnputil`), and third-party services from `C:\Windows.old` without
  reinstalling:
  - `--winold-scan`: read-only inventory of `C:\Windows.old`, flagging ACL-blocked folders and
    strictly excluding Windows OS binaries, inbox drivers, and OS registry hives.
  - `--winold-fix-acl`: repairs stale SID / TrustedInstaller ACLs recursively inside
    `C:\Windows.old` (never following junctions/reparse points).
  - `--winold-extract <dir>`: exports selected apps, AppData, shortcuts, OEM driver packages,
    and normalized UTF-16LE `.reg` files to `<dir>` without modifying the live OS.
  - `--winold-restore` (default conflict policy `skip`; supports `backup` / `overwrite` and
    `--dry-run`) and one-click **Soldier Mode** (`--soldier` / GUI button): repairs ACLs and
    migrates all non-OS apps, settings, registry, shortcuts, `PATH`/env, OEM drivers, and
    third-party services with automatic `.atlaskit-bak-*` conflict backups and full `--undo`
    journalling. OEM drivers and third-party services are enabled by default.
- **Native ElevateTweaks features built into AtlasKit (`src/elevate_feat.cpp`).**
  - `--hwscan`: CPU, RAM, GPU(s) & VRAM, SSD/NVMe vs HDD detection, chassis/battery, OS build,
    and HAGS/GameMode/VBS/HVCI/UCPD status.
  - `--score`: 0-100 Optimization Score across Performance, Gaming, Network, Privacy/AI, and
    System (also shown in the GUI Status report and Tools dialog).
  - `--recommend`: hardware-aware tweak recommendations (NVIDIA/AMD/SSD/RAM/UCPD aware).
  - `--preset starter|gaming|privacy|debloat`: one-click curated + hardware-matched presets
    (arbitrated so `curatedLost=0`), also loadable straight into the GUI checklist.
  - `--clear-standby` (and main-window **Clear Standby RAM** button): instant native
    `NtSetSystemInformation(MemoryPurgeStandbyList)` RAM purge.
  - `--history` and `--extract-profiles <dir>`: inspect all active/undone journals and dump
    all 15 embedded `.conf` profiles to disk.
- **WRP, WFP, and Windows Firewall disable options (`profiles\wrp-wfp.conf`, `profiles\security-off.conf`).**
  - `--disable-wrp` (`[group wrp]`): stops/disables `TrustedInstaller` (Windows Modules Installer),
    sets `SFCDisable=0xFFFFFF9D`, `SFCScan=0`, `SFCQuota=0`, `SFCShowProgress=0` under Winlogon and
    WFP policy keys, and deletes `\Microsoft\Windows\Servicing\StartComponentCleanup`.
  - `--disable-wfp` (`[group wfp]` + `firewall.svc.bfe`): turns off WFP `netevents`, disables
    `mpsdrv` (`mpsdrv.sys`), `IKEEXT`, `PolicyAgent`, `SharedAccess`, and `BFE` (Base Filtering
    Engine), while intentionally leaving boot-start `WFPLWFS` untouched so Windows boots and TCP/IP
    stays intact.
  - `--disable-firewall` (`[group firewall]`): runs `netsh advfirewall set allprofiles state off`,
    disables `mpssvc` and `BFE`, and sets `EnableFirewall=0` in both Group Policy and direct
    `SharedAccess\Parameters\FirewallPolicy` profile keys (`DomainProfile`, `StandardProfile`,
    `PublicProfile`).
  - All security-lowering actions are `tier=red`, `default=off`, `boot=safe`, and journalled for
    `--undo`.
- **Native Direct I/O Optimizer (`src/directio.cpp`, integrated from `DirectIOOptimizer`).**
  - Initial 13-setting Direct I/O integration (NTFS stack, SysMain/WSearch, VSS/scratch drives,
    Defender Real-Time, HAGS, `DisablePagingExecutive`, LSA `SeLockMemoryPrivilege`, SMB, RSS,
    and `fltmc filters` audit); expanded to 30 settings + BypassIO/PCI/TRIM/Benchmark in 1.17.0.
- **GUI**: added **Windows.old...**, **Tools & Presets...**, and **Clear Standby RAM** buttons,
  exposing the full CLI option surface in the GUI:
  - **Windows.old dialog**: Source path + **Browse...** picker, **User** profile override, live
    **Filter** box, **All / Missing / None** checklist toggles, **Conflict** policy dropdown
    (`Skip` / `Backup` / `Overwrite`), all 7 category checkboxes (OEM Drivers and 3rd-party
    Services ticked by default), progress bar, **Fix ACLs**, **Extract to Folder...**,
    **Preview (Dry Run)**, **Restore Selected**, and one-click **Soldier Mode (All)**.
  - **Tools & Presets dialog**: live Hardware Scan + Optimization Score + Recommendations viewer,
    4 presets (`Starter`, `Gaming/FPS`, `Privacy/AI`, `Debloat`) with optional **Apply preset
    immediately**, **Remove UCPD.sys**, **Disable WRP**, **Disable WFP**, **Disable Firewall**,
    **Disable WRP + WFP + FW**, **Diagnose System**, **Snapshot Verify**, **Cleanup Dead
    Records**, **Daily Drift Check** schedule enable/disable, **System Restore Policy**
    disable/enable, persisted advanced cleanup options (`--keep-service-files`,
    `--no-reboot-delete`), **Change History** dropdown with **Undo Selected** for any past
    journal, **Direct I/O Optimizer...**, **Extract Embedded Profiles...**, and **Clear Standby
    RAM**.
- **Suite: 162 checks** covering every new `Windows.old`, Direct I/O Optimizer, WRP/WFP/Firewall,
  ElevateTweaks native feature, and GUI option.

### 1.15.0

- **`ucpd` group (remove `UCPD.sys`).** `profiles\ucpd.conf` adds Windows 11 User Choice
  Protection Driver removal: deletes `\Microsoft\Windows\AppxDeploymentClient\UCPD velocity`,
  disables the `UCPD` FSFilter service (`Start=4`, reversible via `--undo`, verified with
  `verify=svc:disabled`), and removes `%WINDIR%\System32\drivers\UCPD.sys` (`tier=red`).
  `act_misc.cpp` allow-lists only that exact non-boot-critical driver path (every other driver
  under `\Windows\System32\drivers` remains refused), and `execFileAction` now falls back to
  `MoveFileExW(..., MOVEFILE_DELAY_UNTIL_REBOOT)` when a target binary is locked in memory,
  journalling `delboot` so `--undo` can cancel the queued delete before rebooting.
- **Complete Elevate Tweaks 1.1.39 implementation.** `build\make-elevate-conf.ps1` now extracts
  directly from `ElevateTweaks.exe` and converts the entire embedded catalog into
  `profiles\elevate.conf` (200 groups, 1527 actions, all `default=off`, security-lowering and
  destructive groups classified `tier=red`):
  - All 4 `TweakLibrary` markdown files (188 sections): every `(default)` registry value write
    (29), `FILE`/`DIR` delete (explicitly allow-listed), `KILL` process (with wildcard matching
    for `msteams*`), `SERVICE` disable/stop/start/delete, `SCHTASK` disable/delete/deleteFolder,
    `APPX` remove, and all `PS`/`CMD`/`RUN` commands properly escaped for `powershell.exe` or
    wrapped in `cmd.exe /d /c`.
  - `ElevateTweaks.pow` recreated natively via `powercfg` (no external `.pow` binary).
  - `NVIDIA Regs.bat` and `AMD Regs.bat` (`elev.gpu.*`) detecting the live NVIDIA/AMD display
    adapter subkey dynamically, plus static AMD registry and service actions.
  - All built-in C# tweaks (`elev.core.*`: performance, network, memory including
    `ClearStandbyMemory` via `NtSetSystemInformation`, Nagle per-interface, Ultimate Performance
    power plan, gaming, visual, privacy, security, boot, and debloat).
  - Under `--apply-all` and the GUI "Run everything", `arbitrate.cpp` keeps `curatedLost=0`.
- **Suite: 135 checks**: covers the `ucpd` group, confirms other drivers under `System32\drivers`
  stay refused as boot-critical, and verifies the complete Elevate 1.1.39 catalog (`elev.gpu.*`,
  `elev.core.*`, `elev.power-plan`, and `(default)` writes).

### 1.14.4

- **The GUI's "Run everything" uses the same one-writer rule as `--apply-all`.** The button
  applied the whole manifest in file order, so the collisions that damaged `--apply-all`
  (`Win32PrioritySeparation` 38 -> 36, `HwSchMode` 2 -> 1, `WaitToKillServiceTimeout` 4000 ->
  2000) were one click away. The rule now lives in `src/arbitrate.cpp` and both surfaces call it:
  the button logs every `CONFLICT ... held back` line and the confirm box says how many actions
  were held back before anything is applied. `--ui-plan` prints exactly what the button would
  apply - same selection function, same gates - and changes nothing, so the suite can assert it.
- **The GUI honours the `boot=risky` gate.** Every GUI button applied a `boot=risky` action even
  when `reagentc /info` reports Windows RE unavailable; the CLI has refused that since 1.14.0.
  The GUI now asks once per session and holds those actions back, which is also what makes the
  arbitration plan honest: a writer the pass skips must not win a target from one that runs.
- **Suite: 132 checks**: `--ui-plan` must keep a curated value over an `elev.*` twin, select the
  curated action, report `curatedLost=0` for the shipped manifest, account for every usable
  action (`selected + held + red = total`), and leave the registry untouched; a source check
  then proves the button really applies `plan.actions` through `guiRunGates`, so reverting
  `doRunAll` to its own selection fails the suite instead of passing it.

### 1.14.3

- **`--apply-all` applies one writer per target.** A default-off `elev.*`/`dr.*` import can no
  longer overwrite a curated value (`Win32PrioritySeparation` 38, `HwSchMode` 2,
  `MitigationOptions`, `WaitToKillServiceTimeout` 4000, EventLog automatic, `DisableAntiSpyware`)
  or delete a key a curated action writes into. Registry spellings are compared in canonical
  form (`HKCR`/`HKLM\SOFTWARE\Classes`, `ControlSet001`/`CurrentControlSet`, `HKEY_*`), and
  every loser is reported as a `CONFLICT ... held back` line. An explicit `--group` run is
  unchanged.
- **Key deletions finish on protected subtrees.** The Defender Remover failures on this machine
  came from children of the target keys (`wscsvc\Security`, `SecurityHealthService\Security`, the
  CLSID `InprocServer32` copies) whose DACL gave Administrators `ReadKey` only. The ACL fallback
  owned just the top key, so `RegDeleteTreeW` kept failing. It now walks the subtree, takes
  ownership of every key and retries; if the key is still there afterwards the action fails with
  the reason instead of reporting success.
- **Appx removal tells the truth and no longer crashes.** Names from
  `AppxAllUserStore\Applications` are no longer passed to `PackageManager.RemovePackageAsync` -
  only the package repository feeds it, because a store-only name crashed inside Windows. Such a
  package now reports that it needs DISM instead of `not installed`, and a failed DISM session
  calls `DismShutdown` before returning; leaving it initialized crashed `DismApi.dll` at exit.
- **Suite: 126 checks** (was 107): a scratch key tree whose child grants the current user
  `ReadKey` only must still be removed by a `type=delete` action, and each arbitration branch
  has its own case - whole-key delete vs a verified value, create-key vs a value writer, a red
  verified twin vs a runnable writer (with and without the opt-in), and a service record vs a
  delete of its `Services` key.

### 1.14.2

- **`--verbose`, and progress where there was none.** `--verbose` adds a line per action
  (applied/failed, how long it took, its `verify=`), a console progress bar and a total timing;
  `--cleanup --verbose` reports its own `cleanup progress n/total` lines as it walks the disabled
  services. The bar counts the actions that will actually run, so a pass with skipped actions
  still ends full. When stdout is redirected the bar becomes one `progress n/total (p%)` line per
  10% band, so a scheduled task or CI log stays readable. The GUI has a real progress bar above
  the status line, driven by Apply checked / Run everything / Run red tier / Cleanup disabled and
  cleared when Undo or Status report starts, and a `Verbose log` checkbox (saved as the `verbose`
  preference) that puts each action's target and duration in the log.
- **Defender Remover 13 catalog.** `profiles\defender-remover.conf` adds 337 actions recovered
  from the payload that tool carries inside its own launcher: 326 from its .reg files (117 key
  removals, 209 value writes - including the 44 PolicyManager entries whose value is literally
  named `value`, the `(default)` write and a REG_QWORD) plus 11 file/process/appx steps: four
  program folders, three SmartScreen binaries, two process kills, and the Security app's
  deprovision and uninstall. Every one `tier=red`, `default=off`, quoting its source line in
  `why=`. The launcher's file table is base64, so `build\unpack-defender-remover.ps1` reproduces
  the tree under `build\defender-remover\` and `build\make-defender-remover-conf.ps1` converts it.
  The tool's reboot and its post-reboot verify task are deliberately left out: AtlasKit never
  reboots. A key removal is journaled but not restorable, and a removed folder comes back empty,
  so `--undo` reports both as irreversible. The original runs these steps as SYSTEM through
  `PowerRun.exe`; AtlasKit runs them as the elevated user and only takes ownership when access is
  denied, so Defender's self-protection can still refuse a folder. The deletion guard resolves the
  path, requires a real separator boundary after each allowed root, and removes a junction as a
  link instead of walking into it - so a link in `%TEMP%` cannot redirect a delete outside the list.
  An action that names a junction is gated like any other path and then removes only the link;
  `--undo` reports that as irreversible instead of creating a plain folder where the link was.
  Profile paths may use `%PROGRAMFILES64%` for the real 64-bit Program Files tree; `%PROGRAMFILES%`
  is the 32-bit view in the 32-bit build, so the two 64-bit folder steps use the former.
- **Key removals actually ran.** `deleteTree` opened the key with `DELETE` alone, which made
  every `kind=regkey` action fail with `ERROR_ACCESS_DENIED` (0x5) - the `dr.*` catalogue is 117
  of them and `elev.*` another 161. It now opens with read/write/enumerate rights as well and
  removes the emptied key too (`RegDeleteTreeW` left it behind). `isUndoable()` no longer calls a
  key removal reversible, and `preview` reads `type=delete` as well as `data=delete`.

- **Icon.** `res/atlas-kit.png` is the artwork, `build\make-icon.ps1` turns it into the seven-size
  `res\atlas-kit.ico` (16/24/32/48/64/128/256), `res\atlas-kit.rc` carries it as icon group 1,
  `ui_main.cpp` loads that same group for the window class (title bar and taskbar), and the
  installer uses it through `SetupIconFile`.
- **Elevate Tweaks catalog.** `profiles\elevate.conf` carries the tweak library of Elevate Tweaks
  1.1.39, recovered from the text that app keeps in its own executable: 172 groups, 1169 actions.
  Each action quotes its recovered op line in `why=`. Every one is `tier=amber` and `default=off`.
  Left out on purpose: writes to a key's `(default)` value, the FILE-delete and KILL ops (no
  action kind), and 130 commands that need `cmd.exe`'s parser (pipes, `&&`, `for /f`, `%VAR%`),
  which `execRun()` would hand to `CreateProcessW` verbatim. `build\make-elevate-conf.ps1`
  regenerates the file from `build\elevate-extract.md`.
- **`--cleanup-records`.** The dead-record repair now runs as the tail of `--cleanup` *and* on its
  own, so a record Windows wrote back after its binary was deleted can be cleared without
  deleting every disabled service again. `--dry-run` lists what it would remove.

- **A confirmed cleanup crashed the GUI.** `Engine` held its logger as `const LogFn&`, and the
  GUI builds that callback inline (`Engine e(LogFn{uiLog})`), so the reference dangled as soon
  as the statement ended. The cleanup path was the visible one: it passes the logger by value
  into `removeDisabledServices`, which copied a `std::function` out of freed memory and raised
  the `0xc0000005` "Exception Processing Message" dialog right after OK. It died before the
  first `DeleteService`, which is why every disabled service was still installed afterwards.
  `Engine` now stores `LogFn` by value, so the GUI and CLI cannot diverge on this again.
- **A service Windows re-registers is dealt with.** Removing `WSearch` deletes
  `SearchIndexer.exe`, and Windows then puts the service record back pointing at the file it no
  longer has: a Disabled service that can never start, plus a boot-time failure waiting to
  happen. Cleanup now finishes with one repair pass over every Disabled service whose binary is
  missing, removes those records (journaled as `svcdel` like any other, so `--undo` still
  re-creates them) and says so plainly when one refuses to stay gone. Core services and
  protected binaries are still never touched. `--cleanup` marks such records `[binary gone]` in
  its listing instead of leaving the line unlabelled.
- **The UI strings are plain ASCII again.** `src/ui_main.cpp`, `src/atlas.h` and this README
  carried multiply-encoded text, so every em dash reached the window as mojibake. Each affected
  string now uses a plain `-`, `...` or `"`; no other text changed.
- **Suite: 108 checks.** The GUI checks were also made reliable: the harness polled
  `Process.MainWindowHandle`, which can return one of the app's `tooltips_class32` popups
  (top-level, visible, and created before the frame), so it now keeps polling until it has the
  real `AtlasKitMain` window.

### 1.14.1

- **The Windows-owned binaries switch is now finished.** The checkbox existed and was wired to
  `CLEANUP_FILES_ALL`, but it was missing from the font pass, so its label rendered in the
  system font, and neither its tooltip nor the confirm dialog said what it costs. Both now
  state plainly that undo re-creates the service but cannot restore a deleted file, and that
  `vssvc.exe`, `msdtc.exe` and the servicing stack live in that set. Three functional checks
  cover it: the switch exists, it sits inside the client area, and it agrees with the saved
  `ownedFiles` preference.
### 1.14.0

- **Inno Setup installer.** `AtlasKit-<ver>-setup.exe` is built from the same staged tree as
  the portable zip by `build\make-inno.ps1`, so the two deliverables carry identical bytes.
  It installs to `%ProgramFiles%\AtlasKit`, adds a Start Menu entry and an optional desktop
  icon, registers an uninstaller, and leaves `%ProgramData%\AtlasKit` alone unless the purge
  task is ticked. No service, no driver, no scheduled task, no Windows setting changed.
- **The manifest is now compiled in.** `build.ps1` merges `profiles/*.conf` into
  `res/manifest.all.conf` and links it as `RCDATA`, so a fresh exe reports 232 groups and 1770
  actions with no `profiles\` directory next to it. Previously the shipped exe carried a
  28-group manifest and only reached 264 by side-loading profiles.
- **`shell-policy` group** (8 actions, all `default=off`): PowerShell execution policy for
  5.1 and 7 in both hives, and the Attachment Manager open-file warnings - zone tagging,
  the Unblock button, the default risk level, and the low-risk extension list. The
  PowerShell actions are `tier=amber`; the open-file actions are `tier=red`, because
  `LowRiskFileTypes` naming the dangerous extensions is exactly as consequential as it looks.
- **Test harness fixes.** `functest.ps1` no longer deletes the whole undo journal, no longer
  removes the shipped `build\profiles` directory, and backs up the hosts file *before*
  stripping a leftover block instead of after. `LatestJournal` now orders by write time to
  match the engine, so two runs in the same second no longer make `--undo` replay the wrong
  one. Suite: 101 checks.
## The safety model

| Concept | Meaning |
|---|---|
| `tier=green` | Safe, no measurable downside for a normal machine. |
| `tier=amber` | Works, but you may not want it (idle power, RAM use, a feature you lose). |
| `tier=red` | Lowers security or can break something. Refused unless you opt in with `--include-red`, the GUI switch, or the saved `includeRed=on` preference. |
| `boot=safe` | Cannot affect booting. |
| `boot=risky` | Touches boot configuration. Needs a working WinRE, and the journal cannot revert it. |
| `boot=never` | Refused always, even with every opt-in flag. |

On top of that:

- A journal is written **before** the first mutation, so `--undo` can restore a value's
  previous state (including "this value did not exist"). A journal that was replayed is
  renamed to `undo-<stamp>.tsv`, so a second `--undo` steps back to the run before it
  instead of replaying the same one, and runs started inside the same second are ordered by
  write time rather than by name (`<stamp>-2.tsv` sorts *before* `<stamp>.tsv`).
- A System Restore point is created unless `restorePoint=off` or `--no-restore-point`.
- Two classes need a second, separate decision - BitLocker-class red actions and anything
  that changes the boot store (`bcd.*`) - via `--yes`, or a Yes/No dialog in the GUI, because
  a lost recovery key and a wrong boot entry are both unrecoverable.
- **Actions that cannot be undone are still allowed** (some tweaks only exist as a command),
  but they are marked in the preview, in the confirm dialog, in the log and in the summary:
  `! NOT undoable - this is logged and cannot be put back by --undo`, and undo itself
  reports `not reverted: the command '...' has no stored previous state`.

## Command line

```
AtlasKit.exe --list                       every action with tier, boot class, default state
AtlasKit.exe --report                     counts by tier, admin state, which checks pass
AtlasKit.exe --snapshot [--group G]       re-run every verify= check, print only mismatches
AtlasKit.exe --diagnose                   read-only: what is broken and costing this machine time
AtlasKit.exe --drift-check on|off|HH:MM  daily scheduled task that runs --snapshot into a log
AtlasKit.exe --dry-run [--all|--group G,...] before/after for each action, changes nothing
AtlasKit.exe --apply   [--all|--group G,...] apply, journal always, restore point unless skipped
AtlasKit.exe --apply-all                  everything at once: every action in every group
AtlasKit.exe --ui-plan                    what the GUI's "Run everything" would apply (read-only)
AtlasKit.exe --verbose                    with --apply: per-action detail and a progress bar
AtlasKit.exe --undo [journal.tsv]         revert a journal (defaults to the newest real run)
AtlasKit.exe --cleanup [--dry-run]        delete services that are already Disabled
AtlasKit.exe --cleanup-records [--dry-run]  only the records whose binary is already gone
AtlasKit.exe --selftest                   prove apply -> verify -> journal -> undo in HKCU
```

Modifiers: `--include-red` (`--expert` is the old spelling), `--verbose`, `--yes|-y`,
`--ti|--trustedinstaller`,
`--keep-service-files`, `--delete-system-files`, `--no-restore-point`, `--restore-point`,
`--no-reboot-delete`,
`--disable-restore`, `--enable-restore`, `--version|-v`, `--ui-probe`, `--help|-h`.

`--group` takes a group id **or** a single action id, and naming one includes its
`default=off` actions - asking for a group is intent enough.

`--apply-all` includes the imported `elev.*` (Elevate) and `dr.*` (Defender Remover)
actions, but only **one action may write a given target**. Registry paths are compared in
canonical form first: `HKCR\X` is `HKLM\SOFTWARE\Classes\X`, `ControlSet001` is
`CurrentControlSet`, and `HKEY_*` is the short hive, so two spellings of one key cannot both
run. When an import and a curated
action set the same value - or an import deletes a whole key that a curated action writes
into - the action with a `verify=` wins, then the `default=on` one, then any curated action
over an `elev.*`/`dr.*` import, then the one declared first. A writer the pass will skip anyway
(red without the opt-in, BCD/BitLocker without `--yes`, `boot=risky` without WinRE) ranks below
one that will run. A curated `boot=never` action is
the exception: it is a policy refusal, so it keeps its target even though it never runs -
nothing else may delete a driver key the manifest refuses to touch. Import against import is
settled the same way. A service record counts as its `Services\<name>` key, so an import cannot
delete a service that a curated action configures; a `regkey` action covers the values below
it only when its `type=delete`; and a package uninstall is not the same target as a
deprovision. The loser is reported as `CONFLICT <id> held back: <target> is written by
<winner>` instead of being applied. Without that rule the later manifest entry silently
replaced what the earlier one had just set (Win32PrioritySeparation 38 -> 36, HwSchMode
2 -> 1, WaitToKillServiceTimeout 4000 -> 2000, EventLog automatic -> manual, and the
Defender key deletion took DisableAntiSpyware with it).

The GUI's **Run everything** button applies the same rule through the same function, so one click
cannot do what the flags now prevent. Its confirm box names how many actions were held back and
which ones will be skipped (`boot=never`, and `boot=risky` without Windows RE), and the log
prints the same `CONFLICT` lines. `--ui-plan` prints that plan - the button's own selection, the
same gates, nothing touched - and exits 3 if a curated action would lose a target to an import:
a state the shipped manifest cannot reach, which is the invariant the suite checks.

An unknown flag is an **error** (`unknown flag: --status  (--help lists every flag; nothing
was done)`, exit 2). It used to fall through to the apply path and run the default set.
`--status` is accepted as an alias of `--report`.

`--snapshot` is quiet when the machine matches the manifest and exits 3 when it does not,
so it works as a check in a script. `--ui-probe` creates the real GUI, dumps every tooltip
text and exits: that is how the test suite proves the tips are wired.

### Drift check

`--drift-check on` registers one task, `AtlasKitDriftCheck`, that runs `--snapshot` once a
day (`--drift-check 07:30` picks the time) through a small wrapper written to
`%ProgramData%\AtlasKit\drift-check.cmd`, appending to
`%ProgramData%\AtlasKit\drift.log`:

```
==== Tue 11/17/2026 17:49:23.91 ====
[W] MISMATCH telemetry.hosts.telemetry    [amber/safe] not blocked
    want hosts:vortex.data.microsoft.com
[I] snapshot: 119 check(s) hold, 1 mismatch, 47 without a check
exit=3
DRIFT: a verify= check no longer holds - see the MISMATCH lines above
```

`exit=0` means the machine still matches the manifest. The task runs as the invoking user,
not SYSTEM, so HKCU checks see the real user hive. `--drift-check off` deletes both the task
and the wrapper.

The current directory is deliberately **not** a profile source: a task runs with the working
directory set to System32, and Windows ships its own `DiskSnapshot.conf` there. Profiles are
read from `<exe dir>\profiles` and `%ProgramData%\AtlasKit\profiles` only.

## GUI

`AtlasKit.exe` with no arguments opens the window: group filter, filter box, the action list
(tick what you want), a log pane, and buttons for **Preview**, **Apply checked**,
**Run everything**, **Cleanup disabled**, **Undo last run**, **Status report** and
**Run red tier (37)** - that last one applies only the `tier=red` actions, asks for the opt-in
first when it is off, and still goes through the BitLocker and boot-configuration confirms. Checkboxes: restore
point, TrustedInstaller, run red-tier actions too, plus two cleanup switches: force-close apps
holding a binary, and **Also delete Windows-owned binaries**. The tier column is coloured (red/amber/
green), so the red ones are visible without filtering, and hovering a row raises a tip with
its id, title, `why=` reason, the concrete target (key `value:`, `service:` plus the start
type it becomes, package names, file path), the `verify=` check, and `tier=`/`boot=`/`undo=`.
The group pane is only ~190 px wide, so hovering a group there raises a tip with its full
title, description and `N action(s), M red`.

Both hints are shown by one tracking tooltip that the window raises itself. The listview's
own infotip (`LVN_GETINFOTIP`) was tried first and turned out to fire only intermittently,
so it is not relied on; the text lives in the app and the tip expires after four seconds
and on any click, key or scroll.

TrustedInstaller (`--ti`, or the GUI checkbox) is borrowed only for the mutation phase -
the journal and the restore point are created with the ordinary administrator token. On
machines where the token cannot be duplicated (hardened builds, some services) AtlasKit
says so and falls back to taking ownership of the key/file instead; every fallback is logged.
HKCU writes always use your own token.

## Install and uninstall

AtlasKit is portable: unzip and run `AtlasKit.exe`. The exe carries the manifest, and profiles
next to it are read at runtime, so nothing has to be installed at all. Two convenient routes
exist for people who want one.

**The installer.** `AtlasKit-<ver>-setup.exe` is a normal Inno Setup installer: admin
prompt, `%ProgramFiles%\AtlasKit`, Start Menu entry, optional desktop icon, and an entry in
Add/Remove Programs that removes exactly what it added. It installs the same staged tree the
zip carries, including `profiles\`, so the two can never drift apart. Two things it does
*not* do: it changes no Windows setting (every tweak is still an explicit action inside the
app), and it does not delete `%ProgramData%\AtlasKit` on uninstall unless you tick that
task, because that directory holds the journal `--undo` reads.

**The portable zip.** Unzip anywhere and run `AtlasKit.exe`; `install.cmd` only exists to
make the copy-to-Program-Files route convenient.

```
install.cmd                      # asks for admin, copies to %ProgramFiles%\AtlasKit
install.cmd -Desktop             # ... plus a shortcut on the public desktop
install.cmd -NoShortcut          # ... portable copy, no Start Menu entry
uninstall.cmd                    # removes the program, shortcuts and Add/Remove entry
uninstall.cmd -Purge             # ... and %ProgramData%\AtlasKit (journals, settings)
```

What `install` writes, all of it visible and reversible from Add/Remove Programs:

| Item | Where |
|---|---|
| `AtlasKit.exe`, `AtlasKit32.exe`, `README.md`, the two `.cmd` files and the installer script | `%ProgramFiles%\AtlasKit` |
| `profiles\*.conf` (kept next to the exe, so they override the embedded manifest) | `%ProgramFiles%\AtlasKit\profiles` |
| Start Menu shortcut (and desktop, with `-Desktop`) | `%ProgramData%\Microsoft\Windows\Start Menu\Programs` |
| Add/Remove Programs entry, `NoModify`/`NoRepair` set, size counted | `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\AtlasKit` |

It writes no service, no driver, no scheduled task, and it **changes no setting**: the
`AtlasKitDriftCheck` task is still yours to add with `--drift-check on`. Uninstall keeps
`%ProgramData%\AtlasKit` because the journal is what `--undo` reads, and it does not revert
anything the tool applied - that is `AtlasKit --undo <journal.tsv>`, run before the journal
goes. The installer needs an Administrator token (Program Files + HKLM); a running `AtlasKit.exe`
blocks the copy, and the script says so instead of half-copying.

No code signing, so SmartScreen warns on the first run of the unzipped exe either way.

## Profiles

The manifest is plain text, compiled into the exe (`res/manifest.all.conf`) and also read
from `build\profiles\*.conf` at runtime when present, so a profile can be tested without a
rebuild. Format: `[group id]` and `[action id]` headers, then one `key=value` per line
(`kind`, `group`, `title`, `why`, `tier`, `boot`, `default`, and the kind's own fields).
`Kind`s: `reg`, `regkey`, `svc`, `task`, `appx`, `appxprov`, `file`, `dir`, `power`, `proc`,
`run`, `feature`, `restore`, `ifeo`, `hosts`. `verify=` supports `read:<value>`,
`svc:<state>` and `hosts:<domain>`.

Current inventory: **247 groups, 2121 actions** - 95 green / 1388 amber / 638 red, 3 refused.

| Group | What it covers |
|---|---|
| `ai-copilot`, `ai-recall`, `ai-apps`, `ai-search`, `ai-ifeo` | AI features, Copilot, Recall, Click to Do, hard blocks via Debugger=systray.exe |
| `telemetry-policy`, `telemetry-services`, `telemetry-tasks`, `telemetry-etw`, `telemetry-hosts`, `telemetry-log` | Telemetry per `TELEMETRY_LOGGING_AUDIT.md`, including a managed hosts block for 31 domains |
| `anc-kernel`, `anc-latency`, `anc-network`, `anc-input`, `anc-gpu-nv`, `anc-privacy` | The reversible half of Ancels Performance Batch |
| `anc-insecure` | The security-lowering half of Ancels, red and off by default |
| `anc-ntfs` | fsutil / Disable-MMAgent / hibernation: allowed, warned as not undoable |
| `bcd` | Boot store: `testsigning` (test mode), `nointegritychecks`, ELAM off, hypervisor launch type, TSC sync - plus the way back for each. `boot=safe`, needs `--yes` |
| `ie` | Internet Explorer: Enhanced Security Configuration off (admin/user/per-user) and the Internet- and Intranet-zone prompts for ActiveX, scripting, downloads, iframes, protected mode, logon |
| `webthreat` | Windows 11 Web Threat Defense (`webthreatdefsvc`, `webthreatdefusersvc`), its WTDS policy components (password reuse, malicious site, threat-window capture) and Windows/Edge SmartScreen reputation checks |
| `firewall` | Windows Defender Firewall off: profile policies, `mpssvc`, optionally `BFE`, and one `netsh` command so the change applies without a reboot |
| `shell-policy` | PowerShell execution policy for 5.1 and 7, and the Attachment Manager open-file warnings (zone tagging, Unblock button, risk level, low-risk extension list) |
| `defender`, `system`, `bitlocker` | Defender policy, System Restore, BitLocker |
| `perf-host` | Measured on this machine, not copied from a guide: dead services, virtualisation helpers, leftover boot entries, scheduler and I/O tunables. See below |
| `dr.*` (18 groups) | Defender Remover 13's own steps: registry imports, service key removals, shell associations, the four program folders and three SmartScreen binaries it deletes, its two process kills and the Security app removal - all red and off by default |
| `ucpd` | Windows 11 User Choice Protection Driver (`UCPD.sys`) removal: deletes `\Microsoft\Windows\AppxDeploymentClient\UCPD velocity`, disables `UCPD` service (`verify=svc:disabled`), and removes `%WINDIR%\System32\drivers\UCPD.sys` (queued for reboot if currently loaded) |
| `elev.*` (200 groups) | Complete Elevate Tweaks 1.1.39 catalog extracted directly from `ElevateTweaks.exe`: 1527 off-by-default actions covering all 4 TweakLibrary markdown files (including `(default)` writes, `FILE`/`DIR`/`KILL`, `CMD`/`RUN`/`PS`), native `powercfg` recreation of `ElevateTweaks.pow`, `NVIDIA Regs.bat` / `AMD Regs.bat` (`elev.gpu.*`), and all built-in C# tweaks (`elev.core.*`). Regenerate with `build\make-elevate-conf.ps1` |
| `perf-shell` | The interactive path on a 2015 iGPU: composition switches, the Explorer folder cache, the IPv6 preference, and the Event Log service put back |

Two Ancels bugs are deliberately not reproduced: `/seplatformtick` (a typo that silently
fails - AtlasKit uses `useplatformtick`) and Nagle written to the `Interfaces` parent key
instead of each adapter GUID.

Two notes on the new groups. `bcd` items are `boot=safe` in the strict sense - none of them
touches a boot manager entry, a device path or a driver, so none can stop Windows from
starting - but they are still tier=red and gated, because on a BitLocker volume any boot
store change makes the next boot ask for the recovery key. `testsigning` additionally needs
Secure Boot off. Every `bcd` action has a companion "way back" action (`bcd.testsigning.off`,
`bcd.nointegritychecks.off`, `bcd.hypervisor.auto`), because `--undo` cannot restore a boot
store. `ie` items are ordinary HKCU registry data, so `--undo` puts the previous value back.

### The `perf-host` group

It is not a generic tweak list. Each entry came out of measuring this box - a 2012-era
4-core i7 with 32 GB of RAM, 1-2 GB free at idle and 230 resident processes - and then
checking what was actually still running:

| Finding | Action |
|---|---|
| `IpOverUsbSvc` (Windows Phone transport) running at every boot | `perf.host.ipoverusb`, disabled |
| `TrkWks` link tracking, `InventorySvc` app inventory always on | `perf.host.trkwks`, `perf.host.inventory` |
| Four VMware helpers auto-start for a VM that is not running | `perf.host.vmware-*`, manual, **off by default** |
| `Everything`, `NVWMI`, Intel graphics UI service resident | `perf.host.everything`, `perf.host.nvwmi`, `perf.host.igfx`, manual, **off by default** |
| Push notifications, SMB server, autoplay polling | `perf.host.wpn`, `perf.host.lanmanserver`, `perf.host.shellhw`, **off by default** |
| MMCSS reserves 20% of the CPU; Windows throttles packets during audio | `perf.host.mmcss`, `perf.host.netthrottle` |
| 20 s service shutdown wait | `perf.host.shutdown` |
| `WinDefend`, `MDCoreSvc`, `sppsvc` are Automatic but their binaries are **gone**, so every boot logs a 7000 failure and waits out the start timeout | `perf.boot.windefend`, `perf.boot.mdcore`, `perf.boot.sppsvc`, **off by default** |

### The `perf-shell` group

The interactive path, measured rather than assumed: an Intel HD 4000 (2015 driver) composites
everything while a Quadro K1000M idles behind Optimus.

| Finding | Action |
|---|---|
| **`EventLog` was Manual and stopped** - the reason `Get-WinEvent` returned "RPC server is unavailable" and why this machine had no boot history | `perf.host.eventlog`: back to Automatic and running |
| Transparency on, full window contents while dragging, UI animations still in the mask (`90 12 07 80 10`) | `perf.shell.transparency`, `perf.shell.dragfull`, `perf.shell.uianim` (`90 12 03 80 10`) |
| 335 `Bags` + 130 `BagMRU` keys of remembered folder types | `perf.shell.foldertypes`, `perf.shell.bagmru`, **off by default**, partly undoable |
| Wi-Fi has only ULA addresses (`fdf8:...`) and no global IPv6, yet every dual-stack name costs an AAAA attempt | `perf.net.ipv4pref` (`DisabledComponents=0x20`, needs a restart) |

Because the Event Log was actually running, `--diagnose` could then read the System log and
find what nothing was watching: three services whose binaries no longer exist, one driver
refusing to load, 38 DCOM servers that never registered, and a boot record that had never
been written at all.

### The `webthreat` and `firewall` groups

These two are removal requests, not tweaks. Both lower security, so every action is
`tier=red` and `default=off`, and neither touches a boot-start service or a driver.

| Decision | Why it is that way |
|---|---|
| `Start` written as registry data, not via `sc config` | On Windows 11 22H2 and later the `webthreatdefsvc` / `webthreatdefusersvc` service keys are protected, so `ChangeServiceConfigW` returns `Access is denied`. The value is written under `HKLM\SYSTEM\CurrentControlSet\Services\<name>` instead, which is what `--ti` and the ACL ownership fallback exist for - and because it is ordinary registry data, `--undo` can put the previous start type back |
| `firewall.state.off` runs first | `netsh advfirewall` needs `mpssvc` alive to accept the command, so the one action that applies without a reboot goes before the two that disable the services. It is the only non-undoable action in either group and is marked as such in the preview |
| `BFE` is a separate action | It is the filter engine `mpssvc` sits on and a dependency of IPsec, the Store, WinRM and some VPN clients. "Turn the firewall off" usually means `mpssvc`; breaking those needs a second, deliberate tick |
| No `WebThreatDefSvc` file deletion | Deleting `%SystemRoot%\System32\WebThreatDefSvc` needs ownership of the folder and buys nothing once `Start=4` holds; `--cleanup` already offers to remove the binaries of services it disabled |
| Edge's own `SmartScreenEnabled` policy is not owned | An organisation policy may already set it, and two actions must never own one value (see `Win32PrioritySeparation` above). The legacy `PhishingFilter\EnabledV9` value is what this manifest writes |
| The groups show up as red in the GUI | `--list` marks both, so `--group firewall` from a script still needs `--include-red`; naming the group is not consent to the red tier |

Expected `--snapshot` result after applying the firewall group: `firewall.svc.mpssvc` and
`firewall.svc.bfe` verify as `svc:disabled`, the three policy values read `0`, and
`firewall.state.off` stays without a `verify=` line because a command has no readable state.

### Diagnosing what is slow

`--diagnose` is read-only and answers the question with evidence instead of a tweak list:

```
[I] diagnose: 262 processes, 32666 MB RAM, 3588 MB free, build 26300
[I] diagnose: autostart services 50, running now 44
[W] diagnose: 3 autostart service(s) point at a file that no longer exists - each costs a
              failed start at every boot
              MDCoreSvc   -> C:\Program Files\Windows Defender\MpDefenderCoreService.exe
              sppsvc      -> C:\Windows\system32\sppsvc.exe
              WinDefend   -> C:\Program Files\Windows Defender\MsMpEng.exe
[W] diagnose: 5 service(s) failed to start recently (System log)
              sppsvc      The system cannot find the file specified.
              cphs        No more data is available.
[W] diagnose: driver FancyCcV failed to load (0xC0000428) - signature rejected
[W] diagnose: 38 DCOM server(s) did not register in the recent log - that is the usual cause
              of a slow Explorer start or logon
[I] diagnose: no boot-duration events (the Diagnostics-Performance log is empty...)
[I] diagnose: manifest checks 126 hold, 0 mismatch, 99 without a check
[I] diagnose: 10 finding(s)
```

It never writes, journals or changes anything, so it is safe in a scheduled task or while
the machine is being used. The driver line is the one that cannot be fixed by a tweak: PrimoCache's
`FancyCcV` fails with `0xC0000428` (`STATUS_INVALID_IMAGE_HASH`), so the disk cache it was
installed for has never been active and the driver retries at every boot.

Two things it deliberately does **not** do:

- **`DoSvc` cannot be reconfigured at all.** Both `ChangeServiceConfigW` and `sc config`
  return `Access is denied` on a protected delayed-auto service, so the group sets the
  Delivery Optimization *policy* (`DODownloadMode=0`, HTTP only, no peer seeding) instead of
  pretending to change the service.
- **It does not touch `Win32PrioritySeparation`.** The Ancels group already owns that value
  (`anc.kernel.prioritysep`, 38), and two actions must never own one registry value - a
  duplicate with a different number is how a snapshot ends up permanently mismatched.

Because the box was measured rather than assumed, the numbers are worth repeating: 56
auto-start services were running before the default subset and 52 after, with the same
process count and a clean snapshot.

## Build and test

```
powershell -ExecutionPolicy Bypass -File build\build.ps1 [-Release] [-Arch x64|x86|both]
build\functest.ps1
powershell -ExecutionPolicy Bypass -File build\make-inno.ps1 [-NoBuild] [-Arch x64|x86|both] [-SkipTest]
```

`build.ps1` reads the version from `src/atlas.h` (the only place it lives), writes
`res/version_gen.h` for windres, compiles `profiles/*.conf` into `res/manifest.all.conf`
and links that into the exe as `RCDATA`, then emits the versioned filenames plus the stable
aliases. A release build is `-Release`: `-O2 -s`, static libgcc/libstdc++, ASLR with
high-entropy VA on x64.

`make-inno.ps1` is the packaging step. It builds (unless `-NoBuild`), stages
`build\dist\AtlasKit-<ver>\`, zips it to `build\dist\AtlasKit-<ver>.zip`, compiles
`installer\AtlasKit.iss` with Inno Setup's `ISCC.exe` into
`build\dist\AtlasKit-<ver>-setup.exe`, writes `AtlasKit-<ver>.sha256` covering both, and
then runs `functest.ps1` as the release gate: an artifact whose suite fails is not a
release. It refuses to package when the `Version` in `installer\AtlasKit.Install.ps1` and
`AK_VERSION` in `src\atlas.h` disagree. `ISCC.exe` is looked for in the two Program Files
locations and `%LOCALAPPDATA%\Programs`; it is the only build dependency outside
w64devkit, and it is needed only for the `-setup.exe`.

`functest.ps1` is the functional suite: 101 checks over the CLI surface, release identity,
registry/service/task/IFEO apply-verify-undo, `boot=never` refusal, the red and BitLocker
opt-ins (CLI and GUI), tooltips via `--ui-probe`, the hosts block, TrustedInstaller, dry-run
immutability, command-only warnings, --snapshot, multi-group selection, journal ordering and
retirement, --diagnose, the verify= kinds, the cleanup listing and its `[binary gone]`
records, and 32-bit parity. It backs up and restores the
hosts file and `settings.conf`, uses throwaway service/task/registry artefacts, and exits
non-zero on any failure. It only deletes journals and profile scratch files it created
itself; pre-existing journals are snapshotted and left alone. Trace:
`build\functest.trace.txt`.

## Files it touches

- Journal: `C:\ProgramData\AtlasKit\journal\<stamp>.tsv` (TSV: `kind, a, b, c, d`)
- Settings: `C:\ProgramData\AtlasKit\settings.conf` (`restorePoint`, `trustedInstaller`, `includeRed`,
  `forceClose`, `ownedFiles`, `verbose`)
- Hosts: `%WINDIR%\System32\drivers\etc\hosts` - a managed block between markers, journalled
  per line, so undo removes exactly what was added and prunes the markers when the last
  entry goes.

## Known limits

- `boot=risky` actions are skipped when WinRE is not available (`--report` says so).
- Task and Appx removals cannot be recreated by undo; they are logged as irreversible. A
  deleted folder comes back empty on undo, never with its files.
- Actions whose tool is missing fail loudly instead of pretending to work: `manage-bde`
  (BitLocker feature not installed), `Disable-MMAgent` (no MMAgent service on stripped
  images), DISM provisioning calls, and services that do not exist on the build.
- Keys that are owned by TrustedInstaller (the WindowsRuntime activation keys, parts of the
  Defender tree) are reached by the ownership fallback: open with `WRITE_OWNER` only, take
  ownership, reopen with `WRITE_DAC`, append an Administrators ACE. That works even when the
  TrustedInstaller token cannot be duplicated - the two-step open is the part that matters.
- A service Windows re-registers after its binary was removed (the Search service does this)
  is a record that can never start. `--cleanup` marks it `[binary gone]` and removes it, either
  in the same pass when it comes straight back or at the start of the next one; `--undo` can
  re-create the record but not the file, which only `sfc /scannow` or the owning feature can.
- Defender service start-type changes are not attempted: Tamper Protection reverts them.
- TrustedInstaller impersonation fails on hardened builds; the ACL ownership fallback is used.
- No code signing, so SmartScreen may warn on first run.

<!-- latest-release:start -->
## Latest release: AtlasKit 1.30.0 — Decluttered GUI, 4-tab Tools, resizable scrollable warnings & 2-stage notifications

Released 2026-12-23. [Release notes](https://gitlab.com/ibay770/atlaskit/-/releases/v1.30.0)

Downloads:
- [AtlasKit-1.30.0.zip](https://gitlab.com/-/project/90108178/uploads/ec18a02d0f89e7892b4a8b181135c53f/AtlasKit-1.30.0.zip)
- [AtlasKit-1.30.0-x64.exe](https://gitlab.com/-/project/90108178/uploads/e4d8f9d99f81b54045c6a52ca1ff6a5f/AtlasKit-1.30.0-x64.exe)
- [AtlasKit-1.30.0-x86.exe](https://gitlab.com/-/project/90108178/uploads/7cf55ccf52e7df9702f1bb47f0f575e1/AtlasKit-1.30.0-x86.exe)

<!-- latest-release:end -->

**Mirrors:** [GitHub](https://github.com/testednation/atlaskit) · [GitLab](https://gitlab.com/ibay770/atlaskit) · [GitFlic](https://gitflic.ru/project/ibay770/atlaskit)
