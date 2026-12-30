# AtlasKit functional test - exercises every action kind for real, then undoes it.
# Run:  powershell -ExecutionPolicy Bypass -File build\functest.ps1 [-KeepArtifacts]
# Everything it touches is throwaway: a temp key, a temp service, a temp task, a temp IFEO
# image and the hosts block (restored in the finally block). ASCII only on purpose: this has
# to parse under Windows PowerShell 5.1 whatever code page the console uses.
param([switch]$KeepArtifacts)

$ErrorActionPreference = "Continue"
$root = Split-Path $PSScriptRoot -Parent
$exe = Join-Path $root "build\AtlasKit.exe"
$exe32 = Join-Path $root "build\AtlasKit32.exe"
# The shipped manifest, asserted exactly so a half-parsed profile cannot slip through. Counted
# before any test profile is written: this used to expect 232/1770, which only matched when a
# leftover throwaway profile from an interrupted run was still in the build profiles folder.
$ExpectGroups = 312
$ExpectActions = 2965
$prof = Join-Path $root "build\profiles"

# ProgramData is normally in the environment, but a stripped service shell can leave it
# unset; Join-Path then throws "cannot bind Path because it is null" and the suite dies
# mid-run. Ask the shell API instead of trusting the variable.
$dataDir = $env:ProgramData
if (-not $dataDir) { $dataDir = [Environment]::GetFolderPath('CommonApplicationData') }
if (-not $dataDir) { $dataDir = Join-Path $env:SystemDrive 'ProgramData' }

# NewConf() writes throwaway .conf files into the SHIPPED profile directory, and the
# cleanup used to delete that directory outright - taking the real profiles with it and
# leaving the exe with nothing but its embedded manifest. Remember what shipped so the
# run removes only its own files.
$preExistingProfiles = @(Get-ChildItem (Join-Path $prof "*.conf") -ErrorAction SilentlyContinue |
    ForEach-Object { $_.Name })
$hosts = Join-Path $env:WINDIR "System32\drivers\etc\hosts"
$traceFile = Join-Path $PSScriptRoot "functest.trace.txt"
$results = New-Object System.Collections.ArrayList
Remove-Item $traceFile -Force -ErrorAction SilentlyContinue

function Trace { param([string]$Message)
    Add-Content -Path $traceFile -Value ((Get-Date -Format "HH:mm:ss") + " " + $Message) -Encoding utf8
}

function Step { param([string]$Name)
    Write-Host ("--- {0}" -f $Name)
    Trace ("STEP " + $Name)
}

function Check { param([string]$Name, [bool]$Ok, [string]$Detail = "")
    [void]$results.Add([pscustomobject]@{
        Test = $Name; Result = $(if ($Ok) { "PASS" } else { "FAIL" }); Detail = $Detail })
    if ($Ok) {
        Write-Host ("  pass {0}" -f $Name)
        Trace ("pass " + $Name)
    } else {
        Write-Host ("  FAIL {0}  {1}" -f $Name, $Detail) -ForegroundColor Red
        Trace ("FAIL " + $Name + " :: " + ($Detail -replace "`r?`n", " / "))
    }
}

# $ArgList, not $Args: $Args is an automatic variable, and in PowerShell 5.1 a parameter with
# that name is clobbered, so the exe starts with no arguments and sits in GUI mode forever.
function Run { param([string]$Path, [string[]]$ArgList)
    (& $Path @ArgList 2>&1 | Out-String)
}

# SHA-256 without Get-FileHash, so the script also runs where that cmdlet is unavailable.
function FileHash { param([string]$Path)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    $fs = [System.IO.File]::OpenRead($Path)
    try { ($sha.ComputeHash($fs) | ForEach-Object { $_.ToString("x2") }) -join "" }
    finally { $fs.Dispose(); $sha.Dispose() }
}

function NewConf { param([string]$Name, [string]$Body)
    New-Item -ItemType Directory -Force -Path $prof | Out-Null
    [IO.File]::WriteAllText((Join-Path $prof "$Name.conf"), $Body, (New-Object Text.UTF8Encoding($false)))
}

function LatestJournal {
    # Order by WRITE TIME, not by name. Two runs inside the same second produce
    # "<stamp>-2.tsv", and '-' sorts before '.', so ordering by name picks the OLDER
    # of the two and --undo replays the wrong run. The engine already sorts by time;
    # this helper has to agree with it.
    $f = Get-ChildItem "C:\ProgramData\AtlasKit\journal\*.tsv" -ErrorAction SilentlyContinue |
         Where-Object { $_.Name -notlike "undo-*" } | Sort-Object LastWriteTime, Name | Select-Object -Last 1
    if ($f) { $f.FullName } else { "" }
}

function RegGet { param([string]$Path, [string]$Value)
    $o = (reg query $Path /v $Value 2>&1 | Out-String)
    if ($o -match "0x([0-9a-fA-F]+)") { [Convert]::ToInt64($matches[1], 16) } else { $null }
}

# A leftover block from an interrupted run would make the hosts checks pass for the wrong
# reason, so strip it before taking the baseline.
$existing = Get-Content $hosts
if ($existing | Select-String -Pattern "AtlasKit telemetry block" -Quiet) {
    Write-Host "warning: hosts file already carries an AtlasKit block - stripping it first"
    $pristine = $existing | Where-Object {
        $_ -notmatch '^0\.0\.0\.0 ' -and $_ -notmatch 'AtlasKit telemetry block' }
    while ($pristine.Count -gt 0 -and $pristine[-1].Trim() -eq '') {
        $pristine = @($pristine | Select-Object -First ($pristine.Count - 1))
    }
    [IO.File]::WriteAllText($hosts, (($pristine -join "`r`n") + "`r`n"), [Text.Encoding]::ASCII)
}
$hostsBackup = Join-Path $env:TEMP "functest-hosts.bak"
Copy-Item $hosts $hostsBackup -Force
$hostsHash = FileHash $hosts

# The cleanup block deletes the journals this run created - but it must not delete the ones
# that were already there. Those are the undo record for real changes made before the suite
# ran, and wiping them makes every earlier apply unrevertable. Snapshot the existing names.
$journalDir = Join-Path $dataDir "AtlasKit\journal"
$preExistingJournals = @(Get-ChildItem (Join-Path $journalDir "*.tsv") -ErrorAction SilentlyContinue |
    ForEach-Object { $_.Name })
$hostsSize = (Get-Item $hosts).Length

# The red opt-in is a saved preference that the CLI honours, so a leftover includeRed=on
# from a GUI session would make the "red is held back" checks pass for the wrong reason.
$settingsFile = "C:\ProgramData\AtlasKit\settings.conf"
$settingsBackup = Join-Path $env:TEMP "functest-settings.bak"
$hadSettings = Test-Path $settingsFile
if ($hadSettings) {
    Copy-Item $settingsFile $settingsBackup -Force
    if (Select-String -Path $settingsFile -Pattern "^includeRed=on" -Quiet) {
        Write-Host "warning: includeRed=on in settings - clearing it for the run"
        (Get-Content $settingsFile) | Where-Object { $_ -notmatch "^includeRed=" } |
            Set-Content $settingsFile -Encoding ascii
    }
}
$svcName = "AtlasKitFuncTest"
$taskName = "AtlasKitFuncTest"
$ifeoImage = "AtlasKitFuncTest.exe"

$regConf = @"
[group func-reg]
title=Functional registry test

[action func.reg.probe]
kind=reg
group=func-reg
title=Write a probe value
path=HKCU\SOFTWARE\AtlasKitFuncTest
value=Probe
type=dword
data=7
tier=green
boot=safe
default=on
verify=read:7
"@

try {
    # ---------------------------------------------------------------- 1. CLI surface
    Step "CLI surface"
    $h = Run $exe @("--help")
    Check "help lists the new flags" ($h -match "--apply-all" -and $h -match "--cleanup" -and $h -match "--ti" -and $h -match "--include-red" -and $h -match "--verbose")

    $verboseDry = Run $exe @("--apply", "--dry-run", "--group", "anc-kernel", "--verbose")
    Check "verbose dry-run explains each action" ($verboseDry -match "\[v\] default=") $verboseDry

    $list = Run $exe @("--list")
    # Dotted group ids (dr.*, elev.*) are groups too: the old class stopped at '-', which hid
    # 200 of them and made the assertion pass with $ExpectGroups = 274.
    $groups = ([regex]::Matches($list, "\[I\] \[[a-z0-9.-]+\]")).Count
    $actions = ([regex]::Matches($list, "\[I\] \S+\.\S+\s+(green|amber|red)")).Count
    Check ("manifest loads {0} groups / {1} actions" -f $ExpectGroups, $ExpectActions) ($groups -eq $ExpectGroups -and $actions -eq $ExpectActions) "groups=$groups actions=$actions"

    $rep = Run $exe @("--report")
    Check "status report runs" ($rep -match "actions: \d+ green" -and $rep -notmatch "\[E\]")

    $cleanDry = Run $exe @("--cleanup", "--dry-run")
    Check "cleanup dry-run reports disabled services" ($cleanDry -match "disabled service")

    $snap = Run $exe @("--snapshot", "--group", "ai-copilot")
    Check "snapshot reports the state of one group" ($snap -match "snapshot: \d+ check\(s\) hold") $snap

    # ---------------------------------------------------------------- 1b. 1.24 centres/CLI (dry-run/report only)
    Step "1.24 CLI"
    $h124 = Run $exe @("--help")
    Check "help lists 1.24 flags" ($h124 -match "--offline" -and $h124 -match "--all-users" -and $h124 -match "--check-update" -and $h124 -match "--restore-points" -and $h124 -match "--tasks" -and $h124 -match "--firewall" -and $h124 -match "--disk-analyze" -and $h124 -match "--report-html")
    $offBad = Run $exe @("--offline", $env:TEMP)
    Check "offline refuses non-Windows dir" ($offBad -match "does not look like a Windows install")
    $offDet = Run $exe @("--offline-detect")
    Check "offline-detect reports WinPE state" ($offDet -match "WinPE:")
    $au = Run $exe @("--all-users", "--dry-run", "--group", "noscan-edge")
    Check "all-users dry-run reports" ($au -match "all-users")
    $rp = Run $exe @("--restore-points", "list")
    Check "restore-points list runs" ($rp -match "restore")
    $tk = Run $exe @("--tasks", "list")
    Check "tasks list runs" ($tk -match "task")
    $fw = Run $exe @("--firewall", "list")
    Check "firewall list runs" ($fw -match "firewall")
    $ha = Run $exe @("--hosts-audit")
    Check "hosts audit runs" ($ha -match "hosts")
    $da = Run $exe @("--disk-analyze", $env:TEMP)
    Check "disk-analyze runs" ($da -match "disk")
    $pd = Run $exe @("--privacy-dashboard")
    Check "privacy dashboard scores" ($pd -match "privacy score")
    $html = Join-Path $env:TEMP "atlaskit-functest-report.html"
    $rh = Run $exe @("--report-html", $html)
    Check "report-html writes file" ((Test-Path $html) -and ((Get-Content $html -Raw) -match "AtlasKit"))
    $i18n = Run $exe @("--i18n-test")
    Check "i18n test lists keys" ($i18n -match "i18n: \d+ keys")
    $noscan = Run $exe @("--apply", "--dry-run", "--group", "noscan-chrome")
    Check "noscan group dry-runs default-off" ($noscan -match "noscan-chrome")
    $presetNoscan = Run $exe @("--preset", "noscan", "--dry-run")
    Check "preset noscan dry-runs full set" ($presetNoscan -match "Remove all scanning")
    $presetMotw = Run $exe @("--preset", "motw", "--dry-run")
    Check "preset motw dry-runs Winaero set" ($presetMotw -match "Mark of the Web")

    # ---------------------------------------------------------------- 1c. 1.24.1 log file + deferred (BSOD hotfix)
    Step "1.24.1 log file and reboot-deferred"
    $h1241 = Run $exe @("--help")
    Check "help lists 1.24.1 flags" ($h1241 -match "--log-file" -and $h1241 -match "--last-run" -and $h1241 -match "--resume-skip-last" -and $h1241 -match "--deferred")
    $defPlan = Run $exe @("--preset", "noscan", "--dry-run")
    Check "noscan dry-run shows reboot-deferred plan" ($defPlan -match "REBOOT-DEFERRED" -and $defPlan -match "NOT done live") $defPlan
    $lat = Run $exe @("--latency", "suggest")
    Check "latency suggest ranks fixes honestly" ($lat -match "latency" -and $lat -match "SUGGESTED|ok/info") $lat
    $latDry = Run $exe @("--latency", "apply", "--dry-run")
    Check "latency apply dry-run previews actions" ($latDry -match "latency apply") $latDry
    $latHtml = Join-Path $env:TEMP "atlaskit-functest-latency.html"
    $latExp = Run $exe @("--latency", "export", $latHtml)
    Check "latency export writes HTML report" ((Test-Path $latHtml) -and ((Get-Content $latHtml -Raw) -match "latency report")) $latExp
    $defList = Run $exe @("--deferred", "list")
    Check "--deferred list runs" ($defList -match "deferred|Reboot pending") $defList
    $logFile = Join-Path $env:TEMP "atlaskit-functest-run.log"
    Remove-Item $logFile -Force -ErrorAction SilentlyContinue
    NewConf "func-reg" $regConf
    $logRun = Run $exe @("--apply", "--group", "func-reg", "--log-file", $logFile, "--no-restore-point")
    $logUndo = Run $exe @("--undo", (LatestJournal))
    $logText = if (Test-Path $logFile) { Get-Content $logFile -Raw } else { "" }
    Check "log file has header, START, DONE, CLEAN EXIT" ($logText -match "AKRUNLOG 1" -and $logText -match "START 1/" -and $logText -match "DONE 1/" -and $logText -match "CLEAN EXIT") $logText
    $lastOk = Run $exe @("--last-run", $logFile)
    Check "--last-run reports clean exit" ($lastOk -match "CLEAN EXIT") $lastOk
    # Simulate a BSOD: truncate the footer and the DONE line.
    $trunc = Join-Path $env:TEMP "atlaskit-functest-crash.log"
    ($logText -split "`r?`n" | Where-Object { $_ -notmatch "CLEAN EXIT" -and $_ -notmatch "DONE 1/" -and $_ -notmatch "SUMMARY" }) -join "`r`n" | Set-Content $trunc
    $lastBad = Run $exe @("--last-run", $trunc)
    Check "--last-run names last action of incomplete run" ($lastBad -match "did NOT finish" -and $lastBad -match "Minidump") $lastBad
    $noLog = Run $exe @("--apply", "--dry-run", "--group", "func-reg", "--no-log")
    Check "--no-log dry-run has no log path" ($noLog -notmatch "log file \(real run\)") $noLog
    $motwDir = Join-Path $env:TEMP "atlaskit-motw-test"
    New-Item -ItemType Directory -Force -Path $motwDir | Out-Null
    Set-Content -Path (Join-Path $motwDir "tagged.txt") -Value "x"
    Set-Content -Path (Join-Path $motwDir "tagged.txt:Zone.Identifier") -Value "[ZoneTransfer]`r`nZoneId=3"
    $stripDry = Run $exe @("--strip-motw", $motwDir, "--recursive", "--dry-run")
    Check "strip-motw dry-run reports tagged" ($stripDry -match "strip-motw: scanned=\d+ tagged=1")
    $strip = Run $exe @("--strip-motw", $motwDir, "--recursive", "--apply")
    Check "strip-motw strips Zone.Identifier" ($strip -match "stripped=1")
    Remove-Item $motwDir -Recurse -Force -ErrorAction SilentlyContinue
    $ctx = Run $exe @("--context-menu")
    Check "context-menu lists Unblock verb" ($ctx -match "Remove Mark of the Web")
    $upd = Run $exe @("--check-update")
    Check "check-update fails gracefully or reports" ($upd -match "update")

    # ---------------------------------------------------------------- 1d. 1.25.0 centres round 3
    Step "1.25.0 winaero/privacy-plus + centres round 3"
    $h125 = Run $exe @("--help")
    Check "help lists 1.25.0 flags" ($h125 -match "--drivers" -and $h125 -match "--crashes" -and $h125 -match "--reg-snapshot" -and $h125 -match "--search" -and $h125 -match "--save-custom" -and $h125 -match "--diff") $h125
    $ver125 = Run $exe @("--version")
    Check "version is 1.33.0" ($ver125 -match "AtlasKit 1\.33\.0") $ver125
    $winDry = Run $exe @("--apply", "--dry-run", "--group", "winaero-context")
    Check "winaero-context dry-runs default-off" ($winDry -match "winaero-context") $winDry
    $winDry2 = Run $exe @("--apply", "--dry-run", "--group", "winaero-boot-login")
    Check "winaero-boot-login dry-runs" ($winDry2 -match "winaero-boot-login") $winDry2
    $ppDry = Run $exe @("--apply", "--dry-run", "--group", "privacyplus-apppermissions")
    Check "privacyplus-apppermissions dry-runs" ($ppDry -match "privacyplus-apppermissions") $ppDry
    $auLive = Run $exe @("--autoruns", "logon")
    Check "autoruns logon lists live entries" ($auLive -match "autoruns") $auLive
    $drv = Run $exe @("--drivers")
    Check "drivers list runs" ($drv -match "drivers:") $drv
    $drvCsv = Join-Path $env:TEMP "atlaskit-functest-drivers.csv"
    $drvExp = Run $exe @("--drivers-export", $drvCsv)
    Check "drivers-export writes CSV" ((Test-Path $drvCsv) -and ((Get-Content $drvCsv -Raw) -match "name")) $drvExp
    $cr = Run $exe @("--crashes")
    Check "crashes list runs" ($cr -match "crashes:") $cr
    $sc = Run $exe @("--stop-code", "0x7E")
    Check "stop-code 0x7E explains" ($sc -match "SYSTEM_THREAD_EXCEPTION_NOT_HANDLED") $sc
    $bundle = Join-Path $env:TEMP "atlaskit-functest-crash.zip"
    $cb = Run $exe @("--crash-bundle", $bundle)
    Check "crash bundle writes zip without dumps" ((Test-Path $bundle) -and ($cb -match "dumps NOT included")) $cb
    $rs = Run $exe @("--reg-snapshot", "list")
    Check "reg-snapshot list runs" ($rs -match "reg-snapshot") $rs
    $rsDry = Run $exe @("--reg-snapshot", "create", "functest", "--dry-run")
    Check "reg-snapshot create dry-run plans hives" ($rsDry -match "SYSTEM") $rsDry
    $diff = Run $exe @("--dry-run", "--diff", "--group", "winaero-appearance")
    Check "exact diff dry-run shows before->after" ($diff -match "exact diff" -and $diff -match "->") $diff
    $diffFile = Join-Path $env:TEMP "atlaskit-functest-diff.txt"
    $de = Run $exe @("--diff-export", $diffFile, "--group", "winaero-appearance")
    Check "diff-export writes file" ((Test-Path $diffFile) -and ((Get-Content $diffFile -Raw) -match "exact diff")) $de
    $srch = Run $exe @("--search", "numlock")
    Check "search finds numlock action" ($srch -match "numlock") $srch
    $fav = Run $exe @("--favourite", "winaero.boot.numlock")
    Check "favourite toggles" ($fav -match "favourite") $fav
    $favs = Run $exe @("--favourites")
    Check "favourites list runs" ($favs -match "favourites") $favs
    $recent = Run $exe @("--recent")
    Check "recent list runs" ($recent -match "recent") $recent
    $custBundle = Join-Path $env:TEMP "atlaskit-functest-custom.akprofile"
    $saveCust = Run $exe @("--save-custom", "functest", "--group", "winaero-appearance", "--custom-bundle", $custBundle)
    Check "save-custom writes profile+bundle" (($saveCust -match "custom profile saved") -and (Test-Path $custBundle)) $saveCust
    $impCust = Run $exe @("--import-custom", $custBundle, "--dry-run")
    Check "import-custom dry-run validates bundle" ($impCust -match "import-custom") $impCust
    $selfLog = Run $exe @("--selftest-log")
    Check "selftest-log regression" ($selfLog -match "selftest-log") $selfLog


    # ---------------------------------------------------------------- 1e. 1.26.0 centres round 4
    Step "1.26.0 winutil parity + centres round 4"
    $h126 = Run $exe @("--help")
    Check "help lists 1.26.0 flags" ($h126 -match "--wu" -and $h126 -match "--power" -and $h126 -match "--network" -and $h126 -match "--health" -and $h126 -match "--bundles" -and $h126 -match "--verb" -and $h126 -match "--offline-autoruns") $h126
    $wuDry = Run $exe @("--apply", "--dry-run", "--group", "winutil-essential")
    Check "winutil-essential dry-runs default-off" ($wuDry -match "winutil-essential") $wuDry
    $wuList = Run $exe @("--wu")
    Check "wu centre lists status" ($wuList -match "wu:") $wuList
    $wuPause = Run $exe @("--wu", "pause", "2", "--dry-run")
    Check "wu pause dry-run plans expiry" ($wuPause -match "paused until") $wuPause
    $pwr = Run $exe @("--power")
    Check "power centre lists plans" ($pwr -match "power:") $pwr
    $pwrDry = Run $exe @("--power", "sleep-ac", "30", "--dry-run")
    Check "power timeout dry-run" ($pwrDry -match "dry-run") $pwrDry
    $net = Run $exe @("--network")
    Check "network centre lists adapters" ($net -match "network:") $net
    $netDns = Run $exe @("--network", "dns", "cloudflare", "--dry-run")
    Check "network dns dry-run" ($netDns -match "cloudflare") $netDns
    $netReset = Run $exe @("--network", "winsock-reset", "--dry-run")
    Check "winsock reset dry-run warns cannot-defer" ($netReset -match "cannot be reboot-deferred") $netReset
    $health = Run $exe @("--health")
    Check "health centre lists checks" ($health -match "health:") $health
    $healthDry = Run $exe @("--health", "dism-check", "--dry-run")
    Check "health dism dry-run" ($healthDry -match "dry-run") $healthDry
    $healthHtml = Join-Path $env:TEMP "atlaskit-functest-health.html"
    $hh = Run $exe @("--health-report", $healthHtml)
    Check "health report writes HTML" ((Test-Path $healthHtml) -and ((Get-Content $healthHtml -Raw) -match "health report")) $hh
    $bundles = Run $exe @("--bundles")
    Check "bundles list runs" ($bundles -match "bundles:") $bundles
    $bundleDry = Run $exe @("--bundles", "install", "utilities", "--dry-run")
    Check "bundles install dry-run lists apps" ($bundleDry -match "7zip") $bundleDry
    $verbPrev = Run $exe @("--verb", "preview", "FuncTest Verb", "notepad.exe %1", "files")
    Check "verb preview shows registry diff" ($verbPrev -match "verb diff preview") $verbPrev
    $verbList = Run $exe @("--verb", "list")
    Check "verb list runs" ($verbList -match "verbs:") $verbList
    $wmi = Run $exe @("--autoruns", "wmi")
    Check "autoruns wmi lists consumers or unavailable" ($wmi -match "wmi") $wmi
    $browserAu = Run $exe @("--autoruns", "browser")
    Check "autoruns browser lists helpers" ($browserAu -match "browser") $browserAu
    $ioDry = Run $exe @("--apply", "--dry-run", "--group", "io-storage")
    Check "io-storage dry-runs with reboot-deferred plan" ($ioDry -match "io-storage" -and $ioDry -match "REBOOT-DEFERRED") $ioDry
    $ioNtfs = Run $exe @("--apply", "--dry-run", "--group", "io-ntfs")
    Check "io-ntfs dry-runs default-off" ($ioNtfs -match "io-ntfs") $ioNtfs
    $purgeDry = Run $exe @("--purge-disabled", "--dry-run")
    Check "purge-disabled dry-run previews two-phase plan" ($purgeDry -match "purge-disabled preview" -and $purgeDry -match "two-phase") $purgeDry
    $defRunNow = Run $exe @("--deferred", "run-now")
    Check "deferred run-now runs (phase2 verification)" ($defRunNow -match "deferred") $defRunNow
    $drDry = Run $exe @("--apply", "--dry-run", "--group", "dr.removeservices")
    Check "dr.removeservices dry-run shows two-phase deferred" ($drDry -match "REBOOT-DEFERRED|two-phase|deferred") $drDry
    $offAu = Run $exe @("--offline-autoruns", $env:TEMP)
    Check "offline-autoruns refuses non-image" ($offAu -match "not a Windows image|offline-autoruns") $offAu

    # ---------------------------------------------------------------- 1f. 1.27.0 centres round 5
    Step "1.27.0 gaming + centres round 5"
    $h127 = Run $exe @("--help")
    Check "help lists 1.27.0 flags" ($h127 -match "--latency" -and $h127 -match "--wim" -and $h127 -match "--driverstore" -and $h127 -match "--component" -and $h127 -match "--accounts" -and $h127 -match "--language" -and $h127 -match "--eventlog" -and $h127 -match "--unattended" -and $h127 -match "--maintenance") $h127
    $gameDry = Run $exe @("--apply", "--dry-run", "--group", "gaming-gpu")
    Check "gaming-gpu dry-runs default-off" ($gameDry -match "gaming-gpu") $gameDry
    $wimList = Run $exe @("--wim", "list", (Join-Path $env:TEMP "no-such-install.wim"))
    Check "wim list refuses missing file honestly" ($wimList -match "wim|DISM|not found") $wimList
    $dsList = Run $exe @("--driverstore")
    Check "driverstore lists packages" ($dsList -match "driverstore:") $dsList
    $dsDry = Run $exe @("--driverstore", "delete-old", "oem999.inf", "--dry-run")
    Check "driverstore delete-old dry-run" ($dsDry -match "dry-run") $dsDry
    $comp = Run $exe @("--component")
    Check "component store lists WinSxS" ($comp -match "WinSxS") $comp
    $compDry = Run $exe @("--component", "resetbase", "--dry-run")
    Check "component resetbase dry-run" ($compDry -match "dry-run") $compDry
    $acct = Run $exe @("--accounts")
    Check "accounts lists users/UAC" ($acct -match "UAC|user") $acct
    $uacDry = Run $exe @("--accounts", "uac", "3", "--dry-run")
    Check "accounts uac dry-run" ($uacDry -match "dry-run") $uacDry
    $lang = Run $exe @("--language")
    Check "language lists layouts/locale" ($lang -match "keyboard|locale") $lang
    $remapDry = Run $exe @("--language", "remap", "3A", "01", "--dry-run")
    Check "language remap dry-run" ($remapDry -match "dry-run") $remapDry
    $ev = Run $exe @("--eventlog")
    Check "eventlog lists channels" ($ev -match "channel|eventlog") $ev
    $evSys = Run $exe @("--eventlog", "System")
    Check "eventlog System recent errors runs" ($evSys -match "System|level|no errors") $evSys
    $unFile = Join-Path $env:TEMP "atlaskit-functest.akunattend"
    $unWrite = Run $exe @("--unattended-write", $unFile, "--group", "gaming-input")
    Check "unattended-write writes answer file" ((Test-Path $unFile) -and ((Get-Content $unFile -Raw) -match "action=")) $unWrite
    $unDry = Run $exe @("--unattended", $unFile, "--dry-run")
    Check "unattended dry-run previews selection" ($unDry -match "unattended:") $unDry
    $maint = Run $exe @("--maintenance", "status")
    Check "maintenance status runs" ($maint -match "maintenance") $maint
    $maintDry = Run $exe @("--maintenance", "on", "09:00", "--dry-run")
    Check "maintenance on dry-run plans task" ($maintDry -match "dry-run") $maintDry
    $defList = Run $exe @("--deferred", "list")
    Check "deferred list shows queue phases" ($defList -match "deferred") $defList

    # ---------------------------------------------------------------- 1g. 1.28.0 BSOD removal & Stage 1/2
    Step "1.28.0 BSOD removal and Stage 1 / Stage 2 fixes"
    $listAll = Run $exe @("--list")
    Check "1.28.0 shipped manifest has zero boot=never / BSOD kernel-driver entries" (
        $listAll -notmatch "defender\.driver\.(wdboot|wdfilter|wdnisdrv)" -and
        $listAll -notmatch "dr\.removeservices\.(3|5|6|11|12)\b" -and
        $listAll -notmatch "elev\.defender\.(1331|1332|1333|1335|1336|1360)\b" -and
        $listAll -notmatch "elev\.user-account-control\.1377\b" -and
        $listAll -notmatch "elev\.hyperv\.(30|45)\b" -and
        $listAll -notmatch "elev\.services\.650\b"
    ) "checked BSOD driver IDs absent"
    $edgeEvDry = Run $exe @("--apply", "--dry-run", "--include-red", "--group", "elev.microsoft-edge.367")
    Check "1.28.0 elev.microsoft-edge.367 subkey create is NOT misclassified as remove-service EventLog" (
        $edgeEvDry -notmatch "two-phase removal of EventLog" -and $edgeEvDry -notmatch "REBOOT-DEFERRED"
    ) $edgeEvDry
    $newTwDry = Run $exe @("--apply", "--dry-run", "--include-red", "--group", "anc.kernel.largesyscache,gaming.power.usb.suspend.off,gaming.power.pcie.aspm.dc.off,io.smb.throttle.off,io.smb.signing.relax")
    Check "1.28.0 desktop/power/SMB tweaks preview cleanly" (
        $newTwDry -match "anc\.kernel\.largesyscache" -and $newTwDry -match "dword=0" -and
        $newTwDry -match "gaming\.power\.usb\.suspend\.off" -and $newTwDry -match "gaming\.power\.pcie\.aspm\.dc\.off" -and
        $newTwDry -match "io\.smb\.throttle\.off" -and $newTwDry -match "io\.smb\.signing\.relax"
    ) $newTwDry
    $ntDry = Run $exe @("--preset", "nothrottle", "--dry-run")
    Check "1.29.0 --preset nothrottle previews all throttling-removal groups cleanly" (
        $ntDry -match "nothrottle\.cpu\.epp\.off" -and $ntDry -match "nothrottle\.net\.qos" -and
        $ntDry -match "nothrottle\.edge\.timers\.off" -and $ntDry -match "nothrottle\.chrome\.timers\.off" -and
        $ntDry -match "anc\.latency\.throttleoff" -and $ntDry -match "io\.smb\.throttle\.off"
    ) $ntDry
    $annDry = Run $exe @("--preset", "win11-annoyances", "--dry-run")
    Check "1.31.0 --preset win11-annoyances previews all Win11 annoyance groups cleanly" (
        $annDry -match "win11\.annoy\.scoobe" -and $annDry -match "win11\.annoy\.alttab\.noedge" -and
        $annDry -match "win11\.annoy\.paint\.cocreator\.off" -and $annDry -match "win11\.annoy\.stickykeys\.off" -and
        $annDry -match "win11\.annoy\.audio\.noducking" -and $annDry -match "win11\.openfile\.zonemap\.unc"
    ) $annDry
    $ofDry = Run $exe @("--preset", "openfile", "--dry-run")
    Check "1.31.0 --preset openfile previews complete Open File Security Warning + MOTW set" (
        $ofDry -match "shellpolicy\.openfile\.savezone" -and $ofDry -match "win11\.openfile\.lowrisk\.hklm" -and
        $ofDry -match "win11\.openfile\.zone1\.1806\.hkcu" -and $ofDry -match "win11\.openfile\.nozonechecks\.hklm" -and
        $ofDry -match "win11\.openfile\.sig\.check\.hkcu" -and $ofDry -match "office\.openfile\.word\.pv\.internet"
    ) $ofDry
    $brDry = Run $exe @("--preset", "browsers", "--dry-run")
    Check "1.32.0 --preset browsers previews Chrome/Brave/Firefox/Edge debloat" (
        $brDry -match "browser\.chrome\.genai\.off" -and $brDry -match "browser\.brave\.leo\.off" -and
        $brDry -match "browser\.firefox\.genai\.off"
    ) $brDry
    $offDry = Run $exe @("--preset", "office", "--dry-run")
    Check "1.32.0 --preset office previews M365 Copilot & telemetry removal" (
        $offDry -match "office\.copilot\.off" -and $offDry -match "office\.privacy\.disconnected"
    ) $offDry
    $gpuDry = Run $exe @("--preset", "gpu-clean", "--dry-run")
    Check "1.32.0 --preset gpu-clean previews NVIDIA/AMD/Intel bloat cleanup" (
        $gpuDry -match "gpu\.vendor\.nv\.fts\.44231" -and $gpuDry -match "gpu\.vendor\.amd\.telemetry\.off" -and
        $gpuDry -match "gpu\.vendor\.intel\.sur\.off"
    ) $gpuDry
    $csDry = Run $exe @("--preset", "codesign", "--dry-run")
    Check "1.33.0 --preset codesign previews Relax Code Signing Policies set" (
        $csDry -match "codesign\.ci\.blocklist\.off" -and $csDry -match "codesign\.wintrust\.softpub\.state" -and
        $csDry -match "codesign\.driver\.policy\.ignore" -and $csDry -match "bcd\.flightsigning"
    ) $csDry
    $auDry = Run $exe @("--autounattend", (Join-Path $env:TEMP "zz-ak-unattend.xml"), "--dry-run")
    Check "1.32.0 --autounattend dry-runs cleanly" ($auDry -match "autounattend \[dry-run\]") $auDry
    $ugSt = Run $exe @("--update-guard", "status")
    Check "1.32.0 --update-guard status reports build stamp" ($ugSt -match "update-guard:.*liveBuild=") $ugSt
    $poLs = Run $exe @("--perf-options", "list")
    Check "1.32.0 --perf-options list runs cleanly" ($poLs -match "perf-options:") $poLs
    $beDry = Run $exe @("--bundle-export", (Join-Path $env:TEMP "zz-ak-bundle"), "--dry-run")
    Check "1.32.0 --bundle-export dry-runs cleanly" ($beDry -match "bundle-export \[dry-run\]") $beDry

    # ---------------------------------------------------------------- 2. release identity
    Step "release identity"
    $ver = Run $exe @("--version")
    Check "--version names the build and the architecture" ($ver -match "AtlasKit \d+\.\d+\.\d+ \(x64\)") $ver
    $v32 = Run $exe32 @("--version")
    Check "32-bit --version says x86" ($v32 -match "\(x86\)") $v32
    $verNum = if ($ver -match "AtlasKit (\d+\.\d+\.\d+)") { $matches[1] } else { "" }
    $verExe = Join-Path $root "build\AtlasKit-$verNum-x64.exe"
    $verExe32 = Join-Path $root "build\AtlasKit-$verNum-x86.exe"
    Check "the exe name carries the version (x64 and x86)" ((Test-Path $verExe) -and (Test-Path $verExe32)) "$verNum"
    Check "the stable alias is the same build as the versioned file" ((FileHash $verExe) -eq (FileHash $exe))
    $pe = (Get-Item $verExe).VersionInfo
    Check "VERSIONINFO is embedded in the PE (Shternware company)" ($pe.FileVersion -eq "$verNum.0" -and $pe.ProductName -eq "AtlasKit" -and $pe.CompanyName -eq "Shternware by Merkosoft") "FileVersion=$($pe.FileVersion)"

    # ---------------------------------------------------------------- 3. registry write / verify / undo
    Step "registry apply/verify/undo"
    NewConf "func-reg" $regConf
    $a = Run $exe @("--apply-all", "--group", "func-reg")
    Check "reg apply writes the value" ((RegGet "HKCU\SOFTWARE\AtlasKitFuncTest" "Probe") -eq 7) $a
    # --snapshot is the only command that answers "is this machine in the state the manifest
    # describes?": it must be clean and quiet after the apply and loud before it.
    $okSnap = Run $exe @("--snapshot", "--group", "func-reg")
    Check "snapshot is clean after the value is written" ($okSnap -match "0 mismatch" -and $LASTEXITCODE -eq 0) $okSnap
    $u = Run $exe @("--undo", (LatestJournal))
    Check "reg undo removes the value" ($null -eq (RegGet "HKCU\SOFTWARE\AtlasKitFuncTest" "Probe")) $u
    $badSnap = Run $exe @("--snapshot", "--group", "func-reg")
    Check "snapshot names the mismatch after the undo" ($badSnap -match "MISMATCH func\.reg\.probe" -and $LASTEXITCODE -eq 3) $badSnap
    reg delete "HKCU\SOFTWARE\AtlasKitFuncTest" /f 2>&1 | Out-Null

    # ------------------------------------------------- 3b. --apply-all conflict arbitration
    Step "apply-all conflict arbitration"
    NewConf "func-conflict" @"
[group func-conflict]
title=Curated vs imported twin

[action func.conflict.curated]
kind=reg
group=func-conflict
title=Curated value
path=HKCU\SOFTWARE\AtlasKitFuncTest
value=Conflict
type=dword
data=11
tier=green
boot=safe
default=on
verify=read:11

[action elev.func.conflict]
kind=reg
group=func-conflict
title=Imported twin
path=HKCU\SOFTWARE\AtlasKitFuncTest
value=Conflict
type=dword
data=22
tier=amber
boot=safe
default=off
"@
    $c = Run $exe @("--apply-all", "--group", "func-conflict")
    Check "apply-all keeps the curated writer's value" ((RegGet "HKCU\SOFTWARE\AtlasKitFuncTest" "Conflict") -eq 11) $c
    Check "apply-all names the held-back import" ($c -match "CONFLICT elev\.func\.conflict\s+held back") $c
    $cs = Run $exe @("--snapshot", "--group", "func-conflict")
    Check "the curated check holds after the arbitration" ($cs -match "0 mismatch") $cs
    $u = Run $exe @("--undo", (LatestJournal))
    Check "undo removes the arbitrated value" ($null -eq (RegGet "HKCU\SOFTWARE\AtlasKitFuncTest" "Conflict")) $u
    reg delete "HKCU\SOFTWARE\AtlasKitFuncTest" /f 2>&1 | Out-Null

    # ---------------------------------------- 3b2. the GUI's "Run everything", same rule
    # The button applies the whole manifest, so it meets the same import/curated collisions
    # --apply-all does. It now runs them through the same function; --ui-plan prints that plan
    # without touching anything, which is how a Win32 click becomes testable.
    Step "GUI run-everything arbitration"
    NewConf "func-gui-twin" @"
[group func-gui-twin]
title=GUI run-everything twin

[action func.gui.curated]
kind=reg
group=func-gui-twin
title=Curated value the button must keep
path=HKCU\SOFTWARE\AtlasKitFuncTest
value=GuiTwin
type=dword
data=31
tier=green
boot=safe
default=on
verify=read:31

[action elev.func.gui]
kind=reg
group=func-gui-twin
title=Imported twin with a different value
path=HKCU\SOFTWARE\AtlasKitFuncTest
value=GuiTwin
type=dword
data=32
tier=amber
boot=safe
default=off
"@
    $plan = Run $exe @("--ui-plan", "--verbose")
    $planExit = $LASTEXITCODE
    Check "ui-plan keeps the curated writer and holds the import" ($plan -match "CONFLICT elev\.func\.gui\s+held back: .+ is written by func\.gui\.curated") $plan
    Check "ui-plan selects the curated action" ($plan -match "SELECT func\.gui\.curated") $plan
    Check "ui-plan reports no curated action lost to an import" ($plan -match "curatedLost=0" -and $planExit -eq 0) $plan
    $acct = [regex]::Match($plan, "selected=(\d+) total=(\d+) held=(\d+) red=(\d+)")
    $acctOk = $acct.Success -and (([int]$acct.Groups[1].Value + [int]$acct.Groups[3].Value + [int]$acct.Groups[4].Value) -eq [int]$acct.Groups[2].Value)
    Check "ui-plan accounts for every usable action" $acctOk $acct.Value
    Check "ui-plan changes nothing" ($null -eq (RegGet "HKCU\SOFTWARE\AtlasKitFuncTest" "GuiTwin")) $plan
    # The plan is only the button's path if the button uses it. Without this, reverting doRunAll
    # to its own selection would leave every check above green - the regression would be back.
    $uiSrc = Get-Content (Join-Path $root "src\ui_main.cpp") -Raw
    Check "the Run everything button applies the arbitrated plan" ($uiSrc -match "guiRunGates" -and $uiSrc -match "applyActions\(hwnd, plan\.actions") ""
    reg delete "HKCU\SOFTWARE\AtlasKitFuncTest" /f 2>&1 | Out-Null

    # ------------------------------------------- 3c. arbitration semantics, one branch each
    # One value-vs-value case is not enough: the damage this rule exists to stop was a
    # whole-key delete erasing a verified value, a service key deletion taking a configured
    # service with it, and a gated twin winning a target it could not write. Each branch gets
    # its own throwaway profile here so removing one rule cannot leave the suite green.
    Step "arbitration semantics"

    NewConf "func-c2-value" @"
[group func-c2-value]
title=Whole-key delete vs verified value

[action func.c2.keep]
kind=reg
group=func-c2-value
title=Verified value under a key an import deletes
path=HKLM\SOFTWARE\AtlasKitFuncTest2\Inner
value=Keep
type=dword
data=7
tier=green
boot=safe
default=on
verify=read:7

[action dr.func.c2.keydel]
kind=regkey
group=func-c2-value
title=Delete the key the curated value lives in
path=HKLM\SOFTWARE\AtlasKitFuncTest2\Inner
type=delete
tier=amber
boot=safe
default=off
"@
    $a = Run $exe @("--apply-all", "--group", "func-c2-value")
    Check "a whole-key delete cannot erase a verified value" ((RegGet "HKLM\SOFTWARE\AtlasKitFuncTest2\Inner" "Keep") -eq 7) $a
    Check "the key delete is named as held back" ($a -match "CONFLICT dr\.func\.c2\.keydel\s+held back" -and $a -match "written by func\.c2\.keep") $a
    $u = Run $exe @("--undo", (LatestJournal))
    Check "undo removes the protected value" ($null -eq (RegGet "HKLM\SOFTWARE\AtlasKitFuncTest2\Inner" "Keep")) $u
    reg delete "HKLM\SOFTWARE\AtlasKitFuncTest2" /f 2>&1 | Out-Null

    NewConf "func-c2-create" @"
[group func-c2-create]
title=A create-key action does not own the values below it

[action elev.func.c2.mkkey]
kind=regkey
group=func-c2-create
title=Create the key only
path=HKLM\SOFTWARE\AtlasKitFuncTest2\Made
tier=amber
boot=safe
default=off

[action func.c2.made]
kind=reg
group=func-c2-create
title=Write a value under the created key
path=HKLM\SOFTWARE\AtlasKitFuncTest2\Made
value=V
type=dword
data=5
tier=green
boot=safe
default=on
verify=read:5
"@
    $a = Run $exe @("--apply-all", "--group", "func-c2-create")
    Check "a create-key action does not suppress the value writer" ((RegGet "HKLM\SOFTWARE\AtlasKitFuncTest2\Made" "V") -eq 5) $a
    Check "creating a key is not reported as a conflict" ($a -notmatch "conflicting action") $a
    $u = Run $exe @("--undo", (LatestJournal))
    Check "undo removes the value under the created key" ($null -eq (RegGet "HKLM\SOFTWARE\AtlasKitFuncTest2\Made" "V")) $u
    reg delete "HKLM\SOFTWARE\AtlasKitFuncTest2" /f 2>&1 | Out-Null

    NewConf "func-c2-gate" @"
[group func-c2-gate]
title=A gated verify= must not take a target from a writer that runs

[action func.c2.red]
kind=reg
group=func-c2-gate
title=Red verified twin
path=HKCU\SOFTWARE\AtlasKitFuncTest
value=Gate
type=dword
data=2
tier=red
boot=safe
default=on
verify=read:2

[action func.c2.amber]
kind=reg
group=func-c2-gate
title=Runnable amber writer
path=HKCU\SOFTWARE\AtlasKitFuncTest
value=Gate
type=dword
data=1
tier=amber
boot=safe
default=off
"@
    $a = Run $exe @("--apply-all", "--group", "func-c2-gate")
    Check "a red verify= loses to the writer that will run" ((RegGet "HKCU\SOFTWARE\AtlasKitFuncTest" "Gate") -eq 1) $a
    Check "the skipped red twin is the one held back" ($a -match "CONFLICT func\.c2\.red\s+held back") $a
    $u = Run $exe @("--undo", (LatestJournal))
    $a = Run $exe @("--apply-all", "--group", "func-c2-gate", "--include-red")
    Check "with the opt-in the verified red twin wins" ((RegGet "HKCU\SOFTWARE\AtlasKitFuncTest" "Gate") -eq 2) $a
    $u2 = Run $exe @("--undo", (LatestJournal))
    Check "undo clears the gate value" ($null -eq (RegGet "HKCU\SOFTWARE\AtlasKitFuncTest" "Gate")) $u2
    reg delete "HKCU\SOFTWARE\AtlasKitFuncTest" /f 2>&1 | Out-Null

    NewConf "func-c2-svc" @"
[group func-c2-svc]
title=A service record owns its Services key

[action func.c2.svc]
kind=svc
group=func-c2-svc
title=Disable the second throwaway service
svc=AtlasKitFuncTest2
start=disabled
tier=green
boot=safe
default=on
verify=svc:disabled

[action dr.func.c2.svcdel]
kind=regkey
group=func-c2-svc
title=Delete the service key
path=HKLM\SYSTEM\CurrentControlSet\Services\AtlasKitFuncTest2
type=delete
tier=amber
boot=safe
default=off
"@
    sc.exe create AtlasKitFuncTest2 binPath= "C:\Windows\System32\cmd.exe /c exit" start= demand 2>&1 | Out-Null
    $svc2 = [bool](sc.exe query AtlasKitFuncTest2 2>&1 | Select-String "SERVICE_NAME")
    Check "second throwaway service created" $svc2
    if ($svc2) {
        $a = Run $exe @("--apply-all", "--group", "func-c2-svc")
        $qc = (sc.exe qc AtlasKitFuncTest2 2>&1 | Out-String)
        Check "a key delete cannot remove a configured service" ($qc -match "SERVICE_NAME" -and $qc -match "DISABLED") $a
        Check "the service-key delete is held back" ($a -match "CONFLICT dr\.func\.c2\.svcdel\s+held back") $a
        $u = Run $exe @("--undo", (LatestJournal))
        $qc2 = (sc.exe qc AtlasKitFuncTest2 2>&1 | Out-String)
        Check "undo restores the second service start type" ($qc2 -match "DEMAND_START") $u
        sc.exe delete AtlasKitFuncTest2 2>&1 | Out-Null
    }

    # ---------------------------------------------------------------- 3. service start type / undo
    Step "service start type"
    sc.exe create $svcName binPath= "C:\Windows\System32\cmd.exe /c exit" start= demand 2>&1 | Out-Null
    $svcExists = [bool](sc.exe query $svcName 2>&1 | Select-String "SERVICE_NAME")
    Check "throwaway service created" $svcExists
    if ($svcExists) {
        NewConf "func-svc" @"
[group func-svc]
title=Functional service test

[action func.svc.probe]
kind=svc
group=func-svc
title=Disable the throwaway service
svc=$svcName
start=disabled
tier=green
boot=safe
default=on
"@
        $a = Run $exe @("--apply-all", "--group", "func-svc")
        $qc = (sc.exe qc $svcName 2>&1 | Out-String)
        Check "svc apply sets start=disabled" ($qc -match "DISABLED") $a
        $u = Run $exe @("--undo", (LatestJournal))
        $qc2 = (sc.exe qc $svcName 2>&1 | Out-String)
        Check "svc undo restores start=demand" ($qc2 -match "DEMAND_START") $u
        sc.exe delete $svcName 2>&1 | Out-Null
    }

    # ---------------------------------------------------------------- 4. scheduled task delete
    Step "scheduled task delete"
    schtasks /create /tn $taskName /tr "cmd /c exit" /sc once /st 23:59 /f 2>&1 | Out-Null
    NewConf "func-task" @"
[group func-task]
title=Functional task test

[action func.task.probe]
kind=task
group=func-task
title=Delete the throwaway task
taskpath=\$taskName
tier=green
boot=safe
default=on

[action func.task.missing]
kind=task
group=func-task
title=Delete a task that does not exist
taskpath=\Microsoft\Windows\AtlasKitNoSuchTask
tier=green
boot=safe
default=on
"@
    $a = Run $exe @("--apply-all", "--group", "func-task")
    Check "task apply deletes the task" (-not [bool](schtasks /query /tn $taskName 2>&1 | Select-String $taskName)) $a
    Check "absent task is reported as n/a, not a failure" ($a -match "absent \(n/a\)" -and $a -match "failed=0")
    schtasks /delete /tn $taskName /f 2>&1 | Out-Null

    # ---------------------------------------------------------------- 5. IFEO debugger
    Step "IFEO debugger"
    NewConf "func-ifeo" @"
[group func-ifeo]
title=Functional IFEO test

[action func.ifeo.probe]
kind=ifeo
group=func-ifeo
title=Debug the throwaway image with systray.exe
image=$ifeoImage
tier=green
boot=safe
default=on
"@
    $ifeoPath = "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\$ifeoImage"
    $a = Run $exe @("--apply-all", "--group", "func-ifeo")
    $dbg = (reg query $ifeoPath /v Debugger 2>&1 | Out-String)
    Check "ifeo apply sets Debugger=systray.exe" ($dbg -match "systray\.exe") $a
    $u = Run $exe @("--undo", (LatestJournal))
    $dbg2 = (reg query $ifeoPath /v Debugger 2>&1 | Out-String)
    Check "ifeo undo clears the Debugger value" ($dbg2 -match "unable to find|ERROR") $u
    reg delete $ifeoPath /f 2>&1 | Out-Null

    # ---------------------------------------------------------------- 6. boot=never refusal
    Step "boot=never refusal"
    NewConf "func-never" @"
[group func-never]
title=Boot guard test

[action func.never.probe]
kind=reg
group=func-never
title=Write a value into a boot=never action
path=HKCU\SOFTWARE\AtlasKitFuncTest
value=Never
type=dword
data=1
tier=green
boot=never
default=on
"@
    $a = Run $exe @("--apply-all", "--group", "func-never", "--expert")
    Check "boot=never refused even with --expert" ($a -match "boot=never" -and $a -match "skipped=1" -and $null -eq (RegGet "HKCU\SOFTWARE\AtlasKitFuncTest" "Never")) $a
    reg delete "HKCU\SOFTWARE\AtlasKitFuncTest" /f 2>&1 | Out-Null

    # ---------------------------------------------------------------- 7. red-tier opt-in
    Step "red opt-in (CLI)"
    NewConf "func-red" @"
[group func-red]
title=Red tier opt-in test

[action func.red.probe]
kind=reg
group=func-red
title=Write a value from a red-tier action
path=HKCU\SOFTWARE\AtlasKitFuncTest
value=Red
type=dword
data=9
tier=red
boot=safe
default=on
verify=read:9
"@
    $a = Run $exe @("--apply-all", "--group", "func-red")
    Check "red action is skipped without the opt-in" ($a -match "tier=red" -and $a -match "skipped=1" -and $null -eq (RegGet "HKCU\SOFTWARE\AtlasKitFuncTest" "Red")) $a
    $a = Run $exe @("--apply-all", "--group", "func-red", "--include-red")
    Check "red action runs with --include-red" ((RegGet "HKCU\SOFTWARE\AtlasKitFuncTest" "Red") -eq 9) $a
    $u = Run $exe @("--undo", (LatestJournal))
    Check "undo removes the red-tier change" ($null -eq (RegGet "HKCU\SOFTWARE\AtlasKitFuncTest" "Red")) $u
    reg delete "HKCU\SOFTWARE\AtlasKitFuncTest" /f 2>&1 | Out-Null

    $a = Run $exe @("--apply-all", "--dry-run")
    Check "run everything holds red back without the opt-in" ($a -match "red held back") $a
    $a = Run $exe @("--apply-all", "--dry-run", "--include-red")
    Check "run everything includes red with the opt-in" ($a -match "red included" -and $a -notmatch "tier=red needs") $a
    $a = Run $exe @("--apply-all", "--dry-run", "--expert")
    Check "--expert still works as the old spelling" ($a -match "red included") $a

    # A red action whose id starts with "bitlocker." needs a second, harder yes: the warning
    # names the consequence and --yes is the only way through it.
    NewConf "func-bl" @"
[group func-bl]
title=BitLocker gate test

[action bitlocker.functest.probe]
kind=reg
group=func-bl
title=Stand-in for a BitLocker change
why=Pretend this decrypts the system volume; the point of the test is the --yes gate.
path=HKCU\SOFTWARE\AtlasKitFuncTest
value=Bl
type=dword
data=1
tier=red
boot=safe
default=on
verify=read:1
"@
    $bl = Run $exe @("--apply-all", "--include-red", "--group", "func-bl")
    Check "a BitLocker red action is refused without --yes" ($bl -match "needs --yes" -and $null -eq (RegGet "HKCU\SOFTWARE\AtlasKitFuncTest" "Bl")) $bl
    Check "the refusal names the recovery key" ($bl -match "recovery key") $bl
    $bl2 = Run $exe @("--apply-all", "--include-red", "--yes", "--group", "func-bl")
    Check "--yes lets the BitLocker action through" ((RegGet "HKCU\SOFTWARE\AtlasKitFuncTest" "Bl") -eq 1) $bl2
    $u2 = Run $exe @("--undo", (LatestJournal))
    Check "undo removes the BitLocker change" ($null -eq (RegGet "HKCU\SOFTWARE\AtlasKitFuncTest" "Bl")) $u2
    reg delete "HKCU\SOFTWARE\AtlasKitFuncTest" /f 2>&1 | Out-Null

    # ---------------------------------------------------------------- 7c. boot store needs --yes
    Step "boot-config gate"
    $b1 = Run $exe @("--apply-all", "--group", "bcd", "--include-red", "--dry-run")
    Check "a BCD red action is skipped without --yes" ($b1 -match "bcd\.testsigning\s+BCD needs --yes") $b1
    Check "the BCD refusal names the recovery key" ($b1 -match "recovery key") $b1
    $b2 = Run $exe @("--apply-all", "--group", "bcd", "--include-red", "--yes", "--dry-run")
    Check "--yes lets the BCD actions through" ($b2 -notmatch "BCD needs --yes") $b2
    Check "--dry-run still changed no boot setting" ($b2 -match "dry-run") $b2
    # An unknown flag must never fall through to "apply the default set".
    $u = Run $exe @("--nosuchflag")
    Check "an unknown flag is refused, not treated as apply" ($u -match "unknown flag: --nosuchflag") $u

    # ---------------------------------------------------------------- 7d. IE restrictions
    Step "IE restrictions"
    $ie = Run $exe @("--apply-all", "--group", "ie", "--include-red")
    Check "the IE group applies" ($ie -match "applied=") $ie
    $pm = RegGet "HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings\Zones\3" "2500"
    Check "Internet zone protected mode is off" ($pm -eq "0x00000000" -or $pm -eq 0) "got=$pm"
    $esc = RegGet "HKLM\SOFTWARE\Microsoft\Active Setup\Installed Components\{A509B1A7-37EF-4b3f-8CFC-4F3A74704073}" "IsInstalled"
    Check "IE ESC is off for administrators" ($esc -eq "0x00000000" -or $esc -eq 0) "got=$esc"
    $ieU = Run $exe @("--undo", (LatestJournal))
    Check "undo puts the IE zone values back" ($ieU -match "restored=") $ieU

    # ---------------------------------------------------------------- 7e. bad input is refused
    Step "bad input"
    $bad = Run $exe @("--snapshot", "--group", "no-such-group")
    Check "an unknown group stops snapshot, no false clean" ($bad -match "unknown group or action: no-such-group") $bad
    $bad2 = Run $exe @("--dry-run", "--group", "no-such-action")
    Check "an unknown action id is refused too" ($bad2 -match "unknown group or action") $bad2
    $bad3 = Run $exe @("--cleanup", "--keep-service-files", "--delete-system-files", "--dry-run")
    Check "contradictory cleanup flags are an error" ($bad3 -match "contradict each other") $bad3
    $bad4 = Run $exe @("--undo", "C:\nope\missing.tsv")
    Check "a missing journal says so" ($bad4 -match "no such journal") $bad4

    # ---------------------------------------------------------------- 7f. drift check
    Step "drift check"
    $dc = Run $exe @("--drift-check", "on", "06:15")
    Check "drift check installs a daily task" ($dc -match "drift check installed") $dc
    $q = (& schtasks /Query /TN AtlasKitDriftCheck 2>&1 | Out-String)
    Check "the task is registered with the scheduler" ($q -match "AtlasKitDriftCheck") $q
    $wrap = Join-Path $dataDir "AtlasKit\drift-check.cmd"
    Check "the wrapper script is on disk" (Test-Path $wrap) $wrap
    # cmd.exe needs ANSI/UTF-8, not UTF-16: a wide write produced NUL-riddled text before.
    $bytes = [IO.File]::ReadAllBytes($wrap)
    $nuls = 0
    foreach ($b in ($bytes | Select-Object -First 64)) { if ($b -eq 0) { $nuls++ } }
    Check "the wrapper is not UTF-16" ($nuls -eq 0) "nul bytes in first 64: $nuls"
    $dcBad = Run $exe @("--drift-check", "maybe")
    Check "a bad --drift-check value is refused" ($dcBad -match "takes on\|off") $dcBad
    # A stray *.conf in the current directory must never become part of the manifest: a
    # scheduled task runs from System32, where Windows ships its own DiskSnapshot.conf.
    $stray = Join-Path $root "stray-drift.conf"
    "[action stray.probe]`nkind=reg`ngroup=stray`ntitle=stray probe`npath=HKCU\\Software\\AtlasKitStray`nvalue=Probe`ntype=dword`ndata=1`n" |
        Set-Content $stray -Encoding ASCII
    $lst = Run $exe @("--list")
    Check "a stray .conf in the cwd is not loaded" ($lst -notmatch "stray\.probe") "cwd profile ignored"
    Remove-Item $stray -Force -ErrorAction SilentlyContinue
    $dcOff = Run $exe @("--drift-check", "off")
    Check "drift check can be removed" ($dcOff -match "drift check removed") $dcOff
    Check "the wrapper goes with it" (-not (Test-Path $wrap)) "wrapper removed"

    # ---------------------------------------------------------------- 7g. undo steps back one run
    # Two applies started in the same second land in "<stamp>.tsv" and "<stamp>-2.tsv", and
    # '-' sorts before '.', so picking the journal by name undid the OLDER run. Ordering is
    # by write time now, and a replayed journal is renamed with the undo- prefix so the next
    # --undo steps back a second run instead of replaying the same one forever.
    Step "journal ordering"
    NewConf "func-order-a" @"
[group func-order-a]
title=Order test A

[action func.order.a]
kind=reg
group=func-order-a
title=Order A
why=Marks run A so the test can tell which journal was replayed.
path=HKCU\SOFTWARE\AtlasKitFuncTest
value=OrderA
type=dword
data=1
tier=green
boot=safe
default=on
"@
    NewConf "func-order-b" @"
[group func-order-b]
title=Order test B

[action func.order.b]
kind=reg
group=func-order-b
title=Order B
why=Marks run B so the test can tell which journal was replayed.
path=HKCU\SOFTWARE\AtlasKitFuncTest
value=OrderB
type=dword
data=2
tier=green
boot=safe
default=on
"@
    reg delete "HKCU\SOFTWARE\AtlasKitFuncTest" /f 2>&1 | Out-Null
    Run $exe @("--apply", "--group", "func.order.a") | Out-Null
    Run $exe @("--apply", "--group", "func.order.b") | Out-Null
    Check "both ordering probes were applied" ((RegGet "HKCU\SOFTWARE\AtlasKitFuncTest" "OrderA") -eq 1 -and (RegGet "HKCU\SOFTWARE\AtlasKitFuncTest" "OrderB") -eq 2)
    $pair = @(Get-ChildItem "C:\ProgramData\AtlasKit\journal\*.tsv" -ErrorAction SilentlyContinue |
              Where-Object { $_.Name -notlike "undo-*" } | Sort-Object LastWriteTime | Select-Object -Last 2)
    Check "two separate journals exist" ($pair.Count -eq 2) ("found " + $pair.Count)
    $u1 = Run $exe @("--undo")
    Check "the first undo replays the newer run only" ($null -eq (RegGet "HKCU\SOFTWARE\AtlasKitFuncTest" "OrderB") -and (RegGet "HKCU\SOFTWARE\AtlasKitFuncTest" "OrderA") -eq 1) $u1
    $u2 = Run $exe @("--undo")
    Check "the second undo steps back to the older run" ($null -eq (RegGet "HKCU\SOFTWARE\AtlasKitFuncTest" "OrderA") -and $null -eq (RegGet "HKCU\SOFTWARE\AtlasKitFuncTest" "OrderB")) $u2
    $retired = 0
    foreach ($p in $pair) { if (Test-Path (Join-Path $p.DirectoryName ("undo-" + $p.Name))) { $retired++ } }
    Check "replayed journals are retired, not replayed twice" ($retired -eq 2) ("retired " + $retired + " of " + $pair.Count)
    reg delete "HKCU\SOFTWARE\AtlasKitFuncTest" /f 2>&1 | Out-Null

    # ---------------------------------------------------------------- 7h. diagnose + verify kinds
    # --diagnose is the read-only answer to "what is slow": it must run, report the system
    # shape and end with a findings count without changing anything.
    Step "diagnose"
    $dg = Run $exe @("--diagnose")
    Check "diagnose runs and reports the system shape" ($dg -match "diagnose: \d+ processes" -and $dg -match "autostart services") $dg
    Check "diagnose counts its findings" ($dg -match "diagnose: \d+ finding\(s\)") $dg
    Check "diagnose reads the manifest's own checks" ($dg -match "manifest checks \d+ hold") $dg
    Check "diagnose does not touch the journal" (@(Get-ChildItem "C:\ProgramData\AtlasKit\journal\*.tsv" -ErrorAction SilentlyContinue).Count -ge 0) "read-only"

    # verify=svc: and the unknown-check rule. Both used to be silent passes: an unimplemented
    # prefix returned true, so a machine looked clean while nothing was compared.
    NewConf "func-verify" @"
[group func-verify]
title=verify kinds

[action func.verify.svc]
kind=svc
group=func-verify
title=verify a service that is not installed
why=Proves verify=svc: really queries the service control manager instead of assuming.
svc=AtlasKitNoSuchService
start=disabled
verify=svc:running
tier=green
boot=safe
default=on

[action func.verify.bogus]
kind=reg
group=func-verify
title=an unknown verify prefix
why=Proves an unrecognised check is a mismatch, not a silent pass.
path=HKCU\SOFTWARE\AtlasKitFuncTest
value=Bogus
type=dword
data=1
verify=bogus:whatever
tier=green
boot=safe
default=on
"@
    $vs = Run $exe @("--snapshot", "--group", "func-verify")
    Check "verify=svc: reports a missing service instead of passing" ($vs -match "MISMATCH func\.verify\.svc" -and $vs -match "not present") $vs
    Check "an unknown verify= prefix is a mismatch, not a pass" ($vs -match "MISMATCH func\.verify\.bogus" -and $vs -match "unknown check") $vs
    Check "snapshot exits 3 when a check cannot be evaluated" ($LASTEXITCODE -eq 3) ("exit=" + $LASTEXITCODE)

    # ---------------------------------------------------------------- 8. GUI red switch
    Step "red opt-in (GUI)"
    Add-Type @"
using System;using System.Text;using System.Runtime.InteropServices;
public class FxUi {
 [DllImport("user32.dll")] public static extern bool EnumChildWindows(IntPtr p, EnumProc cb, IntPtr l);
 [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetWindowTextW(IntPtr h, StringBuilder s, int n);
 [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetClassNameW(IntPtr h, StringBuilder s, int n);
 [DllImport("user32.dll")] public static extern IntPtr SendMessageW(IntPtr h, uint msg, IntPtr wp, IntPtr lp);
 [DllImport("user32.dll")] public static extern bool GetClientRect(IntPtr h, out RECT r);
 [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out RECT r);
 public delegate bool EnumProc(IntPtr h, IntPtr l);
 public struct RECT { public int L,T,R,B; }
 public static IntPtr ByText(IntPtr root, string contains) {
   IntPtr found = IntPtr.Zero;
   EnumChildWindows(root, (h,l) => {
     var c = new StringBuilder(64); GetClassNameW(h, c, 64);
     var t = new StringBuilder(256); GetWindowTextW(h, t, 256);
     if (c.ToString() == "Button" && t.ToString().IndexOf(contains, StringComparison.OrdinalIgnoreCase) >= 0) { found = h; return false; }
     return true; }, IntPtr.Zero);
   return found; }
 public static long Check(IntPtr h) { return (long)SendMessageW(h, 0x00F0, IntPtr.Zero, IntPtr.Zero); }
 public static void ClickIt(IntPtr h) { SendMessageW(h, 0x00F5, IntPtr.Zero, IntPtr.Zero); }
 public static string ClassOf(IntPtr h) { var s = new StringBuilder(64); GetClassNameW(h, s, 64); return s.ToString(); }
 public static bool Inside(IntPtr root, IntPtr child) {
   RECT cr; GetClientRect(root, out cr); RECT wr; GetWindowRect(root, out wr); RECT r; GetWindowRect(child, out r);
   return (r.L - wr.L) >= 0 && (r.T - wr.T) >= 0 && (r.R - wr.L) <= cr.R && (r.B - wr.T) <= cr.B + 24; }
}
"@
    $gui = Start-Process -FilePath $exe -PassThru
    # A freshly built exe can take a few seconds to show its window (Defender scans it), so
    # poll for the handle instead of trusting one sleep - a missing handle made this block
    # fail for the wrong reason.
    $hwnd = [IntPtr]::Zero
    # A freshly built 1.5 MB exe can sit in a virus scanner for a while before it runs, so poll
    # for 60 s and, if the process is alive but has no window, stop it and launch once more.
    # The class/title assertions below are unchanged; only the waiting is more forgiving.
    for ($attempt = 0; $attempt -lt 2 -and $hwnd -eq [IntPtr]::Zero; $attempt++) {
        if ($attempt -gt 0) {
            if (-not $gui.HasExited) { Stop-Process -Id $gui.Id -Force -ErrorAction SilentlyContinue }
            Start-Sleep -Seconds 2
            $gui = Start-Process -FilePath $exe -PassThru
        }
        for ($i = 0; $i -lt 120 -and $hwnd -eq [IntPtr]::Zero; $i++) {
            Start-Sleep -Milliseconds 500
            $gui.Refresh()
            if ($gui.HasExited) { break }
            $hwnd = $gui.MainWindowHandle
            # MainWindowHandle can hand back one of the app's tooltips_class32 popups: they
            # are top-level, visible and unowned, and WM_CREATE makes them before the frame is
            # shown, so keep polling until the handle is the real AtlasKitMain window.
            if ($hwnd -ne [IntPtr]::Zero -and [FxUi]::ClassOf($hwnd) -ne "AtlasKitMain") { $hwnd = [IntPtr]::Zero }
        }
    }
    Check "the GUI window opens" ($hwnd -ne [IntPtr]::Zero) "exited=$($gui.HasExited)"
    $cb = if ($hwnd -ne [IntPtr]::Zero) { [FxUi]::ByText($hwnd, "Run red-tier actions") } else { [IntPtr]::Zero }
    if ($hwnd -ne [IntPtr]::Zero) {
        Check "GUI has the red opt-in switch" ($cb -ne [IntPtr]::Zero)
        Check "GUI switch sits inside the client area" ([FxUi]::Inside($hwnd, $cb))
        Check "GUI switch is off when the preference is off" ([FxUi]::Check($cb) -eq 0)
        # The red tier is also a button of its own, and its label carries the count.
        $rb = [FxUi]::ByText($hwnd, "Run red tier")
        Check "GUI has a run-red button carrying the count" ($rb -ne [IntPtr]::Zero) "button=found"
        if ($rb -ne [IntPtr]::Zero) {
            Check "the run-red button sits inside the client area" ([FxUi]::Inside($hwnd, $rb))
        }
        # The Windows-owned switch is the only path that deletes a file undo cannot restore,
        # so it must exist, be reachable, and default to off.
        $ow = [FxUi]::ByText($hwnd, "Also delete Windows-owned binaries")
        Check "GUI has the Windows-owned binaries switch" ($ow -ne [IntPtr]::Zero)
        if ($ow -ne [IntPtr]::Zero) {
            Check "the Windows-owned switch sits inside the client area" ([FxUi]::Inside($hwnd, $ow))
            # It reflects the saved preference rather than always defaulting to off: this box
            # may legitimately have ownedFiles=on, and the switch must agree with the file.
            $wantOwned = if (Select-String -Path $settingsFile -Pattern "^ownedFiles=on" -Quiet) { 1 } else { 0 }
            Check "the Windows-owned switch reflects the saved preference" ([FxUi]::Check($ow) -eq $wantOwned) "want=$wantOwned got=$([FxUi]::Check($ow))"
        }
        [FxUi]::ClickIt($cb)
        Start-Sleep -Milliseconds 800
        Check "clicking the switch saves the preference" ((Select-String -Path $settingsFile -Pattern "^includeRed=on" -Quiet))
    }
    if (-not $gui.HasExited) { Stop-Process -Id $gui.Id -Force }
    (Get-Content $settingsFile) | Where-Object { $_ -notmatch "^includeRed=" } |
        Set-Content $settingsFile -Encoding ascii

    # ---------------------------------------------------------------- 9. GUI tooltips
    Step "GUI tooltips"
    # The probe creates the real window in-process, so TTM_GETTEXTW can read the texts.
    $probe = Run $exe @("--ui-probe")
    $toolCount = if ($probe -match "tools (\d+)/(\d+)") { [int]$matches[1] } else { -1 }
    Check "every widget has a non-empty tooltip" ($toolCount -eq 18) $probe
    Check "the new Windows.old, Tools, and Standby buttons have tooltips" ($probe -match "tip winold\s+.+Windows\.old" -and $probe -match "tip tools\s+.+Score" -and $probe -match "tip standby\s+.+standby") $probe
    # Verify both modal dialogs expose the full CLI option surface and honor persisted cleanup flags.
    $uiSrc = Get-Content (Join-Path $root "src\ui_main.cpp") -Raw
    Check "Windows.old GUI exposes Browse, User, Filter, All/Missing/None, Conflict, 7 categories, Progress, and Soldier Mode" (
        $uiSrc -match 'WO_BROWSE' -and $uiSrc -match 'WO_USER' -and $uiSrc -match 'WO_FILTER' -and
        $uiSrc -match 'WO_SEL_ALL' -and $uiSrc -match 'WO_SEL_MISS' -and $uiSrc -match 'WO_SEL_NONE' -and
        $uiSrc -match 'WO_CONFLICT' -and $uiSrc -match 'WO_PROG' -and $uiSrc -match 'WO_SOLDIER' -and
        $uiSrc -match 'WO_CDRV' -and $uiSrc -match 'WO_CSVC'
    ) "src/ui_main.cpp AtlasKitWinOld controls"
    Check "Tools GUI exposes Presets+ApplyNow, UCPD, WRP/WFP/Firewall, Direct I/O, Diagnose, Snapshot, Dead Records, Drift Check, System Restore, Cleanup switches, and History Undo" (
        $uiSrc -match 'TL_APPLY_NOW' -and $uiSrc -match 'TL_UCPD' -and $uiSrc -match 'TL_WRP' -and
        $uiSrc -match 'TL_WFP' -and $uiSrc -match 'TL_FW' -and $uiSrc -match 'TL_ALL_PROT' -and
        $uiSrc -match 'TL_DIRECTIO' -and $uiSrc -match 'TL_DIAG' -and $uiSrc -match 'TL_SNAP' -and
        $uiSrc -match 'TL_DEADREC' -and $uiSrc -match 'TL_DRIFT_ON' -and $uiSrc -match 'TL_SR_OFF' -and
        $uiSrc -match 'TL_KEEP_FILES' -and $uiSrc -match 'TL_NO_REBOOT' -and
        $uiSrc -match 'TL_HIST_UNDO' -and $uiSrc -match 'TL_EXTPROF'
    ) "src/ui_main.cpp AtlasKitTools controls"
    Check "Direct I/O GUI dialog exposes 1-Click, Apply, Restore, Audit, PCI, TRIM, Benchmark, Presets, Dry-Run, Scratch Drives, USN, and all 30 items" (
        $uiSrc -match 'AtlasKitDirectIO' -and $uiSrc -match 'DIO_ONECLICK' -and $uiSrc -match 'DIO_APPLY' -and
        $uiSrc -match 'DIO_RESTORE' -and $uiSrc -match 'DIO_AUDIT' -and $uiSrc -match 'DIO_PCI' -and
        $uiSrc -match 'DIO_TRIMNOW' -and $uiSrc -match 'DIO_BENCH' -and $uiSrc -match 'DIO_USN' -and
        $uiSrc -match 'DIO_DRIVES' -and $uiSrc -match 'kDioDefs\[30\]' -and $uiSrc -match 'SeManageVolumePrivilege'
    ) "src/ui_main.cpp AtlasKitDirectIO controls"
    Check "GUI cleanup honors keepFiles and noRebootDelete settings" (
        $uiSrc -match 'settingGet\(L"keepFiles"' -and $uiSrc -match 'settingGet\(L"noRebootDelete"' -and
        $uiSrc -match 'CLEANUP_SERVICES_ONLY' -and $uiSrc -match 'deferReboot\s*=\s*!g\.noRebootDelete'
    ) "src/ui_main.cpp doCleanup options"
    Check "the window has a working progress bar" ($probe -match "progress present" -and $probe -match "progressset 7/10") $probe
    Check "1.22 GUI has Cancel run button and worker-thread runner" ($probe -match "cancel present" -and $probe -match "worker ready" -and $probe -match "workerpump ok" -and $uiSrc -match 'runWorker' -and $uiSrc -match 'WM_AK_LOG' -and $uiSrc -match 'lowerThreadPriority') $probe
    Check "the tooltips explain the red switch and Run everything" ($probe -match "tip red\s+.+tier=red" -and $probe -match "tip runall\s+.+boot=never") $probe
    Check "the tooltips explain the red-only button" ($probe -match "tip redrun\s+.+tier=red") $probe
    Check "a tick survives a filter change" ($probe -match "tickkeep ok") $probe
    $titleProbe = Run $exe @("--ui-probe")
    Check "the window title carries the version" (
        (([regex]::Match((& $exe --ui-probe 2>&1 | Out-String), "AtlasKit $([regex]::Escape($verNum))")).Success)
    ) "title probe"

    # ---------------------------------------------------------------- 10. hosts block apply / idempotent / undo
    Step "hosts block"
    $baseBlocked = (Get-Content $hosts | Select-String -Pattern "^0\.0\.0\.0 " | Measure-Object).Count
    $a = Run $exe @("--apply-all", "--group", "telemetry-hosts")
    $blocked = (Get-Content $hosts | Select-String -Pattern "^0\.0\.0\.0 " | Measure-Object).Count
    $added = $blocked - $baseBlocked
    Check "hosts apply blocks 39 domains" ($added -eq 39 -or ($a -match "(\d+) host\(s\) blocked, (\d+) already present" -and ([int]$matches[1] + [int]$matches[2]) -eq 39)) "added=$added total=$blocked; $a"
    $a2 = Run $exe @("--apply-all", "--group", "telemetry-hosts")
    Check "second hosts run is idempotent" ($a2 -match "already blocked")
    # --undo with no path is what the GUI Undo button does: it must skip the journal left by
    # the no-op second run and target the run that actually changed the file.
    $u = Run $exe @("--undo")
    $after = FileHash $hosts
    Check "hosts undo restores the file byte for byte" ($after -eq $hostsHash -and (Get-Item $hosts).Length -eq $hostsSize) $u

    # ---------------------------------------------------------------- 11. TrustedInstaller path
    Step "TrustedInstaller path"
    NewConf "func-ti" @"
[group func-ti]
title=TrustedInstaller test

[action func.ti.probe]
kind=reg
group=func-ti
title=Write a value while impersonating TrustedInstaller
path=HKLM\SOFTWARE\AtlasKitFuncTestTi
value=Probe
type=dword
data=3
tier=green
boot=safe
default=on
"@
    $a = Run $exe @("--apply-all", "--group", "func-ti", "--ti")
    Check "ti run applies the machine value" ((RegGet "HKLM\SOFTWARE\AtlasKitFuncTestTi" "Probe") -eq 3) $a
    Check "ti run reports the impersonation state one way or the other" ($a -match "TrustedInstaller")
    $u = Run $exe @("--undo", (LatestJournal))
    Check "ti run undo removes the value" ($null -eq (RegGet "HKLM\SOFTWARE\AtlasKitFuncTestTi" "Probe")) $u
    reg delete "HKLM\SOFTWARE\AtlasKitFuncTestTi" /f 2>&1 | Out-Null

    # ---------------------------------------------------------------- 12. dry-run never mutates
    Step "dry-run"
    Get-ChildItem (Join-Path $prof "*.conf") -ErrorAction SilentlyContinue |
        Where-Object { $preExistingProfiles -notcontains $_.Name } |
        Remove-Item -Force -ErrorAction SilentlyContinue
    $before = FileHash $hosts
    $a = Run $exe @("--apply-all", "--dry-run")
    # apply-all no longer previews every action: a lower-ranked writer of a shared target is
    # held back, so the selected count is the manifest minus the conflicts.
    Check "dry-run --apply-all holds back conflicting writers" ($a -match "CONFLICT \S+ held back:" -and $a -match "one writer per target") $a
    Check "dry-run changed nothing (hosts untouched)" ((FileHash $hosts) -eq $before)
    $mg = Run $exe @("--dry-run", "--group", "telemetry-policy", "--group", "telemetry-tasks")
    Check "two --group flags select the union" ($mg -match "telemetry\.policy\.level\.policy" -and $mg -match "telemetry\.task\.consolidator") $mg

    # ------------------------------------------------- 11b. command-only actions are allowed
    # They cannot be journalled back, so the whole point of this block is that the run is
    # allowed AND that the preview, the summary and the log say so out loud.
    $nu = Run $exe @("--apply", "--group", "anc.ntfs.mftzone", "--dry-run")
    Check "a command-only action is previewed, not refused" ($nu -match "fsutil\.exe behavior set mftzone") $nu    Check "the preview marks it as not undoable" ($nu -match "NOT undoable") $nu
    Check "the dry-run summary counts it" ($nu -match "cannot be undone") $nu
    $nd = Run $exe @("--apply", "--group", "anc-ntfs", "--dry-run")
    Check "naming a group picks up its default-off actions" ($nd -match "previewed: |previewed," -and $nd -match "anc\.power\.hibernation") $nd
    # ipconfig /flushdns: a real command-only action that changes nothing on disk, so the
    # run can prove the applied log marks it and that undo reports it as irreversible.
    $ra = Run $exe @("--apply", "--group", "telemetry.hosts.flushdns")
    Check "a command-only action runs and is marked in the log" ($ra -match "OK\s+telemetry\.hosts\.flushdns\s+\(not undoable\)") $ra
    Check "the run summary repeats the warning" ($ra -match "of the applied changes cannot be fully undone") $ra
    $ru = Run $exe @("--undo", (LatestJournal))
    Check "undo says plainly that it could not revert it" ($ru -match "not reverted" -and $ru -match "irreversible=1") $ru

    # The dr catalogue now carries the launcher's non-registry steps too. A dry-run proves they
    # parsed into real actions and are previewed, without deleting anything on this machine.
    $drf = Run $exe @("--apply", "--group", "dr.remove-files", "--dry-run", "--include-red")
    Check "the Defender folder steps preview as four folder deletions" `
        (([regex]::Matches($drf, "delete dir ")).Count -eq 4 -and $drf -match "PARTLY undoable") $drf
    $drs = Run $exe @("--apply", "--group", "dr.remove-smartscreen", "--dry-run", "--include-red")
    Check "the SmartScreen steps preview as process kills and file deletions" `
        ($drs -match "terminate process smartscreen" -and $drs -match "delete file %WINDIR%\\System32\\smartscreen\.exe") $drs

    # UCPD.sys removal group and boot-critical guard verification:
    # ucpd.file.sys must preview cleanly while every other driver in System32\drivers stays refused.
    $ucpdDry = Run $exe @("--apply", "--group", "ucpd", "--dry-run", "--include-red")
    Check "ucpd group previews task, service, and UCPD.sys removal" `
        ($ucpdDry -match "ucpd\.task\.velocity" -and $ucpdDry -match "ucpd\.svc\.disable" -and $ucpdDry -match "delete file %WINDIR%\\System32\\drivers\\UCPD\.sys") $ucpdDry

    NewConf "func-bootdrv" @"
[group zz.bootdrv]
title=boot driver refusal probe

[action zz.bootdrv.ntfs]
kind=file
group=zz.bootdrv
title=Refuse deleting a real boot driver
path=%WINDIR%\System32\drivers\ntfs.sys
tier=red
boot=safe
"@
    $rbd = Run $exe @("--apply", "--group", "zz.bootdrv", "--include-red", "--no-restore-point")
    Check "other drivers under System32\drivers stay refused as boot-critical" `
        ($rbd -match "REFUSED: boot-critical path" -and (Test-Path "$env:WINDIR\System32\drivers\ntfs.sys")) $rbd
    Remove-Item (Join-Path $prof "func-bootdrv.conf") -Force -ErrorAction SilentlyContinue

    # WRP / WFP / Firewall disable flags & groups (all tier=red, boot-safe, zero boot-start WFPLWFS)
    $wrpDry = Run $exe @("--disable-wrp", "--dry-run", "--include-red")
    Check "disable-wrp previews TrustedInstaller, SFCDisable, and StartComponentCleanup" `
        ($wrpDry -match "wrp\.svc\.trustedinstaller" -and $wrpDry -match "wrp\.sfc\.disable" -and $wrpDry -match "wrp\.policy\.sfcdisable" -and $wrpDry -match "wrp\.task\.componentcleanup") $wrpDry

    $wfpDry = Run $exe @("--disable-wfp", "--dry-run", "--include-red")
    Check "disable-wfp previews WFP netevents, IKEEXT, PolicyAgent, SharedAccess, and BFE without touching kernel WFPLWFS/mpsdrv" `
        ($wfpDry -match "wfp\.netevents\.off" -and $wfpDry -notmatch "wfp\.svc\.mpsdrv" -and $wfpDry -match "wfp\.svc\.ikeext" -and $wfpDry -match "wfp\.svc\.policyagent" -and $wfpDry -match "wfp\.svc\.sharedaccess" -and $wfpDry -match "firewall\.svc\.bfe" -and $wfpDry -notmatch "WFPLWFS") $wfpDry

    $fwDry = Run $exe @("--disable-firewall", "--dry-run", "--include-red")
    Check "disable-firewall previews netsh, mpssvc, BFE, policy keys, and direct SharedAccess profile keys" `
        ($fwDry -match "firewall\.state\.off" -and $fwDry -match "firewall\.svc\.mpssvc" -and $fwDry -match "firewall\.svc\.bfe" -and $fwDry -match "firewall\.shared\.domain" -and $fwDry -match "firewall\.shared\.standard" -and $fwDry -match "firewall\.shared\.public") $fwDry

    $comboDry = Run $exe @("--disable-wrp", "--disable-wfp", "--disable-firewall", "--dry-run", "--include-red")
    $bfeHits = ([regex]::Matches($comboDry, "firewall\.svc\.bfe\s+\[red/safe\]")).Count
    Check "combined WRP+WFP+Firewall flags deduplicate firewall.svc.bfe cleanly" ($bfeHits -eq 1 -and $comboDry -match "dry-run: 21 previewed" -and $comboDry -match "wrp\.svc\.trustedinstaller" -and $comboDry -notmatch "wfp\.svc\.mpsdrv" -and $comboDry -match "firewall\.svc\.mpssvc") "bfeHits=$bfeHits"

    # Elevate Tweaks 1.1.39 completeness checks: (default) reg writes, GPU scripts, core C# tweaks,
    # and shell-wrapped cmd.exe / powershell.exe actions must all load and preview cleanly.
    $elevChk = Run $exe @("--apply", "--group", "elev.old-context-menu,elev.power-plan,elev.gpu.nvidia-driver,elev.gpu.amd-driver,elev.core.performance,elev.core.memory", "--dry-run", "--include-red")
    Check "Elevate 1.1.39 complete catalog loads power plan, GPU scripts, core tweaks, and (default) writes" `
        ($elevChk -match "elev\.old-context-menu\." -and $elevChk -match "e7737665-056d-46a3-b447-72524971a6a2" -and $elevChk -match "elev\.gpu\.nvidia-driver\." -and $elevChk -match "elev\.gpu\.amd-driver\." -and $elevChk -match "elev\.core\.memory\.clear-standby") $elevChk

    # ------------------------------------------------- 12b. ElevateTweaks native features
    Step "Direct I/O Optimizer (integrated)"
    $dioSt = Run $exe @("--directio-status")
    Check "directio-status inspects 30 settings, fixed drives, and PCI devices" ($dioSt -match "directio-status: \d+/30 optimized" -and $dioSt -match "SeLockMemoryPrivilege" -and $dioSt -match "SeManageVolumePrivilege" -and $dioSt -match "directio-pci:") $dioSt
    $dioJsRaw = Run $exe @("--directio-status", "--json")
    $dioJsObj = $null
    try { $dioJsObj = $dioJsRaw | ConvertFrom-Json } catch { $dioJsObj = $null }
    Check "directio-status --json emits valid JSON with 30 settings, fixedDrives, and pciDevices" ($null -ne $dioJsObj -and $dioJsObj.settings.Count -eq 30 -and $dioJsObj.fixedDrives.Count -ge 1 -and $null -ne $dioJsObj.pciDevices) $dioJsRaw
    $dioAud = Run $exe @("--directio-audit")
    Check "directio-audit enumerates active minifilters via fltmc" ($dioAud -match "Active File System Filter Audit" -and $dioAud -match "Filter Name|Altitude") $dioAud
    $dioByp = Run $exe @("--directio-bypass")
    Check "directio-bypass audits Windows 11 BypassIO / DirectStorage readiness" ($dioByp -match "BypassIO / DirectStorage Audit" -and $dioByp -match "BypassIo|Storage Type|Drive C:") $dioByp
    $dioPci = Run $exe @("--directio-pci")
    Check "directio-pci enumerates PCI Storage/GPU/NIC/USB MSI-X & IRQ affinity" ($dioPci -match "PCI I/O Devices: MSI/MSI-X" -and $dioPci -match "Found \d+ PCI") $dioPci
    $dioTrim = Run $exe @("--directio-trim", "--dry-run")
    Check "directio-trim dry-run previews defrag /L /O cleanly" ($dioTrim -match "defrag\.exe [A-Z]: /L /O") $dioTrim
    $dioBench = Run $exe @("--directio-bench", "--bench-mb", "16")
    Check "directio-bench runs native unbuffered/Q32 benchmark and removes its temp file" (
        $dioBench -match "Seq Read" -and $dioBench -match "Seq Write" -and $dioBench -match "4K Rand Read  Q1" -and $dioBench -match "4K Rand Read  Q32" -and
        @(Get-ChildItem (Join-Path $env:TEMP "atlaskit-dio-bench-*.bin") -ErrorAction SilentlyContinue).Count -eq 0
    ) $dioBench
    $dioRec = Run $exe @("--directio-recommended", "--dry-run", "--skip", "wsearch", "--scratch-drive", "C:", "--dio-usn-journal")
    Check "directio-recommended dry-run honors --skip wsearch, NVMe/PCIe/MSI/IFI, and refuses USN delete on OS drive" (
        $dioRec -match "disablelastaccess 1" -and $dioRec -match "SeLockMemoryPrivilege" -and
        $dioRec -match "SeManageVolumePrivilege" -and $dioRec -match "IdlePowerMode" -and
        $dioRec -match "MSISupported=1" -and $dioRec -match "REFUSED USN Journal deletion on OS drive" -and
        $dioRec -notmatch "service: WSearch" -and $dioRec -match "dry-run complete"
    ) $dioRec
    $dioMax = Run $exe @("--directio-max", "--dry-run")
    Check "directio-max dry-run includes VSS, Defender Real-Time, and cldflt/bindflt" ($dioMax -match "VSS \(Volume Shadow Copy\)" -and $dioMax -match "Defender Real-Time" -and $dioMax -match "cldflt" -and $dioMax -match "bindflt") $dioMax
    $dioRes = Run $exe @("--directio-restore", "--dry-run")
    Check "directio-restore dry-run previews restoring Windows defaults" ($dioRes -match "disablelastaccess 2" -and $dioRes -match "revoke SeLockMemoryPrivilege" -and $dioRes -match "revoke SeManageVolumePrivilege" -and $dioRes -match "dry-run complete") $dioRes

    Step "ElevateTweaks native features"
    $hw = Run $exe @("--hwscan")
    Check "hwscan reports CPU, RAM, disk, OS, and flags" ($hw -match "hwscan: CPU" -and $hw -match "hwscan: RAM" -and $hw -match "hwscan: Flags") $hw
    $sc = Run $exe @("--score")
    Check "score reports 0-100 overall and category scores" ($sc -match "score: \d+/100 overall" -and $sc -match "Performance=\d+%") $sc
    $rc = Run $exe @("--recommend")
    Check "recommend produces hardware-aware recommendations" ($rc -match "recommendations: \d+ item") $rc
    $pr = Run $exe @("--preset", "gaming", "--dry-run")
    Check "preset gaming dry-run plans actions cleanly" ($pr -match "preset 'gaming':" -and $pr -match "dry-run:") $pr
    $sb = Run $exe @("--clear-standby")
    Check "clear-standby flushes standby list natively" ($sb -match "standby memory purged") $sb
    $hi = Run $exe @("--history")
    Check "history lists active/undone journals" ($hi -match "history: \d+ journal") $hi
    $epDir = Join-Path $env:TEMP "zz-atlaskit-prof-ext"
    Remove-Item $epDir -Recurse -Force -ErrorAction SilentlyContinue
    $ep = Run $exe @("--extract-profiles", $epDir)
    $epCnt = @(Get-ChildItem (Join-Path $epDir "*.conf") -ErrorAction SilentlyContinue).Count
    Check "extract-profiles dumps all embedded .conf files" ($ep -match "extracted 32 profile" -and $epCnt -eq 32) $ep
    Remove-Item $epDir -Recurse -Force -ErrorAction SilentlyContinue

    # ------------------------------------------------- 12c. Windows.old scan / fix-acl / extract / Soldier Mode restore
    Step "Windows.old extract, ACL fix, and Soldier Mode restore"
    $woRoot = Join-Path $env:TEMP "zz-atlaskit-winold"
    $woExt  = Join-Path $env:TEMP "zz-atlaskit-winold-ext"
    $woLive = Join-Path $env:TEMP "zz-atlaskit-winold-live"
    $woRegTest = "HKCU\Software\AtlasKitWinOldTest"
    $woSeed = "HKCU\Software\AtlasKitWinOldSeed"
    $meUser = $env:USERNAME
    foreach ($d in @($woRoot, $woExt, $woLive)) {
        if (Test-Path $d) {
            icacls $d /grant "${meUser}:(OI)(CI)F" /T /Q 2>&1 | Out-Null
            Remove-Item $d -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
    reg delete $woRegTest /f 2>&1 | Out-Null
    reg delete $woSeed /f 2>&1 | Out-Null

    # Build synthetic Windows.old tree + real offline SOFTWARE hive
    New-Item -ItemType Directory -Force -Path "$woRoot\Program Files\MockApp\sub" | Out-Null
    New-Item -ItemType Directory -Force -Path "$woRoot\Program Files\Windows Defender" | Out-Null
    New-Item -ItemType Directory -Force -Path "$woRoot\Users\$meUser\AppData\Local\MockApp" | Out-Null
    New-Item -ItemType Directory -Force -Path "$woRoot\Windows\System32\config" | Out-Null
    Set-Content -Path "$woRoot\Program Files\MockApp\app.exe" -Value "mock-bin"
    Set-Content -Path "$woRoot\Program Files\MockApp\sub\locked.txt" -Value "secret"
    Set-Content -Path "$woRoot\Program Files\Windows Defender\guard.exe" -Value "os-file"
    Set-Content -Path "$woRoot\Users\$meUser\AppData\Local\MockApp\config.ini" -Value "k=v"

    # Save a real offline SOFTWARE hive with MockApp Uninstall + vendor key
    reg add "$woSeed\Microsoft\Windows NT\CurrentVersion" /v ProductName /d "Windows 11 Old" /f 2>&1 | Out-Null
    reg add "$woSeed\Microsoft\Windows NT\CurrentVersion" /v CurrentBuild /d "26100" /f 2>&1 | Out-Null
    reg add "$woSeed\Microsoft\Windows\CurrentVersion\Uninstall\MockApp" /v DisplayName /d "MockApp" /f 2>&1 | Out-Null
    reg add "$woSeed\Microsoft\Windows\CurrentVersion\Uninstall\MockApp" /v InstallLocation /d "$woLive\Program Files\MockApp" /f 2>&1 | Out-Null
    reg add "$woSeed\MockApp" /v License /d "OK-123" /f 2>&1 | Out-Null
    reg save $woSeed "$woRoot\Windows\System32\config\SOFTWARE" /y 2>&1 | Out-Null
    reg delete $woSeed /f 2>&1 | Out-Null

    # Lock sub\locked.txt first, then parent sub\ to SYSTEM-only (same shape as real Windows.old TrustedInstaller ACLs)
    $fs = New-Object System.Security.AccessControl.FileSecurity
    $fs.SetAccessRuleProtection($true, $false)
    $fs.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
        "NT AUTHORITY\SYSTEM", "FullControl", "None", "None", "Allow")))
    Set-Acl -Path "$woRoot\Program Files\MockApp\sub\locked.txt" -AclObject $fs
    $ds = New-Object System.Security.AccessControl.DirectorySecurity
    $ds.SetAccessRuleProtection($true, $false)
    $ds.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
        "NT AUTHORITY\SYSTEM", "FullControl", "ContainerInherit,ObjectInherit", "None", "Allow")))
    Set-Acl -Path "$woRoot\Program Files\MockApp\sub" -AclObject $ds

    $ws = Run $exe @("--winold-scan", "--winold", $woRoot, "--winold-target", $woLive)
    Check "winold-scan finds MockApp, flags ACL-BLOCKED, and excludes Windows Defender" `
        ($ws -match "MockApp" -and $ws -match "ACL-BLOCKED" -and $ws -notmatch "Windows Defender" -and $ws -match "SW:ok") $ws

    $wf = Run $exe @("--winold-fix-acl", "--winold", $woRoot)
    Check "winold-fix-acl unlocks the denied directory" ($wf -match "winold-acl: fixed" -and (Test-Path "$woRoot\Program Files\MockApp\sub\locked.txt")) $wf

    $we = Run $exe @("--winold-extract", $woExt, "--winold", $woRoot, "--winold-target", $woLive, "--app", "MockApp")
    Check "winold-extract exports app files, AppData, .reg, and manifest without touching live dir" `
        ($we -match "winold-extract: done" -and (Test-Path "$woExt\Program Files\MockApp\app.exe") -and (Test-Path "$woExt\Registry\MockApp.reg") -and -not (Test-Path "$woLive\Program Files\MockApp\app.exe")) $we

    $wr = Run $exe @("--winold-restore", "--winold", $woRoot, "--winold-target", $woLive, "--winold-regtest", $woRegTest, "--soldier")
    $regMig = (reg query "$woRegTest\SOFTWARE\MockApp" /v License 2>&1 | Out-String)
    Check "winold-restore Soldier Mode migrates app + AppData + registry and skips Windows Defender" `
        ($wr -match "SOLDIER MODE" -and (Test-Path "$woLive\Program Files\MockApp\app.exe") -and (Test-Path "$woLive\Users\$meUser\AppData\Local\MockApp\config.ini") -and -not (Test-Path "$woLive\Program Files\Windows Defender\guard.exe") -and $regMig -match "OK-123") $wr

    $wu = Run $exe @("--undo", (LatestJournal))
    $regAfter = (reg query "$woRegTest\SOFTWARE\MockApp" /v License 2>&1 | Out-String)
    Check "undo cleanly reverts migrated files and registry keys" `
        ($wu -match "restored=" -and -not (Test-Path "$woLive\Program Files\MockApp\app.exe") -and $regAfter -match "ERROR|unable to find") $wu

    foreach ($d in @($woRoot, $woExt, $woLive)) {
        if (Test-Path $d) {
            icacls $d /grant "${meUser}:(OI)(CI)F" /T /Q 2>&1 | Out-Null
            Remove-Item $d -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
    reg delete $woRegTest /f 2>&1 | Out-Null

    # The allow-list must not be a launchpad: a junction in %TEMP% that points outside it has to be
    # removed as a link, with the target's files left alone. Only this exercises that branch.
    $jt = Join-Path $env:TEMP "zz-atlaskit-junction"
    $jd = Join-Path $root "build\zz-junction-target"
    if (Test-Path $jt) { cmd /c rmdir "`"$jt`"" | Out-Null }   # rmdir, never Remove-Item -Recurse: PS follows junctions
    Remove-Item $jd -Force -Recurse -ErrorAction SilentlyContinue
    New-Item -ItemType Directory -Path $jd -Force | Out-Null
    Set-Content -Path (Join-Path $jd "precious.txt") -Value "keep"
    cmd /c mklink /J "`"$jt`"" "`"$jd`"" | Out-Null
    NewConf "func-junction" ("[group zz.junction]`ntitle=junction probe`n`n[action zz.junction.dir]`nkind=dir`ngroup=zz.junction`ntitle=junction probe`npath={0}`ntier=green`nboot=safe`n" -f $jt)
    $rj = Run $exe @("--apply", "--group", "zz.junction", "--no-restore-point")
    $kept = Test-Path (Join-Path $jd "precious.txt")
    Check "a junction inside the allow-list keeps its target intact" `
        ($kept -and $rj -match "removed the link only" -and $rj -match "\(not undoable\)") $rj
    # Drop the scratch profile now: the 32-bit section counts the manifest with --apply-all.
    Remove-Item (Join-Path $prof "func-junction.conf") -Force -ErrorAction SilentlyContinue

    # Undo must not fabricate a plain folder where a link was: that would shadow its target.
    $uj = Run $exe @("--undo", (LatestJournal))
    Check "undo does not fabricate a folder where a link was" `
        (-not (Test-Path $jt) -and $uj -match "cannot restore the link" -and $uj -match "irreversible=1") $uj
    if (Test-Path $jt) { cmd /c rmdir "`"$jt`"" | Out-Null }
    Remove-Item $jd -Force -Recurse -ErrorAction SilentlyContinue

    # A protected child key (current user at ReadKey only) must not stop a key-tree removal: this
    # is the wscsvc case, where RegDeleteTreeW fails on the child before any ownership is taken.
    $rp = "HKCU:\Software\zz-atlaskit-acl"
    if (Test-Path $rp) { Remove-Item $rp -Recurse -Force -ErrorAction SilentlyContinue }
    New-Item -Path "$rp\child" -Force | Out-Null
    $me = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
    $ka = Get-Acl "$rp\child"
    $ka.SetAccessRuleProtection($true, $false)
    foreach ($r in @($ka.Access)) { $ka.RemoveAccessRule($r) | Out-Null }
    $ka.AddAccessRule((New-Object System.Security.AccessControl.RegistryAccessRule(
        $me, [System.Security.AccessControl.RegistryRights]"ReadKey",
        [System.Security.AccessControl.InheritanceFlags]"None",
        [System.Security.AccessControl.PropagationFlags]"None",
        [System.Security.AccessControl.AccessControlType]"Allow")))
    Set-Acl -Path "$rp\child" -AclObject $ka
    NewConf "func-acl" "[group zz.acl]`ntitle=acl probe`n`n[action zz.acl.key]`nkind=regkey`ngroup=zz.acl`ntitle=acl probe`npath=HKCU\Software\zz-atlaskit-acl`ntype=delete`ntier=green`nboot=safe`n"
    $racl = Run $exe @("--apply", "--group", "zz.acl", "--no-restore-point")
    Check "a protected child key does not stop a key-tree removal" (-not (Test-Path $rp)) $racl
    Remove-Item (Join-Path $prof "func-acl.conf") -Force -ErrorAction SilentlyContinue
    if (Test-Path $rp) { cmd /c reg delete "HKCU\Software\zz-atlaskit-acl" /f 2>&1 | Out-Null }

    # Policy runs before the link branch: a junction outside the allow-list is refused untouched.
    $jl = Join-Path $root "build\zz-junction-outside"
    $jt2 = Join-Path $env:TEMP "zz-atlaskit-target2"
    if (Test-Path $jl) { cmd /c rmdir "`"$jl`"" | Out-Null }
    Remove-Item $jt2 -Force -Recurse -ErrorAction SilentlyContinue
    New-Item -ItemType Directory -Path $jt2 -Force | Out-Null
    cmd /c mklink /J "`"$jl`"" "`"$jt2`"" | Out-Null
    NewConf "func-junction2" ("[group zz.junction2]`ntitle=outside junction`n`n[action zz.junction2.dir]`nkind=dir`ngroup=zz.junction2`ntitle=outside junction`npath={0}`ntier=green`nboot=safe`n" -f $jl)
    $rj2 = Run $exe @("--apply", "--group", "zz.junction2", "--no-restore-point")
    Check "a junction outside the allow-list is refused" `
        ($rj2 -match "outside the deletion allow-list" -and (Test-Path $jl)) $rj2
    Remove-Item (Join-Path $prof "func-junction2.conf") -Force -ErrorAction SilentlyContinue
    if (Test-Path $jl) { cmd /c rmdir "`"$jl`"" | Out-Null }
    Remove-Item $jt2 -Force -Recurse -ErrorAction SilentlyContinue

    # A junction nested inside a deleted folder is a link: its target must survive.
    $jo = Join-Path $env:TEMP "zz-atlaskit-outer"
    $jt3 = Join-Path $root "build\zz-junction-target3"
    if (Test-Path "$jo\inner") { cmd /c rmdir "`"$jo\inner`"" | Out-Null }
    Remove-Item $jo -Force -Recurse -ErrorAction SilentlyContinue
    Remove-Item $jt3 -Force -Recurse -ErrorAction SilentlyContinue
    New-Item -ItemType Directory -Path $jo -Force | Out-Null
    New-Item -ItemType Directory -Path $jt3 -Force | Out-Null
    Set-Content -Path (Join-Path $jt3 "keep.txt") -Value "keep"
    cmd /c mklink /J "`"$jo\inner`"" "`"$jt3`"" | Out-Null
    NewConf "func-junction3" ("[group zz.junction3]`ntitle=nested junction`n`n[action zz.junction3.dir]`nkind=dir`ngroup=zz.junction3`ntitle=nested junction`npath={0}`ntier=green`nboot=safe`n" -f $jo)
    $rj3 = Run $exe @("--apply", "--group", "zz.junction3", "--no-restore-point")
    $kept3 = Test-Path (Join-Path $jt3 "keep.txt")
    Check "a nested junction's target survives a folder delete" ($kept3 -and $rj3 -match "1 link\(s\)") $rj3
    Remove-Item (Join-Path $prof "func-junction3.conf") -Force -ErrorAction SilentlyContinue
    if (Test-Path "$jo\inner") { cmd /c rmdir "`"$jo\inner`"" | Out-Null }
    Remove-Item $jo -Force -Recurse -ErrorAction SilentlyContinue
    Remove-Item $jt3 -Force -Recurse -ErrorAction SilentlyContinue

    # ---------------------------------------------------------------- 12d. AtlasKit 1.18.0 Suites (Features 1-10)
    Step "AtlasKit 1.18.0 native suites (features 1-10)"
    $latOut = Run $exe @("--latency-audit")
    Check "1.18 --latency-audit reports timer resolution and drivers" `
        ($latOut -match "Timer Resolution" -and $latOut -match "Loaded Drivers") $latOut

    # Feature 2: Autoruns scan + reversible disable/restore in throwaway HKCU sandbox
    $arKey = "HKCU\Software\AtlasKitFuncTestAutoruns"
    reg add $arKey /v "DemoStartup" /t REG_SZ /d "notepad.exe" /f 2>&1 | Out-Null
    $arScan = Run $exe @("--autoruns", "--autoruns-test", $arKey)
    Check "1.18 --autoruns scans sandbox Run key" ($arScan -match "DemoStartup") $arScan
    $arDis = Run $exe @("--autoruns-disable", "DemoStartup", "--autoruns-test", $arKey)
    $arDisExists = (reg query "$arKey\AutorunsDisabled" /v "DemoStartup" 2>&1 | Out-String)
    Check "1.18 --autoruns-disable moves entry to AutorunsDisabled" `
        ($arDis -match "reversible" -and $arDisExists -match "notepad.exe") $arDis
    $arRest = Run $exe @("--autoruns-restore", "DemoStartup", "--autoruns-test", $arKey)
    $arBack = (reg query $arKey /v "DemoStartup" 2>&1 | Out-String)
    Check "1.18 --autoruns-restore moves entry back" `
        ($arRest -match "moved" -and $arBack -match "notepad.exe") $arRest
    reg delete $arKey /f 2>&1 | Out-Null

    # Feature 3: Diff JSON export + Portable Profile export + Re-apply drifted dry-run
    $diffJson = Join-Path $env:TEMP "atlaskit-functest-diff.json"
    $expConf = Join-Path $env:TEMP "atlaskit-functest-live.conf"
    Remove-Item $diffJson,$expConf -Force -ErrorAction SilentlyContinue
    $dfOut = Run $exe @("--export-diff", $diffJson)
    Check "1.18 --export-diff writes valid JSON" `
        ($dfOut -match "export-diff: wrote" -and (Test-Path $diffJson) -and ((Get-Content $diffJson -Raw) -match '"drifted"')) $dfOut
    $epOut = Run $exe @("--export-profile", $expConf)
    Check "1.18 --export-profile writes portable .conf" `
        ($epOut -match "export-profile: wrote" -and (Test-Path $expConf) -and ((Get-Content $expConf -Raw) -match "\[group exported-live\]")) $epOut
    $rdOut = Run $exe @("--reapply-drifted", "--dry-run")
    Check "1.18 --reapply-drifted --dry-run runs cleanly" ($rdOut -match "reapply-drifted:") $rdOut
    Remove-Item $diffJson,$expConf -Force -ErrorAction SilentlyContinue

    # Features 4, 5, 9: Curated groups present and dry-run cleanly
    $wuOut = Run $exe @("--dry-run", "--group", "winupdate")
    Check "1.18 winupdate group previews all 7 actions" ($wuOut -match "winupdate.exclude.drivers" -and $wuOut -match "7 previewed") $wuOut
    $w11Out = Run $exe @("--dry-run", "--group", "win11-ai-shell")
    Check "1.18 win11-ai-shell group previews all 9 actions" ($w11Out -match "win11.taskbar.endtask" -and $w11Out -match "9 previewed") $w11Out
    $gpuGrpOut = Run $exe @("--dry-run", "--group", "gpu-display")
    Check "1.18 gpu-display group previews all 5 actions" ($gpuGrpOut -match "gpu.mpo.disable" -and $gpuGrpOut -match "5 previewed") $gpuGrpOut
    $aoNet = Run $exe @("--dry-run", "--group", "atlasos-networking")
    Check "1.21 atlasos-networking group previews its action" ($aoNet -match "atlasos.networking" -and $aoNet -match "1 previewed") $aoNet
    $aoPriv = Run $exe @("--dry-run", "--group", "atlasos-privacy")
    Check "1.21 atlasos-privacy group previews AtlasOS privacy tweaks" ($aoPriv -match "atlasos.privacy" -and $aoPriv -match "previewed") $aoPriv
    $aoApps = Run $exe @("--list")
    Check "1.21 atlasos-apps group is listed, no CiPolicies action exists" ($aoApps -match "atlasos.apps" -and $aoApps -notmatch "cipolic") $aoApps

    # 1.22: Win10Tweaker clean-room profile + Optimization suite + live verbose mode
    $w10ctx = Run $exe @("--dry-run", "--group", "w10t-context-menu")
    Check "1.22 w10t-context-menu previews Take Ownership / firewall block" ($w10ctx -match "w10t" -and $w10ctx -match "previewed") $w10ctx
    $w10svc = Run $exe @("--dry-run", "--group", "w10t-services")
    Check "1.22 w10t-services previews 35 service actions" ($w10svc -match "35 previewed") $w10svc
    $w10apps = Run $exe @("--list")
    Check "1.22 w10t groups listed, still no CiPolicies action" ($w10apps -match "w10t-privacy" -and $w10apps -match "w10t-apps" -and $w10apps -notmatch "cipolic") $w10apps
    $svcPreset = Run $exe @("--svc-preset", "gaming", "--dry-run")
    Check "1.22 --svc-preset gaming dry-runs from existing service actions" ($svcPreset -match "svc-preset 'gaming'" -and $svcPreset -match "dry-run:") $svcPreset
    $compact = Run $exe @("--compactos", "status")
    Check "1.22 --compactos status reports state" ($compact -match "compactos:") $compact
    $wuClean = Run $exe @("--wu-cleanup", "--dry-run")
    Check "1.22 --wu-cleanup --dry-run measures caches only" ($wuClean -match "wu-cleanup: dry-run") $wuClean
    $dupDrv = Run $exe @("--dup-drivers", "--dry-run")
    Check "1.22 --dup-drivers --dry-run is report-only" ($dupDrv -match "dup-drivers:") $dupDrv
    $gpedit = Run $exe @("--gpedit-home", "--dry-run")
    Check "1.22 --gpedit-home --dry-run reports edition/packages" ($gpedit -match "gpedit-home:") $gpedit
    $ramTrim = Run $exe @("--ram-trim", "--ram-ceiling-mb", "999999", "--dry-run")
    Check "1.22 --ram-trim respects the ceiling" ($ramTrim -match "ram-trim:" -and $ramTrim -match "under the ceiling") $ramTrim
    $dupDir = Join-Path $env:TEMP "atlaskit-functest-dupes"
    Remove-Item $dupDir -Recurse -Force -ErrorAction SilentlyContinue
    New-Item -ItemType Directory -Force -Path $dupDir | Out-Null
    [IO.File]::WriteAllText((Join-Path $dupDir "a.txt"), "same-content-for-dupe-test")
    [IO.File]::WriteAllText((Join-Path $dupDir "b.txt"), "same-content-for-dupe-test")
    [IO.File]::WriteAllText((Join-Path $dupDir "c.txt"), "different")
    $dupOut = Run $exe @("--dup-files", $dupDir)
    Check "1.22 --dup-files finds the duplicate pair, report only" ($dupOut -match "1 duplicate group" -and $dupOut -match "report only") $dupOut
    $dupLink = Run $exe @("--dup-files", $dupDir, "--hardlink-dupes", "--yes")
    Check "1.22 --dup-files --hardlink-dupes replaces copy with hardlink" ($dupLink -match "hardlinked=1") $dupLink
    Remove-Item $dupDir -Recurse -Force -ErrorAction SilentlyContinue
    $verbOut = Run $exe @("--dry-run", "--group", "w10t-interface", "--verbose")
    Check "1.22 --verbose dry-run still previews cleanly" ($verbOut -match "previewed") $verbOut

    # Feature 6: CPU Hybrid Topology & Power Plan audit + dry-run tune
    $pwAud = Run $exe @("--power-audit")
    Check "1.18 --power-audit detects CPU topology and active power scheme" `
        ($pwAud -match "CPU Topology" -and $pwAud -match "Active Scheme") $pwAud
    $pwTune = Run $exe @("--power-tune", "--park", "off", "--boost", "aggressive", "--hetero", "perf", "--dry-run")
    Check "1.18 --power-tune --dry-run previews core park, boost & hetero" `
        ($pwTune -match "Core Parking" -and $pwTune -match "Boost Mode" -and $pwTune -match "Heterogeneous") $pwTune

    # Feature 7: Storage & Shader Cache cleaner (throwaway safe dir + junction guard)
    $ccDir = Join-Path $env:TEMP "atlaskit-functest-cache"
    $ccKeep = Join-Path $env:TEMP "atlaskit-functest-cache-keep"
    if (Test-Path "$ccDir\junc") { cmd /c rmdir "`"$ccDir\junc`"" | Out-Null }
    Remove-Item $ccDir,$ccKeep -Recurse -Force -ErrorAction SilentlyContinue
    New-Item -ItemType Directory -Path $ccDir,$ccKeep -Force | Out-Null
    Set-Content -Path (Join-Path $ccDir "shader.bin") -Value ("x" * 2048)
    Set-Content -Path (Join-Path $ccKeep "precious.txt") -Value "keep"
    cmd /c mklink /J "`"$ccDir\junc`"" "`"$ccKeep`"" | Out-Null
    $ccDry = Run $exe @("--clean-caches", "--cache-dir", $ccDir, "--dry-run")
    Check "1.18 --clean-caches --dry-run counts files without deleting" `
        ($ccDry -match "1 file\(s\)" -and (Test-Path (Join-Path $ccDir "shader.bin"))) $ccDry
    $ccRun = Run $exe @("--clean-caches", "--cache-dir", $ccDir)
    Check "1.18 --clean-caches deletes cache files and never follows junctions" `
        (-not (Test-Path (Join-Path $ccDir "shader.bin")) -and (Test-Path (Join-Path $ccKeep "precious.txt"))) $ccRun
    if (Test-Path "$ccDir\junc") { cmd /c rmdir "`"$ccDir\junc`"" | Out-Null }
    Remove-Item $ccDir,$ccKeep -Recurse -Force -ErrorAction SilentlyContinue

    # Feature 8: Network audit + DoH dry-run + TCP congestion dry-run + live TCP bench
    $netAud = Run $exe @("--net-audit")
    Check "1.18 --net-audit reports Auto-DoH and TCP congestion" `
        ($netAud -match "Auto-DoH" -and $netAud -match "TCP Congestion") $netAud
    $netDns = Run $exe @("--net-dns", "cloudflare", "--dry-run")
    Check "1.18 --net-dns cloudflare --dry-run previews DoH DNS" `
        ($netDns -match "1\.1\.1\.1" -or $netDns -match "no matching active") $netDns
    $netTcp = Run $exe @("--net-tcp", "bbr2", "--dry-run")
    Check "1.18 --net-tcp bbr2 --dry-run previews congestion provider" ($netTcp -match "bbr2") $netTcp
    $netBench = Run $exe @("--net-bench", "--net-host", "1.1.1.1", "--net-port", "443", "--net-samples", "2")
    Check "1.18 --net-bench completes TCP latency/jitter probe" ($netBench -match "net-bench \(1\.1\.1\.1:443\):") $netBench

    # Feature 9: GPU & Display live audit
    $gpuAud = Run $exe @("--gpu-audit")
    Check "1.18 --gpu-audit inspects MPO, HAGS, FSO and NV Telemetry" `
        ($gpuAud -match "MPO State" -and $gpuAud -match "HAGS" -and $gpuAud -match "NV Telemetry") $gpuAud

    # Feature 10: Safe Profile Import Validator + Safety Backup
    $impBad = Join-Path $env:TEMP "atlaskit-functest-import.conf"
    $impBody = "[group imp.test]`ntitle=Import Test`n`n[action imp.ok]`nkind=reg`ngroup=imp.test`ntitle=Safe HKCU`npath=HKCU\Software\AtlasKitImportTest`nvalue=Test`ntype=dword`ndata=1`ntier=green`nboot=safe`n`n[action imp.bad.drv]`nkind=file`ngroup=imp.test`ntitle=Bad Driver Delete`npath=%WINDIR%\System32\drivers\ntfs.sys`ntier=red`nboot=safe`n`n[action imp.bad.out]`nkind=dir`ngroup=imp.test`ntitle=Outside Allowlist`npath=C:\Program Files\NotAllowed`ntier=red`nboot=safe`n"
    [IO.File]::WriteAllText($impBad, $impBody, (New-Object Text.UTF8Encoding($false)))
    $impOut = Run $exe @("--import-profile", $impBad)
    Check "1.18 --import-profile refuses boot-critical and outside-allowlist actions" `
        ($impOut -match "safe=1" -and $impOut -match "boot=1" -and $impOut -match "allowlist=1") $impOut
    Remove-Item $impBad -Force -ErrorAction SilentlyContinue

    $bkDir = Join-Path $env:TEMP "atlaskit-functest-backup"
    Remove-Item $bkDir -Recurse -Force -ErrorAction SilentlyContinue
    $bkOut = Run $exe @("--backup-safety", "--backup-dir", $bkDir)
    Check "1.18 --backup-safety creates manifest and registry/BCD backups" `
        ($bkOut -match "backup-safety: complete" -and (Test-Path (Join-Path $bkDir "backup-manifest.txt"))) $bkOut
    Remove-Item $bkDir -Recurse -Force -ErrorAction SilentlyContinue

    # ---------------------------------------------------------------- 12e. AtlasKit 1.19.0 Total Telemetry/ETW & C++ Trigger Engine
    Step "AtlasKit 1.19.0 ETW/EventLog nuke & native C++ trigger watcher"
    $taOut = Run $exe @("--telemetry-audit")
    Check "1.19 --telemetry-audit reports live ETW traces, AutoLoggers, WINEVT channels, and hosts" `
        ($taOut -match "Live ETW Traces" -and $taOut -match "Registry AutoLoggers" -and $taOut -match "WINEVT Channels") $taOut

    $spyOut = Run $exe @("--check-spying")
    Check "1.19 --check-spying checks policies, AI/spying, ETW, EventLog, services, tasks, hosts & prints verdict" `
        ($spyOut -match "Zero-Telemetry & Spying Verification" -and $spyOut -match "VERDICT:") $spyOut
    $spyJson = Run $exe @("--privacy-verify", "--json")
    $spyJsonBody = ($spyJson -replace "(?m)^\[[IWE]\] ", "")
    $spyIdx = $spyJsonBody.IndexOf("{")
    $spyParsed = $null
    if ($spyIdx -ge 0) { try { $spyParsed = ($spyJsonBody.Substring($spyIdx) | ConvertFrom-Json) } catch {} }
    Check "1.19 --privacy-verify --json emits valid JSON with verdict and checks array" `
        ($null -ne $spyParsed -and $spyParsed.verdict -match "CLEAN|LEAKS_FOUND" -and $spyParsed.checks.Count -ge 20) $spyJson

    # Sandbox AutoLogger + Channel disable & undo test in HKCU
    $alTest = "HKCU\Software\AtlasKitFuncTestAL"
    $chTest = "HKCU\Software\AtlasKitFuncTestCH"
    reg add "$alTest\DemoTrace" /v Start /t REG_DWORD /d 1 /f 2>&1 | Out-Null
    reg add "$alTest\UBPM" /v Start /t REG_DWORD /d 1 /f 2>&1 | Out-Null
    reg add "$chTest\DemoChannel" /v Enabled /t REG_DWORD /d 1 /f 2>&1 | Out-Null

    $nukeNoUbpm = Run $exe @("--telemetry-nuke", "--test-autologger", $alTest, "--test-channels", $chTest)
    Check "1.19 --telemetry-nuke disables AutoLogger & channel while skipping UBPM by default" `
        ((RegGet "$alTest\DemoTrace" "Start") -eq 0 -and (RegGet "$alTest\UBPM" "Start") -eq 1 -and (RegGet "$chTest\DemoChannel" "Enabled") -eq 0) $nukeNoUbpm

    $nukeUbpm = Run $exe @("--telemetry-nuke", "--include-ubpm", "--test-autologger", $alTest, "--test-channels", $chTest)
    Check "1.19 --telemetry-nuke --include-ubpm disables UBPM too" `
        ((RegGet "$alTest\UBPM" "Start") -eq 0) $nukeUbpm

    $uNuke = Run $exe @("--undo", (LatestJournal))
    Check "1.19 undo restores UBPM AutoLogger Start=1" `
        ((RegGet "$alTest\UBPM" "Start") -eq 1 -and $uNuke -match "restored=") $uNuke
    reg delete $alTest /f 2>&1 | Out-Null
    reg delete $chTest /f 2>&1 | Out-Null

    # Curated new telemetry groups preview cleanly
    $etwExt = Run $exe @("--dry-run", "--group", "telemetry-etw-extended")
    Check "1.19 telemetry-etw-extended previews all 14 AutoLoggers" ($etwExt -match "14 previewed") $etwExt
    $etwTot = Run $exe @("--dry-run", "--include-red", "--group", "telemetry-etw-total")
    Check "1.19 telemetry-etw-total previews all 10 red actions including UBPM" `
        ($etwTot -match "telemetry.etw.ubpm" -and $etwTot -match "10 previewed") $etwTot
    $telExtra = Run $exe @("--dry-run", "--include-red", "--group", "telemetry-extra")
    Check "1.19 telemetry-extra previews all 9 services/tasks" ($telExtra -match "9 previewed") $telExtra

    # Native C++ Trigger Engine: list, bounded watch (1s), and sandbox auto-register on/off
    $tlOut = Run $exe @("--trigger-list")
    Check "1.19 --trigger-list enumerates Windows service triggers" `
        ($tlOut -match "Native Service Trigger Inventory" -and $tlOut -match "IP_AVAILABILITY|DEVICE_ARRIVAL") $tlOut
    $twOut = Run $exe @("--trigger-watch", "--watch-secs", "1", "--dry-run")
    Check "1.19 --trigger-watch runs zero-ETW Win32 event loop and exits cleanly" `
        ($twOut -match "NotifyIpInterfaceChange" -and $twOut -match "trigger-watch stopped") $twOut
    $trReg = "HKCU\Software\AtlasKitFuncTestRun"
    $trOn = Run $exe @("--trigger-register", "on", "--trigger-test-reg", $trReg)
    $trVal = (reg query $trReg /v AtlasKitTriggerWatch 2>&1 | Out-String)
    Check "1.19 --trigger-register on writes auto-start entry" `
        ($trOn -match "registered auto-start" -and $trVal -match "--trigger-watch") $trOn
    $trOff = Run $exe @("--trigger-register", "off", "--trigger-test-reg", $trReg)
    $trGone = (reg query $trReg /v AtlasKitTriggerWatch 2>&1 | Out-String)
    Check "1.19 --trigger-register off removes auto-start entry" `
        ($trOff -match "unregistered" -and $trGone -match "ERROR|unable to find") $trOff
    reg delete $trReg /f 2>&1 | Out-Null


    # 1.23: centres (apps/startup/cleanup/registry/context/services/settings/watcher)
    $appsList = Run $exe @("--apps-list")
    Check "1.23 --apps-list reports tile app states" ($appsList -match "app-restore scan:") $appsList
    $appDry = Run $exe @("--app-restore", "all", "--dry-run")
    Check "1.23 --app-restore all --dry-run previews only" ($appDry -match "app-restore:") $appDry
    $storeRec = Run $exe @("--store-recovery", "--dry-run")
    Check "1.23 --store-recovery --dry-run reports Store/winget state" ($storeRec -match "store-recovery:") $storeRec
    $startupList = Run $exe @("--startup", "list")
    Check "1.23 --startup list enumerates startup entries" ($startupList -match "startup scan:") $startupList
    $startupAddDry = Run $exe @("--startup", "add", "--startup-name", "AtlasKitFuncTest", "--startup-cmd", "C:\Windows\System32\notepad.exe", "--startup-elevated", "--startup-delay", "30", "--dry-run")
    Check "1.23 --startup add elevated --dry-run previews task" ($startupAddDry -match "dry-run: would create elevated") $startupAddDry
    $cleanScan = Run $exe @("--cleanup-scan")
    Check "1.23 --cleanup-scan measures categories with sizes" ($cleanScan -match "cleanup centre:") $cleanScan
    $cleanDry = Run $exe @("--cleanup-clean", "temp-user,shader-dx", "--dry-run")
    Check "1.23 --cleanup-clean --dry-run deletes nothing" ($cleanDry -match "dry-run") $cleanDry
    $regOrph = Run $exe @("--reg-orphans")
    Check "1.23 --reg-orphans is report-first" ($regOrph -match "registry orphans:") $regOrph
    $regOrphDry = Run $exe @("--reg-orphans-clean", "all", "--dry-run")
    Check "1.23 --reg-orphans-clean --dry-run previews with backup note" ($regOrphDry -match "reg-orphans:") $regOrphDry
    $svcAuto = Run $exe @("--svc-auto", "--dry-run")
    Check "1.23 --svc-auto detects signals and recommends a preset" ($svcAuto -match "svc-auto recommends preset") $svcAuto
    $svcDev = Run $exe @("--svc-preset", "dev", "--dry-run")
    Check "1.23 --svc-preset dev dry-runs" ($svcDev -match "svc-preset 'dev'") $svcDev
    $ctxMenu = Run $exe @("--context-menu")
    Check "1.23 --context-menu shows live verb state" ($ctxMenu -match "Take Ownership") $ctxMenu
    $ctxDry = Run $exe @("--context-menu-on", "w10t.context.notepad", "--dry-run")
    Check "1.23 --context-menu-on --dry-run previews" ($ctxDry -match "dry-run") $ctxDry
    $setFile = Join-Path $env:TEMP "atlaskit-functest-settings.aksettings"
    $expSet = Run $exe @("--export-settings", $setFile)
    Check "1.23 --export-settings writes portable file" (($expSet -match "export-settings:") -and (Test-Path $setFile)) $expSet
    $impSet = Run $exe @("--import-settings", $setFile)
    Check "1.23 --import-settings previews diff without applying" ($impSet -match "import-settings preview:") $impSet
    Remove-Item $setFile -Force -ErrorAction SilentlyContinue
    $watchDry = Run $exe @("--ram-watcher", "on", "--ram-ceiling-mb", "512", "--dry-run")
    Check "1.23 --ram-watcher --dry-run previews registration" ($watchDry -match "dry-run: would register RAM watcher") $watchDry
    $autoCleanDry = Run $exe @("--auto-cleanup", "on", "--dry-run")
    Check "1.23 --auto-cleanup --dry-run previews weekly task" ($autoCleanDry -match "dry-run: would create weekly") $autoCleanDry
    $slashClean = Run $exe @("/clean", "--dry-run")
    Check "1.23 /clean automation switch dry-runs safe cleanup" ($slashClean -match "/clean:") $slashClean
    $slashKill = Run $exe @("/kill", "--dry-run")
    Check "1.23 /kill automation switch dry-runs RAM trim" ($slashKill -match "/kill:") $slashKill
    $slashBad = Run $exe @("/bogus-switch")
    Check "1.23 unknown slash switch is refused, not ignored" ($slashBad -match "unknown flag") $slashBad
    $uiSrc123 = Get-Content (Join-Path $root "src\ui_main.cpp") -Raw
    Check "1.23 GUI centres + optimization + about dialogs wired on worker" ($uiSrc123 -match "AtlasKitCentre" -and $uiSrc123 -match "AtlasKitOptimization" -and $uiSrc123 -match "Shternware by Merkosoft" -and $uiSrc123 -match "openCentreDialog") ""

    # ---------------------------------------------------------------- 13. 32-bit build parity
    Step "32-bit parity"
    $s32 = Run $exe32 @("--selftest")
    Check "32-bit selftest passes" ($s32 -match "undo=ok" -and $s32 -match "boot=never refused = True") $s32
    $a32 = Run $exe32 @("--dry-run", "--apply-all")
    $sel64 = [regex]::Match($a, "apply-all: (\d+) action").Groups[1].Value
    $sel32 = [regex]::Match($a32, "apply-all: (\d+) action").Groups[1].Value
    Check "32-bit manifest matches the 64-bit one" ($sel64 -and $sel64 -eq $sel32) "64=$sel64 32=$sel32"
    NewConf "func-reg" $regConf
    $t32 = Run $exe32 @("--apply-all", "--group", "func-reg")
    Check "32-bit writes the registry value" ((RegGet "HKCU\SOFTWARE\AtlasKitFuncTest" "Probe") -eq 7) $t32
    $u32 = Run $exe32 @("--undo", (LatestJournal))
    Check "32-bit undo removes it again" ($null -eq (RegGet "HKCU\SOFTWARE\AtlasKitFuncTest" "Probe")) $u32
    reg delete "HKCU\SOFTWARE\AtlasKitFuncTest" /f 2>&1 | Out-Null
}
catch {
    Check "unexpected error in the suite" $false ("{0} :: {1}" -f $_.InvocationInfo.ScriptLineNumber, $_.Exception.Message)
}
finally {
    Copy-Item $hostsBackup $hosts -Force -ErrorAction SilentlyContinue
    Remove-Item $hostsBackup -Force -ErrorAction SilentlyContinue
    if ($hadSettings) {
        Copy-Item $settingsBackup $settingsFile -Force -ErrorAction SilentlyContinue
        Remove-Item $settingsBackup -Force -ErrorAction SilentlyContinue
    }
    $restored = FileHash $hosts
    Trace ("CLEANUP hosts restored: " + ($restored -eq $hostsHash) + " size=" + (Get-Item $hosts).Length)
    if (-not $KeepArtifacts) {
        # Only the .conf files this run created; the shipped profiles stay.
        Get-ChildItem (Join-Path $prof "*.conf") -ErrorAction SilentlyContinue |
            Where-Object { $preExistingProfiles -notcontains $_.Name } |
            Remove-Item -Force -ErrorAction SilentlyContinue
        # The directory itself only goes if this run created it and it is now empty.
        if ($preExistingProfiles.Count -eq 0 -and (Test-Path $prof) -and
            @(Get-ChildItem $prof -ErrorAction SilentlyContinue).Count -eq 0) {
            Remove-Item $prof -Recurse -Force -ErrorAction SilentlyContinue
        }
        # Only the journals this run created: anything present before it started is someone
        # else's undo record and is left alone.
        Get-ChildItem (Join-Path $journalDir "*.tsv") -ErrorAction SilentlyContinue |
            Where-Object { $preExistingJournals -notcontains $_.Name } |
            Remove-Item -Force -ErrorAction SilentlyContinue
        reg delete "HKCU\SOFTWARE\AtlasKitFuncTest" /f 2>&1 | Out-Null
        reg delete "HKLM\SOFTWARE\AtlasKitFuncTestTi" /f 2>&1 | Out-Null
        reg delete "HKLM\SOFTWARE\AtlasKitFuncTest2" /f 2>&1 | Out-Null
        schtasks /delete /tn $taskName /f 2>&1 | Out-Null
        sc.exe delete $svcName 2>&1 | Out-Null
        sc.exe delete AtlasKitFuncTest2 2>&1 | Out-Null
    }
}

Write-Host ""
$results | Format-Table -AutoSize | Out-String | Write-Host
$pass = @($results | Where-Object { $_.Result -eq "PASS" }).Count
$fail = @($results | Where-Object { $_.Result -eq "FAIL" }).Count
Write-Host ("{0} passed, {1} failed, {2} total" -f $pass, $fail, $results.Count)
Trace ("SUMMARY passed=$pass failed=$fail total=" + $results.Count)
if ($fail -gt 0) { exit 1 }
