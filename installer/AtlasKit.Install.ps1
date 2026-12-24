# AtlasKit install / uninstall.
#
#   powershell -ExecutionPolicy Bypass -File AtlasKit.Install.ps1 -Action install
#   powershell -ExecutionPolicy Bypass -File AtlasKit.Install.ps1 -Action uninstall
#
# install.cmd and uninstall.cmd are the double-clickable wrappers; this file is where the
# work happens so the two cannot drift apart. It self-elevates once, so the .cmd files stay
# one line each.
#
# What "install" means here: AtlasKit is portable by design (one exe, the manifest is
# compiled in, profiles are read from <exe dir>\profiles), so installing is a copy plus a
# shortcut plus an Add/Remove Programs entry - no service, no driver, no scheduled task.
# The drift-check task is registered by AtlasKit itself (--drift-check on), not by this.
param(
    [ValidateSet("install", "uninstall")]
    [string]$Action = "install",
    [string]$Target = "",
    [switch]$Purge,          # uninstall: also delete %ProgramData%\AtlasKit (journals, settings)
    [switch]$Desktop,        # install: also put a shortcut on the public desktop
    [switch]$NoRegistry,     # install: skip the Add/Remove Programs entry (for testing)
    [switch]$NoShortcut,     # install: skip the Start Menu shortcut (portable / unattended)
    [switch]$Elevated        # internal: set on the relaunched, already-elevated copy
)

$ErrorActionPreference = "Stop"
$Version = "1.29.0"          # keep in step with AK_VERSION in src/atlas.h
$here = $PSScriptRoot

function Test-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Say($text, $level) {
    switch ($level) {
        "warn" { Write-Host "[!] $text" -ForegroundColor Yellow }
        "err"  { Write-Host "[x] $text" -ForegroundColor Red }
        "ok"   { Write-Host "[+] $text" -ForegroundColor Green }
        default { Write-Host "[i] $text" }
    }
}

# ---------------------------------------------------------------- self-elevation
if (-not (Test-Admin)) {
    if ($Elevated) {
        Say "still not elevated after the UAC prompt - nothing was done" err
        exit 1
    }
    $argLine = "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`" -Action $Action -Elevated"
    if ($Target) { $argLine += " -Target `"$Target`"" }
    if ($Purge) { $argLine += " -Purge" }
    if ($Desktop) { $argLine += " -Desktop" }
    if ($NoRegistry) { $argLine += " -NoRegistry" }
    if ($NoShortcut) { $argLine += " -NoShortcut" }
    Say "asking for administrator rights (AtlasKit writes to Program Files and HKLM)"
    try {
        Start-Process -FilePath "powershell.exe" -ArgumentList $argLine -Verb RunAs -Wait
        exit 0
    } catch {
        Say "elevation was refused: $($_.Exception.Message)" err
        exit 1
    }
}

if (-not $Target) { $Target = Join-Path $env:ProgramFiles "AtlasKit" }
$programData = Join-Path $env:ProgramData "AtlasKit"
$startMenu = Join-Path $env:ProgramData "Microsoft\Windows\Start Menu\Programs"
$desktopDir = Join-Path $env:PUBLIC "Desktop"
$uninstallKey = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\AtlasKit"

function Remove-Entry($path, $label) {
    if (Test-Path -LiteralPath $path) {
        Remove-Item -LiteralPath $path -Recurse -Force
        Say "removed $label" ok
    }
}

function New-Shortcut($linkPath, $targetPath, $description) {
    $shell = New-Object -ComObject WScript.Shell
    $lnk = $shell.CreateShortcut($linkPath)
    $lnk.TargetPath = $targetPath
    $lnk.WorkingDirectory = Split-Path $targetPath -Parent
    $lnk.Description = $description
    $lnk.IconLocation = "$targetPath,0"
    $lnk.Save()
}

# ---------------------------------------------------------------- uninstall
if ($Action -eq "uninstall") {
    Remove-Entry (Join-Path $startMenu "AtlasKit.lnk") "the Start Menu shortcut"
    Remove-Entry (Join-Path $desktopDir "AtlasKit.lnk") "the desktop shortcut"
    if (Test-Path -LiteralPath $uninstallKey) {
        Remove-Item -LiteralPath $uninstallKey -Recurse -Force
        Say "removed the Add/Remove Programs entry" ok
    }
    if (Test-Path -LiteralPath $Target) {
        # A running AtlasKit.exe cannot be replaced or deleted: say so instead of half-deleting.
        $running = Get-Process -Name "AtlasKit", "AtlasKit32" -ErrorAction SilentlyContinue
        if ($running) {
            Say "AtlasKit is running (pid $($running.Id -join ', ')) - close it and run this again" err
            exit 1
        }
        Remove-Item -LiteralPath $Target -Recurse -Force
        Say "removed $Target" ok
    } else {
        Say "nothing installed at $Target"
    }
    if ($Purge) {
        if (Test-Path -LiteralPath $programData) {
            Remove-Item -LiteralPath $programData -Recurse -Force
            Say "removed $programData (journals and settings)" ok
        }
    } elseif (Test-Path -LiteralPath $programData) {
        Say "kept $programData - the journal is the product; use -Purge to delete it"
    }
    Say "uninstalled. Registry and profile changes made by the tool are NOT reverted here -" warn
    Say "run AtlasKit --undo <journal.tsv> for that, before the folder above is gone." warn
    exit 0
}

# ---------------------------------------------------------------- install
Say "AtlasKit $Version -> $Target"
$exe64 = Join-Path $here "AtlasKit.exe"
$exe32 = Join-Path $here "AtlasKit32.exe"
if (-not (Test-Path -LiteralPath $exe64)) {
    Say "AtlasKit.exe is not next to this script ($here) - unpack the whole zip" err
    exit 1
}

New-Item -ItemType Directory -Force -Path $Target | Out-Null
Copy-Item -LiteralPath $exe64 -Destination (Join-Path $Target "AtlasKit.exe") -Force
if (Test-Path -LiteralPath $exe32) {
    Copy-Item -LiteralPath $exe32 -Destination (Join-Path $Target "AtlasKit32.exe") -Force
}
$srcProfiles = Join-Path $here "profiles"
if (Test-Path -LiteralPath $srcProfiles) {
    # Profiles next to the exe are read at runtime and win over the embedded manifest, so a
    # profile can be fixed without a rebuild. Copy them, do not merge with an older set.
    $dstProfiles = Join-Path $Target "profiles"
    if (Test-Path -LiteralPath $dstProfiles) { Remove-Item -LiteralPath $dstProfiles -Recurse -Force }
    Copy-Item -LiteralPath $srcProfiles -Destination $dstProfiles -Recurse -Force
}
foreach ($f in @("README.md", "install.cmd", "uninstall.cmd", "AtlasKit.Install.ps1")) {
    $src = Join-Path $here $f
    if (Test-Path -LiteralPath $src) { Copy-Item -LiteralPath $src -Destination (Join-Path $Target $f) -Force }
}
Say "copied the binaries, profiles and the uninstaller" ok

$installedExe = Join-Path $Target "AtlasKit.exe"
try {
    # --version prints the loaded profiles first; only the identity line is interesting here.
    $out = (& $installedExe --version 2>&1 | Out-String)
    $line = ([regex]::Match($out, 'AtlasKit [0-9]+\.[0-9]+\.[0-9]+ \((x64|x86)\)')).Value
    if ($line) { Say "version check: $line" }
    else { Say "the copied exe answered --version, but not with a version line" warn }
} catch {
    Say "the copied exe did not answer --version: $($_.Exception.Message)" warn
}

New-Item -ItemType Directory -Force -Path $startMenu | Out-Null
if ($NoShortcut) {
    Say "Start Menu shortcut skipped (-NoShortcut)"
} else {
    New-Shortcut (Join-Path $startMenu "AtlasKit.lnk") $installedExe "AtlasKit - Windows 11 AI removal and tweaks"
    Say "Start Menu shortcut created" ok
}
if ($Desktop -and -not $NoShortcut) {
    New-Shortcut (Join-Path $desktopDir "AtlasKit.lnk") $installedExe "AtlasKit - Windows 11 AI removal and tweaks"
    Say "desktop shortcut created" ok
}

if (-not $NoRegistry) {
    New-Item -Path $uninstallKey -Force | Out-Null
    $entry = @{
        DisplayName     = "AtlasKit"
        DisplayVersion  = $Version
        Publisher       = "Shternware by Merkosoft"
        InstallLocation = $Target
        DisplayIcon     = $installedExe
        UninstallString = "`"$Target\uninstall.cmd`""
        NoModify        = 1
        NoRepair        = 1
    }
    foreach ($k in $entry.Keys) {
        New-ItemProperty -Path $uninstallKey -Name $k -Value $entry[$k] -PropertyType String -Force | Out-Null
    }
    # DWORDs, or Add/Remove Programs shows "NoModify: 1" as text and keeps a Modify button.
    New-ItemProperty -Path $uninstallKey -Name "NoModify" -Value 1 -PropertyType DWord -Force | Out-Null
    New-ItemProperty -Path $uninstallKey -Name "NoRepair" -Value 1 -PropertyType DWord -Force | Out-Null
    New-ItemProperty -Path $uninstallKey -Name "EstimatedSize" -PropertyType DWord -Force `
        -Value ([int](((Get-ChildItem -LiteralPath $Target -Recurse -File |
            Measure-Object -Property Length -Sum).Sum) / 1KB)) | Out-Null
    Say "Add/Remove Programs entry written" ok
}

New-Item -ItemType Directory -Force -Path $programData | Out-Null
Say "journals and settings live in $programData" ok
Say "installed. Run AtlasKit.exe --list to see what it would do, --report for this machine."
Say "Nothing has been changed on this machine yet: every action needs --apply or the GUI." ok
exit 0
