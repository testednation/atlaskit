# AtlasKit release packaging: build, stage, zip, Inno Setup installer, hash, test gate.
#
#   powershell -ExecutionPolicy Bypass -File build\make-inno.ps1 [-NoBuild] [-Arch x64|x86|both] [-SkipTest]
#
# Two deliverables come out of ONE staging directory:
#   build\dist\AtlasKit-<ver>.zip            portable: unzip and run
#   build\dist\AtlasKit-<ver>-setup.exe      Inno Setup installer
# Both carry the same bytes, so they cannot drift apart.
param([switch]$NoBuild, [string]$Arch = "both", [switch]$SkipTest)

$ErrorActionPreference = "Stop"
$root  = Split-Path $PSScriptRoot -Parent
$build = Join-Path $root "build"
$dist  = Join-Path $build "dist"

# Version comes from src/atlas.h, same as build.ps1 - one place, never two.
$atlasH = [IO.File]::ReadAllText((Join-Path $root "src\atlas.h"))
if ($atlasH -notmatch '#define\s+AK_VERSION\s+L"([0-9]+\.[0-9]+\.[0-9]+)"') {
    throw "cannot read AK_VERSION from src/atlas.h"
}
$version = $matches[1]
Write-Host "AtlasKit $version"

if (-not $NoBuild) {
    & powershell -ExecutionPolicy Bypass -File (Join-Path $build "build.ps1") -Release -Arch $Arch
    if ($LASTEXITCODE -ne 0) { throw "build failed" }
}

$exe64 = Join-Path $build "AtlasKit.exe"
$exe32 = Join-Path $build "AtlasKit32.exe"
foreach ($exe in @($exe64, $exe32)) {
    if (-not (Test-Path $exe)) { throw "missing $exe - run the build first (without -NoBuild)" }
}

# The installer script stamps its own version into Add/Remove Programs; fail loudly if it
# slipped, because a stale uninstall entry is a support ticket.
$installPs1 = [IO.File]::ReadAllText((Join-Path $root "installer\AtlasKit.Install.ps1"))
if ($installPs1 -notmatch '\$Version\s*=\s*"([0-9]+\.[0-9]+\.[0-9]+)"') {
    throw "cannot read the Version line from installer\AtlasKit.Install.ps1"
}
if ($matches[1] -ne $version) {
    throw "version mismatch: src\atlas.h says $version, installer\AtlasKit.Install.ps1 says $($matches[1])"
}

$profileFiles = Get-ChildItem (Join-Path $root "profiles") -Filter *.conf
if (-not $profileFiles) { throw "no profiles/*.conf found" }

# ---------------------------------------------------------------- stage
$stageName = "AtlasKit-$version"
$stage = Join-Path $dist $stageName
if (Test-Path $stage) { Remove-Item $stage -Recurse -Force }
New-Item -ItemType Directory -Force -Path $stage | Out-Null

Copy-Item $exe64 (Join-Path $stage "AtlasKit.exe") -Force
Copy-Item $exe32 (Join-Path $stage "AtlasKit32.exe") -Force
New-Item -ItemType Directory -Force -Path (Join-Path $stage "profiles") | Out-Null
foreach ($p in $profileFiles) { Copy-Item $p.FullName (Join-Path $stage "profiles") -Force }
Copy-Item (Join-Path $root "README.md") (Join-Path $stage "README.md") -Force
Copy-Item (Join-Path $root "installer\install.cmd") (Join-Path $stage "install.cmd") -Force
Copy-Item (Join-Path $root "installer\uninstall.cmd") (Join-Path $stage "uninstall.cmd") -Force
Copy-Item (Join-Path $root "installer\AtlasKit.Install.ps1") (Join-Path $stage "AtlasKit.Install.ps1") -Force
Write-Host "staged  $stage"

# ---------------------------------------------------------------- zip
$zip = Join-Path $dist "$stageName.zip"
if (Test-Path $zip) { Remove-Item $zip -Force }
Compress-Archive -Path (Join-Path $stage "*") -DestinationPath $zip -CompressionLevel Optimal
Write-Host ("zip     {0}  ({1:N0} bytes)" -f $zip, (Get-Item $zip).Length)

# ---------------------------------------------------------------- Inno Setup installer
$iscc = $null
foreach ($cand in @(
        "$env:ProgramFiles\Inno Setup 6\ISCC.exe",
        "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe",
        "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe")) {
    if (Test-Path $cand) { $iscc = $cand; break }
}
if (-not $iscc) { $iscc = (Get-Command ISCC.exe -ErrorAction SilentlyContinue).Source }
if (-not $iscc) { throw "ISCC.exe not found - install Inno Setup 6 first" }

$iss = Join-Path $root "installer\AtlasKit.iss"
$setup = Join-Path $dist "$stageName-setup.exe"
if (Test-Path $setup) { Remove-Item $setup -Force }
Write-Host "iscc    $iscc"
& $iscc "/DAppVersion=$version" "/DSourceDir=$stage" $iss
if ($LASTEXITCODE -ne 0) { throw "ISCC failed with exit code $LASTEXITCODE" }
if (-not (Test-Path $setup)) { throw "ISCC reported success but $setup is missing" }
Write-Host ("setup   {0}  ({1:N0} bytes)" -f $setup, (Get-Item $setup).Length)

# ---------------------------------------------------------------- hashes
# SHA-256 without Get-FileHash, so packaging also works where that cmdlet is unavailable
# (same helper as functest.ps1).
function FileHash { param([string]$Path)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    $fs = [System.IO.File]::OpenRead($Path)
    try { ($sha.ComputeHash($fs) | ForEach-Object { $_.ToString("x2") }) -join "" }
    finally { $fs.Dispose(); $sha.Dispose() }
}

$lines = foreach ($f in @($zip, $setup)) {
    $h = FileHash $f
    "$h  $(Split-Path $f -Leaf)"
}
$sums = Join-Path $dist "$stageName.sha256"
# LF, not WriteAllLines: its CRLF makes `sha256sum -c` on a POSIX shell read the filename as
# "AtlasKit-1.14.4.zip\r" and fail even though the digest is right.
[IO.File]::WriteAllText($sums, (($lines -join "`n") + "`n"), (New-Object Text.UTF8Encoding($false)))
Write-Host "sha256  $sums"
$lines | ForEach-Object { Write-Host "        $_" }

# ---------------------------------------------------------------- test gate
if (-not $SkipTest) {
    $test = Join-Path $build "functest.ps1"
    Write-Host "running $test ..."
    & powershell -ExecutionPolicy Bypass -File $test
    if ($LASTEXITCODE -ne 0) {
        Write-Host "[x] functest failed - the artifacts above are NOT a release" -ForegroundColor Red
        exit 1
    }
} else {
    Write-Host "[-] functest skipped (-SkipTest)" -ForegroundColor Yellow
}

Write-Host "release ready:" -ForegroundColor Green
Write-Host "  $zip"
Write-Host "  $setup"