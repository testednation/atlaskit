# AtlasKit release packaging: build, stage, zip, hash.
#
#   powershell -ExecutionPolicy Bypass -File build\make-installer.ps1 [-NoBuild] [-Arch x64|x86|both]
#
# The release is a zip, not an .exe bootstrap: the program is one dependency-free exe with the
# manifest compiled in, so a self-extractor would add a compiler and a signature requirement to
# the only thing this project tries to keep small. install.cmd inside the zip does the copy,
# the shortcut and the uninstall entry; see installer\AtlasKit.Install.ps1.
param([switch]$NoBuild, [string]$Arch = "both")

$ErrorActionPreference = "Stop"
$root = Split-Path $PSScriptRoot -Parent
$build = Join-Path $root "build"
$dist = Join-Path $build "dist"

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

# Read the version the installer script stamps into Add/Remove Programs and fail loudly if it
# slipped: a started-from-stale-version uninstall entry is a support ticket.
$installPs1 = [IO.File]::ReadAllText((Join-Path $root "installer\AtlasKit.Install.ps1"))
if ($installPs1 -notmatch '\$Version\s*=\s*"([0-9]+\.[0-9]+\.[0-9]+)"') {
    throw "cannot read \$Version from installer\AtlasKit.Install.ps1"
}
if ($matches[1] -ne $version) {
    throw "version mismatch: src\atlas.h says $version, installer\AtlasKit.Install.ps1 says $($matches[1])"
}

# The installed copy and the archived copy must be the same bytes the test suite passed.
$profileFiles = Get-ChildItem (Join-Path $root "profiles") -Filter *.conf
if (-not $profileFiles) { throw "no profiles/*.conf found" }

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

$zip = Join-Path $dist "$stageName.zip"
if (Test-Path $zip) { Remove-Item $zip -Force }
Compress-Archive -Path (Join-Path $stage "*") -DestinationPath $zip -CompressionLevel Optimal
Write-Host "staged  $stage"
Write-Host ("zip     {0}  ({1:N0} bytes)" -f $zip, (Get-Item $zip).Length)

# SHA-256 without Get-FileHash, so packaging also works where that cmdlet is unavailable
# (same helper as functest.ps1).
function FileHash { param([string]$Path)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    $fs = [System.IO.File]::OpenRead($Path)
    try { ($sha.ComputeHash($fs) | ForEach-Object { $_.ToString("x2") }) -join "" }
    finally { $fs.Dispose(); $sha.Dispose() }
}

# SHA256SUMS next to the zip, so a release can be checked without trusting the download page.
$lines = foreach ($f in @($zip)) {
    $h = FileHash $f
    "$h  $(Split-Path $f -Leaf)"
}
$sums = Join-Path $dist "$stageName.sha256"
[IO.File]::WriteAllLines($sums, $lines, (New-Object Text.UTF8Encoding($false)))
Write-Host "sha256  $sums"
$lines | ForEach-Object { Write-Host "        $_" }

# The suite is the gate: a release that fails it is not a release.
$test = Join-Path $build "functest.ps1"
Write-Host "running $test ..."
& powershell -ExecutionPolicy Bypass -File $test
if ($LASTEXITCODE -ne 0) {
    Write-Host "[x] functest failed - the zip above is NOT a release" -ForegroundColor Red
    exit 1
}
Write-Host "release ready: $zip" -ForegroundColor Green
