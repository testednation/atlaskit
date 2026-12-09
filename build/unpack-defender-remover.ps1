# Unpacks the base64 file table of Defender Remover 13's launcher into build\defender-remover\.
# The launcher is one PowerShell script (resource _Launcher.ps1) with $Files["name"]="<base64>".
param(
    [string]$Exe      = '',   # the downloaded Defender.Remover.13.exe, needed only if $Launcher is gone
    [string]$Launcher = (Join-Path $PSScriptRoot 'defender-remover-launcher.ps1'),
    [string]$OutDir   = (Join-Path $PSScriptRoot 'defender-remover')
)
# The launcher is the .NET resource `_Launcher.ps1` inside the exe; pull it out when it is not
# next to this script yet, so the chain exe -> launcher -> files -> profile is reproducible.
if (-not (Test-Path $Launcher)) {
    if (-not $Exe -or -not (Test-Path $Exe)) {
        throw "no launcher at $Launcher and no -Exe to extract it from"
    }
    $asm = [System.Reflection.Assembly]::LoadFile((Resolve-Path $Exe))
    $stream = $asm.GetManifestResourceStream('_Launcher.ps1')
    if (-not $stream) { throw "$Exe has no _Launcher.ps1 resource" }
    $fs = [System.IO.File]::Create($Launcher)
    $stream.CopyTo($fs)
    $fs.Close()
    "extracted launcher from $Exe"
}
$text = [System.IO.File]::ReadAllText($Launcher)
$rx = [regex]'(?m)^\$Files\["([^"]+)"\]="([A-Za-z0-9+/=]+)"'
$n = 0
foreach ($m in $rx.Matches($text)) {
    $rel = $m.Groups[1].Value -replace '/', [System.IO.Path]::DirectorySeparatorChar
    $dst = Join-Path $OutDir $rel
    New-Item -ItemType Directory -Force -Path (Split-Path $dst -Parent) | Out-Null
    [System.IO.File]::WriteAllBytes($dst, [Convert]::FromBase64String($m.Groups[2].Value))
    $n++
}
"unpacked $n file(s) to $OutDir"
Get-ChildItem $OutDir -Recurse -File | Sort-Object Length -Descending |
    ForEach-Object { "{0,9}  {1}" -f $_.Length, $_.FullName.Substring($OutDir.Length + 1) }
