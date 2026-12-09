# Exports every registry key that profiles\defender-remover.conf deletes, so the key removals in
# that catalogue have a way back even when System Restore is disabled:
#
#   powershell -File build\backup-dr-keys.ps1
#   reg import build\dr-key-backup-<stamp>\001_....reg     (one file per key)
#
# Read-only with respect to the system: it only reads the profile and runs `reg export`.
param(
    [string]$Out = (Join-Path $PSScriptRoot ("dr-key-backup-" + (Get-Date -Format "yyyyMMdd-HHmmss")))
)

$conf = Join-Path (Split-Path $PSScriptRoot -Parent) 'profiles\defender-remover.conf'
if (-not (Test-Path $conf)) { throw "no profile at $conf" }

$keys = New-Object System.Collections.Generic.List[string]
$cur = @{}
foreach ($line in [IO.File]::ReadAllLines($conf)) {
    $t = $line.Trim()
    if ($t -eq '' -or $t.StartsWith('#')) { continue }
    if ($t.StartsWith('[')) {
        if ($cur.kind -eq 'regkey' -and $cur.path) { $keys.Add($cur.path) }
        $cur = @{}
        continue
    }
    $i = $t.IndexOf('=')
    if ($i -lt 1) { continue }
    $cur[$t.Substring(0, $i).Trim().ToLowerInvariant()] = $t.Substring($i + 1).Trim()
}
if ($cur.kind -eq 'regkey' -and $cur.path) { $keys.Add($cur.path) }

New-Item -ItemType Directory -Force -Path $Out | Out-Null
$n = 0
$missing = 0
foreach ($k in ($keys | Sort-Object -Unique)) {
    $n++
    $safe = ($k -replace '[^A-Za-z0-9]+', '_')
    $file = Join-Path $Out ("{0:D3}_{1}.reg" -f $n, $safe)
    reg export $k $file /y 2>&1 | Out-Null
    if ($LASTEXITCODE -ne 0) { $missing++ }
}
Write-Host ("exported {0} key(s) to {1} ({2} already absent)" -f $n, $Out, $missing)
