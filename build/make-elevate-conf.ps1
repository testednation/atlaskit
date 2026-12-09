# Generates profiles\elevate.conf from the Elevate Tweaks 1.1.39 executable:
#   - All 4 embedded TweakLibrary markdown files (01 - Performance.md .. 04 - Security.md, 188 sections)
#   - Embedded TweakLibrary.ElevateTweaks.pow (recreated via native powercfg commands, no binary needed)
#   - Embedded TweakLibrary.NVIDIA Regs.bat and TweakLibrary.AMD Regs.bat (dynamic GPU adapter subkeys)
#   - All hand-written C# tweaks from ElevateTweaks.Tweaks.* (elev.core.*)
#
# Usage:
#   powershell -ExecutionPolicy Bypass -File build\make-elevate-conf.ps1 [-ExePath <path>]
param(
    [string]$ExePath = 'C:\Windows.old\Users\Administrator\AppData\Local\ElevateTweaks\current\ElevateTweaks.exe',
    [string]$DumpDir = '',
    [string]$Out = (Join-Path (Split-Path $PSScriptRoot -Parent) 'profiles\elevate.conf')
)

$ErrorActionPreference = 'Stop'

# ---- 1. Extract embedded TweakLibrary.* resources from ElevateTweaks.exe if DumpDir not supplied ----
$tempWork = $null
if (-not $DumpDir) {
    if (-not (Test-Path $ExePath)) { throw "ElevateTweaks.exe not found at $ExePath" }
    $tempWork = Join-Path $env:TEMP ("ak-elev-extract-" + [Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Force -Path $tempWork | Out-Null
    $DumpDir = $tempWork

    Add-Type -ReferencedAssemblies 'System.Console','System.Collections','System.Reflection.Metadata','System.Collections.Immutable' -TypeDefinition @'
using System;
using System.IO;
using System.Reflection.PortableExecutable;
using System.Reflection.Metadata;

public class ElevateResExtractor {
    public static void Extract(string exePath, string outDir) {
        byte[] b = File.ReadAllBytes(exePath);
        // Locate embedded ElevateTweaks.dll PE image inside the .NET 8 single-file host
        for (int i = 0; i < b.Length - 0x400; i++) {
            if (b[i] == 0x4D && b[i+1] == 0x5A && b[i+2] == 0x90 && b[i+3] == 0x00) {
                int pe = BitConverter.ToInt32(b, i + 0x3C);
                if (pe <= 0 || pe >= 0x400 || i + pe + 24 >= b.Length) continue;
                if (b[i+pe] != 'P' || b[i+pe+1] != 'E' || b[i+pe+2] != 0 || b[i+pe+3] != 0) continue;
                int nSec = BitConverter.ToInt16(b, i + pe + 6);
                int optSz = BitConverter.ToInt16(b, i + pe + 20);
                int secOff = i + pe + 24 + optSz;
                if (nSec <= 0 || nSec > 32 || secOff + nSec * 40 > b.Length) continue;
                int maxEnd = 0;
                for (int k = 0; k < nSec; k++) {
                    int rawSz = BitConverter.ToInt32(b, secOff + k * 40 + 16);
                    int rawPtr = BitConverter.ToInt32(b, secOff + k * 40 + 20);
                    if (rawPtr + rawSz > maxEnd) maxEnd = rawPtr + rawSz;
                }
                if (maxEnd < 1000000 || maxEnd > 10000000 || i + maxEnd > b.Length) continue;
                // Check if this PE carries TweakLibrary.01 - Performance.md
                using (var ms = new MemoryStream(b, i, maxEnd, false))
                using (var per = new PEReader(ms)) {
                    if (!per.HasMetadata) continue;
                    var mr = per.GetMetadataReader();
                    bool hit = false;
                    foreach (var h in mr.ManifestResources) {
                        if (mr.GetString(mr.GetManifestResource(h).Name) == "TweakLibrary.01 - Performance.md") {
                            hit = true; break;
                        }
                    }
                    if (!hit) continue;
                    var resDir = per.PEHeaders.CorHeader.ResourcesDirectory;
                    var reader = per.GetSectionData(resDir.RelativeVirtualAddress).GetReader();
                    foreach (var h in mr.ManifestResources) {
                        var r = mr.GetManifestResource(h);
                        string name = mr.GetString(r.Name);
                        if (!name.StartsWith("TweakLibrary.")) continue;
                        reader.Offset = (int)r.Offset;
                        int len = reader.ReadInt32();
                        byte[] data = reader.ReadBytes(len);
                        File.WriteAllBytes(Path.Combine(outDir, name.Substring("TweakLibrary.".Length)), data);
                    }
                    return;
                }
            }
        }
        throw new Exception("Could not find TweakLibrary resources inside " + exePath);
    }
}
'@
    [ElevateResExtractor]::Extract($ExePath, $DumpDir)
}

try {
    # ---- Helpers ----
    function Slug([string]$s) {
        ($s.ToLowerInvariant() -replace '[^a-z0-9]+', '-').Trim('-')
    }

    function Escape-PsCommand([string]$ps) {
        # Replace PowerShell % / ? aliases so ExpandEnvironmentStringsW never mistakes two % signs
        # for an environment variable, and escape double quotes for powershell.exe's argv parser.
        $p = $ps.Trim()
        $p = $p -replace '(?<=\|\s*)%(?=\s*\{)', 'ForEach-Object'
        $p = $p -replace '(?<=\|\s*)\?(?=\s*\{)', 'Where-Object'
        # Elevate's Appx oldpackages script had triple quotes from a batch-escaped string
        $p = $p -replace '"""', '"'
        $p = $p -replace '\\"', '\"'
        # Escape raw " -> \"
        $p = $p.Replace('"', '\"')
        return "powershell.exe -NoProfile -ExecutionPolicy Bypass -Command `"$p`""
    }

    function Normalize-FilePath([string]$p) {
        $s = $p.Trim()
        # Fix upstream typo in ElevateTweaks: "%PROGRAMFILES(x86)% \Windows Defender"
        $s = $s -replace '%PROGRAMFILES\(x86\)%\s+\\', '%PROGRAMFILES(X86)%\'
        $s = $s -replace '(?i)%systemroot%', '%WINDIR%'
        $s = $s -replace '(?i)%windir%', '%WINDIR%'
        $s = $s -replace '(?i)%ProgramW6432%', '%PROGRAMFILES64%'
        $s = $s -replace '(?i)%ProgramFiles\(x86\)%', '%PROGRAMFILES(X86)%'
        $s = $s -replace '(?i)%ProgramData%', '%PROGRAMDATA%'
        $s = $s -replace '(?i)%LocalAppdata%', '%LOCALAPPDATA%'
        $s = $s -replace '(?i)%Appdata%', '%APPDATA%'
        $s = $s -replace '(?i)%UserProfile%', '%USERPROFILE%'
        $s = $s -replace '(?i)%SystemDrive%', '%SYSTEMDRIVE%'
        # Fix upstream typo: "Windows Defender Advanced Thread Protection" -> Threat
        $s = $s -replace 'Windows Defender Advanced Thread Protection', 'Windows Defender Advanced Threat Protection'
        # Normalize %SYSTEMDRIVE%\ProgramData -> %PROGRAMDATA%
        $s = $s -replace '^%SYSTEMDRIVE%\\ProgramData\\', '%PROGRAMDATA%\'
        return $s
    }

    # Known directory targets among Elevate's 40 FILE-delete ops
    $knownDirs = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($d in @(
        '%PROGRAMDATA%\Microsoft OneDrive',
        '%USERPROFILE%\OneDrive',
        '%LOCALAPPDATA%\Microsoft\OneDrive',
        '%PROGRAMFILES(X86)%\Microsoft\EdgeUpdate',
        '%PROGRAMFILES(X86)%\Microsoft\EdgeCore',
        '%PROGRAMFILES(X86)%\Microsoft\Edge',
        '%PROGRAMFILES(X86)%\Microsoft\EdgeWebView',
        '%LOCALAPPDATA%\Microsoft\Edge',
        '%PROGRAMDATA%\Microsoft\EdgeUpdate',
        '%SYSTEMDRIVE%\PerfLogs',
        '%SYSTEMDRIVE%\inetpub',
        '%PROGRAMFILES64%\Windows Defender Advanced Threat Protection',
        '%PROGRAMFILES64%\Windows Defender',
        '%PROGRAMFILES(X86)%\Windows Defender',
        '%PROGRAMDATA%\Microsoft\Windows Defender',
        '%PROGRAMDATA%\Microsoft\Windows Defender Advanced Threat Protection',
        '%PROGRAMFILES64%\Microsoft Update Health Tools',
        '%PROGRAMFILES64%\PCHealthCheck'
    )) { [void]$knownDirs.Add($d) }

    # Security-lowering / destructive groups get tier=red (still default=off).
    $redGroups = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($g in @(
        'elev.disable-smart-app-control', 'elev.defender', 'elev.user-account-control',
        'elev.disable-device-encryption', 'elev.exploit-mitigations-spectre-meltdown',
        'elev.disablehvci', 'elev.disablevbs', 'elev.disablekernelshadowstacks',
        'elev.disablelsaprotection', 'elev.disablecredentialguard', 'elev.disable-dma-remapping',
        'elev.firewall', 'elev.onedrive', 'elev.microsoft-edge',
        'elev.gpu.nvidia-power-features', 'elev.gpu.nvidia-hdcp', 'elev.core.security'
    )) { [void]$redGroups.Add($g) }

    function Group-Tier([string]$gid) {
        if ($redGroups.Contains($gid)) { return 'red' }
        return 'amber'
    }

    # ---- Parse ElevateTweaks.pow into powercfg commands ----
    $powPath = Join-Path $DumpDir 'ElevateTweaks.pow'
    $powAc = New-Object System.Collections.Generic.List[string]
    $powDc = New-Object System.Collections.Generic.List[string]
    if (Test-Path $powPath) {
        $hiveKey = 'HKLM\AtlasKitTempElevPow'
        & reg.exe load $hiveKey $powPath 2>&1 | Out-Null
        if ($LASTEXITCODE -eq 0) {
            try {
                $dump = (& reg.exe query $hiveKey /s 2>&1 | Out-String) -split "`r?`n"
                $sub = ''; $set = ''
                foreach ($line in $dump) {
                    if ($line -match '^HKEY_LOCAL_MACHINE\\AtlasKitTempElevPow\\([0-9a-f-]{36})\\([0-9a-f-]{36})$') {
                        $sub = $Matches[1]; $set = $Matches[2]
                    } elseif ($line -match '^HKEY_LOCAL_MACHINE\\AtlasKitTempElevPow\\([0-9a-f-]{36})$') {
                        $sub = 'fea3413e-7e05-4911-9a71-700331f1c294'; $set = $Matches[1]
                    } elseif ($line -match '^\s+(ACSettingIndex|DCSettingIndex)\s+REG_DWORD\s+(0x[0-9a-fA-F]+)') {
                        $val = [Convert]::ToUInt32($Matches[2], 16)
                        if ($Matches[1] -eq 'ACSettingIndex') { $powAc.Add("$sub,$set,$val") }
                        else { $powDc.Add("$sub,$set,$val") }
                    }
                }
            } finally {
                & reg.exe unload $hiveKey 2>&1 | Out-Null
            }
        }
    }

    $sb = New-Object System.Text.StringBuilder
    $seenGroups = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $seenIds    = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $totalActions = 0
    $skippedBroken = 0
    $seq = 0

    function Emit-Group([string]$id, [string]$title, [string]$desc) {
        if ($seenGroups.Add($id)) {
            [void]$sb.AppendLine("[group $id]")
            [void]$sb.AppendLine("title=$title")
            [void]$sb.AppendLine("desc=$desc")
            [void]$sb.AppendLine('')
        }
    }

    function Emit-Action([string]$id, [string]$kind, [string]$group, [string]$title, [string]$why,
                         [string[]]$fields, [string]$tier = '') {
        if (-not $seenIds.Add($id)) { throw "Duplicate action id: $id" }
        if (-not $tier) { $tier = Group-Tier $group }
        $cleanTitle = ($title -replace '[\r\n]+', ' ').Trim()
        if ($cleanTitle.Length -gt 120) { $cleanTitle = $cleanTitle.Substring(0, 117) + '...' }
        $cleanWhy = ($why -replace '[\r\n]+', ' ').Trim()
        [void]$sb.AppendLine("[action $id]")
        [void]$sb.AppendLine("kind=$kind")
        [void]$sb.AppendLine("group=$group")
        [void]$sb.AppendLine("title=$cleanTitle")
        [void]$sb.AppendLine("why=$cleanWhy")
        foreach ($f in $fields) { [void]$sb.AppendLine($f) }
        [void]$sb.AppendLine("tier=$tier")
        [void]$sb.AppendLine('boot=safe')
        [void]$sb.AppendLine('default=off')
        [void]$sb.AppendLine('')
        $script:totalActions++
    }

    # ---- 2. Process all 4 TweakLibrary markdown files ----
    $mdFiles = @(
        '01 - Performance.md',
        '02 - Network.md',
        '03 - System.md',
        '04 - Security.md'
    )

    $redirTrail = '(\s*[12]?>>?\s*(nul|NUL)(\s+2>&1)?|\s*2>&1)+\s*$'
    $needsCmdRe = '[|<>&]|%[A-Za-z_()%]+%|^\s*(\(?for\s|del\s|ren\s|ftype\s|label\s|set\s)'

    foreach ($mf in $mdFiles) {
        $fpath = Join-Path $DumpDir $mf
        if (-not (Test-Path $fpath)) { throw "Missing $fpath" }
        $lines = [IO.File]::ReadAllLines($fpath)
        $sec = ''; $group = ''; $inBlock = $false
        $seenFileInSec = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)

        foreach ($rawLine in $lines) {
            if ($rawLine -match '^###\s+(.+?)\s*\(\d+\)\s*$') {
                $sec = $Matches[1].Trim()
                $group = 'elev.' + (Slug $sec)
                $seenFileInSec.Clear()
                Emit-Group $group "$sec (Elevate Tweaks)" "Recovered from Elevate Tweaks 1.1.39 ($mf)."
                continue
            }
            if ($rawLine -match '^```text') { $inBlock = $true; continue }
            if ($rawLine -match '^```')     { $inBlock = $false; continue }
            if (-not $inBlock -or -not $group) { continue }
            $line = $rawLine.Trim()
            if (-not $line) { continue }

            # --- REG key set / delete ---
            if ($line -match '^REG\s+key\s+(set|delete)\s+(.+)$') {
                $op = $Matches[1]; $p = $Matches[2].Trim()
                $seq++
                if ($op -eq 'set') {
                    Emit-Action "$group.$seq" 'regkey' $group "$sec`: create key" "Elevate 1.1.39: REG key set $p" @("path=$p")
                } else {
                    Emit-Action "$group.$seq" 'regkey' $group "$sec`: delete key" "Elevate 1.1.39: REG key delete $p" @("path=$p", 'type=delete')
                }
                continue
            }

            # --- REG value write (including (default)) ---
            if ($line -match '^REG\s+(.+?)\s+=\s+(.*)$') {
                $fullpath = $Matches[1].Trim()
                $rest = $Matches[2].Trim()
                $ty = 'sz'
                if ($rest -match '\s*\[(REG_[A-Z0-9_]+)?\]\s*$') {
                    $rt = $Matches[1]
                    if ($rt -eq 'REG_DWORD')     { $ty = 'dword' }
                    elseif ($rt -eq 'REG_QWORD') { $ty = 'qword' }
                    elseif ($rt -eq 'REG_EXPAND_SZ') { $ty = 'expandsz' }
                    elseif ($rt -eq 'REG_BINARY')    { $ty = 'binary' }
                    $rest = $rest.Substring(0, $rest.LastIndexOf('[')).Trim()
                }
                if ($rest.StartsWith('"') -and $rest.EndsWith('"') -and $rest.Length -ge 2) {
                    $rest = $rest.Substring(1, $rest.Length - 2)
                }
                $bs = $fullpath.LastIndexOf('\')
                if ($bs -lt 1) { $skippedBroken++; continue }
                $key = $fullpath.Substring(0, $bs)
                $val = $fullpath.Substring($bs + 1)
                $valLabel = $val
                if ($val -eq '(default)') { $val = ''; $valLabel = '(default)' }
                if ($ty -eq 'binary' -and -not $rest.StartsWith('hex:', [StringComparison]::OrdinalIgnoreCase)) {
                    $rest = 'hex:' + $rest
                }
                $seq++
                Emit-Action "$group.$seq" 'reg' $group "$sec`: $valLabel" "Elevate 1.1.39: REG $fullpath = $rest" @(
                    "path=$key", "value=$val", "type=$ty", "data=$rest"
                )
                continue
            }

            # --- SERVICE ---
            if ($line -match '^SERVICE\s+([A-Za-z0-9_.-]+)\s*->\s*startup=4') {
                $svc = $Matches[1]
                $seq++
                Emit-Action "$group.$seq" 'svc' $group "$sec`: disable service $svc" "Elevate 1.1.39: $line" @("svc=$svc", 'start=disabled')
                continue
            }
            if ($line -match '^SERVICE\s+([A-Za-z0-9_.-]+)\s*->\s*startup=\s*\((stop|start|delete)\)') {
                $svc = $Matches[1]; $act = $Matches[2]
                $seq++
                if ($act -eq 'stop') {
                    Emit-Action "$group.$seq" 'svc' $group "$sec`: stop service $svc" "Elevate 1.1.39: $line" @("svc=$svc", 'state=stopped')
                } elseif ($act -eq 'start') {
                    Emit-Action "$group.$seq" 'svc' $group "$sec`: start service $svc" "Elevate 1.1.39: $line" @("svc=$svc", 'state=started')
                } else {
                    Emit-Action "$group.$seq" 'regkey' $group "$sec`: delete service key $svc" "Elevate 1.1.39: $line" @(
                        "path=HKLM\SYSTEM\CurrentControlSet\Services\$svc", 'type=delete'
                    )
                }
                continue
            }

            # --- SCHTASK ---
            if ($line -match '^SCHTASK\s+(disable|delete)\s+(.+)$') {
                $op = $Matches[1]; $tp = $Matches[2].Trim()
                $seq++
                Emit-Action "$group.$seq" 'task' $group "$sec`: $op task $tp" "Elevate 1.1.39: $line" @("taskpath=$tp")
                continue
            }
            if ($line -match '^SCHTASK\s+deleteFolder\s+(.+)$') {
                $tf = $Matches[1].Trim().TrimEnd('\')
                $ps = "Get-ScheduledTask -TaskPath '$tf\*' -ErrorAction SilentlyContinue | Unregister-ScheduledTask -Confirm:`$false -ErrorAction SilentlyContinue"
                $seq++
                Emit-Action "$group.$seq" 'run' $group "$sec`: delete task folder $tf" "Elevate 1.1.39: $line" @("cmd=$(Escape-PsCommand $ps)")
                continue
            }

            # --- APPX ---
            if ($line -match '^APPX\s+remove\s+(.+)$') {
                $pat = ($Matches[1] -replace '\s*\(type=[a-z]+\)\s*$', '').Trim()
                $seq++
                Emit-Action "$group.$seq" 'appx' $group "$sec`: remove package $pat" "Elevate 1.1.39: APPX remove $pat" @("match=$pat")
                continue
            }

            # --- KILL ---
            if ($line -match '^KILL\s+(.+)$') {
                $proc = $Matches[1].Trim()
                $seq++
                Emit-Action "$group.$seq" 'proc' $group "$sec`: terminate $proc" "Elevate 1.1.39: $line" @("proc=$proc")
                continue
            }

            # --- FILE delete ---
            if ($line -match '^FILE\s+delete\s+(.+)$') {
                $rawPath = $Matches[1].Trim()
                $normPath = Normalize-FilePath $rawPath
                if (-not $seenFileInSec.Add($normPath)) { continue }
                $seq++
                if ($normPath.Contains('*')) {
                    Emit-Action "$group.$seq" 'run' $group "$sec`: delete $normPath" "Elevate 1.1.39: $line" @(
                        "cmd=cmd.exe /d /c del /f /q `"$normPath`""
                    )
                } elseif ($knownDirs.Contains($normPath)) {
                    Emit-Action "$group.$seq" 'dir' $group "$sec`: delete dir $normPath" "Elevate 1.1.39: $line" @("path=$normPath")
                } else {
                    Emit-Action "$group.$seq" 'file' $group "$sec`: delete file $normPath" "Elevate 1.1.39: $line" @("path=$normPath")
                }
                continue
            }

            # --- PS ---
            if ($line -match '^PS\s+(.+)$') {
                $ps = $Matches[1].Trim()
                if ($ps -eq '.\SetFileTypeAssociation.ps1') { $skippedBroken++; continue }
                $seq++
                Emit-Action "$group.$seq" 'run' $group "$sec`: PowerShell" "Elevate 1.1.39: $line" @("cmd=$(Escape-PsCommand $ps)")
                continue
            }

            # --- CMD / RUN ---
            if ($line -match '^(CMD|RUN)\s+(.+)$') {
                $kindTag = $Matches[1]; $c = $Matches[2].Trim()
                # Skip the 2 broken upstream external-file references that do not exist inside ElevateTweaks.exe
                if ($c -match '^Robocopy Files ' -or $c -match 'runasti\.reg') { $skippedBroken++; continue }

                # Replace `powercfg /import "%CD%\ElevateTweaks.pow" <guid>` with native powercfg creation from ElevateTweaks.pow
                if ($c -match 'ElevateTweaks\.pow') {
                    $guid = 'e7737665-056d-46a3-b447-72524971a6a2'
                    # Group AC settings by subgroup to keep the command compact and readable
                    $bySub = [ordered]@{}
                    foreach ($item in $powAc) {
                        $p = $item.Split(',')
                        if (-not $bySub.Contains($p[0])) { $bySub[$p[0]] = New-Object System.Collections.Generic.List[string] }
                        $bySub[$p[0]].Add("$($p[1])=$($p[2])")
                    }
                    $chunks = New-Object System.Collections.Generic.List[string]
                    $cur = New-Object System.Collections.Generic.List[string]
                    $curLen = 0
                    foreach ($k in $bySub.Keys) {
                        $entry = "'$k'=@('" + ($bySub[$k] -join "','") + "')"
                        if ($curLen + $entry.Length -gt 2200 -and $cur.Count -gt 0) {
                            $chunks.Add(($cur -join ';'))
                            $cur.Clear(); $curLen = 0
                        }
                        $cur.Add($entry); $curLen += $entry.Length
                    }
                    if ($cur.Count -gt 0) { $chunks.Add(($cur -join ';')) }

                    $seq++
                    $initPs = "`$g='$guid'; if(-not ((powercfg /l) -match `$g)){ powercfg -duplicatescheme 8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c `$g | Out-Null }; powercfg /changename `$g 'ElevateTweaks' 'elevatetweaks.com' | Out-Null"
                    Emit-Action "$group.$seq" 'run' $group "$sec`: create ElevateTweaks power scheme" "Elevate 1.1.39: ElevateTweaks.pow (GUID $guid)" @("cmd=$(Escape-PsCommand $initPs)")

                    $batchNo = 0
                    foreach ($ch in $chunks) {
                        $batchNo++
                        $seq++
                        $bPs = "`$g='$guid'; `$m=@{$ch}; foreach(`$s in `$m.Keys){ foreach(`$kv in `$m[`$s]){ `$a=`$kv.Split('='); powercfg /setacvalueindex `$g `$s `$a[0] `$a[1] 2>`$null | Out-Null } }"
                        Emit-Action "$group.$seq" 'run' $group "$sec`: apply ElevateTweaks.pow settings ($batchNo/$($chunks.Count))" "Elevate 1.1.39: ElevateTweaks.pow ACSettingIndex batch $batchNo" @("cmd=$(Escape-PsCommand $bPs)")
                    }
                    if ($powDc.Count -gt 0) {
                        $dcParts = ($powDc | ForEach-Object { $a = $_.Split(','); "powercfg /setdcvalueindex $guid $($a[0]) $($a[1]) $($a[2]) 2>`$null | Out-Null" }) -join '; '
                        $seq++
                        Emit-Action "$group.$seq" 'run' $group "$sec`: apply ElevateTweaks.pow DC settings" "Elevate 1.1.39: ElevateTweaks.pow DCSettingIndex" @("cmd=$(Escape-PsCommand $dcParts)")
                    }
                    continue
                }

                $seq++
                $bare = $c
                while ($bare -match $redirTrail) { $bare = $bare -replace $redirTrail, '' }
                $bare = $bare.Trim()
                if ($bare -match $needsCmdRe) {
                    Emit-Action "$group.$seq" 'run' $group "$sec`: command" "Elevate 1.1.39: $line" @("cmd=cmd.exe /d /c $c")
                } else {
                    Emit-Action "$group.$seq" 'run' $group "$sec`: command" "Elevate 1.1.39: $line" @("cmd=$bare")
                }
                continue
            }

            throw "Unrecognised op line in $mf ($sec): $line"
        }
    }

    # ---- 3. GPU Driver Scripts (NVIDIA Regs.bat and AMD Regs.bat) ----
    function Parse-BatSections([string]$batPath) {
        $secs = [ordered]@{}
        $cur = ''
        foreach ($l in [IO.File]::ReadAllLines($batPath)) {
            $t = $l.Trim()
            if ($t -match '^:(\w+)\s*$') {
                $cur = $Matches[1].ToLowerInvariant()
                if ($cur -eq 'revert') { break }
                if (-not $secs.Contains($cur)) { $secs[$cur] = New-Object System.Collections.Generic.List[object] }
                continue
            }
            if (-not $cur) { continue }
            if ($t -match '^\s*Reg\.exe\s+add\s+"([^"]+)"\s+/v\s+"([^"]+)"\s+/t\s+(REG_\w+)\s+/d\s+"([^"]*)"\s+/f') {
                $secs[$cur].Add([pscustomobject]@{ Path=$Matches[1]; Name=$Matches[2]; Type=$Matches[3]; Data=$Matches[4] })
            }
        }
        return $secs
    }

    function Emit-GpuAdapterBatches([string]$group, [string]$titlePrefix, [string]$provider, [object[]]$entries, [string]$sourceFile) {
        # Deduplicate by name (keep last write, matching batch execution order)
        $dedup = [ordered]@{}
        foreach ($e in $entries) { $dedup[$e.Name] = $e }
        $items = @($dedup.Values)

        # Chunk into <=2200-char PowerShell commands so every cmd= stays clean and readable
        $chunks = New-Object System.Collections.Generic.List[object]
        $cur = New-Object System.Collections.Generic.List[object]
        $len = 0
        foreach ($it in $items) {
            $tCode = if ($it.Type -eq 'REG_SZ') { 'S' } else { 'D' }
            $pair = "'$($it.Name)'='$tCode`:$($it.Data)'"
            if ($len + $pair.Length -gt 2100 -and $cur.Count -gt 0) {
                $chunks.Add($cur.ToArray()); $cur.Clear(); $len = 0
            }
            $cur.Add($pair); $len += $pair.Length + 1
        }
        if ($cur.Count -gt 0) { $chunks.Add($cur.ToArray()) }

        $idx = 0
        foreach ($ch in $chunks) {
            $idx++
            $script:seq++
            $mapStr = $ch -join ';'
            $ps = "`$cls='HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}'; `$keys=@(Get-ChildItem `$cls -ErrorAction SilentlyContinue | Where-Object { `$_.PSChildName -match '^\d{4}$' -and (Get-ItemProperty `$_.PSPath -Name ProviderName -ErrorAction SilentlyContinue).ProviderName -eq '$provider' }); if(`$keys.Count -eq 0){ Write-Error 'No $provider display adapter found'; exit 1 }; `$m=@{$mapStr}; foreach(`$k in `$keys){ foreach(`$n in `$m.Keys){ `$v=`$m[`$n]; if(`$v.StartsWith('S:')){ Set-ItemProperty `$k.PSPath -Name `$n -Value `$v.Substring(2) -Type String -Force } else { Set-ItemProperty `$k.PSPath -Name `$n -Value ([int64]`$v.Substring(2)) -Type DWord -Force } } }"
            $suffix = if ($chunks.Count -gt 1) { " ($idx/$($chunks.Count))" } else { '' }
            Emit-Action "$group.$script:seq" 'run' $group "$titlePrefix$suffix" "Elevate 1.1.39: $sourceFile ($($ch.Count) adapter values for $provider)" @("cmd=$(Escape-PsCommand $ps)")
        }
    }

    $nvBat = Join-Path $DumpDir 'NVIDIA Regs.bat'
    if (Test-Path $nvBat) {
        $nv = Parse-BatSections $nvBat
        Emit-Group 'elev.gpu.nvidia-driver' 'NVIDIA driver tweaks (Elevate Tweaks)' 'Recovered from Elevate Tweaks 1.1.39 (NVIDIA Regs.bat): disables NVIDIA power saving, clock gating and idle slowdown on the live NVIDIA display adapter subkey, plus nvidia-smi ECC/ACP flags.'
        Emit-GpuAdapterBatches 'elev.gpu.nvidia-driver' 'NVIDIA driver registry tweaks' 'NVIDIA' $nv['rest'] 'NVIDIA Regs.bat (:rest)'
        $seq++; Emit-Action "elev.gpu.nvidia-driver.$seq" 'run' 'elev.gpu.nvidia-driver' 'NVIDIA: disable ECC (nvidia-smi -e 0)' 'Elevate 1.1.39: NVIDIA Regs.bat - nvidia-smi.exe -e 0' @('cmd=nvidia-smi.exe -e 0')
        $seq++; Emit-Action "elev.gpu.nvidia-driver.$seq" 'run' 'elev.gpu.nvidia-driver' 'NVIDIA: unrestricted app clocks (nvidia-smi -acp 0)' 'Elevate 1.1.39: NVIDIA Regs.bat - nvidia-smi.exe -acp 0' @('cmd=nvidia-smi.exe -acp 0')

        Emit-Group 'elev.gpu.nvidia-power-features' 'NVIDIA power features off (Elevate Tweaks)' 'Recovered from Elevate Tweaks 1.1.39 (NVIDIA Regs.bat :rmpower): sets RmPowerFeature/RmPowerFeature2 so the card stops entering low-power states. Increases idle power draw and temperatures.'
        Emit-GpuAdapterBatches 'elev.gpu.nvidia-power-features' 'NVIDIA RmPowerFeature / RmPowerFeature2' 'NVIDIA' $nv['rmpower'] 'NVIDIA Regs.bat (:rmpower)'

        Emit-Group 'elev.gpu.nvidia-hdcp' 'NVIDIA HDCP off (Elevate Tweaks)' 'Recovered from Elevate Tweaks 1.1.39 (NVIDIA Regs.bat :hdcp2): sets RMHdcpKeyglobZero=1. Breaks DRM playback (Netflix, Prime Video) until reverted.'
        Emit-GpuAdapterBatches 'elev.gpu.nvidia-hdcp' 'NVIDIA disable HDCP (RMHdcpKeyglobZero=1)' 'NVIDIA' $nv['hdcp2'] 'NVIDIA Regs.bat (:hdcp2)'
    }

    $amdBat = Join-Path $DumpDir 'AMD Regs.bat'
    if (Test-Path $amdBat) {
        $amd = Parse-BatSections $amdBat
        Emit-Group 'elev.gpu.amd-driver' 'AMD driver tweaks (Elevate Tweaks)' 'Recovered from Elevate Tweaks 1.1.39 (AMD Regs.bat): disables AMD ULPS, clock/power gating and logging/crash services on the live AMD display adapter subkey.'
        $amdAdapter = @($amd['tweaks'] | Where-Object { $_.Path -like '*%G%*' })
        $amdStatic  = @($amd['tweaks'] | Where-Object { $_.Path -notlike '*%G%*' })
        Emit-GpuAdapterBatches 'elev.gpu.amd-driver' 'AMD driver registry tweaks' 'Advanced Micro Devices, Inc.' $amdAdapter 'AMD Regs.bat'

        $seenAmdReg = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        foreach ($e in $amdStatic) {
            if ($e.Path -match '^HKLM\\System\\CurrentControlSet\\Services\\(.+)$' -and $e.Name -eq 'Start' -and $e.Data -eq '4') {
                $svcName = $Matches[1]
                if (-not $seenAmdReg.Add("svc:$svcName")) { continue }
                $seq++
                Emit-Action "elev.gpu.amd-driver.$seq" 'svc' 'elev.gpu.amd-driver' "AMD: disable service $svcName" "Elevate 1.1.39: AMD Regs.bat - $svcName Start=4" @("svc=$svcName", 'start=disabled')
            } else {
                $k = "$($e.Path)\$($e.Name)"
                if (-not $seenAmdReg.Add($k)) { continue }
                $ty = if ($e.Type -eq 'REG_SZ') { 'sz' } else { 'dword' }
                $seq++
                Emit-Action "elev.gpu.amd-driver.$seq" 'reg' 'elev.gpu.amd-driver' "AMD: $($e.Name)" "Elevate 1.1.39: AMD Regs.bat - $k = $($e.Data)" @(
                    "path=$($e.Path)", "value=$($e.Name)", "type=$ty", "data=$($e.Data)"
                )
            }
        }
    }

    # ---- 4. Hand-written C# tweaks from ElevateTweaks.Tweaks.* ----
    Emit-Group 'elev.core.performance' 'Core Performance (Elevate Tweaks)' 'Built-in C# performance tweaks from Elevate Tweaks 1.1.39.'
    $corePerf = @(
        @('win32-priority-separation', 'Prioritize the foreground app (Win32PrioritySeparation=38)', 'HKLM\SYSTEM\CurrentControlSet\Control\PriorityControl', 'Win32PrioritySeparation', 'dword', '38', 'amber'),
        @('hags', 'Enable Hardware-accelerated GPU scheduling (HwSchMode=2)', 'HKLM\SYSTEM\CurrentControlSet\Control\GraphicsDrivers', 'HwSchMode', 'dword', '2', 'amber'),
        @('system-responsiveness', 'Reduce reserved background CPU (SystemResponsiveness=0)', 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile', 'SystemResponsiveness', 'dword', '0', 'amber'),
        @('games-gpu-priority', 'Games MMCSS GPU Priority = 8', 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile\Tasks\Games', 'GPU Priority', 'dword', '8', 'amber'),
        @('games-priority', 'Games MMCSS Priority = 6', 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile\Tasks\Games', 'Priority', 'dword', '6', 'amber'),
        @('games-sched-cat', 'Games MMCSS Scheduling Category = High', 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile\Tasks\Games', 'Scheduling Category', 'sz', 'High', 'amber'),
        @('games-sfio', 'Games MMCSS SFIO Priority = High', 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile\Tasks\Games', 'SFIO Priority', 'sz', 'High', 'amber'),
        @('disable-power-throttling', 'Disable CPU power throttling (PowerThrottlingOff=1)', 'HKLM\SYSTEM\CurrentControlSet\Control\Power\PowerThrottling', 'PowerThrottlingOff', 'dword', '1', 'amber'),
        @('disable-ntfs-lastaccess', 'Stop NTFS last-access writes (NtfsDisableLastAccessUpdate=1)', 'HKLM\SYSTEM\CurrentControlSet\Control\FileSystem', 'NtfsDisableLastAccessUpdate', 'dword', '1', 'amber'),
        @('disable-8dot3', 'Disable legacy 8.3 short names (NtfsDisable8dot3NameCreation=1)', 'HKLM\SYSTEM\CurrentControlSet\Control\FileSystem', 'NtfsDisable8dot3NameCreation', 'dword', '1', 'amber'),
        @('svchost-group', 'Group service host processes (SvcHostSplitThresholdInKB=67108864)', 'HKLM\SYSTEM\CurrentControlSet\Control', 'SvcHostSplitThresholdInKB', 'dword', '67108864', 'amber'),
        @('cpu-mitigations-override', 'Disable CPU security mitigations (FeatureSettingsOverride=3)', 'HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management', 'FeatureSettingsOverride', 'dword', '3', 'red'),
        @('cpu-mitigations-mask', 'Disable CPU security mitigations mask (FeatureSettingsOverrideMask=3)', 'HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management', 'FeatureSettingsOverrideMask', 'dword', '3', 'red')
    )
    foreach ($t in $corePerf) {
        Emit-Action "elev.core.performance.$($t[0])" 'reg' 'elev.core.performance' $t[1] "Elevate 1.1.39 C# tweak: $($t[2])\$($t[3]) = $($t[5])" @(
            "path=$($t[2])", "value=$($t[3])", "type=$($t[4])", "data=$($t[5])"
        ) $t[6]
    }
    $ultPs = "`$l=powercfg /l | Out-String; `$m=[regex]::Match(`$l,'([0-9a-f-]{36})\s+\(Ultimate Performance\)'); if(`$m.Success){ `$g=`$m.Groups[1].Value } else { `$o=powercfg -duplicatescheme e9a42b02-d5df-448d-aa00-03f14749eb61 | Out-String; `$m2=[regex]::Match(`$o,'([0-9a-f-]{36})'); if(-not `$m2.Success){ throw 'Ultimate Performance unavailable' }; `$g=`$m2.Groups[1].Value }; powercfg /setactive `$g"
    Emit-Action 'elev.core.performance.ultimate-power-plan' 'run' 'elev.core.performance' 'Activate Ultimate Performance power plan' 'Elevate 1.1.39 C# tweak: perf.ultimate-power-plan (duplicatescheme e9a42b02-d5df-448d-aa00-03f14749eb61 and setactive)' @("cmd=$(Escape-PsCommand $ultPs)") 'amber'

    Emit-Group 'elev.core.network' 'Core Network (Elevate Tweaks)' 'Built-in C# network tweaks from Elevate Tweaks 1.1.39.'
    $coreNet = @(
        @('delivery-opt', 'Stop sharing updates over your connection (DODownloadMode=0)', 'HKLM\SOFTWARE\Policies\Microsoft\Windows\DeliveryOptimization', 'DODownloadMode', 'dword', '0'),
        @('disable-llmnr', 'Disable LLMNR name resolution (EnableMulticast=0)', 'HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient', 'EnableMulticast', 'dword', '0'),
        @('disable-nbl-tracking', 'Disable NDIS buffer tracking (TrackNblOwner=0)', 'HKLM\SYSTEM\CurrentControlSet\Services\NDIS\Parameters', 'TrackNblOwner', 'dword', '0'),
        @('disable-net-throttling', 'Disable network throttling (NetworkThrottlingIndex=0xFFFFFFFF)', 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile', 'NetworkThrottlingIndex', 'dword', '0xFFFFFFFF'),
        @('disable-qos-reserve', 'Free QoS-reserved bandwidth (NonBestEffortLimit=0)', 'HKLM\SOFTWARE\Policies\Microsoft\Windows\Psched', 'NonBestEffortLimit', 'dword', '0'),
        @('tcp-max-user-port', 'Tune TCP MaxUserPort = 65534', 'HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters', 'MaxUserPort', 'dword', '65534'),
        @('tcp-timed-wait-delay', 'Tune TCP TcpTimedWaitDelay = 30', 'HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters', 'TcpTimedWaitDelay', 'dword', '30')
    )
    foreach ($t in $coreNet) {
        Emit-Action "elev.core.network.$($t[0])" 'reg' 'elev.core.network' $t[1] "Elevate 1.1.39 C# tweak: $($t[2])\$($t[3]) = $($t[5])" @(
            "path=$($t[2])", "value=$($t[3])", "type=$($t[4])", "data=$($t[5])"
        ) 'amber'
    }
    Emit-Action 'elev.core.network.disable-tcp-timestamps' 'run' 'elev.core.network' 'Disable TCP RFC 1323 timestamps' 'Elevate 1.1.39 C# tweak: net.disable-tcp-timestamps (netsh int tcp set global timestamps=disabled)' @('cmd=netsh.exe int tcp set global timestamps=disabled') 'amber'
    Emit-Action 'elev.core.network.enable-udp-uro' 'run' 'elev.core.network' 'Enable UDP Receive Segment Coalescing Offload (URO)' 'Elevate 1.1.39 C# tweak: net.enable-udp-receive-offload (netsh int udp set global uro=enabled)' @('cmd=netsh.exe int udp set global uro=enabled') 'amber'
    $naglePs = "Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces' -ErrorAction SilentlyContinue | ForEach-Object { Set-ItemProperty `$_.PSPath -Name TcpAckFrequency -Value 1 -Type DWord -Force; Set-ItemProperty `$_.PSPath -Name TCPNoDelay -Value 1 -Type DWord -Force }"
    Emit-Action 'elev.core.network.disable-nagle' 'run' 'elev.core.network' 'Disable Nagle algorithm on all network interfaces' 'Elevate 1.1.39 C# tweak: net.disable-nagle (TcpAckFrequency=1, TCPNoDelay=1 per interface)' @("cmd=$(Escape-PsCommand $naglePs)") 'amber'

    Emit-Group 'elev.core.memory' 'Core Memory (Elevate Tweaks)' 'Built-in C# memory tweaks from Elevate Tweaks 1.1.39.'
    $coreMem = @(
        @('clear-pagefile-shutdown', 'Clear page file on shutdown (ClearPageFileAtShutdown=1)', 'HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management', 'ClearPageFileAtShutdown', 'dword', '1'),
        @('disable-paging-executive', 'Keep kernel in RAM (DisablePagingExecutive=1)', 'HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management', 'DisablePagingExecutive', 'dword', '1'),
        @('disable-prefetcher', 'Disable Prefetcher (EnablePrefetcher=0)', 'HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters', 'EnablePrefetcher', 'dword', '0'),
        @('disable-superfetch', 'Disable SuperFetch (EnableSuperfetch=0)', 'HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters', 'EnableSuperfetch', 'dword', '0')
    )
    foreach ($t in $coreMem) {
        Emit-Action "elev.core.memory.$($t[0])" 'reg' 'elev.core.memory' $t[1] "Elevate 1.1.39 C# tweak: $($t[2])\$($t[3]) = $($t[5])" @(
            "path=$($t[2])", "value=$($t[3])", "type=$($t[4])", "data=$($t[5])"
        ) 'amber'
    }
    $standbyPs = @'
Add-Type -TypeDefinition 'using System;using System.Runtime.InteropServices;public class AkMem{[StructLayout(LayoutKind.Sequential)]public struct LUID{public uint Lo;public int Hi;}[StructLayout(LayoutKind.Sequential)]public struct TP{public uint C;public LUID L;public uint A;}[DllImport("advapi32.dll",SetLastError=true)]public static extern bool OpenProcessToken(IntPtr p,uint a,out IntPtr t);[DllImport("advapi32.dll",SetLastError=true,CharSet=CharSet.Unicode)]public static extern bool LookupPrivilegeValue(string s,string n,out LUID l);[DllImport("advapi32.dll",SetLastError=true)]public static extern bool AdjustTokenPrivileges(IntPtr t,bool d,ref TP n,int l,IntPtr p,IntPtr r);[DllImport("ntdll.dll")]public static extern int NtSetSystemInformation(int c,ref int i,int l);public static int Purge(){IntPtr t;if(!OpenProcessToken(System.Diagnostics.Process.GetCurrentProcess().Handle,0x28,out t))return -1;TP tp=new TP{C=1,A=2};LookupPrivilegeValue(null,"SeProfileSingleProcessPrivilege",out tp.L);AdjustTokenPrivileges(t,false,ref tp,0,IntPtr.Zero,IntPtr.Zero);int cmd=4;return NtSetSystemInformation(80,ref cmd,4);}}'; $r=[AkMem]::Purge(); if($r -ne 0){ Write-Error ('NTSTATUS 0x'+$r.ToString('X8')); exit 1 }
'@.Trim()
    Emit-Action 'elev.core.memory.clear-standby' 'run' 'elev.core.memory' 'Clear standby memory list (NtSetSystemInformation)' 'Elevate 1.1.39 C# tweak: mem.clear-standby (MemoryPurgeStandbyList via NtSetSystemInformation)' @("cmd=$(Escape-PsCommand $standbyPs)") 'amber'

    Emit-Group 'elev.core.gaming' 'Core Gaming (Elevate Tweaks)' 'Built-in C# gaming tweaks from Elevate Tweaks 1.1.39.'
    $coreGame = @(
        @('sticky-keys', 'Disable Sticky Keys shortcut (Flags=506)', 'HKCU\Control Panel\Accessibility\StickyKeys', 'Flags', 'sz', '506'),
        @('filter-keys', 'Disable Filter Keys shortcut (Flags=122)', 'HKCU\Control Panel\Accessibility\Keyboard Response', 'Flags', 'sz', '122'),
        @('toggle-keys', 'Disable Toggle Keys shortcut (Flags=58)', 'HKCU\Control Panel\Accessibility\ToggleKeys', 'Flags', 'sz', '58'),
        @('gamedvr-enabled', 'Disable GameDVR (GameDVR_Enabled=0)', 'HKCU\System\GameConfigStore', 'GameDVR_Enabled', 'dword', '0'),
        @('gamedvr-capture', 'Disable GameDVR AppCaptureEnabled=0', 'HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\GameDVR', 'AppCaptureEnabled', 'dword', '0'),
        @('gamedvr-policy', 'Disable GameDVR policy (AllowGameDVR=0)', 'HKLM\SOFTWARE\Policies\Microsoft\Windows\GameDVR', 'AllowGameDVR', 'dword', '0'),
        @('mouse-speed', 'Disable mouse acceleration (MouseSpeed=0)', 'HKCU\Control Panel\Mouse', 'MouseSpeed', 'sz', '0'),
        @('mouse-thresh1', 'Disable mouse acceleration (MouseThreshold1=0)', 'HKCU\Control Panel\Mouse', 'MouseThreshold1', 'sz', '0'),
        @('mouse-thresh2', 'Disable mouse acceleration (MouseThreshold2=0)', 'HKCU\Control Panel\Mouse', 'MouseThreshold2', 'sz', '0'),
        @('game-mode-auto', 'Enable Game Mode (AutoGameModeEnabled=1)', 'HKCU\SOFTWARE\Microsoft\GameBar', 'AutoGameModeEnabled', 'dword', '1'),
        @('game-mode-allow', 'Allow Game Mode (AllowAutoGameMode=1)', 'HKCU\SOFTWARE\Microsoft\GameBar', 'AllowAutoGameMode', 'dword', '1')
    )
    foreach ($t in $coreGame) {
        Emit-Action "elev.core.gaming.$($t[0])" 'reg' 'elev.core.gaming' $t[1] "Elevate 1.1.39 C# tweak: $($t[2])\$($t[3]) = $($t[5])" @(
            "path=$($t[2])", "value=$($t[3])", "type=$($t[4])", "data=$($t[5])"
        ) 'amber'
    }

    Emit-Group 'elev.core.visual' 'Core Visual Effects (Elevate Tweaks)' 'Built-in C# visual tweaks from Elevate Tweaks 1.1.39.'
    $coreVis = @(
        @('best-performance', 'Adjust visual effects for best performance (VisualFXSetting=2)', 'HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\VisualEffects', 'VisualFXSetting', 'dword', '2'),
        @('disable-aero-shake', 'Disable Aero Shake (DisallowShaking=1)', 'HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Advanced', 'DisallowShaking', 'dword', '1'),
        @('taskbar-animations', 'Disable taskbar animations (TaskbarAnimations=0)', 'HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Advanced', 'TaskbarAnimations', 'dword', '0'),
        @('listview-alpha', 'Disable listview alpha select (ListviewAlphaSelect=0)', 'HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Advanced', 'ListviewAlphaSelect', 'dword', '0'),
        @('disable-transparency', 'Disable transparency effects (EnableTransparency=0)', 'HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Themes\Personalize', 'EnableTransparency', 'dword', '0'),
        @('menu-show-delay', 'Remove menu open delay (MenuShowDelay=0)', 'HKCU\Control Panel\Desktop', 'MenuShowDelay', 'sz', '0'),
        @('show-file-extensions', 'Show file extensions in Explorer (HideFileExt=0)', 'HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Advanced', 'HideFileExt', 'dword', '0')
    )
    foreach ($t in $coreVis) {
        Emit-Action "elev.core.visual.$($t[0])" 'reg' 'elev.core.visual' $t[1] "Elevate 1.1.39 C# tweak: $($t[2])\$($t[3]) = $($t[5])" @(
            "path=$($t[2])", "value=$($t[3])", "type=$($t[4])", "data=$($t[5])"
        ) 'amber'
    }

    Emit-Group 'elev.core.privacy' 'Core Privacy & Telemetry (Elevate Tweaks)' 'Built-in C# privacy and telemetry tweaks from Elevate Tweaks 1.1.39.'
    $corePriv = @(
        @('activity-feed', 'Disable activity feed (EnableActivityFeed=0)', 'HKLM\SOFTWARE\Policies\Microsoft\Windows\System', 'EnableActivityFeed', 'dword', '0'),
        @('publish-activities', 'Stop publishing user activities (PublishUserActivities=0)', 'HKLM\SOFTWARE\Policies\Microsoft\Windows\System', 'PublishUserActivities', 'dword', '0'),
        @('upload-activities', 'Stop uploading user activities (UploadUserActivities=0)', 'HKLM\SOFTWARE\Policies\Microsoft\Windows\System', 'UploadUserActivities', 'dword', '0'),
        @('advertising-id', 'Disable advertising ID (Enabled=0)', 'HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\AdvertisingInfo', 'Enabled', 'dword', '0'),
        @('bg-apps-user', 'Disable background apps (GlobalUserDisabled=1)', 'HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\BackgroundAccessApplications', 'GlobalUserDisabled', 'dword', '1'),
        @('bg-apps-search', 'Disable background apps search toggle (BackgroundAppGlobalToggle=0)', 'HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Search', 'BackgroundAppGlobalToggle', 'dword', '0'),
        @('copilot-policy', 'Disable Windows Copilot (TurnOffWindowsCopilot=1)', 'HKCU\SOFTWARE\Policies\Microsoft\Windows\WindowsCopilot', 'TurnOffWindowsCopilot', 'dword', '1'),
        @('copilot-button', 'Hide Copilot taskbar button (ShowCopilotButton=0)', 'HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Advanced', 'ShowCopilotButton', 'dword', '0'),
        @('cortana', 'Disable Cortana (AllowCortana=0)', 'HKLM\SOFTWARE\Policies\Microsoft\Windows\Windows Search', 'AllowCortana', 'dword', '0'),
        @('start-track-progs', 'Disable app launch tracking (Start_TrackProgs=0)', 'HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Advanced', 'Start_TrackProgs', 'dword', '0'),
        @('suggestions-pane', 'Disable Start suggestions (SystemPaneSuggestionsEnabled=0)', 'HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\ContentDeliveryManager', 'SystemPaneSuggestionsEnabled', 'dword', '0'),
        @('suggestions-silent', 'Disable silent app installs (SilentInstalledAppsEnabled=0)', 'HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\ContentDeliveryManager', 'SilentInstalledAppsEnabled', 'dword', '0'),
        @('suggestions-softlanding', 'Disable Windows tips (SoftLandingEnabled=0)', 'HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\ContentDeliveryManager', 'SoftLandingEnabled', 'dword', '0'),
        @('suggestions-338388', 'Disable SubscribedContent-338388Enabled=0', 'HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\ContentDeliveryManager', 'SubscribedContent-338388Enabled', 'dword', '0'),
        @('suggestions-338389', 'Disable SubscribedContent-338389Enabled=0', 'HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\ContentDeliveryManager', 'SubscribedContent-338389Enabled', 'dword', '0'),
        @('suggestions-353698', 'Disable SubscribedContent-353698Enabled=0', 'HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\ContentDeliveryManager', 'SubscribedContent-353698Enabled', 'dword', '0'),
        @('tailored-exp', 'Disable tailored experiences (TailoredExperiencesWithDiagnosticDataEnabled=0)', 'HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Privacy', 'TailoredExperiencesWithDiagnosticDataEnabled', 'dword', '0'),
        @('telemetry-policy', 'Minimize Windows telemetry (AllowTelemetry=0)', 'HKLM\SOFTWARE\Policies\Microsoft\Windows\DataCollection', 'AllowTelemetry', 'dword', '0'),
        @('web-search-bing', 'Disable Bing in Start search (BingSearchEnabled=0)', 'HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Search', 'BingSearchEnabled', 'dword', '0'),
        @('web-search-cortana', 'Disable Cortana consent (CortanaConsent=0)', 'HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Search', 'CortanaConsent', 'dword', '0'),
        @('web-search-suggestions', 'Disable search box suggestions (DisableSearchBoxSuggestions=1)', 'HKCU\SOFTWARE\Policies\Microsoft\Windows\Explorer', 'DisableSearchBoxSuggestions', 'dword', '1')
    )
    foreach ($t in $corePriv) {
        Emit-Action "elev.core.privacy.$($t[0])" 'reg' 'elev.core.privacy' $t[1] "Elevate 1.1.39 C# tweak: $($t[2])\$($t[3]) = $($t[5])" @(
            "path=$($t[2])", "value=$($t[3])", "type=$($t[4])", "data=$($t[5])"
        ) 'amber'
    }

    Emit-Group 'elev.core.security' 'Core Security (Elevate Tweaks)' 'Built-in C# security-lowering tweaks from Elevate Tweaks 1.1.39 (red tier, off by default).'
    Emit-Action 'elev.core.security.disable-smartscreen' 'reg' 'elev.core.security' 'Disable SmartScreen (EnableSmartScreen=0)' 'Elevate 1.1.39 C# tweak: security.disable-smartscreen' @('path=HKLM\SOFTWARE\Policies\Microsoft\Windows\System', 'value=EnableSmartScreen', 'type=dword', 'data=0') 'red'
    Emit-Action 'elev.core.security.disable-uac' 'reg' 'elev.core.security' 'Disable UAC prompts (EnableLUA=0)' 'Elevate 1.1.39 C# tweak: security.disable-uac' @('path=HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System', 'value=EnableLUA', 'type=dword', 'data=0') 'red'

    Emit-Group 'elev.core.boot' 'Core Boot (Elevate Tweaks)' 'Built-in C# startup and boot tweaks from Elevate Tweaks 1.1.39.'
    Emit-Action 'elev.core.boot.disable-hibernation' 'run' 'elev.core.boot' 'Disable hibernation (powercfg /hibernate off)' 'Elevate 1.1.39 C# tweak: boot.disable-hibernation' @('cmd=powercfg.exe /hibernate off') 'amber'
    Emit-Action 'elev.core.boot.disable-startup-delay' 'reg' 'elev.core.boot' 'Remove startup app delay (StartupDelayInMSec=0)' 'Elevate 1.1.39 C# tweak: boot.disable-startup-delay' @('path=HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Serialize', 'value=StartupDelayInMSec', 'type=dword', 'data=0') 'amber'

    Emit-Group 'elev.core.debloat' 'Core Debloat (Elevate Tweaks)' 'Built-in C# cleanup and debloat tweaks from Elevate Tweaks 1.1.39.'
    Emit-Action 'elev.core.debloat.clear-user-temp' 'dir' 'elev.core.debloat' 'Clear user temp folder (%TEMP%)' 'Elevate 1.1.39 C# tweak: debloat.clear-temp (%TEMP%)' @('path=%TEMP%') 'amber'
    Emit-Action 'elev.core.debloat.clear-win-temp' 'dir' 'elev.core.debloat' 'Clear Windows temp folder (%WINDIR%\Temp)' 'Elevate 1.1.39 C# tweak: debloat.clear-temp (%WINDIR%\Temp)' @('path=%WINDIR%\Temp') 'amber'
    Emit-Action 'elev.core.debloat.purge-update-cache' 'dir' 'elev.core.debloat' 'Purge Windows Update download cache' 'Elevate 1.1.39 C# tweak: debloat.purge-update-cache (%WINDIR%\SoftwareDistribution\Download)' @('path=%WINDIR%\SoftwareDistribution\Download') 'amber'
    $bloatApps = @(
        'Microsoft.BingNews', 'Microsoft.BingWeather', 'Microsoft.GetHelp', 'Microsoft.Getstarted',
        'Microsoft.Microsoft3DViewer', 'Microsoft.MicrosoftSolitaireCollection', 'Microsoft.MicrosoftOfficeHub',
        'Microsoft.MixedReality.Portal', 'Microsoft.People', 'Microsoft.SkypeApp',
        'Microsoft.WindowsFeedbackHub', 'Microsoft.WindowsMaps', 'Microsoft.WindowsAlarms',
        'Microsoft.Todos', 'Microsoft.PowerAutomateDesktop', 'Microsoft.ZuneMusic',
        'Microsoft.ZuneVideo', 'Clipchamp.Clipchamp'
    )
    foreach ($app in $bloatApps) {
        $as = Slug $app
        Emit-Action "elev.core.debloat.appx.$as" 'appx' 'elev.core.debloat' "Uninstall $app" "Elevate 1.1.39 C# tweak: debloat.remove-bloatware ($app)" @("match=$app*") 'amber'
        Emit-Action "elev.core.debloat.prov.$as" 'appxprov' 'elev.core.debloat' "Deprovision $app" "Elevate 1.1.39 C# tweak: debloat.remove-bloatware ($app)" @("match=*$app*") 'amber'
    }

    # ---- Write output ----
    $header = @"
# Elevate Tweaks 1.1.39 complete tweak catalog, extracted from ElevateTweaks.exe:
#   - All 4 embedded TweakLibrary markdown files (01 - Performance.md .. 04 - Security.md):
#     every REG value (including (default) writes), REG key create/delete, SERVICE disable/stop/start/delete,
#     SCHTASK disable/delete/deleteFolder, APPX remove, KILL process, FILE/DIR delete, CMD, RUN and PS op.
#   - Embedded ElevateTweaks.pow recreated via native powercfg commands (no external .pow binary).
#   - Embedded NVIDIA Regs.bat and AMD Regs.bat (elev.gpu.*), dynamically detecting live display adapter subkeys.
#   - All built-in C# tweaks from ElevateTweaks.Tweaks.* (elev.core.*), including ClearStandbyMemory,
#     DisableNagleAlgorithm, UltimatePerformancePowerPlan, RemoveBloatware, and all registry/netsh tweaks.
#
# Not bundled on purpose (AtlasKit bundles zero third-party binaries): nvidiaProfileInspector.exe (ElevateTweaks.nip)
# and PawnIO_setup.exe, plus $skippedBroken broken upstream legacy line(s) referencing files absent from ElevateTweaks.exe
# itself (Robocopy Files, runasti.reg, SetFileTypeAssociation.ps1).
#
# Every action here is default=off (security-lowering and destructive groups are tier=red; all others tier=amber).
# Under --apply-all and the GUI "Run everything", arbitrate.cpp guarantees curated AtlasKit actions win shared targets.
# Regenerate with: powershell -ExecutionPolicy Bypass -File build\make-elevate-conf.ps1

"@

    $fullText = $header + $sb.ToString()
    [IO.File]::WriteAllText($Out, $fullText, (New-Object System.Text.UTF8Encoding($false)))
    Write-Host ("elevate.conf: {0} group(s), {1} action(s), {2} broken external-file ref(s) skipped" -f $seenGroups.Count, $totalActions, $skippedBroken)
} finally {
    if ($tempWork -and (Test-Path $tempWork)) { Remove-Item $tempWork -Recurse -Force -ErrorAction SilentlyContinue }
}
