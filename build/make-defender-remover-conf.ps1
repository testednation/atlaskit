# Turns the registry files that Defender Remover 13 ships (build\defender-remover\*.reg, already
# unpacked from its launcher) into profiles\defender-remover.conf. Re-runnable:
#
#   powershell -File build\make-defender-remover-conf.ps1
#
# The .reg files are the tool's own tweak list: policy keys, service key removals, shell
# associations. Everything is emitted as tier=red, default=off and boot=safe, because that is
# what it is - removing the platform's security product, not a performance tweak.
param(
    [string]$Dir = (Join-Path $PSScriptRoot 'defender-remover'),
    [string]$Out = (Join-Path (Split-Path $PSScriptRoot -Parent) 'profiles\defender-remover.conf')
)

$hive = @{
    'HKEY_LOCAL_MACHINE'  = 'HKLM'
    'HKEY_CURRENT_USER'   = 'HKCU'
    'HKEY_CLASSES_ROOT'   = 'HKCR'
    'HKEY_USERS'          = 'HKU'
    'HKEY_CURRENT_CONFIG' = 'HKCC'
}

function Convert-Key([string]$k) {
    foreach ($h in $hive.Keys) {
        if ($k.StartsWith($h, [StringComparison]::OrdinalIgnoreCase)) {
            return $hive[$h] + $k.Substring($h.Length)
        }
    }
    return $null
}

function Slug([string]$s) {
    ($s -replace '[^A-Za-z0-9]+', '-').Trim('-').ToLowerInvariant()
}

$files = Get-ChildItem $Dir -Recurse -Filter *.reg | Sort-Object FullName
$sb = New-Object System.Text.StringBuilder
$total = 0; $keys = 0; $skippedUnknown = 0

[void]$sb.AppendLine(@'
# Defender Remover 13 catalogue, converted from the payload its launcher carries
# (build\defender-remover: the .reg files, files_removal.bat and RemoveSecHealthApp.ps1).
# Every action quotes the source line in why=.
#
# All of the tool's steps are here: the registry imports, the four program folders
# files_removal.bat removes, the three SmartScreen binaries it deletes after killing their
# processes, and the Windows Security app it deprovisions and uninstalls. Service removal arrives
# through the .reg files that delete the HKLM\SYSTEM\CurrentControlSet\Services\* keys - the
# launcher never calls `sc delete`.
#
# The engine's rules still apply: a path outside the deletion allow-list is refused, and so is
# anything boot-critical. The Defender folders and the three SmartScreen files are the only
# additions to that list, so this profile cannot reach the rest of Program Files or System32.
#
# The original runs these steps as SYSTEM through PowerRun.exe; AtlasKit runs them as the elevated
# user and only takes ownership when access is denied, so Defender's self-protection can still
# refuse a folder the original would have removed.
#
# A key removal is journaled but NOT restorable: the journal records that the key went, not what
# was inside it, so --undo reports it as irreversible. Likewise a removed folder comes back empty
# and an uninstalled appx does not return. That is why every action here is red.
#
# Everything is tier=red and default=off: this is the security product being removed, not a
# speed tweak. Read a why= before ticking a group. Paths say %PROGRAMFILES64% for the real 64-bit
# tree, because %PROGRAMFILES% is the 32-bit view in the 32-bit build.

'@)

foreach ($f in $files) {
    $rel = $f.FullName.Substring($Dir.Length + 1) -replace '\\', '/'
    $slug = Slug([System.IO.Path]::GetFileNameWithoutExtension($f.Name))
    if (-not $slug) { $slug = 'reg' }
    $group = "dr.$slug"
    $text = [System.IO.File]::ReadAllText($f.FullName)
    $raw = $text -split "`r?`n"

    $block = New-Object System.Text.StringBuilder
    $n = 0
    $current = $null
    [void]$block.AppendLine("[group $group]")
    [void]$block.AppendLine("title=$($f.BaseName) (Defender Remover 13)")
    [void]$block.AppendLine("desc=Converted from $rel in Defender Remover 13. Every line here is that file's own content.")
    [void]$block.AppendLine('')

    for ($i = 0; $i -lt $raw.Count; $i++) {
        $line = $raw[$i].Trim()
        if ($line -eq '' -or $line.StartsWith(';')) { continue }
        if ($line -match '^(Windows Registry Editor|REGEDIT4)') { continue }

        if ($line.StartsWith('[') -and $line.EndsWith(']')) {
            $key = $line.Substring(1, $line.Length - 2)
            if ($key.StartsWith('-')) {
                $full = Convert-Key $key.Substring(1)
                if (-not $full) { $skippedUnknown++; continue }
                $n++
                [void]$block.AppendLine("[action $group.$n]")
                [void]$block.AppendLine('kind=regkey')
                [void]$block.AppendLine("group=$group")
                [void]$block.AppendLine("title=delete key $full")
                [void]$block.AppendLine("why=Defender Remover 13: [-$($key.Substring(1))]")
                [void]$block.AppendLine("path=$full")
                [void]$block.AppendLine('type=delete')
                [void]$block.AppendLine('tier=red')
                [void]$block.AppendLine('boot=safe')
                [void]$block.AppendLine('default=off')
                [void]$block.AppendLine('')
                $total++; $keys++
            } else {
                $current = Convert-Key $key
                if (-not $current) { $skippedUnknown++ }
            }
            continue
        }

        if (-not $current) { continue }
        if ($line.StartsWith('@=')) {
            # A key's default (unnamed) value. RegSetValueExW takes an empty name for it, so this
            # is a normal write with value= left empty.
            $name = ''
            $value = $line.Substring(2)
        } elseif ($line.StartsWith('"')) {
            $close = $line.IndexOf('"', 1)
            if ($close -lt 0) { continue }
            $name = $line.Substring(1, $close - 1)
            $rest = $line.Substring($close + 1)
            if (-not $rest.StartsWith('=')) { continue }
            $value = $rest.Substring(1)
        } else {
            continue
        }

        # A hex value can continue on the next line with a trailing backslash.
        while ($value.EndsWith('\') -and ($i + 1) -lt $raw.Count) {
            $i++
            $value = $value.Substring(0, $value.Length - 1) + $raw[$i].Trim()
        }

        $type = 'sz'; $data = $null; $verify = $null
        if ($value -eq '-') {
            $type = 'delete'
        } elseif ($value -match '^dword:([0-9a-fA-F]{1,8})$') {
            $type = 'dword'
            $data = [Convert]::ToUInt32($Matches[1], 16).ToString()
            # No verify= here on purpose. These are one-way removals that nobody applies by
            # default; a verify= makes --snapshot and the daily --drift-check report every
            # unapplied action as drift (105 phantom mismatches), which silences the signal.
        } elseif ($value -match '^hex\(b\):(.*)$') {
            # REG_QWORD, which regedit exports as little-endian bytes.
            $type = 'qword'
            $bytes = ($Matches[1] -replace '\s', '') -split ',' | Where-Object { $_ -ne '' }
            [UInt64]$q = 0
            for ($b = [Math]::Min($bytes.Count, 8) - 1; $b -ge 0; $b--) {
                $q = ($q -shl 8) -bor [Convert]::ToUInt32($bytes[$b], 16)
            }
            $data = $q.ToString()
        } elseif ($value -match '^hex:(.*)$') {
            $type = 'binary'
            $hex = ($Matches[1] -replace '\s', '') -replace ',+$', ''
            if (-not $hex) { continue }
            $data = "hex:$hex"
        } elseif ($value.StartsWith('"') -and $value.EndsWith('"') -and $value.Length -ge 2) {
            $type = 'sz'
            $data = $value.Substring(1, $value.Length - 2) -replace '\\\\', '\' -replace '\\"', '"'
            if ($data -eq '') { $data = '' }   # an empty REG_SZ is still a write
        } else {
            $skippedUnknown++
            continue
        }

        $n++
        [void]$block.AppendLine("[action $group.$n]")
        [void]$block.AppendLine('kind=reg')
        [void]$block.AppendLine("group=$group")
        $label = if ($name -eq '') { '(default)' } else { $name }
        $shown = if ($type -eq 'delete') { "delete value $label" } else { "$label = $data" }
        if ($shown.Length -gt 90) { $shown = $shown.Substring(0, 87) + '...' }
        [void]$block.AppendLine("title=$shown")
        [void]$block.AppendLine("why=Defender Remover 13: $line")
        [void]$block.AppendLine("path=$current")
        [void]$block.AppendLine("value=$name")
        [void]$block.AppendLine("type=$type")
        if ($null -ne $data) { [void]$block.AppendLine("data=$data") }
        [void]$block.AppendLine('tier=red')
        [void]$block.AppendLine('boot=safe')
        [void]$block.AppendLine('default=off')
        if ($verify) { [void]$block.AppendLine($verify) }   # currently never set; kept for clarity
        [void]$block.AppendLine('')
        $total++
    }

    if ($n -gt 0) { [void]$sb.AppendLine($block.ToString()) }
}

# --- the launcher's non-registry half -------------------------------------------------------
# Script_Run.ps1/.cmd run three more steps after the .reg imports: files_removal.bat deletes four
# Defender folders, the same script deletes three SmartScreen binaries after killing their
# processes, and RemoveSecHealthApp.ps1 deprovisions and uninstalls the Windows Security app.
# They become real actions (dir/file/proc/appx) so preview, the journal and the undo rules apply,
# instead of hiding rd/taskkill inside a run= action.
function New-Action([string]$group, [string]$id, [string]$kind, [string]$title, [string]$why,
                    [string[]]$fields) {
    $a = New-Object System.Text.StringBuilder
    [void]$a.AppendLine("[action $group.$id]")
    [void]$a.AppendLine("kind=$kind")
    [void]$a.AppendLine("group=$group")
    [void]$a.AppendLine("title=$title")
    [void]$a.AppendLine("why=$why")
    foreach ($f in $fields) { [void]$a.AppendLine($f) }
    [void]$a.AppendLine('tier=red')
    [void]$a.AppendLine('boot=safe')
    [void]$a.AppendLine('default=off')
    [void]$a.AppendLine('')
    $a.ToString()
}

$extra = 0
$non = New-Object System.Text.StringBuilder
[void]$non.AppendLine('[group dr.remove-files]')
[void]$non.AppendLine('title=Remove the Defender program folders (Defender Remover 13)')
[void]$non.AppendLine('desc=Converted from files_removal.bat. The tool takes ownership of each folder before deleting it; AtlasKit does the same when access is denied. The folder is journalled, its contents are not restorable.')
[void]$non.AppendLine('')
$folders = @(
    @('programdata',       '%PROGRAMDATA%\Microsoft\Windows Defender',                   'C:\ProgramData\Microsoft\Windows Defender'),
    # %PROGRAMFILES64%, not %PROGRAMFILES%: a 32-bit build expands the latter to Program Files
    # (x86), which would aim these two at the wrong folder. The token resolves to the real 64-bit
    # tree on any drive.
    @('program-files',     '%PROGRAMFILES64%\Windows Defender',                            'C:\Program Files\Windows Defender'),
    @('program-files-x86', '%PROGRAMFILES(X86)%\Windows Defender',                          'C:\Program Files (x86)\Windows Defender'),
    @('atp',               '%PROGRAMFILES64%\Windows Defender Advanced Threat Protection', 'C:\Program Files\Windows Defender Advanced Threat Protection'))
foreach ($f in $folders) {
    [void]$non.Append((New-Action 'dr.remove-files' $f[0] 'dir' "delete $($f[2])" "Defender Remover 13: files_removal.bat - rd /s /q `"$($f[2])`"" @("path=$($f[1])")))
    $extra++
}

[void]$non.AppendLine('[group dr.remove-smartscreen]')
[void]$non.AppendLine('title=Remove SmartScreen (Defender Remover 13)')
[void]$non.AppendLine('desc=Converted from Script_Run.ps1: it stops the two processes that hold the binaries, then deletes smartscreen.exe and its two DLLs from System32. Undo cannot put the files back.')
[void]$non.AppendLine('')
foreach ($k in @(@('smartscreen', 'smartscreen.exe'), @('sechealthui', 'SecHealthUI.exe'))) {
    [void]$non.Append((New-Action 'dr.remove-smartscreen' $k[0] 'proc' "terminate $($k[1])" "Defender Remover 13: Script_Run.ps1 - Stop-Process -Name $($k[0]) -Force" @("proc=$($k[1])")))
    $extra++
}
foreach ($f in @(@('smartscreen-exe', 'smartscreen.exe'), @('smartscreen-dll', 'smartscreen.dll'), @('smartscreenps-dll', 'smartscreenps.dll'))) {
    [void]$non.Append((New-Action 'dr.remove-smartscreen' $f[0] 'file' "delete %WINDIR%\System32\$($f[1])" "Defender Remover 13: Script_Run.ps1 - del /f /q `"%windir%\System32\$($f[1])`"" @("path=%WINDIR%\System32\$($f[1])")))
    $extra++
}

[void]$non.AppendLine('[group dr.remove-security-app]')
[void]$non.AppendLine('title=Remove the Windows Security app (Defender Remover 13)')
[void]$non.AppendLine('desc=Converted from RemoveSecHealthApp.ps1: deprovision SecHealthUI so it does not come back on a new profile, then uninstall it for all users.')
[void]$non.AppendLine('')
# match= takes a glob, so the vendor's *SecHealthUI* has to keep its wildcards: without them
# only a package named exactly "SecHealthUI" would match (none is).
[void]$non.Append((New-Action 'dr.remove-security-app' 'provisioned' 'appxprov' 'deprovision SecHealthUI' 'Defender Remover 13: RemoveSecHealthApp.ps1 - remove-appxprovisionedpackage -packagename *SecHealthUI*' @('match=*SecHealthUI*')))
$extra++
[void]$non.Append((New-Action 'dr.remove-security-app' 'installed' 'appx' 'uninstall SecHealthUI' 'Defender Remover 13: RemoveSecHealthApp.ps1 - remove-appxpackage -package *SecHealthUI* -allusers' @('match=*SecHealthUI*')))
$extra++

[void]$sb.AppendLine($non.ToString())
$total += $extra

[System.IO.File]::WriteAllText($Out, $sb.ToString(), (New-Object System.Text.UTF8Encoding($false)))
Write-Host ("defender-remover.conf: {0} action(s) - {1} from {2} .reg file(s) ({3} key removals) + {4} file/process/appx step(s); {5} unparsed line(s)" -f `
    $total, ($total - $extra), $files.Count, $keys, $extra, $skippedUnknown)
