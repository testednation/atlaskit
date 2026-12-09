# make-icon.ps1 - build res\atlas-kit.ico from res\atlas-kit.png
#
#   powershell -NoProfile -ExecutionPolicy Bypass -File build\make-icon.ps1
#
# Re-runnable: the .ico is always derived from the PNG, so re-rendering the artwork only means
# replacing res\atlas-kit.png and running this again. No external tool: System.Drawing (GDI+,
# part of Windows PowerShell 5.1) does the resampling, and the ICO container is assembled here.
#
# Sizes: 16, 24, 32, 48, 64, 128, 256 - the set Windows actually asks for (title bar, taskbar,
# Alt-Tab, shell small/large views, Installer/Inno). 256 is stored with width/height 0, which
# is how the format spells that size.
#
# Payloads are 32-bit DIBs (BITMAPINFOHEADER + bottom-up BGRA + AND mask), not PNG-in-ICO:
# every consumer that matters here (windres, Inno Setup's SetupIconFile, the shell) reads DIB
# entries without argument, and a 256 DIB costs ~256 KB, which is nothing next to the exe.
param(
    [string]$Source = (Join-Path $PSScriptRoot "..\res\atlas-kit.png"),
    [string]$Out    = (Join-Path $PSScriptRoot "..\res\atlas-kit.ico"),
    [int[]]$Sizes   = @(16, 24, 32, 48, 64, 128, 256)
)

$ErrorActionPreference = "Stop"
Add-Type -AssemblyName System.Drawing

$Source = (Resolve-Path -LiteralPath $Source).Path
$Out = [System.IO.Path]::GetFullPath($Out)

# One icon entry: BITMAPINFOHEADER (40 bytes), XOR bitmap bottom-up, then the AND mask.
# The alpha channel carries the shape, so the mask is all zeros; it still has to be present and
# row-padded to 4 bytes or Explorer misreads the following entries.
function New-DibPayload([System.Drawing.Bitmap]$bmp) {
    $w = $bmp.Width
    $h = $bmp.Height
    $rect = New-Object System.Drawing.Rectangle 0, 0, $w, $h
    $data = $bmp.LockBits($rect, [System.Drawing.Imaging.ImageLockMode]::ReadOnly,
                          [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
    $stride = $data.Stride
    $pixels = New-Object byte[] ($stride * $h)
    [System.Runtime.InteropServices.Marshal]::Copy($data.Scan0, $pixels, 0, $pixels.Length)
    $bmp.UnlockBits($data)

    $maskStride = [int](([math]::Floor(($w + 31) / 32)) * 4)
    $xorBytes = $w * $h * 4
    $maskBytes = $maskStride * $h

    $ms = New-Object System.IO.MemoryStream
    $bw = New-Object System.IO.BinaryWriter $ms
    $bw.Write([int]40)              # biSize
    $bw.Write([int]$w)              # biWidth
    $bw.Write([int]($h * 2))        # biHeight: XOR + AND stacked
    $bw.Write([int16]1)             # biPlanes
    $bw.Write([int16]32)            # biBitCount
    $bw.Write([int]0)               # biCompression = BI_RGB
    $bw.Write([int]$xorBytes)       # biSizeImage
    $bw.Write([int]0); $bw.Write([int]0)   # pixels per metre
    $bw.Write([int]0); $bw.Write([int]0)   # palette
    for ($y = $h - 1; $y -ge 0; $y--) { $bw.Write($pixels, $y * $stride, $w * 4) }
    $bw.Write((New-Object byte[] $maskBytes))
    $bw.Flush()
    $payload = $ms.ToArray()
    $bw.Dispose()
    $ms.Dispose()
    return , $payload
}

$src = [System.Drawing.Bitmap]::FromFile($Source)
Write-Host "source $Source ($($src.Width)x$($src.Height))"

$payloads = @()
foreach ($size in $Sizes) {
    $bmp = New-Object System.Drawing.Bitmap $size, $size, ([System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.Clear([System.Drawing.Color]::Transparent)
    $g.InterpolationMode = [System.Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
    $g.PixelOffsetMode = [System.Drawing.Drawing2D.PixelOffsetMode]::HighQuality
    $g.CompositingQuality = [System.Drawing.Drawing2D.CompositingQuality]::HighQuality
    $g.DrawImage($src, (New-Object System.Drawing.Rectangle 0, 0, $size, $size))
    $g.Dispose()
    $payloads += , (New-DibPayload $bmp)
    $bmp.Dispose()
    Write-Host ("  {0,3}x{0,-3}  {1} bytes" -f $size, $payloads[-1].Length)
}
$src.Dispose()

# ICONDIR + ICONDIRENTRY[] + payloads
$ms = New-Object System.IO.MemoryStream
$bw = New-Object System.IO.BinaryWriter $ms
$bw.Write([int16]0)                # reserved
$bw.Write([int16]1)                # type 1 = icon
$bw.Write([int16]$Sizes.Count)
$offset = 6 + 16 * $Sizes.Count
for ($i = 0; $i -lt $Sizes.Count; $i++) {
    $dim = if ($Sizes[$i] -ge 256) { 0 } else { $Sizes[$i] }   # 256 is spelled 0
    $bw.Write([byte]$dim)          # width
    $bw.Write([byte]$dim)          # height
    $bw.Write([byte]0)             # palette colours
    $bw.Write([byte]0)             # reserved
    $bw.Write([int16]1)            # planes
    $bw.Write([int16]32)           # bits per pixel
    $bw.Write([int]$payloads[$i].Length)
    $bw.Write([int]$offset)
    $offset += $payloads[$i].Length
}
foreach ($p in $payloads) { $bw.Write($p) }
$bw.Flush()
[System.IO.File]::WriteAllBytes($Out, $ms.ToArray())
$bw.Dispose()
$ms.Dispose()

Write-Host "icon: $Out ($((Get-Item -LiteralPath $Out).Length) bytes; $($Sizes -join ', ') px)"
