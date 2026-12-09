param([string]$Out = "build\win.png", [int]$W = 1180, [int]$H = 780, [string]$Class = "AtlasKitMain")
Add-Type -AssemblyName System.Drawing
Add-Type @"
using System;using System.Text;using System.Runtime.InteropServices;
public class D {
 public delegate bool EnumProc(IntPtr h, IntPtr l);
 [DllImport("user32.dll")] public static extern bool EnumWindows(EnumProc cb, IntPtr l);
 [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetClassNameW(IntPtr h, StringBuilder s, int n);
 [DllImport("user32.dll")] public static extern bool SetProcessDpiAwarenessContext(IntPtr ctx);
 [DllImport("user32.dll")] public static extern bool PrintWindow(IntPtr h, IntPtr hdc, uint f);
 [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out RECT r);
 [DllImport("user32.dll")] public static extern bool SetWindowPos(IntPtr h, IntPtr a, int x, int y, int cx, int cy, uint f);
 [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr h, int c);
 public struct RECT { public int L, T, R, B; }
 public static IntPtr ByClass(string want) {
   IntPtr found = IntPtr.Zero;
   EnumWindows((h,l) => { var sb = new StringBuilder(120); GetClassNameW(h, sb, 120);
     if (sb.ToString() == want) { found = h; return false; } return true; }, IntPtr.Zero);
   return found; }
}
"@
[D]::SetProcessDpiAwarenessContext([IntPtr](-4)) | Out-Null
$h = [D]::ByClass($Class)
if ($h -eq [IntPtr]::Zero) { throw "no window of class $Class" }
[D]::ShowWindow($h, 9) | Out-Null
[D]::SetWindowPos($h, [IntPtr]::Zero, 20, 20, $W, $H, 0x0040) | Out-Null
Start-Sleep -Milliseconds 900
$r = New-Object D+RECT
[D]::GetWindowRect($h, [ref]$r) | Out-Null
$w = $r.R - $r.L; $ht = $r.B - $r.T
$bmp = New-Object System.Drawing.Bitmap $w, $ht
$g = [System.Drawing.Graphics]::FromImage($bmp)
$hdc = $g.GetHdc()
$ok = [D]::PrintWindow($h, $hdc, 2)
$g.ReleaseHdc($hdc); $g.Dispose()
$dir = (Resolve-Path -LiteralPath (Split-Path $Out -Parent)).Path
$bmp.Save("$dir\" + (Split-Path $Out -Leaf), [System.Drawing.Imaging.ImageFormat]::Png)
$bmp.Dispose()
"printwindow=$ok size=${w}x${ht}"
