param([string]$Out = "build\screen.png")
Add-Type -AssemblyName System.Windows.Forms, System.Drawing
Add-Type @"
using System;using System.Text;using System.Runtime.InteropServices;using System.Collections.Generic;
public class WM {
 public delegate bool EnumProc(IntPtr h, IntPtr l);
 [DllImport("user32.dll")] public static extern bool EnumWindows(EnumProc cb, IntPtr l);
 [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
 [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr h);
 [DllImport("user32.dll")] public static extern int GetWindowTextLength(IntPtr h);
 [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr h, int c);
 [DllImport("user32.dll")] public static extern bool SetWindowPos(IntPtr h, IntPtr a, int x, int y, int cx, int cy, uint f);
 [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr h);
 public static List<IntPtr> Others(uint keep) {
   var res = new List<IntPtr>();
   EnumWindows((h,l) => { uint p; GetWindowThreadProcessId(h, out p);
     if (p != keep && IsWindowVisible(h) && GetWindowTextLength(h) > 0) res.Add(h);
     return true; }, IntPtr.Zero);
   return res; }
}
"@
$p = Get-Process AtlasKit -ErrorAction Stop | Select-Object -First 1
$h = $p.MainWindowHandle
$others = [WM]::Others([uint32]$p.Id)
foreach ($o in $others) { [WM]::ShowWindow($o, 6) | Out-Null }   # SW_MINIMIZE
[WM]::SetWindowPos($h, [IntPtr]::Zero, 0, 0, 0, 0, 0x0001 -bor 0x0040) | Out-Null
[WM]::SetForegroundWindow($h) | Out-Null
Start-Sleep -Milliseconds 1500
$b = [System.Windows.Forms.Screen]::PrimaryScreen.Bounds
$bmp = New-Object System.Drawing.Bitmap $b.Width, $b.Height
$g = [System.Drawing.Graphics]::FromImage($bmp)
$g.CopyFromScreen(0, 0, 0, 0, $bmp.Size)
$dir = (Resolve-Path -LiteralPath (Split-Path $Out -Parent)).Path
$bmp.Save("$dir\" + (Split-Path $Out -Leaf), [System.Drawing.Imaging.ImageFormat]::Png)
$g.Dispose(); $bmp.Dispose()
foreach ($o in $others) { [WM]::ShowWindow($o, 9) | Out-Null }
"saved $Out ($($others.Count) windows minimised then restored)"
