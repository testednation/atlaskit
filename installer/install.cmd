@echo off
rem AtlasKit installer - double-click this. It asks for administrator rights itself.
rem Copies the exe, the profiles and an uninstaller to Program Files, adds a Start Menu
rem shortcut and an Add/Remove Programs entry. It changes nothing on the machine: every
rem tweak still needs --apply or the GUI.
setlocal
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0AtlasKit.Install.ps1" -Action install %*
echo.
pause
