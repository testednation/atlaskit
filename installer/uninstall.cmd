@echo off
rem AtlasKit uninstaller - double-click this. It asks for administrator rights itself.
rem Removes the program, the shortcuts and the Add/Remove Programs entry.
rem Journals and settings in %ProgramData%\AtlasKit are KEPT on purpose: the journal is the
rem product, and --undo needs it. Pass -Purge to delete them too:
rem     uninstall.cmd -Purge
rem Registry/profile changes AtlasKit applied are not reverted here - use "AtlasKit --undo".
setlocal
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0AtlasKit.Install.ps1" -Action uninstall %*
echo.
pause
