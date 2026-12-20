; AtlasKit Inno Setup script - the double-clickable installer for the release.
;
;   "C:\Program Files (x86)\Inno Setup 6\ISCC.exe" installer\AtlasKit.iss
;
; build\make-inno.ps1 drives this: it passes the version and the staging directory on the
; command line, so nothing here has to be kept in step by hand.
;
; Design notes, because they are deliberate and not accidents:
;
;  * The payload is the SAME staged tree the zip ships (build\dist\AtlasKit-<ver>): both exes,
;    profiles\, README.md, install.cmd, uninstall.cmd and AtlasKit.Install.ps1. One staging
;    step, so the installer and the portable zip can never drift apart.
;  * install.cmd / uninstall.cmd / AtlasKit.Install.ps1 are installed too. The Inno uninstaller
;    is the normal way out, but the scripted uninstaller stays available for anyone who wants
;    it, and AtlasKit.Install.ps1 is what writes the Add/Remove entry the portable route uses.
;  * This installer writes no service, no driver and no scheduled task, and it changes no
;    Windows setting. It copies files, makes shortcuts and registers an uninstaller. Every
;    tweak is still an explicit action inside AtlasKit.exe.
;  * %ProgramData%\AtlasKit is NOT removed on uninstall by default. The journal there is what
;    AtlasKit.exe --undo reads; deleting it would silently make every applied change
;    unrevertable. There is an opt-in task for it, off by default, and it says so.
;  * No code signing, so SmartScreen will warn on first run. That is a known limit, not a bug.

#ifndef AppVersion
  #define AppVersion "0.0.0"
#endif
#ifndef SourceDir
  #define SourceDir "..\build\dist\AtlasKit-" + AppVersion
#endif

#define AppName        "AtlasKit"
#define AppPublisher   "Shternware by Merkosoft"
#define AppExeName     "AtlasKit.exe"
#define AppDescription "Windows 11 AI removal and tweaks - Software that shines."

[Setup]
AppId={{8E4C1F62-3B7A-4D19-9A55-6C0E2F7B4A31}
AppName={#AppName}
AppVersion={#AppVersion}
AppVerName={#AppName}
AppPublisher={#AppPublisher}
VersionInfoVersion={#AppVersion}
VersionInfoProductName={#AppName}
VersionInfoDescription={#AppDescription} Setup
DefaultDirName={autopf}\{#AppName}
DefaultGroupName={#AppName}
DisableProgramGroupPage=yes
; 64-bit mode: the payload is a 64-bit exe plus a 32-bit one, and the default install root
; should be the real Program Files, not Program Files (x86).
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
; Admin is required: Program Files plus the HKLM uninstall key.
PrivilegesRequired=admin
; The setup's own icon, so the wizard and the Add/Remove entry are not the generic setup one.
; Same .ico the exe carries (res\atlas-kit.ico, built by build\make-icon.ps1).
SetupIconFile=..\res\atlas-kit.ico
OutputDir=..\build\dist
OutputBaseFilename={#AppName}-{#AppVersion}-setup
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
UninstallDisplayName={#AppName} {#AppVersion}
UninstallDisplayIcon={app}\{#AppExeName}
AllowNoIcons=yes
; Close a running AtlasKit.exe instead of half-copying over it.
CloseApplications=yes
RestartApplications=no
SetupLogging=yes

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked
Name: "purgeonuninstall"; Description: "On uninstall, also delete %ProgramData%\AtlasKit (journals and settings - this makes every applied change unrevertable)"; GroupDescription: "Uninstall:"; Flags: unchecked

[Files]
; The whole staged release tree. recursesubdirs keeps profiles\ intact, which matters: the
; exe reads profiles next to itself at runtime and they override the embedded manifest.
Source: "{#SourceDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{group}\{#AppName}"; Filename: "{app}\{#AppExeName}"; Comment: "{#AppDescription}"
Name: "{group}\{cm:UninstallProgram,{#AppName}}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#AppName}"; Filename: "{app}\{#AppExeName}"; Comment: "{#AppDescription}"; Tasks: desktopicon

[Run]
; Offer to launch, but never auto-run: the tool changes system state and the first thing a
; user should see is the window with everything unticked.
Filename: "{app}\{#AppExeName}"; Description: "{cm:LaunchProgram,{#AppName}}"; Flags: nowait postinstall skipifsilent

[Code]
// The ProgramData purge is opt-in and off by default. Doing it unconditionally would delete
// the journal that --undo depends on, which is the one thing this project promises not to do
// quietly.
procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  DataDir: String;
begin
  if CurUninstallStep = usPostUninstall then
  begin
    if WizardIsTaskSelected('purgeonuninstall') then
    begin
      DataDir := ExpandConstant('{commonappdata}\AtlasKit');
      if DirExists(DataDir) then
      begin
        DelTree(DataDir, True, True, True);
      end;
    end;
  end;
end;