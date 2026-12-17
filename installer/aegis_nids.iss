; Inno Setup script for AEGIS NIDS Windows Installer
#define MyAppName "AEGIS NIDS"
#define MyAppVersion "2.0.0"
#define MyAppExeName "AEGIS_NIDS.exe"

[Setup]
AppName={#MyAppName}
AppVersion={#MyAppVersion}
DefaultDirName={autopf}\AEGIS_NIDS
DefaultGroupName={#MyAppName}
OutputDir=dist\installer
OutputBaseFilename=AEGIS_NIDS_Setup_{#MyAppVersion}
Compression=lzma2
SolidCompression=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible

[Files]
Source: "dist\AEGIS_NIDS\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{group}\AEGIS NIDS"; Filename: "{app}\{#MyAppExeName}"
Name: "{commondesktop}\AEGIS NIDS"; Filename: "{app}\{#MyAppExeName}"

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "Launch AEGIS NIDS"; Flags: nowait postinstall skipifsilent

[Code]
function InitializeSetup(): Boolean;
var
  ErrCode: Integer;
begin
  Result := True;
  if not FileExists(ExpandConstant('{sys}\Npcap\wpcap.dll')) and not FileExists(ExpandConstant('{sys}\wpcap.dll')) then
  begin
    if MsgBox(
      'Npcap was not detected on this system. Npcap is required for full live packet capture (App Connection Watch still works without it).' + #13#10#13#10 +
      'Open https://npcap.com to download Npcap now?',
      mbConfirmation, MB_YESNO) = IDYES then
    begin
      ShellExec('open', 'https://npcap.com/', '', '', SW_SHOWNORMAL, ewNoWait, ErrCode);
    end;
  end;
end;
