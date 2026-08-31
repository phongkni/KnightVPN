#define MyAppName "KnightVPN Client"
#define MyAppVersion "0.15.0"
#define MyAppPublisher "KnightLog"
#define MyAppExeName "KnightVPN.Client.exe"
#define MyServiceName "KnightVPNService"

[Setup]
AppId={{9D0487B4-64A0-44A7-9A85-B44FD1A4E8A4}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
DefaultDirName={autopf}\KnightVPN
DefaultGroupName=KnightVPN
DisableProgramGroupPage=yes
OutputDir=output
OutputBaseFilename=KnightVPN-Setup-{#MyAppVersion}
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
PrivilegesRequired=admin
UninstallDisplayIcon={app}\{#MyAppExeName}
SetupIconFile=..\src\KnightVPN.Client\KnightVPN.ico
SetupLogging=yes

[Files]
Source: "..\src\KnightVPN.Client\bin\Release\KnightVPN.Client.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\src\KnightVPN.Client\bin\Release\KnightVPN.Client.exe.config"; DestDir: "{app}"; Flags: ignoreversion skipifsourcedoesntexist
Source: "..\src\KnightVPN.Service\bin\Release\KnightVPN.Service.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\src\KnightVPN.Service\bin\Release\KnightVPN.Service.exe.config"; DestDir: "{app}"; Flags: ignoreversion skipifsourcedoesntexist
Source: "..\src\KnightVPN.Client\bin\Release\KnightVPN.Protocol.dll"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\src\KnightVPN.Client\bin\Release\KnightVPN.Protocol.pdb"; DestDir: "{app}"; Flags: ignoreversion skipifsourcedoesntexist
Source: "..\src\KnightVPN.Client\bin\Release\wintun.dll"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\KnightVPN Client"; Filename: "{app}\{#MyAppExeName}"
Name: "{autodesktop}\KnightVPN Client"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; GroupDescription: "Additional icons:"; Flags: unchecked

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "Launch KnightVPN Client"; Flags: nowait postinstall skipifsilent runasoriginaluser

[UninstallRun]
Filename: "{app}\{#MyAppExeName}"; Parameters: "--remove-startup"; Flags: runhidden waituntilterminated skipifdoesntexist runasoriginaluser
Filename: "{sys}\net.exe"; Parameters: "stop {#MyServiceName} /y"; Flags: runhidden waituntilterminated; RunOnceId: "StopKnightVPNService"
Filename: "{sys}\sc.exe"; Parameters: "delete {#MyServiceName}"; Flags: runhidden waituntilterminated; RunOnceId: "DeleteKnightVPNService"

[UninstallDelete]
Type: filesandordirs; Name: "{app}"

[Code]
function ServiceExists(): Boolean;
begin
  Result := RegKeyExists(HKLM, 'SYSTEM\CurrentControlSet\Services\{#MyServiceName}');
end;

procedure RunSC(const Params: String);
var
  ResultCode: Integer;
begin
  Exec(ExpandConstant('{sys}\sc.exe'), Params, '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  ResultCode: Integer;
begin
  if CurStep = ssInstall then
  begin
    if ServiceExists() then
    begin
      Exec(ExpandConstant('{sys}\net.exe'), 'stop {#MyServiceName} /y', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
      Sleep(500);
    end;
  end;

  if CurStep = ssPostInstall then
  begin
    if ServiceExists() then
      RunSC('config {#MyServiceName} binPath= \"' + ExpandConstant('{app}\KnightVPN.Service.exe') + '\" start= auto DisplayName= "KnightVPN Service"')
    else
      RunSC('create {#MyServiceName} binPath= \"' + ExpandConstant('{app}\KnightVPN.Service.exe') + '\" start= auto DisplayName= "KnightVPN Service"');

    RunSC('description {#MyServiceName} "KnightVPN privileged Kerio :4090 VPN engine"');
    RunSC('failure {#MyServiceName} reset= 86400 actions= restart/5000/restart/15000/restart/30000');
    RunSC('start {#MyServiceName}');
  end;
end;
