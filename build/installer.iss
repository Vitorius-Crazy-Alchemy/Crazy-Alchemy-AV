; Inno Setup 6 Script for Crazy Alchemy 27
; Enterprise-Grade Windows 11 Firewall & Antivirus Installer
; Generates standalone setup.exe with Desktop Icon and System Tray Startup

#define MyAppName "Crazy Alchemy 27"
#define MyAppVersion "1.0.1"
; Persistent codename for this release and future versions
#define MyAppCodename "Brain Damage GEOS"
#define MyAppPublisher "Crazy Alchemy 27"
#define MyAppExeName "CrazyAlchemy.exe"
#define MyAppUserModelID "CrazyAlchemy27.SecuritySuite.1.0.1"

[Setup]
AppId={{E72F9A3B-4D1C-4B33-90AE-8B7C2A1E5092}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
DefaultDirName={autopf}\{#MyAppName}
DefaultGroupName={#MyAppName}
AllowNoIcons=yes
OutputDir=..\dist_installer
OutputBaseFilename=setup
SetupIconFile=..\data\icons\crazyalchemy.ico
UninstallDisplayIcon={app}\data\icons\crazyalchemy.ico
UninstallDisplayName={#MyAppName} v{#MyAppVersion}
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern
PrivilegesRequired=admin
ArchitecturesInstallIn64BitMode=x64
CloseApplications=yes
RestartApplications=no

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"
Name: "autostart"; Description: "Start Crazy Alchemy automatically on Windows startup (Silent Zero-UAC System Tray Mode)"; GroupDescription: "Startup Options"
Name: "allusers_guest_lock"; Description: "Install for all users && Guest accounts (show tray icon on all accounts and require Admin password for changes)"; GroupDescription: "Multi-User & Guest Protection"
Name: "installservice"; Description: "Register Crazy Alchemy Background Service (Enterprise Protection)"; GroupDescription: "Windows Service Configuration"; Flags: unchecked

[Files]
; Dist payload or source files (strictly exclude user/mutable runtime data directories so upgrades never lose data)
; Use compile-time preprocessor checks instead of runtime {src} checks (which resolve on end-user PCs)
#if DirExists("dist\CrazyAlchemy")
Source: "dist\CrazyAlchemy\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs; Excludes: "config.json,portable.txt,.portable,data\config\*,data\quarantine\*,data\logs\*,data\backups\*,data\HoneyTokens\*,data\plugins\*,data\fleet\*,data\signatures\*.db*,data\*.db*,data\telemetry_shield_state.json,data\blocked_ip_history.json,data\offline_scan_pending.json,data\offline_scan_results.json,data\asr_baseline.json,data\install_policy.json"
#elif DirExists("..\dist\CrazyAlchemy")
Source: "..\dist\CrazyAlchemy\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs; Excludes: "config.json,portable.txt,.portable,data\config\*,data\quarantine\*,data\logs\*,data\backups\*,data\HoneyTokens\*,data\plugins\*,data\fleet\*,data\signatures\*.db*,data\*.db*,data\telemetry_shield_state.json,data\blocked_ip_history.json,data\offline_scan_pending.json,data\offline_scan_results.json,data\asr_baseline.json,data\install_policy.json"
#else
Source: "..\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs; Excludes: ".git*,.gemini*,dist*,build*,setup.exe,build_setup_exe.bat,download_prerequisites.bat,*.spec,*.pyc,__pycache__,*\_metadata\*,*_metadata,config.json,portable.txt,.portable,data\config\*,data\quarantine\*,data\logs\*,data\backups\*,data\HoneyTokens\*,data\plugins\*,data\fleet\*,data\signatures\*.db*,data\telemetry_shield_state.json,data\blocked_ip_history.json,data\offline_scan_pending.json,data\offline_scan_results.json,data\asr_baseline.json,data\install_policy.json,data\*.db*"
#endif
; Baseline signature DBs copied only when absent so existing user-updated ThreatFox/URLhaus DBs are preserved
#if FileExists("..\data\signatures\malware_hashes.db")
Source: "..\data\signatures\malware_hashes.db"; DestDir: "{app}\data\signatures"; Flags: onlyifdoesntexist
#endif
#if FileExists("..\data\signatures\malware_domains.db")
Source: "..\data\signatures\malware_domains.db"; DestDir: "{app}\data\signatures"; Flags: onlyifdoesntexist
#endif

[InstallDelete]
; Remove previous-version shortcut titles so only "Crazy Alchemy 27" appears on Desktop & Start Menu
Type: files; Name: "{autodesktop}\Crazy Alchemy.lnk"
Type: files; Name: "{commondesktop}\Crazy Alchemy.lnk"
Type: files; Name: "{autodesktop}\Vitorius Firewall Win.lnk"
Type: files; Name: "{commondesktop}\Vitorius Firewall Win.lnk"

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; IconFilename: "{app}\data\icons\crazyalchemy.ico"; IconIndex: 0; Comment: "{#MyAppName} — Enterprise Firewall & Antivirus"; AppUserModelID: "{#MyAppUserModelID}"
Name: "{group}\Uninstall {#MyAppName}"; Filename: "{uninstallexe}"
Name: "{commondesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon and allusers_guest_lock; IconFilename: "{app}\data\icons\crazyalchemy.ico"; IconIndex: 0; Comment: "{#MyAppName} — Enterprise Firewall & Antivirus"; AppUserModelID: "{#MyAppUserModelID}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon and not allusers_guest_lock; IconFilename: "{app}\data\icons\crazyalchemy.ico"; IconIndex: 0; Comment: "{#MyAppName} — Enterprise Firewall & Antivirus"; AppUserModelID: "{#MyAppUserModelID}"

[Registry]
; Machine-wide Multi-User & Guest Protection Policy
Root: HKLM; Subkey: "SOFTWARE\CrazyAlchemy"; ValueType: dword; ValueName: "AllUsersGuestLock"; ValueData: "1"; Tasks: allusers_guest_lock; Flags: uninsdeletekey
Root: HKLM; Subkey: "SOFTWARE\CrazyAlchemy"; ValueType: dword; ValueName: "AllUsersGuestLock"; ValueData: "0"; Tasks: not allusers_guest_lock; Flags: uninsdeletekey
Root: HKLM; Subkey: "SOFTWARE\CrazyAlchemy"; ValueType: string; ValueName: "InstallLocation"; ValueData: "{app}"; Flags: uninsdeletekey
Root: HKLM; Subkey: "SOFTWARE\CrazyAlchemy"; ValueType: string; ValueName: "InstallerAdmin"; ValueData: "{username}"; Flags: uninsdeletekey
Root: HKLM; Subkey: "SOFTWARE\CrazyAlchemy"; ValueType: string; ValueName: "FleetRole"; ValueData: "{code:GetFleetRole}"; Flags: uninsdeletekey
Root: HKLM; Subkey: "SOFTWARE\CrazyAlchemy"; ValueType: dword; ValueName: "FleetPort"; ValueData: "{code:GetFleetPort}"; Flags: uninsdeletekey
Root: HKLM; Subkey: "SOFTWARE\CrazyAlchemy"; ValueType: string; ValueName: "FleetServerHost"; ValueData: "{code:GetFleetServerHost}"; Flags: uninsdeletekey
Root: HKLM; Subkey: "SOFTWARE\CrazyAlchemy"; ValueType: string; ValueName: "FleetNodeName"; ValueData: "{code:GetFleetNodeName}"; Flags: uninsdeletekey
Root: HKLM; Subkey: "SOFTWARE\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "CrazyAlchemy"; ValueData: """{app}\{#MyAppExeName}"" --minimized"; Tasks: autostart and allusers_guest_lock; Flags: uninsdeletevalue

; Windows Explorer Context Menu on Files: "Scan with Crazy Alchemy"
Root: HKCR; Subkey: "*\shell\CrazyAlchemyScan"; ValueType: string; ValueName: ""; ValueData: "Scan with Crazy Alchemy"; Flags: uninsdeletekey
Root: HKCR; Subkey: "*\shell\CrazyAlchemyScan"; ValueType: string; ValueName: "Icon"; ValueData: """{app}\data\icons\crazyalchemy.ico"""
Root: HKCR; Subkey: "*\shell\CrazyAlchemyScan\command"; ValueType: string; ValueName: ""; ValueData: """{app}\{#MyAppExeName}"" --scan ""%1"""

; Windows Explorer Context Menu on Directories: "Scan with Crazy Alchemy"
Root: HKCR; Subkey: "Directory\shell\CrazyAlchemyScan"; ValueType: string; ValueName: ""; ValueData: "Scan with Crazy Alchemy"; Flags: uninsdeletekey
Root: HKCR; Subkey: "Directory\shell\CrazyAlchemyScan"; ValueType: string; ValueName: "Icon"; ValueData: """{app}\data\icons\crazyalchemy.ico"""
Root: HKCR; Subkey: "Directory\shell\CrazyAlchemyScan\command"; ValueType: string; ValueName: ""; ValueData: """{app}\{#MyAppExeName}"" --scan ""%1"""
Root: HKCR; Subkey: "Directory\Background\shell\CrazyAlchemyScan"; ValueType: string; ValueName: ""; ValueData: "Scan with Crazy Alchemy"; Flags: uninsdeletekey dontcreatekey
Root: HKCR; Subkey: "Directory\Background\shell\CrazyAlchemyScan"; ValueType: string; ValueName: "Icon"; ValueData: """{app}\data\icons\crazyalchemy.ico"""; Flags: dontcreatekey

[Run]
; Register Windows Defender & Exploit Guard ASR exclusions before invoking CrazyAlchemy.exe
Filename: "powershell"; Parameters: "-NoProfile -NonInteractive -Command ""$d = '{code:GetEscapedAppDir}'; Add-MpPreference -ExclusionPath $d -ExclusionProcess (Join-Path $d '{#MyAppExeName}') -AttackSurfaceReductionOnlyExclusions @((Join-Path $d '{#MyAppExeName}'), (Join-Path $d '*')) -ErrorAction SilentlyContinue"""; Flags: runhidden

; Seed signatures database
Filename: "{app}\{#MyAppExeName}"; Parameters: "--offline-scan --init-only"; Flags: runhidden

; Initialize AlchemyMesh™ Deployment Role (Standalone / Server Hub / Client Agent) & Private/Domain LAN firewall rules
Filename: "{app}\{#MyAppExeName}"; Parameters: "{code:GetFleetInitArgs}"; Flags: runhidden

; Register elevated Task Scheduler entries with HighestAvailable privileges (Zero UAC Prompts)
Filename: "schtasks"; Parameters: "/create /tn ""CrazyAlchemy"" /tr ""\""{app}\{#MyAppExeName}\"""" /sc ONCE /st 00:00 /it /rl HIGHEST /f"; Flags: runhidden
Filename: "schtasks"; Parameters: "/create /tn ""CrazyAlchemyAutostart"" /tr ""\""{app}\{#MyAppExeName}\"" --minimized"" /sc ONLOGON /delay 0000:03 /it /rl HIGHEST /f"; Tasks: autostart; Flags: runhidden

; Optional Background Service Installation
Filename: "{app}\{#MyAppExeName}"; Parameters: "--service install"; Tasks: installservice; Flags: runhidden
Filename: "net"; Parameters: "start VitoriusFirewallService"; Tasks: installservice; Flags: runhidden

; Launch Application post-install via silent elevated task
Filename: "schtasks"; Parameters: "/run /tn ""CrazyAlchemy"""; Description: "{cm:LaunchProgram,{#StringChange(MyAppName, '&', '&&')}}"; Flags: nowait postinstall skipifsilent

[UninstallRun]
; Terminate running Crazy Alchemy application instances before uninstallation
Filename: "taskkill"; Parameters: "/F /IM {#MyAppExeName} /T"; Flags: runhidden
Filename: "taskkill"; Parameters: "/F /IM VitoriusFirewallWin.exe /T"; Flags: runhidden
Filename: "taskkill"; Parameters: "/F /IM vitorius_service.exe /T"; Flags: runhidden
; Run complete trace & Taskbar unpin cleanup while executable still exists (so IShellItem resolves cleanly)
Filename: "{app}\{#MyAppExeName}"; Parameters: "--uninstall --traces-only ""{app}"""; Flags: runhidden
Filename: "powershell"; Parameters: "-NoProfile -NonInteractive -Command ""$shell = New-Object -ComObject Shell.Application; $dirs = @(); Get-ChildItem 'C:\Users' -Directory -ErrorAction SilentlyContinue | ForEach-Object { $dirs += Join-Path $_.FullName 'AppData\Roaming\Microsoft\Internet Explorer\Quick Launch\User Pinned\TaskBar'; $dirs += Join-Path $_.FullName 'AppData\Roaming\Microsoft\Internet Explorer\Quick Launch\User Pinned\StartMenu'; $dirs += Join-Path $_.FullName 'AppData\Roaming\Microsoft\Internet Explorer\Quick Launch\User Pinned\ImplicitAppShortcuts'; $dirs += Join-Path $_.FullName 'AppData\Roaming\Microsoft\Internet Explorer\Quick Launch' }; foreach ($d in $dirs) { if (Test-Path $d) { Get-ChildItem $d -Filter *.lnk -Recurse -ErrorAction SilentlyContinue | ForEach-Object { try { $b = ([IO.File]::ReadAllText($_.FullName) -replace '\x00',''); if ($_.Name -match 'Crazy\s*Alchemy|Vitorius' -or $b -match 'CrazyAlchemy|Crazy\s*Alchemy|VitoriusFirewall') { $ns = $shell.Namespace($_.DirectoryName); $it = $ns.ParseName($_.Name); if ($it) { foreach ($v in $it.Verbs()) { if (($v.Name -replace '&','') -match 'Unpin from taskbar|Unpin from Start|Remove from taskbar') { $v.DoIt() } } }; Remove-Item $_.FullName -Force -ErrorAction SilentlyContinue } } catch {} } } }"""; Flags: runhidden
; Remove elevated Task Scheduler bypass entries
Filename: "schtasks"; Parameters: "/delete /tn ""CrazyAlchemy"" /f"; Flags: runhidden
Filename: "schtasks"; Parameters: "/delete /tn ""CrazyAlchemyAutostart"" /f"; Flags: runhidden
Filename: "schtasks"; Parameters: "/delete /tn ""CrazyAlchemyOfflineScan"" /f"; Flags: runhidden
Filename: "schtasks"; Parameters: "/delete /tn ""CrazyAlchemy_ElevationBypass"" /f"; Flags: runhidden
Filename: "schtasks"; Parameters: "/delete /tn ""VitoriusOfflineScan"" /f"; Flags: runhidden
Filename: "schtasks"; Parameters: "/delete /tn ""VitoriusFirewallWin"" /f"; Flags: runhidden
; Gracefully stop and unregister Windows Service if active
Filename: "net"; Parameters: "stop VitoriusFirewallService"; Flags: runhidden
Filename: "sc"; Parameters: "delete VitoriusFirewallService"; Flags: runhidden
Filename: "net"; Parameters: "stop CrazyAlchemyService"; Flags: runhidden
Filename: "sc"; Parameters: "delete CrazyAlchemyService"; Flags: runhidden
Filename: "{app}\{#MyAppExeName}"; Parameters: "--service remove"; Flags: runhidden

; Remove Crazy Alchemy managed Windows Firewall rules only (preserve existing user/enterprise rules)
Filename: "netsh"; Parameters: "advfirewall firewall delete rule name=all profile=any program=""{app}\{#MyAppExeName}"""; Flags: runhidden
Filename: "netsh"; Parameters: "advfirewall firewall delete rule name=VitoriusFW_PANIC_IN"; Flags: runhidden
Filename: "netsh"; Parameters: "advfirewall firewall delete rule name=VitoriusFW_PANIC_OUT"; Flags: runhidden
Filename: "netsh"; Parameters: "advfirewall firewall delete rule name=CrazyAlchemy_FleetServer_TCP"; Flags: runhidden
Filename: "netsh"; Parameters: "advfirewall firewall delete rule name=CrazyAlchemy_WhisperPair_UDP"; Flags: runhidden
Filename: "netsh"; Parameters: "advfirewall firewall delete rule name=CrazyAlchemy_LanRelay_TCP"; Flags: runhidden
Filename: "powershell"; Parameters: "-NoProfile -NonInteractive -Command ""Remove-NetFirewallRule -DisplayName 'VitoriusFW_*','VFW_*','CrazyAlchemy*' -ErrorAction SilentlyContinue"""; Flags: runhidden
Filename: "netsh"; Parameters: "advfirewall set allprofiles state on"; Flags: runhidden
Filename: "netsh"; Parameters: "advfirewall set allprofiles firewallpolicy blockinbound,allowoutbound"; Flags: runhidden

; Revert only Crazy Alchemy's Defender policy value (preserve pre-existing enterprise GPO/user exclusions & policies)
Filename: "reg"; Parameters: "delete ""HKLM\SOFTWARE\Policies\Microsoft\Windows Advanced Threat Protection"" /v ""ForceDefenderPassiveMode"" /f"; Flags: runhidden
Filename: "reg"; Parameters: "delete ""HKLM\SOFTWARE\Microsoft\Windows Defender"" /v ""PassiveMode"" /f"; Flags: runhidden
Filename: "powershell"; Parameters: "-NoProfile -NonInteractive -Command ""$p = (Get-MpPreference).ExclusionPath | Where-Object {{ $_ -match 'CrazyAlchemy|Crazy Alchemy|Vitorius|HoneyToken' }}; if ($p) {{ Remove-MpPreference -ExclusionPath $p -ErrorAction SilentlyContinue }}; $pr = (Get-MpPreference).ExclusionProcess | Where-Object {{ $_ -match 'CrazyAlchemy|Crazy Alchemy|Vitorius' }}; if ($pr) {{ Remove-MpPreference -ExclusionProcess $pr -ErrorAction SilentlyContinue }}; $asr = (Get-MpPreference).AttackSurfaceReductionOnlyExclusions | Where-Object {{ $_ -match 'CrazyAlchemy|Crazy Alchemy|Vitorius|HoneyToken' }}; if ($asr) {{ Remove-MpPreference -AttackSurfaceReductionOnlyExclusions $asr -ErrorAction SilentlyContinue }}; $st = Get-MpComputerStatus -ErrorAction SilentlyContinue; if ($st -and -not $st.IsTamperProtected -and -not $st.RealTimeProtectionEnabled) {{ Set-MpPreference -DisableRealtimeMonitoring $false -ErrorAction SilentlyContinue }}"""; Flags: runhidden
Filename: "ipconfig"; Parameters: "/flushdns"; Flags: runhidden
Filename: "netsh"; Parameters: "interface ip delete arpcache"; Flags: runhidden

[UninstallDelete]
Type: filesandordirs; Name: "{userappdata}\VitoriusFirewallWin"
Type: filesandordirs; Name: "{userappdata}\CrazyAlchemy"
Type: filesandordirs; Name: "{localappdata}\VitoriusFirewallWin"
Type: filesandordirs; Name: "{localappdata}\CrazyAlchemy"
Type: filesandordirs; Name: "{commonappdata}\VitoriusFirewallWin"
Type: filesandordirs; Name: "{commonappdata}\CrazyAlchemy"
Type: filesandordirs; Name: "{%USERPROFILE}\.crazyalchemy"
Type: filesandordirs; Name: "{%USERPROFILE}\.crazy_alchemy"
Type: filesandordirs; Name: "{%USERPROFILE}\.vitorius_firewall_win"
Type: files; Name: "{userappdata}\Microsoft\Internet Explorer\Quick Launch\User Pinned\TaskBar\Crazy Alchemy.lnk"
Type: files; Name: "{userappdata}\Microsoft\Internet Explorer\Quick Launch\User Pinned\TaskBar\CrazyAlchemy.lnk"
Type: files; Name: "{userappdata}\Microsoft\Internet Explorer\Quick Launch\User Pinned\TaskBar\Vitorius Firewall Win.lnk"
Type: filesandordirs; Name: "{tmp}\VitoriusFirewallWin"
Type: filesandordirs; Name: "{tmp}\vitorius_*"
Type: filesandordirs; Name: "{tmp}\CrazyAlchemy"
Type: filesandordirs; Name: "{tmp}\crazyalchemy"
Type: filesandordirs; Name: "{tmp}\crazy_alchemy"

[Code]
var
  FleetRolePage: TInputOptionWizardPage;
  FleetServerPage: TInputQueryWizardPage;
  FleetServerOptsPage: TInputOptionWizardPage;
  FleetClientPage: TInputQueryWizardPage;
  FleetClientOptsPage: TInputOptionWizardPage;
  FleetTokenTempFile: string;

procedure InitializeWizard;
begin
  FleetRolePage := CreateInputOptionPage(
    wpSelectTasks,
    'AlchemyMesh Deployment Role',
    'Choose how this Crazy Alchemy installation operates on your local network.',
    'You can also enroll, unpair, or change roles later from Settings (requires Admin password).',
    True,
    False
  );
  FleetRolePage.Add('Standalone (This PC Only — default, no LAN listener)');
  FleetRolePage.Add('Server Hub (Protect this PC + manage Crazy Alchemy LAN clients)');
  FleetRolePage.Add('Client Agent (Protect this PC + connect to a Crazy Alchemy Server)');
  FleetRolePage.SelectedValueIndex := 0;

  FleetServerPage := CreateInputQueryPage(
    FleetRolePage.ID,
    'Server Hub Network Settings',
    'Configure the LAN listening port for AlchemyMesh Server Hub.',
    'Firewall rules are automatically scoped to Private & Domain LocalSubnet profiles only.'
  );
  FleetServerPage.Add('Fleet Hub TCP Port (1-65535):', False);
  FleetServerPage.Values[0] := '49400';

  FleetServerOptsPage := CreateInputOptionPage(
    FleetServerPage.ID,
    'Server Hub Options',
    'Select optional LAN discovery and service settings.',
    'Recommended for always-on Server Hubs.',
    False,
    False
  );
  FleetServerOptsPage.Add('Enable WhisperPair UDP multicast LAN discovery (port 49401)');
  FleetServerOptsPage.Values[0] := True;

  FleetClientPage := CreateInputQueryPage(
    FleetRolePage.ID,
    'Client Agent Pairing Settings',
    'Connect this PC to your Crazy Alchemy Server Hub (optional — can pair later in the app).',
    'The enrollment token is transferred via a temporary file and immediately erased after setup.'
  );
  FleetClientPage.Add('Server IP or Hostname (blank to pair later):', False);
  FleetClientPage.Add('Server TCP Port (1-65535):', False);
  FleetClientPage.Add('Client Display Name:', False);
  FleetClientPage.Add('Enrollment Token (optional):', True);
  FleetClientPage.Values[0] := '';
  FleetClientPage.Values[1] := '49400';
  FleetClientPage.Values[2] := ExpandConstant('{computername}');
  FleetClientPage.Values[3] := '';

  FleetClientOptsPage := CreateInputOptionPage(
    FleetClientPage.ID,
    'Client Agent Options',
    'Configure LAN peer sync and local override lock.',
    'Both options can be adjusted later in Settings.',
    False,
    False
  );
  FleetClientOptsPage.Add('Allow LanRelay peer-assisted signature chunk sharing (signed chunks only)');
  FleetClientOptsPage.Add('Enable Managed Lock (require Admin password for local overrides)');
  FleetClientOptsPage.Values[0] := True;
  FleetClientOptsPage.Values[1] := False;
end;

function ShouldSkipPage(PageID: Integer): Boolean;
begin
  Result := False;
  if (PageID = FleetServerPage.ID) or (PageID = FleetServerOptsPage.ID) then
    Result := (FleetRolePage.SelectedValueIndex <> 1)
  else if (PageID = FleetClientPage.ID) or (PageID = FleetClientOptsPage.ID) then
    Result := (FleetRolePage.SelectedValueIndex <> 2);
end;

function IsValidPortStr(S: string): Boolean;
var
  P: Integer;
begin
  P := StrToIntDef(Trim(S), -1);
  Result := (P >= 1) and (P <= 65535);
end;

function NextButtonClick(CurPageID: Integer): Boolean;
begin
  Result := True;
  if CurPageID = FleetServerPage.ID then
  begin
    if not IsValidPortStr(FleetServerPage.Values[0]) then
    begin
      MsgBox('Please enter a valid TCP port between 1 and 65535.', mbError, MB_OK);
      Result := False;
    end;
  end
  else if CurPageID = FleetClientPage.ID then
  begin
    if not IsValidPortStr(FleetClientPage.Values[1]) then
    begin
      MsgBox('Please enter a valid Server TCP port between 1 and 65535.', mbError, MB_OK);
      Result := False;
    end;
  end;
end;

function GetFleetRole(Param: string): string;
begin
  if FleetRolePage.SelectedValueIndex = 1 then
    Result := 'server'
  else if FleetRolePage.SelectedValueIndex = 2 then
    Result := 'client'
  else
    Result := 'standalone';
end;

function GetFleetPort(Param: string): string;
begin
  if FleetRolePage.SelectedValueIndex = 1 then
    Result := IntToStr(StrToIntDef(Trim(FleetServerPage.Values[0]), 49400))
  else if FleetRolePage.SelectedValueIndex = 2 then
    Result := IntToStr(StrToIntDef(Trim(FleetClientPage.Values[1]), 49400))
  else
    Result := '49400';
end;

function StripQuotesAndCtrl(S: string): string;
begin
  Result := Trim(S);
  StringChangeEx(Result, '"', '', True);
  StringChangeEx(Result, '''', '', True);
  StringChangeEx(Result, #13, '', True);
  StringChangeEx(Result, #10, '', True);
  while (Length(Result) > 0) and (Result[Length(Result)] = '\') do
    Delete(Result, Length(Result), 1);
end;

function GetEscapedAppDir(Param: string): string;
begin
  Result := ExpandConstant('{app}');
  StringChangeEx(Result, '''', '''''', True);
end;

function GetFleetServerHost(Param: string): string;
begin
  if FleetRolePage.SelectedValueIndex = 2 then
    Result := StripQuotesAndCtrl(FleetClientPage.Values[0])
  else
    Result := '';
end;

function GetFleetNodeName(Param: string): string;
begin
  if FleetRolePage.SelectedValueIndex = 2 then
    Result := StripQuotesAndCtrl(FleetClientPage.Values[2])
  else
    Result := ExpandConstant('{computername}');
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  Tok: string;
begin
  if (CurStep = ssInstall) and (FleetRolePage.SelectedValueIndex = 2) then
  begin
    Tok := Trim(FleetClientPage.Values[3]);
    if Tok <> '' then
    begin
      FleetTokenTempFile := ExpandConstant('{tmp}\ca_enroll_tok.tmp');
      SaveStringToFile(FleetTokenTempFile, Tok, False);
    end;
  end;
end;

function GetFleetInitArgs(Param: string): string;
var
  RoleStr: string;
begin
  RoleStr := GetFleetRole('');
  Result := '--fleet-init --role ' + RoleStr + ' --fleet-port ' + GetFleetPort('');
  if RoleStr = 'server' then
  begin
    if not FleetServerOptsPage.Values[0] then
      Result := Result + ' --no-discovery';
  end
  else if RoleStr = 'client' then
  begin
    if GetFleetServerHost('') <> '' then
      Result := Result + ' --server-host "' + GetFleetServerHost('') + '"';
    if GetFleetNodeName('') <> '' then
      Result := Result + ' --node-name "' + GetFleetNodeName('') + '"';
    if FleetTokenTempFile <> '' then
      Result := Result + ' --enroll-token-file "' + FleetTokenTempFile + '"';
    if not FleetClientOptsPage.Values[0] then
      Result := Result + ' --no-lan-relay';
    if FleetClientOptsPage.Values[1] then
      Result := Result + ' --managed-lock';
  end;
end;
