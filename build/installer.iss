; Inno Setup 6 Script for Crazy Alchemy
; Enterprise-Grade Windows 11 Firewall & Antivirus Installer
; Generates standalone setup.exe with Desktop Icon and System Tray Startup

#define MyAppName "Crazy Alchemy"
#define MyAppVersion "3.6.3"
#define MyAppCodename "LadyZi"
#define MyAppPublisher "Crazy Alchemy"
#define MyAppExeName "CrazyAlchemy.exe"
#define MyAppUserModelID "CrazyAlchemy.SecuritySuite.3.6.3"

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
Source: "..\dist\CrazyAlchemy\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs; Excludes: "config.json,portable.txt,.portable,data\config\*,data\quarantine\*,data\logs\*,data\backups\*,data\HoneyTokens\*,data\plugins\*,data\signatures\*.db*,data\*.db*,data\telemetry_shield_state.json,data\blocked_ip_history.json,data\offline_scan_pending.json,data\offline_scan_results.json,data\asr_baseline.json,data\install_policy.json"; Check: DirExists(ExpandConstant('{src}\..\dist\CrazyAlchemy'))
Source: "..\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs; Excludes: ".git*,.gemini*,dist*,build*,build_setup_exe.bat,download_prerequisites.bat,*.spec,*.pyc,__pycache__,*\_metadata\*,*_metadata,config.json,portable.txt,.portable,data\config\*,data\quarantine\*,data\logs\*,data\backups\*,data\HoneyTokens\*,data\plugins\*,data\signatures\*.db*,data\telemetry_shield_state.json,data\blocked_ip_history.json,data\offline_scan_pending.json,data\offline_scan_results.json,data\asr_baseline.json,data\install_policy.json,data\*.db*"
; Baseline signature DBs copied only when absent so existing user-updated ThreatFox/URLhaus DBs are preserved
Source: "..\data\signatures\malware_hashes.db"; DestDir: "{app}\data\signatures"; Flags: onlyifdoesntexist; Check: FileExists(ExpandConstant('{src}\..\data\signatures\malware_hashes.db'))
Source: "..\data\signatures\malware_domains.db"; DestDir: "{app}\data\signatures"; Flags: onlyifdoesntexist; Check: FileExists(ExpandConstant('{src}\..\data\signatures\malware_domains.db'))

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; IconFilename: "{app}\data\icons\crazyalchemy.ico"; AppUserModelID: "{#MyAppUserModelID}"
Name: "{group}\Uninstall {#MyAppName}"; Filename: "{uninstallexe}"
Name: "{commondesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon and allusers_guest_lock; IconFilename: "{app}\data\icons\crazyalchemy.ico"; AppUserModelID: "{#MyAppUserModelID}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon and not allusers_guest_lock; IconFilename: "{app}\data\icons\crazyalchemy.ico"; AppUserModelID: "{#MyAppUserModelID}"

[Registry]
; Machine-wide Multi-User & Guest Protection Policy
Root: HKLM; Subkey: "SOFTWARE\CrazyAlchemy"; ValueType: dword; ValueName: "AllUsersGuestLock"; ValueData: "1"; Tasks: allusers_guest_lock; Flags: uninsdeletekey
Root: HKLM; Subkey: "SOFTWARE\CrazyAlchemy"; ValueType: dword; ValueName: "AllUsersGuestLock"; ValueData: "0"; Tasks: not allusers_guest_lock; Flags: uninsdeletekey
Root: HKLM; Subkey: "SOFTWARE\CrazyAlchemy"; ValueType: string; ValueName: "InstallLocation"; ValueData: "{app}"; Flags: uninsdeletekey
Root: HKLM; Subkey: "SOFTWARE\CrazyAlchemy"; ValueType: string; ValueName: "InstallerAdmin"; ValueData: "{username}"; Flags: uninsdeletekey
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
Filename: "powershell"; Parameters: "-NoProfile -NonInteractive -Command ""Add-MpPreference -ExclusionPath '{app}' -ExclusionProcess '{app}\{#MyAppExeName}' -AttackSurfaceReductionOnlyExclusions @('{app}\{#MyAppExeName}','{app}\*') -ErrorAction SilentlyContinue"""; Flags: runhidden

; Seed signatures database
Filename: "{app}\{#MyAppExeName}"; Parameters: "--offline-scan --init-only"; Flags: runhidden

; Register elevated Task Scheduler entries with HighestAvailable privileges (Zero UAC Prompts)
Filename: "schtasks"; Parameters: "/create /tn ""CrazyAlchemy"" /tr ""{app}\{#MyAppExeName}"" /sc ONCE /st 00:00 /it /rl HIGHEST /f"; Flags: runhidden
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
Filename: "powershell"; Parameters: "-NoProfile -NonInteractive -Command ""$shell = New-Object -ComObject Shell.Application; $dirs = @(); Get-ChildItem 'C:\Users' -Directory -ErrorAction SilentlyContinue | ForEach-Object { $dirs += Join-Path $_.FullName 'AppData\Roaming\Microsoft\Internet Explorer\Quick Launch\User Pinned\TaskBar'; $dirs += Join-Path $_.FullName 'AppData\Roaming\Microsoft\Internet Explorer\Quick Launch\User Pinned\StartMenu'; $dirs += Join-Path $_.FullName 'AppData\Roaming\Microsoft\Internet Explorer\Quick Launch\User Pinned\ImplicitAppShortcuts'; $dirs += Join-Path $_.FullName 'AppData\Roaming\Microsoft\Internet Explorer\Quick Launch' }; foreach ($d in $dirs) { if (Test-Path $d) { Get-ChildItem $d -Filter *.lnk -Recurse -ErrorAction SilentlyContinue | ForEach-Object { try { $b = [IO.File]::ReadAllText($_.FullName); if ($_.Name -match 'Crazy\s*Alchemy|Vitorius' -or $b -match 'CrazyAlchemy|Crazy\s*Alchemy|VitoriusFirewall') { $ns = $shell.Namespace($_.DirectoryName); $it = $ns.ParseName($_.Name); if ($it) { foreach ($v in $it.Verbs()) { if (($v.Name -replace '&','') -match 'Unpin from taskbar|Unpin from Start|Remove from taskbar') { $v.DoIt() } } }; Remove-Item $_.FullName -Force -ErrorAction SilentlyContinue } } catch {} } } }"""; Flags: runhidden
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
Filename: "powershell"; Parameters: "-NoProfile -NonInteractive -Command ""Remove-NetFirewallRule -DisplayName 'VitoriusFW_*','VFW_*','CrazyAlchemy*' -ErrorAction SilentlyContinue"""; Flags: runhidden
Filename: "netsh"; Parameters: "advfirewall set allprofiles state on"; Flags: runhidden
Filename: "netsh"; Parameters: "advfirewall set allprofiles firewallpolicy blockinbound,allowoutbound"; Flags: runhidden

; Revert Windows Defender coexistence policies without resetting pre-existing user ASR/system mitigations
Filename: "reg"; Parameters: "delete ""HKLM\SOFTWARE\Policies\Microsoft\Windows Advanced Threat Protection"" /v ""ForceDefenderPassiveMode"" /f"; Flags: runhidden
Filename: "reg"; Parameters: "delete ""HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions"" /f"; Flags: runhidden
Filename: "reg"; Parameters: "delete ""HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection"" /f"; Flags: runhidden
Filename: "powershell"; Parameters: "-NoProfile -NonInteractive -Command ""$p = (Get-MpPreference).ExclusionPath | Where-Object {{ $_ -match 'CrazyAlchemy|Crazy Alchemy|Vitorius' }}; if ($p) {{ Remove-MpPreference -ExclusionPath $p -ErrorAction SilentlyContinue }}; $pr = (Get-MpPreference).ExclusionProcess | Where-Object {{ $_ -match 'CrazyAlchemy|Crazy Alchemy|Vitorius' }}; if ($pr) {{ Remove-MpPreference -ExclusionProcess $pr -ErrorAction SilentlyContinue }}; $asr = (Get-MpPreference).AttackSurfaceReductionOnlyExclusions | Where-Object {{ $_ -match 'CrazyAlchemy|Crazy Alchemy|Vitorius' }}; if ($asr) {{ Remove-MpPreference -AttackSurfaceReductionOnlyExclusions $asr -ErrorAction SilentlyContinue }}; $st = Get-MpComputerStatus -ErrorAction SilentlyContinue; if ($st -and -not $st.IsTamperProtected -and -not $st.RealTimeProtectionEnabled) {{ Set-MpPreference -DisableRealtimeMonitoring $false -ErrorAction SilentlyContinue }}"""; Flags: runhidden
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
