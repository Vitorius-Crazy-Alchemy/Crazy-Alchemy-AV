@echo off
setlocal enabledelayedexpansion
title Crazy Alchemy 27 - Local Uninstaller
color 0C

echo ===============================================================================
echo   Crazy Alchemy 27 v1.0.1 (Brain Damage GEOS) - Local Uninstaller
echo   Cleanly Remove Windows Service, Firewall Rules, Taskbar Pins, and Traces
echo ===============================================================================
echo.

REM 1. Check for Administrator privileges and self-elevate if necessary
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo [*] Administrator privileges required for clean uninstallation.
    echo [*] Requesting elevation via Windows UAC...
    set "CA_SELF=%~f0"
    set "CA_ARG1=%~1"
    set "CA_ARG2=%~2"
    set "CA_ARG3=%~3"
    set "CA_ARG4=%~4"
    set "CA_ARG5=%~5"
    set "CA_ARG6=%~6"
    powershell -NoProfile -ExecutionPolicy Bypass -Command "$q = [char]34; $a = @($env:CA_ARG1,$env:CA_ARG2,$env:CA_ARG3,$env:CA_ARG4,$env:CA_ARG5,$env:CA_ARG6) | Where-Object { $_ } | ForEach-Object { $q + $_.Replace($q, '') + $q }; if ($a.Count -gt 0) { Start-Process -FilePath $env:CA_SELF -ArgumentList ($a -join ' ') -Verb RunAs } else { Start-Process -FilePath $env:CA_SELF -Verb RunAs }"
    exit /b
)

set "SCRIPT_DIR=%~dp0"
echo [*] Elevated Administrator execution confirmed.
echo.

REM Prompt confirmation unless silent flag passed anywhere
set "IS_SILENT=0"
for %%A in (%*) do (
    if /i "%%~A"=="--silent" set "IS_SILENT=1"
    if /i "%%~A"=="-s" set "IS_SILENT=1"
    if /i "%%~A"=="--yes" set "IS_SILENT=1"
    if /i "%%~A"=="-y" set "IS_SILENT=1"
    if /i "%%~A"=="/quiet" set "IS_SILENT=1"
)

if "!IS_SILENT!"=="0" (
    echo Are you sure you want to completely uninstall Crazy Alchemy?
    echo [Y] Yes, uninstall completely
    echo [N] No, cancel
    echo.
    set /p "USER_CONFIRM=Enter choice [Y/N]: "
    if /i not "!USER_CONFIRM!"=="Y" (
        echo.
        echo [-] Uninstallation canceled by user.
        pause
        exit /b 0
    )
    echo.
)

REM 2. Resolve target installation directory from Registry, standard paths, or SCRIPT_DIR (never dev repo)
set "TARGET_INSTALL_DIR="
for %%K in ("CrazyAlchemy" "VitoriusFirewallWin") do (
    if not defined TARGET_INSTALL_DIR for /f "tokens=2* skip=2" %%A in ('reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\%%~K" /v InstallLocation 2^>nul') do set "TARGET_INSTALL_DIR=%%B"
    if not defined TARGET_INSTALL_DIR for /f "tokens=2* skip=2" %%A in ('reg query "HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\%%~K" /v InstallLocation 2^>nul') do set "TARGET_INSTALL_DIR=%%B"
    if not defined TARGET_INSTALL_DIR for /f "tokens=2* skip=2" %%A in ('reg query "HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\%%~K" /v InstallLocation 2^>nul') do set "TARGET_INSTALL_DIR=%%B"
)
if not defined TARGET_INSTALL_DIR if exist "%ProgramFiles%\Crazy Alchemy" set "TARGET_INSTALL_DIR=%ProgramFiles%\Crazy Alchemy"
if not defined TARGET_INSTALL_DIR if exist "%LOCALAPPDATA%\Programs\Crazy Alchemy" set "TARGET_INSTALL_DIR=%LOCALAPPDATA%\Programs\Crazy Alchemy"
if not defined TARGET_INSTALL_DIR (
    if not exist "%SCRIPT_DIR%.git" if not exist "%SCRIPT_DIR%.gemini" if not exist "%SCRIPT_DIR%build\installer.iss" if not exist "%SCRIPT_DIR%build_setup_exe.bat" (
        if exist "%SCRIPT_DIR%main_win.py" set "TARGET_INSTALL_DIR=%SCRIPT_DIR%"
        if exist "%SCRIPT_DIR%CrazyAlchemy.exe" set "TARGET_INSTALL_DIR=%SCRIPT_DIR%"
    )
)

if defined TARGET_INSTALL_DIR (
    if "!TARGET_INSTALL_DIR:~-1!"=="\" set "TARGET_INSTALL_DIR=!TARGET_INSTALL_DIR:~0,-1!"
    echo [*] Detected Installation Directory: !TARGET_INSTALL_DIR!
)

REM 3. Locate real Python interpreter (skipping WindowsApps Store stub)
set "PYTHON_EXE="

for /f "usebackq delims=" %%P in (`py -3 -c "import sys; print(sys.executable)" 2^>nul`) do (
    echo "%%~P" | findstr /i /v "\\WindowsApps\\" >nul && if exist "%%~P" (
        "%%~P" --version >nul 2>nul && if not defined PYTHON_EXE set "PYTHON_EXE=%%~P"
    )
)

if not defined PYTHON_EXE (
    for /f "usebackq delims=" %%P in (`where python 2^>nul`) do (
        echo "%%~P" | findstr /i /v "\\WindowsApps\\" >nul && if exist "%%~P" (
            "%%~P" --version >nul 2>nul && if not defined PYTHON_EXE set "PYTHON_EXE=%%~P"
        )
    )
)

if not defined PYTHON_EXE (
    for %%R in ("%LOCALAPPDATA%\Programs\Python" "%ProgramFiles%" "%ProgramFiles(x86)%" "C:\") do (
        if not defined PYTHON_EXE if exist "%%~R" (
            for /d %%D in ("%%~R\Python3*") do (
                if not defined PYTHON_EXE if exist "%%D\python.exe" (
                    "%%D\python.exe" --version >nul 2>nul && set "PYTHON_EXE=%%D\python.exe"
                )
            )
        )
    )
)

if not defined PYTHON_EXE (
    for /d %%D in ("C:\Users\*\AppData\Local\Programs\Python\Python3*") do (
        if not defined PYTHON_EXE if exist "%%D\python.exe" (
            "%%D\python.exe" --version >nul 2>nul && set "PYTHON_EXE=%%D\python.exe"
        )
    )
)

REM 4. Run uninstaller via Python engine if available (defer final batch-self directory delete)
set "UNINST_SUCCESS=0"
set "UNINST_TARGET_ARG="
if defined TARGET_INSTALL_DIR set "UNINST_TARGET_ARG="!TARGET_INSTALL_DIR!""

if defined PYTHON_EXE (
    if exist "%SCRIPT_DIR%backend\uninstaller.py" (
        echo [*] Invoking Crazy Alchemy Uninstaller Engine with "!PYTHON_EXE!"...
        "!PYTHON_EXE!" -B "%SCRIPT_DIR%backend\uninstaller.py" --defer-dir-delete !UNINST_TARGET_ARG! %*
        if !errorlevel! equ 0 set "UNINST_SUCCESS=1"
    ) else if exist "%SCRIPT_DIR%build\setup_win.py" (
        echo [*] Invoking Crazy Alchemy Setup Engine with "!PYTHON_EXE!"...
        "!PYTHON_EXE!" -B "%SCRIPT_DIR%build\setup_win.py" --uninstall --defer-dir-delete !UNINST_TARGET_ARG! %*
        if !errorlevel! equ 0 set "UNINST_SUCCESS=1"
    ) else if exist "%SCRIPT_DIR%setup_win.py" (
        echo [*] Invoking Crazy Alchemy Setup Engine with "!PYTHON_EXE!"...
        "!PYTHON_EXE!" -B "%SCRIPT_DIR%setup_win.py" --uninstall --defer-dir-delete !UNINST_TARGET_ARG! %*
        if !errorlevel! equ 0 set "UNINST_SUCCESS=1"
    ) else if exist "%SCRIPT_DIR%main_win.py" (
        echo [*] Invoking main_win.py uninstaller with "!PYTHON_EXE!"...
        "!PYTHON_EXE!" -B "%SCRIPT_DIR%main_win.py" --uninstall --defer-dir-delete !UNINST_TARGET_ARG! %*
        if !errorlevel! equ 0 set "UNINST_SUCCESS=1"
    )
)

if "!UNINST_SUCCESS!"=="0" (
    if exist "%SCRIPT_DIR%CrazyAlchemy.exe" (
        echo [*] Invoking CrazyAlchemy.exe --uninstall...
        "%SCRIPT_DIR%CrazyAlchemy.exe" --uninstall --defer-dir-delete !UNINST_TARGET_ARG!
        if !errorlevel! equ 0 set "UNINST_SUCCESS=1"
    ) else if exist "%SCRIPT_DIR%VitoriusFirewallWin.exe" (
        echo [*] Invoking VitoriusFirewallWin.exe --uninstall...
        "%SCRIPT_DIR%VitoriusFirewallWin.exe" --uninstall --defer-dir-delete !UNINST_TARGET_ARG!
        if !errorlevel! equ 0 set "UNINST_SUCCESS=1"
    )
)

REM 5. Standalone native batch + PowerShell cleanup fallback (if Python/Exe missing or failed)
if "!UNINST_SUCCESS!"=="0" (
    echo [-] Python engine unavailable or returned non-zero.
    echo [*] Executing native standalone Windows cleanup fallback...

    echo [*] [1/6] Terminating active application instances...
    taskkill /F /IM CrazyAlchemy.exe /T >nul 2>&1
    taskkill /F /IM VitoriusFirewallWin.exe /T >nul 2>&1
    taskkill /F /IM vitorius_service.exe /T >nul 2>&1
    taskkill /F /IM CrazyAlchemyService.exe /T >nul 2>&1
    taskkill /F /FI "WINDOWTITLE eq Crazy Alchemy*" >nul 2>&1
    taskkill /F /FI "WINDOWTITLE eq Vitorius Firewall Win*" >nul 2>&1

    echo [*] [2/6] Stopping and removing Windows Services...
    for %%S in (CrazyAlchemyService VitoriusFirewallCoreSvc VitoriusFirewallService) do (
        net stop %%S >nul 2>&1
        sc stop %%S >nul 2>&1
        sc delete %%S >nul 2>&1
        reg delete "HKLM\SYSTEM\CurrentControlSet\Services\EventLog\Application\%%S" /f >nul 2>&1
    )

    echo [*] [3/6] Reverting Windows Firewall and Defender policies to defaults...
    if defined TARGET_INSTALL_DIR (
        netsh advfirewall firewall delete rule name=all profile=any program="!TARGET_INSTALL_DIR!\CrazyAlchemy.exe" >nul 2>&1
        netsh advfirewall firewall delete rule name=all profile=any program="!TARGET_INSTALL_DIR!\VitoriusFirewallWin.exe" >nul 2>&1
    )
    for %%R in (VitoriusFW_PANIC_IN VitoriusFW_PANIC_OUT VFW_PANIC_IN VFW_PANIC_OUT CrazyAlchemy_Service CrazyAlchemy_UI VitoriusFirewallService VitoriusFirewallCoreSvc) do (
        netsh advfirewall firewall delete rule name="%%R" >nul 2>&1
    )
    powershell -NoProfile -NonInteractive -Command "Remove-NetFirewallRule -DisplayName 'VitoriusFW_*','VFW_*','CrazyAlchemy*' -ErrorAction SilentlyContinue" >nul 2>&1
    netsh advfirewall set allprofiles state on >nul 2>&1
    netsh advfirewall set allprofiles firewallpolicy blockinbound,allowoutbound >nul 2>&1

    reg delete "HKLM\SOFTWARE\Policies\Microsoft\Windows Advanced Threat Protection" /v "ForceDefenderPassiveMode" /f >nul 2>&1
    reg delete "HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection" /v "DisableRealtimeMonitoring" /f >nul 2>&1
    reg delete "HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection" /v "DisableBehaviorMonitoring" /f >nul 2>&1
    reg delete "HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection" /v "DisableOnAccessProtection" /f >nul 2>&1
    reg delete "HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection" /v "DisableScanOnRealtimeEnable" /f >nul 2>&1
    reg delete "HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection" /v "DisableIOAVProtection" /f >nul 2>&1
    reg delete "HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection" /v "DisableScriptScanning" /f >nul 2>&1
    reg delete "HKLM\SOFTWARE\Policies\Microsoft\Windows Defender" /v "DisableAntiSpyware" /f >nul 2>&1
    reg delete "HKLM\SOFTWARE\Policies\Microsoft\Windows Defender" /v "DisableAntiVirus" /f >nul 2>&1
    powershell -NoProfile -NonInteractive -Command "$p = (Get-MpPreference).ExclusionPath | Where-Object { $_ -match 'CrazyAlchemy|Crazy Alchemy|Vitorius|HoneyToken' }; if ($p) { Remove-MpPreference -ExclusionPath $p -ErrorAction SilentlyContinue }; $pr = (Get-MpPreference).ExclusionProcess | Where-Object { $_ -match 'CrazyAlchemy|Crazy Alchemy|Vitorius' }; if ($pr) { Remove-MpPreference -ExclusionProcess $pr -ErrorAction SilentlyContinue }; $asr = (Get-MpPreference).AttackSurfaceReductionOnlyExclusions | Where-Object { $_ -match 'CrazyAlchemy|Crazy Alchemy|Vitorius' }; if ($asr) { Remove-MpPreference -AttackSurfaceReductionOnlyExclusions $asr -ErrorAction SilentlyContinue }; $b = Join-Path $env:ProgramData 'CrazyAlchemy\asr_baseline.json'; if (Test-Path -LiteralPath $b) { try { $j = Get-Content -Raw -LiteralPath $b | ConvertFrom-Json; $ids = (Get-MpPreference).AttackSurfaceReductionRules_Ids; $keep = @(); if ($j.rules) { $keep = @($j.rules.PSObject.Properties.Name) }; $rm = @($ids | Where-Object { $_ -notin $keep }); if ($rm) { Remove-MpPreference -AttackSurfaceReductionRules_Ids $rm -ErrorAction SilentlyContinue }; if ($keep.Count -gt 0) { $acts = @($keep | ForEach-Object { [int]$j.rules.$_ }); Add-MpPreference -AttackSurfaceReductionRules_Ids $keep -AttackSurfaceReductionRules_Actions $acts -ErrorAction SilentlyContinue } } catch {} } else { $ids = (Get-MpPreference).AttackSurfaceReductionRules_Ids; if ($ids -and $ids.Count -ge 16 -and ($ids -contains '01443614-cd74-433a-b99e-2ecdc07bfc25')) { Remove-MpPreference -AttackSurfaceReductionRules_Ids '01443614-cd74-433a-b99e-2ecdc07bfc25' -ErrorAction SilentlyContinue } }; $st = Get-MpComputerStatus -ErrorAction SilentlyContinue; if ($st -and -not $st.IsTamperProtected -and -not $st.RealTimeProtectionEnabled) { Set-MpPreference -DisableRealtimeMonitoring $false -ErrorAction SilentlyContinue }" >nul 2>&1
    ipconfig /flushdns >nul 2>&1
    netsh interface ip delete arpcache >nul 2>&1
    nbtstat -R >nul 2>&1

    echo [*] [4/6] Unpinning Taskbar icons, removing shortcuts, scheduled tasks, and registry traces...
    for %%T in (CrazyAlchemy CrazyAlchemyAutostart CrazyAlchemyOfflineScan CrazyAlchemy_ElevationBypass VitoriusOfflineScan VitoriusFirewallWin VitoriusFirewallWinAutostart VitoriusFirewallService) do (
        schtasks /Delete /TN "%%T" /F >nul 2>&1
    )

    powershell -NoProfile -NonInteractive -Command ^
        "$shell = New-Object -ComObject Shell.Application; " ^
        "$profiles = @(Get-ChildItem 'C:\Users' -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -notin @('All Users','Default','Default User','Public') } | Select-Object -ExpandProperty FullName); " ^
        "if ($env:USERPROFILE -and $profiles -notcontains $env:USERPROFILE) { $profiles += $env:USERPROFILE }; " ^
        "$dirs = @(); " ^
        "foreach ($pr in $profiles) { " ^
        "  $dirs += Join-Path $pr 'AppData\Roaming\Microsoft\Internet Explorer\Quick Launch\User Pinned\TaskBar'; " ^
        "  $dirs += Join-Path $pr 'AppData\Roaming\Microsoft\Internet Explorer\Quick Launch\User Pinned\StartMenu'; " ^
        "  $dirs += Join-Path $pr 'AppData\Roaming\Microsoft\Internet Explorer\Quick Launch\User Pinned\ImplicitAppShortcuts'; " ^
        "  $dirs += Join-Path $pr 'AppData\Roaming\Microsoft\Internet Explorer\Quick Launch'; " ^
        "  $dirs += Join-Path $pr 'Desktop'; $dirs += Join-Path $pr 'OneDrive\Desktop'; " ^
        "  $dirs += Join-Path $pr 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs'; " ^
        "  $dirs += Join-Path $pr 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup'; " ^
        "  Remove-Item -LiteralPath (Join-Path $pr 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Crazy Alchemy') -Recurse -Force -ErrorAction SilentlyContinue; " ^
        "  Remove-Item -LiteralPath (Join-Path $pr 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Vitorius Firewall Win') -Recurse -Force -ErrorAction SilentlyContinue " ^
        "}; " ^
        "$dirs += Join-Path $env:PUBLIC 'Desktop'; " ^
        "$dirs += Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs'; " ^
        "$dirs += Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\Startup'; " ^
        "Remove-Item -LiteralPath (Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\Crazy Alchemy') -Recurse -Force -ErrorAction SilentlyContinue; " ^
        "Remove-Item -LiteralPath (Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\Vitorius Firewall Win') -Recurse -Force -ErrorAction SilentlyContinue; " ^
        "foreach ($d in ($dirs | Select-Object -Unique)) { " ^
        "  if (-not (Test-Path -LiteralPath $d)) { continue }; " ^
        "  $isImp = $d -like '*ImplicitAppShortcuts*'; " ^
        "  $files = if ($isImp) { Get-ChildItem -LiteralPath $d -Filter '*.lnk' -Recurse -ErrorAction SilentlyContinue } else { Get-ChildItem -LiteralPath $d -Filter '*.lnk' -ErrorAction SilentlyContinue }; " ^
        "  foreach ($f in $files) { " ^
        "    try { " ^
        "      $raw = [IO.File]::ReadAllText($f.FullName) -replace '\x00',''; " ^
        "      if ($f.Name -match 'Crazy\s*Alchemy|Vitorius' -or $raw -match 'CrazyAlchemy|Crazy\s*Alchemy|VitoriusFirewall') { " ^
        "        $ns = $shell.Namespace($f.DirectoryName); $it = $ns.ParseName($f.Name); " ^
        "        if ($it) { foreach ($v in $it.Verbs()) { if (($v.Name -replace '&','') -match 'Unpin from taskbar|Unpin from Start|Remove from taskbar|taskbarunpin') { $v.DoIt() } } }; " ^
        "        Remove-Item -LiteralPath $f.FullName -Force -ErrorAction SilentlyContinue " ^
        "      } " ^
        "    } catch {} " ^
        "  } " ^
        "}" >nul 2>&1

    for %%K in ("CrazyAlchemy" "VitoriusFirewallWin") do (
        reg delete "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v "%%~K" /f >nul 2>&1
        reg delete "HKLM\Software\Microsoft\Windows\CurrentVersion\Run" /v "%%~K" /f /reg:64 >nul 2>&1
        reg delete "HKLM\Software\Microsoft\Windows\CurrentVersion\Run" /v "%%~K" /f /reg:32 >nul 2>&1
        reg delete "HKCU\Software\%%~K" /f >nul 2>&1
        reg delete "HKLM\Software\%%~K" /f /reg:64 >nul 2>&1
        reg delete "HKLM\Software\%%~K" /f /reg:32 >nul 2>&1
        reg delete "HKLM\Software\Microsoft\Windows\CurrentVersion\App Paths\%%~K.exe" /f >nul 2>&1
        reg delete "HKCU\Software\Microsoft\Windows\CurrentVersion\App Paths\%%~K.exe" /f >nul 2>&1
        reg delete "HKCR\Applications\%%~K.exe" /f >nul 2>&1
    )
    reg delete "HKCU\Software\Microsoft\Windows\CurrentVersion\Notifications\Settings\CrazyAlchemy27.SecuritySuite.1.0" /f >nul 2>&1
    reg delete "HKCU\Software\Microsoft\Windows\CurrentVersion\Notifications\Settings\CrazyAlchemy.SecuritySuite.4.3.3" /f >nul 2>&1
    reg delete "HKCU\Software\Microsoft\Windows\CurrentVersion\Notifications\Settings\CrazyAlchemy.SecuritySuite.4.3.2" /f >nul 2>&1
    reg delete "HKCU\Software\Microsoft\Windows\CurrentVersion\Notifications\Settings\CrazyAlchemy.SecuritySuite.4.3.1" /f >nul 2>&1
    reg delete "HKCU\Software\Microsoft\Windows\CurrentVersion\Notifications\Settings\CrazyAlchemy.SecuritySuite.4.3.0" /f >nul 2>&1
reg delete "HKCU\Software\Microsoft\Windows\CurrentVersion\Notifications\Settings\CrazyAlchemy.SecuritySuite.4.2.4" /f >nul 2>&1
    reg delete "HKCU\Software\Microsoft\Windows\CurrentVersion\Notifications\Settings\CrazyAlchemy.SecuritySuite.4.2.3" /f >nul 2>&1
    reg delete "HKCU\Software\Microsoft\Windows\CurrentVersion\Notifications\Settings\CrazyAlchemy.SecuritySuite.4.2.2" /f >nul 2>&1
reg delete "HKCU\Software\Microsoft\Windows\CurrentVersion\Notifications\Settings\CrazyAlchemy.SecuritySuite.4.2.1" /f >nul 2>&1
    reg delete "HKCU\Software\Microsoft\Windows\CurrentVersion\Notifications\Settings\CrazyAlchemy.SecuritySuite.4.0.2" /f >nul 2>&1
    reg delete "HKCU\Software\Microsoft\Windows\CurrentVersion\Notifications\Settings\CrazyAlchemy.SecuritySuite.4.0.1" /f >nul 2>&1
    reg delete "HKCU\Software\Microsoft\Windows\CurrentVersion\Notifications\Settings\CrazyAlchemy.SecuritySuite.4.0.0" /f >nul 2>&1
    reg delete "HKCU\Software\Microsoft\Windows\CurrentVersion\Notifications\Settings\CrazyAlchemy.SecuritySuite.3.6.6" /f >nul 2>&1
    reg delete "HKCU\Software\Microsoft\Windows\CurrentVersion\Notifications\Settings\CrazyAlchemy.SecuritySuite.3.6.5" /f >nul 2>&1
    reg delete "HKCU\Software\Microsoft\Windows\CurrentVersion\Notifications\Settings\CrazyAlchemy.SecuritySuite.3.6.4" /f >nul 2>&1
    reg delete "HKCU\Software\Microsoft\Windows\CurrentVersion\Notifications\Settings\CrazyAlchemy.SecuritySuite.3.6.3" /f >nul 2>&1
reg delete "HKCU\Software\Microsoft\Windows\CurrentVersion\Notifications\Settings\CrazyAlchemy.SecuritySuite.3.6.2" /f >nul 2>&1
    reg delete "HKCU\Software\Microsoft\Windows\CurrentVersion\Notifications\Settings\CrazyAlchemy.SecuritySuite.3.6.1" /f >nul 2>&1
    reg delete "HKCU\Software\Microsoft\Windows\CurrentVersion\Notifications\Settings\CrazyAlchemy.SecuritySuite.3.6.0" /f >nul 2>&1
    reg delete "HKCU\Software\Microsoft\Windows\CurrentVersion\Notifications\Settings\CrazyAlchemy.SecuritySuite.3.5.1" /f >nul 2>&1
    reg delete "HKCU\Software\Microsoft\Windows\CurrentVersion\Notifications\Settings\CrazyAlchemy.SecuritySuite.3.5.0" /f >nul 2>&1
    reg delete "HKCU\Software\Microsoft\Windows\CurrentVersion\Notifications\Settings\CrazyAlchemy.SecuritySuite.3.4.8" /f >nul 2>&1
    reg delete "HKCU\Software\Microsoft\Windows\CurrentVersion\Notifications\Settings\CrazyAlchemy.SecuritySuite.3.4.7" /f >nul 2>&1
    reg delete "HKCU\Software\Microsoft\Windows\CurrentVersion\Notifications\Settings\CrazyAlchemy.SecuritySuite.3.4.6" /f >nul 2>&1
    reg delete "HKCU\Software\Microsoft\Windows\CurrentVersion\Notifications\Settings\CrazyAlchemy.SecuritySuite.3.4.5" /f >nul 2>&1
    reg delete "HKCU\Software\Microsoft\Windows\CurrentVersion\Notifications\Settings\CrazyAlchemy.SecuritySuite.3.4.0" /f >nul 2>&1
    reg delete "HKCU\Software\Microsoft\Windows\CurrentVersion\Notifications\Settings\CrazyAlchemy.SecuritySuite.3.3.9" /f >nul 2>&1
    reg delete "HKCU\Software\Microsoft\Windows\CurrentVersion\Notifications\Settings\CrazyAlchemy.SecuritySuite.3.3.8" /f >nul 2>&1
    reg delete "HKCU\Software\Microsoft\Windows\CurrentVersion\Notifications\Settings\CrazyAlchemy.SecuritySuite.3.3.7" /f >nul 2>&1

    reg delete "HKCR\*\shell\CrazyAlchemyScan" /f >nul 2>&1
    reg delete "HKCR\Directory\shell\CrazyAlchemyScan" /f >nul 2>&1
    reg delete "HKCR\Directory\Background\shell\CrazyAlchemyScan" /f >nul 2>&1
    reg delete "HKCR\*\shell\VitoriusScan" /f >nul 2>&1
    reg delete "HKCR\Directory\shell\VitoriusScan" /f >nul 2>&1
    reg delete "HKCR\Directory\Background\shell\VitoriusScan" /f >nul 2>&1

    echo [*] [5/6] Removing application settings, .crazyalchemy folders, caches, and temp files...
    for /d %%U in ("C:\Users\*") do (
        if exist "%%U\.crazyalchemy" rmdir /S /Q "%%U\.crazyalchemy" >nul 2>&1
        if exist "%%U\.crazy_alchemy" rmdir /S /Q "%%U\.crazy_alchemy" >nul 2>&1
        if exist "%%U\.vitorius_firewall_win" rmdir /S /Q "%%U\.vitorius_firewall_win" >nul 2>&1
        if exist "%%U\AppData\Roaming\CrazyAlchemy" rmdir /S /Q "%%U\AppData\Roaming\CrazyAlchemy" >nul 2>&1
        if exist "%%U\AppData\Roaming\VitoriusFirewallWin" rmdir /S /Q "%%U\AppData\Roaming\VitoriusFirewallWin" >nul 2>&1
        if exist "%%U\AppData\Local\CrazyAlchemy" rmdir /S /Q "%%U\AppData\Local\CrazyAlchemy" >nul 2>&1
        if exist "%%U\AppData\Local\VitoriusFirewallWin" rmdir /S /Q "%%U\AppData\Local\VitoriusFirewallWin" >nul 2>&1
    )
    rmdir /S /Q "%APPDATA%\VitoriusFirewallWin" >nul 2>&1
    rmdir /S /Q "%APPDATA%\CrazyAlchemy" >nul 2>&1
    rmdir /S /Q "%USERPROFILE%\.crazyalchemy" >nul 2>&1
    rmdir /S /Q "%USERPROFILE%\.vitorius_firewall_win" >nul 2>&1
    rmdir /S /Q "%USERPROFILE%\.crazy_alchemy" >nul 2>&1
    rmdir /S /Q "%LOCALAPPDATA%\VitoriusFirewallWin" >nul 2>&1
    rmdir /S /Q "%LOCALAPPDATA%\CrazyAlchemy" >nul 2>&1
    rmdir /S /Q "%ProgramData%\VitoriusFirewallWin" >nul 2>&1
    rmdir /S /Q "%ProgramData%\CrazyAlchemy" >nul 2>&1
    rmdir /S /Q "%TEMP%\VitoriusFirewallWin" >nul 2>&1
    rmdir /S /Q "%TEMP%\vitorius_firewall_win" >nul 2>&1
    rmdir /S /Q "%TEMP%\CrazyAlchemy" >nul 2>&1
    rmdir /S /Q "%TEMP%\crazyalchemy" >nul 2>&1
    rmdir /S /Q "%TEMP%\crazy_alchemy" >nul 2>&1
    rmdir /S /Q "%TEMP%\vitorius_quarantine" >nul 2>&1
    del /F /Q "%TEMP%\VitoriusTweaks_*.log" >nul 2>&1

    set "UNINST_SUCCESS=1"
)

REM 6. Clean up installation directory and purge Control Panel registration
echo [*] [6/6] Cleaning up installation directory and Control Panel registration...

reg delete "HKLM\Software\Microsoft\Windows\CurrentVersion\Uninstall\CrazyAlchemy" /f /reg:64 >nul 2>&1
reg delete "HKLM\Software\Microsoft\Windows\CurrentVersion\Uninstall\CrazyAlchemy" /f /reg:32 >nul 2>&1
reg delete "HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\CrazyAlchemy" /f >nul 2>&1
reg delete "HKLM\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\CrazyAlchemy" /f >nul 2>&1

powershell -NoProfile -ExecutionPolicy Bypass -Command "Remove-Item -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\CrazyAlchemy', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\VitoriusFirewallWin', 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\CrazyAlchemy', 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\VitoriusFirewallWin', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\CrazyAlchemy', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\VitoriusFirewallWin' -Recurse -Force -ErrorAction SilentlyContinue" >nul 2>&1

set "IS_DEV_WORKSPACE=0"
if defined TARGET_INSTALL_DIR (
    if exist "!TARGET_INSTALL_DIR!\.git" set "IS_DEV_WORKSPACE=1"
    if exist "!TARGET_INSTALL_DIR!\.gemini" set "IS_DEV_WORKSPACE=1"
    if exist "!TARGET_INSTALL_DIR!\build\installer.iss" set "IS_DEV_WORKSPACE=1"
    if exist "!TARGET_INSTALL_DIR!\build_setup_exe.bat" set "IS_DEV_WORKSPACE=1"
)

if defined TARGET_INSTALL_DIR if exist "!TARGET_INSTALL_DIR!" if "!IS_DEV_WORKSPACE!"=="0" (
    rmdir /S /Q "!TARGET_INSTALL_DIR!\backend" >nul 2>&1
    rmdir /S /Q "!TARGET_INSTALL_DIR!\ui" >nul 2>&1
    rmdir /S /Q "!TARGET_INSTALL_DIR!\data" >nul 2>&1
    rmdir /S /Q "!TARGET_INSTALL_DIR!\service" >nul 2>&1
    rmdir /S /Q "!TARGET_INSTALL_DIR!\prerequisites" >nul 2>&1
    rmdir /S /Q "!TARGET_INSTALL_DIR!\build" >nul 2>&1
    rmdir /S /Q "!TARGET_INSTALL_DIR!\_internal" >nul 2>&1
    del /F /Q "!TARGET_INSTALL_DIR!\*.py" >nul 2>&1
    del /F /Q "!TARGET_INSTALL_DIR!\*.txt" >nul 2>&1
    del /F /Q "!TARGET_INSTALL_DIR!\*.jpg" >nul 2>&1
    del /F /Q "!TARGET_INSTALL_DIR!\*.mp3" >nul 2>&1
    del /F /Q "!TARGET_INSTALL_DIR!\*.ico" >nul 2>&1
    del /F /Q "!TARGET_INSTALL_DIR!\CrazyAlchemy.bat" >nul 2>&1
    del /F /Q "!TARGET_INSTALL_DIR!\setup.bat" >nul 2>&1
    del /F /Q "!TARGET_INSTALL_DIR!\VitoriusFirewallWin.bat" >nul 2>&1
    del /F /Q "!TARGET_INSTALL_DIR!\CrazyAlchemy.exe" >nul 2>&1
    del /F /Q "!TARGET_INSTALL_DIR!\VitoriusFirewallWin.exe" >nul 2>&1
)

:finalize
color 0A
echo.
echo ===============================================================================
echo   [SUCCESS] Crazy Alchemy uninstalled completely!
echo ===============================================================================
echo.

if "!IS_SILENT!"=="0" (
    echo Press any key to complete uninstallation and close this window...
    pause >nul
)

cd /d "%TEMP%"

if defined TARGET_INSTALL_DIR if exist "!TARGET_INSTALL_DIR!" if "!IS_DEV_WORKSPACE!"=="0" (
    set "CA_RM_DIR=!TARGET_INSTALL_DIR!"
    start "" /b powershell -NoProfile -NonInteractive -WindowStyle Hidden -Command "Start-Sleep -Seconds 2; Remove-Item -LiteralPath $env:CA_RM_DIR -Recurse -Force -ErrorAction SilentlyContinue" >nul 2>&1
)

exit /b 0
