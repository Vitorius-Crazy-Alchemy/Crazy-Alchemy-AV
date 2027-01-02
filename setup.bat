@echo off
setlocal enabledelayedexpansion
title Crazy Alchemy 27 - Setup & Installation
color 0B

echo ===============================================================================
echo   Crazy Alchemy 27 v1.0.1 (Brain Damage GEOS) - 1-Click Installer
echo   Prerequisites Installation + Desktop Icon + System Tray Autostart
echo ===============================================================================
echo.

REM 1. Check for Administrator privileges and self-elevate if necessary
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo [*] Administrator privileges required for system installation.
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
cd /d "%SCRIPT_DIR%"

set "IS_SILENT=0"
for %%A in (%*) do (
    if /i "%%~A"=="--silent" set "IS_SILENT=1"
    if /i "%%~A"=="-s" set "IS_SILENT=1"
    if /i "%%~A"=="--yes" set "IS_SILENT=1"
    if /i "%%~A"=="-y" set "IS_SILENT=1"
    if /i "%%~A"=="/quiet" set "IS_SILENT=1"
)

echo [*] Elevated Administrator execution confirmed.
echo.

REM 2. If compiled setup.exe exists, launch it directly
if exist "%SCRIPT_DIR%setup.exe" (
    echo [*] Launching standalone setup.exe...
    if "!IS_SILENT!"=="1" (
        start /wait "" "%SCRIPT_DIR%setup.exe" %*
        exit /b !errorlevel!
    )
    start "" "%SCRIPT_DIR%setup.exe" %*
    exit /b 0
)

if exist "%SCRIPT_DIR%dist_installer\setup.exe" (
    echo [*] Launching dist_installer\setup.exe...
    if "!IS_SILENT!"=="1" (
        start /wait "" "%SCRIPT_DIR%dist_installer\setup.exe" %*
        exit /b !errorlevel!
    )
    start "" "%SCRIPT_DIR%dist_installer\setup.exe" %*
    exit /b 0
)

REM 3. Search for real Python (skipping WindowsApps Store stub)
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

if not defined PYTHON_EXE (
    for /f "usebackq delims=" %%P in (`powershell -NoProfile -NonInteractive -Command "$p = Get-ItemProperty 'HKCU:\SOFTWARE\Python\PythonCore\*\InstallPath','HKLM:\SOFTWARE\Python\PythonCore\*\InstallPath' -ErrorAction SilentlyContinue | Select-Object -ExpandProperty ExecutablePath -ErrorAction SilentlyContinue | Where-Object { $_ -and (Test-Path $_) -and $_ -notmatch '\\WindowsApps\\' } | Select-Object -First 1; if ($p) { Write-Output $p }" 2^>nul`) do (
        if not defined PYTHON_EXE if exist "%%~P" (
            "%%~P" --version >nul 2>nul && set "PYTHON_EXE=%%~P"
        )
    )
)

REM If Python is still missing, trigger prerequisites downloader
if not defined PYTHON_EXE (
    echo [*] Python not detected on this system.
    if exist "%SCRIPT_DIR%download_prerequisites.bat" (
        echo [*] Launching automated prerequisites downloader...
        set "CA_NO_PAUSE=1"
        call "%SCRIPT_DIR%download_prerequisites.bat" --nopause
    )

    for %%R in ("%LOCALAPPDATA%\Programs\Python" "%ProgramFiles%" "C:\") do (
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
    color 0C
    echo [ERROR] Real Python 3 interpreter could not be found or installed.
    echo         Install Python 3.12+ from python.org or run download_prerequisites.bat.
    if "!IS_SILENT!"=="0" pause
    exit /b 1
)

echo [*] Running Crazy Alchemy Setup Engine with "!PYTHON_EXE!"...
"!PYTHON_EXE!" "%SCRIPT_DIR%build\setup_win.py" %*
set "SETUP_RC=!errorlevel!"

if !SETUP_RC! equ 0 (
    color 0A
    echo.
    echo ===============================================================================
    echo   Setup Completed Successfully!
    echo ===============================================================================
) else (
    color 0C
    echo.
    echo ===============================================================================
    echo   [ERROR] Setup failed with exit code !SETUP_RC!.
    echo ===============================================================================
)

echo.
if "!IS_SILENT!"=="0" pause
exit /b !SETUP_RC!
