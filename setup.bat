@echo off
setlocal enabledelayedexpansion
title Crazy Alchemy - Setup & Installation
color 0B

echo ===============================================================================
echo   Crazy Alchemy v3.3.5 LadyZi - 1-Click Installer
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
    powershell -NoProfile -ExecutionPolicy Bypass -Command "$q = [char]34; $a = @($env:CA_ARG1,$env:CA_ARG2,$env:CA_ARG3,$env:CA_ARG4) | Where-Object { $_ } | ForEach-Object { $q + $_.Replace($q, '') + $q }; if ($a.Count -gt 0) { Start-Process -FilePath $env:CA_SELF -ArgumentList ($a -join ' ') -Verb RunAs } else { Start-Process -FilePath $env:CA_SELF -Verb RunAs }"
    exit /b
)

set "SCRIPT_DIR=%~dp0"
cd /d "%SCRIPT_DIR%"

echo [*] Elevated Administrator execution confirmed.
echo.

REM 2. If compiled setup.exe exists, launch it directly
if exist "%SCRIPT_DIR%setup.exe" (
    echo [*] Launching standalone setup.exe...
    start "" "%SCRIPT_DIR%setup.exe" %*
    exit /b 0
)

if exist "%SCRIPT_DIR%dist_installer\setup.exe" (
    echo [*] Launching dist_installer\setup.exe...
    start "" "%SCRIPT_DIR%dist_installer\setup.exe" %*
    exit /b 0
)

REM 2. Search for real Python (skipping WindowsApps Store stub)
set "PYTHON_EXE="

for /f "usebackq delims=" %%P in (`py -3 -c "import sys; print(sys.executable)" 2^>nul`) do (
    echo "%%P" | findstr /i /v "\\WindowsApps\\" >nul && if exist "%%P" set "PYTHON_EXE=%%P"
)

if not defined PYTHON_EXE (
    for /f "usebackq delims=" %%P in (`where python 2^>nul`) do (
        echo "%%P" | findstr /i /v "\\WindowsApps\\" >nul && if not defined PYTHON_EXE set "PYTHON_EXE=%%P"
    )
)

if not defined PYTHON_EXE (
    for /d %%D in ("%LOCALAPPDATA%\Programs\Python\Python3*") do (
        if exist "%%D\python.exe" set "PYTHON_EXE=%%D\python.exe"
    )
)

if not defined PYTHON_EXE (
    for /d %%D in ("%ProgramFiles%\Python3*") do (
        if exist "%%D\python.exe" set "PYTHON_EXE=%%D\python.exe"
    )
)

REM If Python is still missing, prompt or trigger prerequisites downloader
if not defined PYTHON_EXE (
    echo [*] Python not detected on this system.
    if exist "%SCRIPT_DIR%download_prerequisites.bat" (
        echo [*] Launching automated prerequisites downloader...
        call "%SCRIPT_DIR%download_prerequisites.bat"
    )
    
    for /d %%D in ("%LOCALAPPDATA%\Programs\Python\Python3*") do (
        if exist "%%D\python.exe" set "PYTHON_EXE=%%D\python.exe"
    )
    if not defined PYTHON_EXE set "PYTHON_EXE=python"
)

echo [*] Running Crazy Alchemy Setup Engine with "!PYTHON_EXE!"...
"!PYTHON_EXE!" "%SCRIPT_DIR%build\setup_win.py" %*

if !errorlevel! equ 0 (
    color 0A
    echo.
    echo ===============================================================================
    echo   Setup Completed Successfully!
    echo ===============================================================================
)

echo.
pause
exit /b !errorlevel!
