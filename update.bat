@echo off
setlocal enabledelayedexpansion
title Crazy Alchemy 27 - Safe Version Updater (Zero Data Loss)
color 0B

echo ===============================================================================
echo   Crazy Alchemy 27 v1.0.2 (Brain Damage GEOS) - Safe In-Place Version Updater (Zero Data Loss)
echo   Preserves Profiles, Settings, Signatures, Quarantine Vault, and DBs
echo ===============================================================================
echo.

REM 1. Check Administrator privileges and self-elevate via UAC if needed
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo [*] Administrator privileges required to update installed program files.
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

set "RAW_SCRIPT_DIR=%~dp0"
if "!RAW_SCRIPT_DIR:~-1!"=="\" (
    set "SCRIPT_DIR=!RAW_SCRIPT_DIR:~0,-1!"
) else (
    set "SCRIPT_DIR=!RAW_SCRIPT_DIR!"
)
cd /d "!SCRIPT_DIR!"

set "IS_SILENT=0"
for %%A in (%*) do (
    if /i "%%~A"=="--silent" set "IS_SILENT=1"
    if /i "%%~A"=="-s" set "IS_SILENT=1"
    if /i "%%~A"=="--yes" set "IS_SILENT=1"
    if /i "%%~A"=="-y" set "IS_SILENT=1"
    if /i "%%~A"=="/quiet" set "IS_SILENT=1"
    if /i "%%~A"=="--dry-run" set "IS_SILENT=1"
)

echo [*] Elevated Administrator execution confirmed.
echo [*] Source Package: !SCRIPT_DIR!
echo.

REM 2. If a compiled frozen CrazyAlchemy bundle is present in the downloaded package, use it directly
if exist "!SCRIPT_DIR!\CrazyAlchemy.exe" if exist "!SCRIPT_DIR!\_internal" (
    echo [*] Running bundled updater from frozen release...
    "!SCRIPT_DIR!\CrazyAlchemy.exe" --update --source "!SCRIPT_DIR!" %*
    set "UPD_RC=!errorlevel!"
    goto :done
)

if exist "!SCRIPT_DIR!\dist\CrazyAlchemy\CrazyAlchemy.exe" if exist "!SCRIPT_DIR!\dist\CrazyAlchemy\_internal" (
    echo [*] Running bundled updater from dist\CrazyAlchemy...
    "!SCRIPT_DIR!\dist\CrazyAlchemy\CrazyAlchemy.exe" --update --source "!SCRIPT_DIR!" %*
    set "UPD_RC=!errorlevel!"
    goto :done
)

REM 3. Locate real Python 3 interpreter (skipping Microsoft Store WindowsApps stub)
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

if not defined PYTHON_EXE (
    color 0C
    echo [ERROR] Real Python 3 interpreter could not be found.
    echo         Install Python 3.10+ or run download_prerequisites.bat, then re-run update.bat.
    if "!IS_SILENT!"=="0" pause
    exit /b 1
)

echo [*] Running Crazy Alchemy Updater with "!PYTHON_EXE!"...
echo.
"!PYTHON_EXE!" -m backend.updater --source "!SCRIPT_DIR!" %*
set "UPD_RC=!errorlevel!"

:done
echo.
if !UPD_RC! equ 0 (
    color 0A
    echo ===============================================================================
    echo   Update Completed Successfully ^(Zero Data Loss^)!
    echo ===============================================================================
) else (
    color 0C
    echo ===============================================================================
    echo   [ERROR] Update failed with exit code !UPD_RC!.
    echo           If no existing install was found, run setup.bat for a fresh install.
    echo ===============================================================================
)

echo.
if "!IS_SILENT!"=="0" pause
exit /b !UPD_RC!
