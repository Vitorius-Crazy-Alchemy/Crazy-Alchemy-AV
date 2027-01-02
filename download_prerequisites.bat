@echo off
setlocal enabledelayedexpansion
title Crazy Alchemy 27 v1.0.1 - Prerequisites Downloader
color 0B

echo ===============================================================================
echo   Crazy Alchemy 27 v1.0.1 (Brain Damage GEOS) - Prerequisites Downloader
echo   Downloads Python 3.12 installer and all offline wheels for air-gapped setups
echo ===============================================================================
echo.

set "SCRIPT_DIR=%~dp0"
set "PREREQ_DIR=%SCRIPT_DIR%prerequisites"
set "WHEELS_DIR=%PREREQ_DIR%\wheels"
set "REQ_FILE=%SCRIPT_DIR%requirements.txt"
set "REQ_BUILD=%SCRIPT_DIR%requirements-build.txt"
set "PY_URL=https://www.python.org/ftp/python/3.12.8/python-3.12.8-amd64.exe"
set "PY_INSTALLER=%PREREQ_DIR%\python-3.12.8-amd64.exe"
set "NPCAP_URL=https://nmap.org/npcap/dist/npcap-1.90.exe"
set "NPCAP_INSTALLER=%PREREQ_DIR%\npcap-setup.exe"

REM Step 1: Create target directories
echo [*] [1/4] Creating prerequisites directories...
if not exist "%PREREQ_DIR%" mkdir "%PREREQ_DIR%"
if not exist "%WHEELS_DIR%" mkdir "%WHEELS_DIR%"
if exist "%REQ_FILE%" copy /y "%REQ_FILE%" "%PREREQ_DIR%\requirements.txt" >nul
if exist "%REQ_BUILD%" copy /y "%REQ_BUILD%" "%PREREQ_DIR%\requirements-build.txt" >nul
echo [OK] Folder structure ready: %PREREQ_DIR%
echo.

REM Step 2: Download Python 3.12 64-bit installer
echo [*] [2/4] Downloading official Python 3.12 64-bit Windows installer...
if exist "%PY_INSTALLER%" (
    echo [OK] Python installer already present: %PY_INSTALLER%
) else (
    echo [*] Fetching from: %PY_URL%
    where curl.exe >nul 2>nul
    if !errorlevel! equ 0 (
        curl.exe --fail -L --progress-bar -o "%PY_INSTALLER%" "%PY_URL%"
    ) else (
        set "CA_DL_URL=%PY_URL%"
        set "CA_DL_OUT=%PY_INSTALLER%"
        powershell -NoProfile -NonInteractive -Command "[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12; (New-Object System.Net.WebClient).DownloadFile($env:CA_DL_URL, $env:CA_DL_OUT)"
    )
    if !errorlevel! neq 0 del /q "%PY_INSTALLER%" 2>nul
    if exist "%PY_INSTALLER%" (
        echo [OK] Successfully downloaded: %PY_INSTALLER%
    ) else (
        echo [!] Warning: Failed to download Python installer automatically.
    )
)
echo.

REM Step 2b: Download Npcap Windows packet capture driver installer
echo [*] [2b/4] Downloading Npcap packet capture driver installer...
if exist "%NPCAP_INSTALLER%" (
    echo [OK] Npcap installer already present: %NPCAP_INSTALLER%
) else (
    echo [*] Fetching from: %NPCAP_URL%
    where curl.exe >nul 2>nul
    if !errorlevel! equ 0 (
        curl.exe --fail -L --progress-bar -o "%NPCAP_INSTALLER%" "%NPCAP_URL%"
    ) else (
        set "CA_DL_URL=%NPCAP_URL%"
        set "CA_DL_OUT=%NPCAP_INSTALLER%"
        powershell -NoProfile -NonInteractive -Command "[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12; (New-Object System.Net.WebClient).DownloadFile($env:CA_DL_URL, $env:CA_DL_OUT)"
    )
    if !errorlevel! neq 0 del /q "%NPCAP_INSTALLER%" 2>nul
    if exist "%NPCAP_INSTALLER%" (
        echo [OK] Successfully downloaded: %NPCAP_INSTALLER%
    ) else (
        echo [!] Warning: Failed to download Npcap installer automatically ^(Raw Socket capture will still work^).
    )
)
echo.

set "NO_PAUSE=0"
if "%CA_NO_PAUSE%"=="1" set "NO_PAUSE=1"
for %%A in (%*) do (
    if /i "%%~A"=="--nopause" set "NO_PAUSE=1"
    if /i "%%~A"=="--silent" set "NO_PAUSE=1"
    if /i "%%~A"=="/quiet" set "NO_PAUSE=1"
)

REM Step 3: Locate real Python environment (skipping WindowsApps Store stub)
echo [*] [3/4] Locating Python environment for wheel downloads...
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
    echo [!] Python not currently found in PATH or standard directories.
    if exist "%PY_INSTALLER%" (
        set "ALLUSERS_FLAG=0"
        net session >nul 2>&1
        if !errorlevel! equ 0 set "ALLUSERS_FLAG=1"
        echo [*] Launching downloaded Python 3.12 installer ^(InstallAllUsers=!ALLUSERS_FLAG!^)...
        start /wait "" "%PY_INSTALLER%" /passive InstallAllUsers=!ALLUSERS_FLAG! PrependPath=1 Include_pip=1
        for %%R in ("%ProgramFiles%" "%LOCALAPPDATA%\Programs\Python" "C:\") do (
            if not defined PYTHON_EXE if exist "%%~R" (
                for /d %%D in ("%%~R\Python3*") do (
                    if not defined PYTHON_EXE if exist "%%D\python.exe" (
                        "%%D\python.exe" --version >nul 2>nul && set "PYTHON_EXE=%%D\python.exe"
                    )
                )
            )
        )
    )
)

REM Step 4: Download offline binary wheels
echo.
echo [*] [4/4] Downloading offline dependency wheels into:
echo     %WHEELS_DIR%
echo.

if defined PYTHON_EXE (
    echo [*] Using: "!PYTHON_EXE!"
    echo [*] Downloading runtime packages: PyQt6, psutil, watchdog, yara-python, pywin32...
    "!PYTHON_EXE!" -m pip download -r "%REQ_FILE%" -d "%WHEELS_DIR%" --only-binary=:all:
    if !errorlevel! neq 0 echo [!] Warning: One or more runtime wheels failed to download.
    
    if exist "%REQ_BUILD%" (
        echo [*] Downloading packaging and build packages: pyinstaller...
        "!PYTHON_EXE!" -m pip download -r "%REQ_BUILD%" -d "%WHEELS_DIR%" --only-binary=:all:
        if !errorlevel! neq 0 echo [!] Warning: One or more build wheels failed to download.
    )

    echo [*] Downloading helper packages: wheel, setuptools...
    "!PYTHON_EXE!" -m pip download wheel setuptools -d "%WHEELS_DIR%" --only-binary=:all:
    if !errorlevel! neq 0 echo [!] Warning: Helper wheel download returned an error.
) else (
    echo [!] Python not available to download wheels via pip.
    echo Please install Python using %PY_INSTALLER% and run this script again.
)

echo.
echo ===============================================================================
echo   Download Summary
echo ===============================================================================
if exist "%PY_INSTALLER%" (
    echo   [OK] Python Installer: %PY_INSTALLER%
)
if exist "%NPCAP_INSTALLER%" (
    echo   [OK] Npcap Installer:  %NPCAP_INSTALLER%
)
dir /b "%WHEELS_DIR%\*.whl" 2>nul | find /c /v "" > "%TEMP%\whl_count.tmp"
set /p WHL_COUNT=<"%TEMP%\whl_count.tmp"
del "%TEMP%\whl_count.tmp" 2>nul
echo   [OK] Offline Wheels:   %WHL_COUNT% wheel packages in %WHEELS_DIR%
echo.
echo   All prerequisites have been downloaded and organized into:
echo   %PREREQ_DIR%
echo ===============================================================================
echo.
if "!NO_PAUSE!"=="0" pause
