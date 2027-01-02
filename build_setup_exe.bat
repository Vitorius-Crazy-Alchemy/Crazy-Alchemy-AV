@echo off
setlocal enabledelayedexpansion
title Crazy Alchemy 27 - Setup.exe Builder
color 0B

echo ===============================================================================
echo   Crazy Alchemy 27 v1.0.1 (Brain Damage GEOS) - 1-Click Setup.exe Compiler
echo   Builds standalone native Windows installer (setup.exe)
echo ===============================================================================
echo.

set "SCRIPT_DIR=%~dp0"

REM 1. Check real Python (skipping WindowsApps Store stub)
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
    color 0C
    echo [ERROR] Real Python 3 interpreter not found.
    pause
    exit /b 1
)

echo [*] Phase 1/3: Ensuring prerequisites ^& PyInstaller (!PYTHON_EXE!)...
if exist "%SCRIPT_DIR%prerequisites\install_prerequisites.bat" (
    call "%SCRIPT_DIR%prerequisites\install_prerequisites.bat"
    if !errorlevel! neq 0 (
        echo [ERROR] Prerequisite installation failed.
        pause
        exit /b 1
    )
    "!PYTHON_EXE!" -m pip install -r "%SCRIPT_DIR%requirements-build.txt"
    if !errorlevel! neq 0 (
        echo [ERROR] Build requirements installation failed.
        pause
        exit /b 1
    )
) else (
    if exist "%SCRIPT_DIR%prerequisites\wheels\*.whl" (
        "!PYTHON_EXE!" -m pip install --no-index --find-links "%SCRIPT_DIR%prerequisites\wheels" -r "%SCRIPT_DIR%requirements.txt" -r "%SCRIPT_DIR%requirements-build.txt"
    ) else (
        "!PYTHON_EXE!" -m pip install -r "%SCRIPT_DIR%requirements.txt" -r "%SCRIPT_DIR%requirements-build.txt"
    )
    if !errorlevel! neq 0 (
        echo [ERROR] Dependency installation failed.
        pause
        exit /b 1
    )
)

echo.
echo [*] Phase 2/3: Compiling standalone setup.exe with PyInstaller...
cd /d "%SCRIPT_DIR%build"
"!PYTHON_EXE!" -m PyInstaller --clean -y build_setup_exe.spec

if %errorlevel% neq 0 (
    color 0C
    echo [ERROR] PyInstaller compilation of setup.exe failed!
    pause
    exit /b 1
)

echo.
echo [*] Phase 3/3: Finalizing Installer Binaries...
if not exist "%SCRIPT_DIR%dist_installer" mkdir "%SCRIPT_DIR%dist_installer"
copy /y "%SCRIPT_DIR%build\dist\setup.exe" "%SCRIPT_DIR%dist_installer\setup.exe" >nul
copy /y "%SCRIPT_DIR%build\dist\setup.exe" "%SCRIPT_DIR%setup.exe" >nul

color 0A
echo ===============================================================================
echo   [SUCCESS] setup.exe has been built successfully!
echo   Installer locations:
echo     1. %SCRIPT_DIR%setup.exe
echo     2. %SCRIPT_DIR%dist_installer\setup.exe
echo.
echo   You can now double-click setup.exe on any Windows machine to install
echo   all prerequisites, Crazy Alchemy 27, Desktop icon, and Tray autostart!
echo ===============================================================================
echo.
pause
exit /b 0
