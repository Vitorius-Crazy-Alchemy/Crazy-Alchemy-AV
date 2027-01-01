@echo off
cd /d "%~dp0"
setlocal enabledelayedexpansion
REM ========================================================
REM Crazy Alchemy - 1-Click Automated Build & Packaging Script
REM 100% VBScript-Free / Windows Script Host-Free Installer
REM ========================================================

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
    for /d %%D in ("%LOCALAPPDATA%\Programs\Python\Python3*") do (
        if not defined PYTHON_EXE if exist "%%D\python.exe" (
            "%%D\python.exe" --version >nul 2>nul && set "PYTHON_EXE=%%D\python.exe"
        )
    )
)
if not defined PYTHON_EXE (
    for /d %%D in ("%ProgramFiles%\Python3*") do (
        if not defined PYTHON_EXE if exist "%%D\python.exe" (
            "%%D\python.exe" --version >nul 2>nul && set "PYTHON_EXE=%%D\python.exe"
        )
    )
)
if not defined PYTHON_EXE (
    echo [ERROR] Real Python 3 interpreter not found.
    pause
    exit /b 1
)

echo [1/4] Installing Required Dependencies...
"!PYTHON_EXE!" -m pip install -r ..\requirements.txt -r ..\requirements-build.txt
if errorlevel 1 exit /b 1

echo [2/4] Initializing Baseline Signature Database...
"!PYTHON_EXE!" ..\data\signatures\seed_hashes.py
if errorlevel 1 exit /b 1

echo [2.5/4] Compiling Native Windows Launcher (CrazyAlchemy.exe)...
set "CSC_EXE="
if exist "%SystemRoot%\Microsoft.NET\Framework64\v4.0.30319\csc.exe" set "CSC_EXE=%SystemRoot%\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
if not defined CSC_EXE if exist "%SystemRoot%\Microsoft.NET\Framework\v4.0.30319\csc.exe" set "CSC_EXE=%SystemRoot%\Microsoft.NET\Framework\v4.0.30319\csc.exe"
if defined CSC_EXE (
    "!CSC_EXE!" /nologo /target:winexe /platform:anycpu /optimize+ /win32icon:..\data\icons\crazyalchemy.ico /win32manifest:launcher.manifest /out:..\CrazyAlchemy.exe launcher_win.cs
    if errorlevel 1 exit /b 1
)

echo [3/4] Compiling Crazy Alchemy with PyInstaller...
"!PYTHON_EXE!" -m PyInstaller --clean -y build_win.spec
if errorlevel 1 exit /b 1

echo [4/4] Building setup.exe (Zero VBScript / Pure Native)...
REM Check if Inno Setup is available (both x64 and x86 Program Files)
set "ISCC_EXE="
if exist "C:\Program Files\Inno Setup 6\ISCC.exe" set "ISCC_EXE=C:\Program Files\Inno Setup 6\ISCC.exe"
if not defined ISCC_EXE if exist "C:\Program Files (x86)\Inno Setup 6\ISCC.exe" set "ISCC_EXE=C:\Program Files (x86)\Inno Setup 6\ISCC.exe"
if defined ISCC_EXE (
    echo Building native setup.exe with Inno Setup (Pascal Script / Native C PE)...
    "!ISCC_EXE!" installer.iss
    if errorlevel 1 exit /b 1
    if exist "..\dist_installer\setup.exe" copy /y "..\dist_installer\setup.exe" "..\setup.exe" >nul
) else (
    echo Inno Setup not found. Building standalone native setup.exe with PyInstaller...
    "!PYTHON_EXE!" -m PyInstaller --clean -y build_setup_exe.spec
    if errorlevel 1 exit /b 1
    mkdir ..\dist_installer 2>nul
    copy /y dist\setup.exe ..\dist_installer\setup.exe >nul
    copy /y dist\setup.exe ..\setup.exe >nul
)

echo ========================================================
echo Build Complete!
echo Native installer executable: dist_installer\setup.exe
echo (100% VBScript-Free / Zero Windows Script Host Dependency)
echo ========================================================
pause
