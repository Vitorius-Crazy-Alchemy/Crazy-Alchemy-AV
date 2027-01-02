@echo off
rem ===============================================================================
rem Crazy Alchemy 27 v1.0.1 (Brain Damage GEOS) - 1-Click Silent Elevated Launcher (Zero UAC Prompt)
rem ===============================================================================

set "SCRIPT_DIR=%~dp0"
set "TASK_DIR=%SCRIPT_DIR%"
if "%TASK_DIR:~-1%"=="\" set "TASK_DIR=%TASK_DIR:~0,-1%"

if not "%~1"=="" goto :check_minimized
schtasks /query /tn "CrazyAlchemy" /xml 2>nul | findstr /i /c:"%TASK_DIR%\" >nul 2>nul
if %errorlevel% equ 0 (
    schtasks /run /tn "CrazyAlchemy" >nul 2>nul
    if %errorlevel% equ 0 exit /b 0
)
goto :find_python

:check_minimized
if /i not "%~1"=="--minimized" goto :find_python
if not "%~2"=="" goto :find_python
schtasks /query /tn "CrazyAlchemyAutostart" /xml 2>nul | findstr /i /c:"%TASK_DIR%\" >nul 2>nul
if %errorlevel% equ 0 (
    schtasks /run /tn "CrazyAlchemyAutostart" >nul 2>nul
    if %errorlevel% equ 0 exit /b 0
)

:find_python
set "PYTHON_EXE="

for %%R in ("%LOCALAPPDATA%\Programs\Python" "%ProgramFiles%" "%ProgramFiles(x86)%" "C:\") do (
    if not defined PYTHON_EXE if exist "%%~R" (
        for /d %%D in ("%%~R\Python3*") do (
            if not defined PYTHON_EXE if exist "%%D\pythonw.exe" (
                "%%D\pythonw.exe" -c "import sys" >nul 2>nul && set "PYTHON_EXE=%%D\pythonw.exe"
            )
            if not defined PYTHON_EXE if exist "%%D\python.exe" (
                "%%D\python.exe" --version >nul 2>nul && set "PYTHON_EXE=%%D\python.exe"
            )
        )
    )
)
if not defined PYTHON_EXE for /f "delims=" %%P in ('py -3 -c "import os, sys; pw=os.path.join(os.path.dirname(sys.executable), 'pythonw.exe'); print(pw if os.path.exists(pw) else sys.executable)" 2^>nul') do (
    echo "%%~P" | findstr /i "\\WindowsApps\\" >nul
    if errorlevel 1 if exist "%%~P" if not defined PYTHON_EXE set "PYTHON_EXE=%%~P"
)
if not defined PYTHON_EXE for /f "delims=" %%P in ('where pythonw 2^>nul') do (
    echo "%%~P" | findstr /i "\\WindowsApps\\" >nul
    if errorlevel 1 if exist "%%~P" if not defined PYTHON_EXE set "PYTHON_EXE=%%~P"
)
if not defined PYTHON_EXE for /f "delims=" %%P in ('where python 2^>nul') do (
    echo "%%~P" | findstr /i "\\WindowsApps\\" >nul
    if errorlevel 1 if exist "%%~P" (
        "%%~P" --version >nul 2>nul && if not defined PYTHON_EXE set "PYTHON_EXE=%%~P"
    )
)
if not defined PYTHON_EXE (
    echo [ERROR] Real Python 3 runtime was not found. Please run setup.bat to install prerequisites.
    exit /b 1
)

start "" "%PYTHON_EXE%" "%SCRIPT_DIR%main_win.py" %*
exit /b 0
