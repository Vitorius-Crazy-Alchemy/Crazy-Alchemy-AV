@echo off
rem ===============================================================================
rem Crazy Alchemy v3.6.2 LadyZi - 1-Click Silent Elevated Launcher (Zero UAC Prompt)
rem ===============================================================================

set "SCRIPT_DIR=%~dp0"
set "TASK_DIR=%SCRIPT_DIR%"
if "%TASK_DIR:~-1%"=="\" set "TASK_DIR=%TASK_DIR:~0,-1%"

if not "%~1"=="" goto :check_minimized
schtasks /query /tn "CrazyAlchemy" /xml 2>nul | findstr /i /c:"%TASK_DIR%" >nul 2>nul
if %errorlevel% equ 0 (
    schtasks /run /tn "CrazyAlchemy" >nul 2>nul
    if %errorlevel% equ 0 exit /b 0
)
goto :find_python

:check_minimized
if /i not "%~1"=="--minimized" goto :find_python
if not "%~2"=="" goto :find_python
schtasks /query /tn "CrazyAlchemyAutostart" /xml 2>nul | findstr /i /c:"%TASK_DIR%" >nul 2>nul
if %errorlevel% equ 0 (
    schtasks /run /tn "CrazyAlchemyAutostart" >nul 2>nul
    if %errorlevel% equ 0 exit /b 0
)

:find_python
set "PYTHON_EXE="

for /d %%D in ("%LOCALAPPDATA%\Programs\Python\Python3*") do (
    if exist "%%D\pythonw.exe" set "PYTHON_EXE=%%D\pythonw.exe"
)
if not defined PYTHON_EXE for /d %%D in ("%ProgramFiles%\Python3*") do (
    if exist "%%D\pythonw.exe" set "PYTHON_EXE=%%D\pythonw.exe"
)
if not defined PYTHON_EXE for /f "delims=" %%P in ('py -3 -c "import os, sys; pw=os.path.join(os.path.dirname(sys.executable), 'pythonw.exe'); print(pw if os.path.exists(pw) else sys.executable)" 2^>nul') do (
    if not defined PYTHON_EXE if exist "%%P" set "PYTHON_EXE=%%P"
)
if not defined PYTHON_EXE for /f "delims=" %%P in ('where pythonw 2^>nul') do (
    echo "%%P" | findstr /i "\\WindowsApps\\" >nul
    if errorlevel 1 if not defined PYTHON_EXE set "PYTHON_EXE=%%P"
)
if not defined PYTHON_EXE for /f "delims=" %%P in ('where python 2^>nul') do (
    echo "%%P" | findstr /i "\\WindowsApps\\" >nul
    if errorlevel 1 if not defined PYTHON_EXE set "PYTHON_EXE=%%P"
)
if not defined PYTHON_EXE set "PYTHON_EXE=python.exe"

start "" "%PYTHON_EXE%" "%SCRIPT_DIR%main_win.py" %*
exit /b 0
