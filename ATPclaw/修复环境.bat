@echo off
setlocal
cd /d "%~dp0"

set "PYTHON_EXE="
set "USE_PY_LAUNCHER=0"
if exist "C:\Program Files\Python314\python.exe" (
    set "PYTHON_EXE=C:\Program Files\Python314\python.exe"
)

if not defined PYTHON_EXE (
    py -3.14 -V >nul 2>nul
    if not errorlevel 1 (
        set "USE_PY_LAUNCHER=1"
        set "PYTHON_EXE=py -3.14"
    )
)

if not defined PYTHON_EXE (
    echo Python 3.14 x64 was not found.
    echo Install Python 3.14, then run this file again.
    pause
    exit /b 1
)

echo Python:
echo %PYTHON_EXE%
echo.

set "REBUILD_VENV=0"
if exist ".venv\Scripts\python.exe" (
    echo Checking existing .venv ...
    ".venv\Scripts\python.exe" -m pip --version >nul 2>nul
    if errorlevel 1 (
        echo Existing .venv is broken. Rebuilding it.
        set "REBUILD_VENV=1"
    ) else (
        echo Existing .venv found. Reusing it.
    )
) else (
    set "REBUILD_VENV=1"
)

if "%REBUILD_VENV%"=="1" (
    if exist ".venv" (
        rmdir /s /q ".venv" >nul 2>nul
    )
    if exist ".venv" (
        echo Could not remove the old .venv.
        echo Close PyCharm and any Python window using this project, then run this file again.
        pause
        exit /b 1
    )
    echo Creating project .venv ...
    if "%USE_PY_LAUNCHER%"=="1" (
        py -3.14 -m venv ".venv"
    ) else (
        "%PYTHON_EXE%" -m venv ".venv"
    )
    if errorlevel 1 goto :fail
)

echo Upgrading pip ...
".venv\Scripts\python.exe" -m pip install --upgrade pip
if errorlevel 1 goto :fail

echo Installing project dependencies ...
".venv\Scripts\python.exe" -m pip install -r "requirements.txt"
if errorlevel 1 goto :fail

echo.
echo Environment repair completed.
echo In PyCharm, set the interpreter to:
echo %~dp0.venv\Scripts\python.exe
echo Then run the environment-check script, and start client.py or server.py.
pause
exit /b 0

:fail
echo.
echo Environment repair failed.
echo Send me the full error message from this window and I will help fix it.
pause
exit /b 1
