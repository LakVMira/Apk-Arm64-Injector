@echo off
setlocal
cd /d "%~dp0"

if exist ".venv\Scripts\pythonw.exe" (
    start "" ".venv\Scripts\pythonw.exe" -m src.app
    exit /b 0
)

where pythonw.exe >nul 2>nul
if not errorlevel 1 (
    start "" pythonw.exe -m src.app
    exit /b 0
)

where python.exe >nul 2>nul
if not errorlevel 1 (
    start "" python.exe -m src.app
    exit /b 0
)

echo Python 3.11 or newer was not found.
echo Run scripts\setup_windows.ps1 to create the virtual environment.
pause
exit /b 1
