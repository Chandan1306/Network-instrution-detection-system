@echo off
setlocal

:: ============================================================
:: Start_NIDS_App.bat
:: Portable launcher for the NIDS Desktop Application.
:: Uses %~dp0 for portable paths — works on any machine.
:: Auto-elevates to Administrator (required for live capture).
:: ============================================================

:: Detect Administrator privileges using 'net session'
net session >nul 2>&1
if %errorLevel% neq 0 (
    echo Requesting Administrator privileges...
    powershell -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)

:: Already running as Administrator
cd /d "%~dp0"
echo Launching NIDS Desktop App...
.\venv\Scripts\python.exe launch_app.py
pause
