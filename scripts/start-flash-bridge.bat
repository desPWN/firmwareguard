@echo off
setlocal EnableExtensions
title FirmwareGuard Hardware Flash Bridge (Port 9998)

set "SCRIPT_DIR=%~dp0"
set "BRIDGE=%SCRIPT_DIR%firmwareguard-flash-bridge.py"

set "PY_CMD="
python --version >nul 2>&1
if not errorlevel 1 (
    set "PY_CMD=python"
) else (
    py -3 --version >nul 2>&1
    if not errorlevel 1 (
        set "PY_CMD=py -3"
    )
)

if "%PY_CMD%"=="" (
    echo [ERROR] Python 3 not found on PATH. Install Python 3.10+ first.
    pause
    exit /b 1
)

echo ============================================================================
echo   FirmwareGuard Hardware Flash Bridge
echo   Supports: CH341B, CH341A, XGecu T48/TL866, Raspberry Pi SPI, FTDI, flashrom
echo   Listening on http://0.0.0.0:9998 (auto-loads FLASH_BRIDGE_TOKEN from .env)
echo ============================================================================
echo.
%PY_CMD% "%BRIDGE%" --bind 0.0.0.0 --port 9998 %*
pause
