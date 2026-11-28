@echo off
setlocal EnableExtensions
title FirmwareGuard Hardware Flash Bridge (Port 9998)

set "SCRIPT_DIR=%~dp0"
set "BRIDGE=%SCRIPT_DIR%firmwareguard-flash-bridge.py"

where python >nul 2>&1
if errorlevel 1 (
    echo [ERROR] Python 3 not found on PATH. Install Python 3.10+ first.
    pause
    exit /b 1
)

echo ============================================================================
echo   FirmwareGuard Hardware Flash Bridge
echo   Supports: CH341B, CH341A, XGecu T48/TL866, Raspberry Pi SPI, FTDI, flashrom
echo   Listening on http://0.0.0.0:9998 (reachable from Docker via host.docker.internal)
echo ============================================================================
echo.
python "%BRIDGE%" --bind 0.0.0.0 --port 9998 %*
pause
