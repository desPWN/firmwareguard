# Registers the per-user Windows URI protocol `firmwareguard-bridge://` so
# FirmwareGuard's web UI "Start Bridge" button can launch the local Hardware
# Flash Bridge silently (no admin privileges required).

$ErrorActionPreference = "Stop"

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$BridgeScript = Join-Path $ScriptDir "firmwareguard-flash-bridge.py"

if (-not (Test-Path $BridgeScript)) {
    throw "Could not find $BridgeScript"
}

$PythonCmd = Get-Command pythonw -ErrorAction SilentlyContinue
if (-not $PythonCmd) {
    $PythonCmd = Get-Command python -ErrorAction SilentlyContinue
}
if (-not $PythonCmd) {
    throw "Python 3 not found on PATH."
}
$PythonExe = $PythonCmd.Source

$RegRoot = "HKCU:\Software\Classes\firmwareguard-bridge"
New-Item -Path $RegRoot -Force | Out-Null
Set-ItemProperty -Path $RegRoot -Name "(Default)" -Value "URL:FirmwareGuard Hardware Flash Bridge"
Set-ItemProperty -Path $RegRoot -Name "URL Protocol" -Value ""

$IconKey = Join-Path $RegRoot "DefaultIcon"
New-Item -Path $IconKey -Force | Out-Null
Set-ItemProperty -Path $IconKey -Name "(Default)" -Value "`"$PythonExe`",0"

$CmdKey = Join-Path $RegRoot "shell\open\command"
New-Item -Path $CmdKey -Force | Out-Null
$CommandLine = "`"$PythonExe`" `"$BridgeScript`" --bind 0.0.0.0 --port 9998 --uri `"%1`""
Set-ItemProperty -Path $CmdKey -Name "(Default)" -Value $CommandLine

Write-Host "[OK] Registered firmwareguard-bridge:// protocol handler:"
Write-Host "     $CommandLine"
