# Registers the per-user Windows URI protocol `firmwareguard-bridge://` so
# FirmwareGuard's web UI "Start Bridge" button can launch the local Hardware
# Flash Bridge silently (no admin privileges required).

$ErrorActionPreference = "Stop"

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$BridgeScript = Join-Path $ScriptDir "firmwareguard-flash-bridge.py"

if (-not (Test-Path $BridgeScript)) {
    throw "Could not find $BridgeScript"
}

function Resolve-RealPython {
    param([string[]]$Names)
    foreach ($name in $Names) {
        $cmds = Get-Command $name -All -ErrorAction SilentlyContinue
        foreach ($cmd in $cmds) {
            $src = $cmd.Source
            if (-not $src) { continue }
            # Skip Windows Store App Execution Alias stubs under WindowsApps
            if ($src -like "*\Microsoft\WindowsApps\*") { continue }
            if (Test-Path $src) { return $src }
        }
    }
    # Fallback via Python Launcher (`py -3`)
    $pyLauncher = Get-Command py -ErrorAction SilentlyContinue
    if ($pyLauncher) {
        $resolved = (& $pyLauncher.Source -3 -c "import sys; print(sys.executable)" 2>$null).Trim()
        if ($resolved -and (Test-Path $resolved)) {
            $pythonwCandidate = Join-Path (Split-Path -Parent $resolved) "pythonw.exe"
            if (Test-Path $pythonwCandidate) { return $pythonwCandidate }
            return $resolved
        }
    }
    return $null
}

$PythonExe = Resolve-RealPython -Names @("pythonw", "python")
if (-not $PythonExe) {
    throw "Python 3 not found on PATH (excluding Windows Store stub)."
}

$RegRoot = "HKCU:\Software\Classes\firmwareguard-bridge"
New-Item -Path $RegRoot -Force | Out-Null
Set-ItemProperty -Path $RegRoot -Name "(Default)" -Value "URL:FirmwareGuard Hardware Flash Bridge"
Set-ItemProperty -Path $RegRoot -Name "URL Protocol" -Value ""

$IconKey = Join-Path $RegRoot "DefaultIcon"
New-Item -Path $IconKey -Force | Out-Null
Set-ItemProperty -Path $IconKey -Name "(Default)" -Value "`"$PythonExe`",0"

$CmdKey = Join-Path $RegRoot "shell\open\command"
New-Item -Path $CmdKey -Force | Out-Null
# Use --protocol-launch so firmwareguard-flash-bridge.py strictly enforces a single
# allowlisted URI argument (start/stop) before argparse runs, blocking %1 argument
# breakout and auto-loading FLASH_BRIDGE_TOKEN from ../.env.
$CommandLine = "`"$PythonExe`" `"$BridgeScript`" --protocol-launch `"%1`""
Set-ItemProperty -Path $CmdKey -Name "(Default)" -Value $CommandLine

Write-Host "[OK] Registered firmwareguard-bridge:// protocol handler:"
Write-Host "     $CommandLine"
