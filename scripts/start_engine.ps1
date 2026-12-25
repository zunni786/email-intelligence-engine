# Starts the Email Intelligence Engine in the background if it is not already responding.
# Safe to run repeatedly (idempotent): the Windows logon scheduled task calls it every few minutes.
$ErrorActionPreference = 'Stop'

$project = Split-Path -Parent $PSScriptRoot
$python = Join-Path $project '.venv\Scripts\python.exe'

if (-not (Test-Path -LiteralPath $python)) {
    Write-Output "Python environment not found: $python. Run start.bat once first."
    exit 1
}

# Already running and healthy on the local dashboard? Nothing to do.
try {
    $health = Invoke-WebRequest -Uri 'http://127.0.0.1:8000/api/health' -UseBasicParsing -TimeoutSec 2
    if ($health.StatusCode -eq 200) { exit 0 }
} catch {
    # Not reachable: fall through and start a fresh instance.
}

$logDir = Join-Path $env:TEMP 'eii_logs'
New-Item -ItemType Directory -Force -Path $logDir | Out-Null
$outLog = Join-Path $logDir 'engine.out.log'
$errLog = Join-Path $logDir 'engine.err.log'

Start-Process -FilePath $python -ArgumentList 'run.py' `
    -WorkingDirectory $project `
    -WindowStyle Hidden `
    -RedirectStandardOutput $outLog `
    -RedirectStandardError $errLog | Out-Null

exit 0
