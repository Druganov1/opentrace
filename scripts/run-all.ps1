#requires -Version 5
# Start OpenTrace with full system-wide interception, like HTTP Debugger:
# every process, HTTP and HTTPS, bodies decrypted.
#
#   powershell -File otrace\scripts\run-all.ps1
#   powershell -File otrace\scripts\run-all.ps1 -Ports 443            # HTTPS only
#   powershell -File otrace\scripts\run-all.ps1 -Pid 1234             # one process
#   powershell -File otrace\scripts\run-all.ps1 -Observe             # metadata only
#
# No elevation is needed: the driver is already installed.
param(
  [string]$Ports = '443,80',
  [int]$To = 8443,
  [int]$OnlyPid = 0,
  [switch]$Observe,
  [switch]$Foreground
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

$engine = Join-Path $root 'otraced.exe'
$dataDir = Join-Path $root '_m0data'
if (-not (Test-Path $engine)) { throw "missing $engine (run: go build -o otraced.exe ./cmd/otraced)" }

# stop any previous engine so the device and redirect config are released
Get-Process otraced -ErrorAction SilentlyContinue | ForEach-Object {
  Write-Host "stopping previous engine (pid $($_.Id))" -ForegroundColor Cyan
  Stop-Process -Id $_.Id -Force -ErrorAction SilentlyContinue
}
Start-Sleep -Milliseconds 700

$engineArgs = @('-backend', 'driver', '-listen', '127.0.0.1:8123', '-data-dir', $dataDir)
if (-not $Observe) {
  $engineArgs += @('-redirect', $Ports, '-redirect-to', "$To")
  if ($OnlyPid -gt 0) { $engineArgs += @('-redirect-pid', "$OnlyPid") }
}

if ($Foreground) {
  Write-Host "running: otraced $($engineArgs -join ' ')" -ForegroundColor Cyan
  & $engine @engineArgs
  return
}

$log = Join-Path $dataDir 'engine.log'
$srv = Start-Process -FilePath $engine -ArgumentList $engineArgs -PassThru -WindowStyle Hidden `
  -RedirectStandardOutput $log -RedirectStandardError "$log.err"
Start-Sleep -Seconds 2

try {
  $status = curl.exe -s 'http://127.0.0.1:8123/api/status' | ConvertFrom-Json
} catch {
  Write-Host "engine did not start; see $log.err" -ForegroundColor Red
  exit 1
}

Write-Host ""
Write-Host "OpenTrace is running (pid $($srv.Id))" -ForegroundColor Green
Write-Host "  capture : $($status.capture)"
Write-Host "  UI      : http://127.0.0.1:8123"
Write-Host "  log     : $log"
Write-Host ""
Write-Host "Stop with:  Get-Process otraced | Stop-Process -Force" -ForegroundColor Cyan
