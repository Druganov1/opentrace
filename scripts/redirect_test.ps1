#requires -Version 5
# Verify transparent (proxy-less) HTTPS interception, scoped to one process so
# nothing else on the machine is affected.
#
#   1. start the test client (it waits before making an HTTPS request)
#   2. start the engine with -redirect 443 -redirect-pid <that pid>
#   3. the client's request should be redirected, decrypted and recorded
#   4. tear down and confirm normal HTTPS still works
#
# Run non-elevated (the driver service must already be installed).
param([string]$Url = 'https://example.com/')
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

$engine = Join-Path $root 'otraced.exe'
$clientExe = Join-Path $root 'redirtest.exe'
$dataDir = Join-Path $root '_m0data'
$clientLog = Join-Path $dataDir 'redir-client.log'
$engineLog = Join-Path $dataDir 'redir-engine.log'

if (-not (Test-Path $engine)) { throw "missing $engine" }
if (-not (Test-Path $clientExe)) { throw "missing $clientExe" }

$client = $null
$srv = $null
try {
  Write-Host "== starting test client (10s delay) ==" -ForegroundColor Cyan
  Remove-Item $clientLog -Force -ErrorAction SilentlyContinue
  $client = Start-Process -FilePath $clientExe `
    -ArgumentList @('-delay', '10s', '-url', $Url) `
    -PassThru -WindowStyle Hidden -RedirectStandardOutput $clientLog

  $clientPid = 0
  for ($i = 0; $i -lt 40 -and $clientPid -eq 0; $i++) {
    Start-Sleep -Milliseconds 200
    if (Test-Path $clientLog) {
      $m = Select-String -Path $clientLog -Pattern 'pid=(\d+)' | Select-Object -First 1
      if ($m) { $clientPid = [int]$m.Matches[0].Groups[1].Value }
    }
  }
  if ($clientPid -eq 0) { throw "client did not report its pid" }
  Write-Host "  client pid = $clientPid" -ForegroundColor Cyan

  Write-Host "== starting engine (redirect 443 -> 127.0.0.1:8443, pid $clientPid) ==" -ForegroundColor Cyan
  $srv = Start-Process -FilePath $engine `
    -ArgumentList @('-backend', 'driver', '-redirect', '443', '-redirect-to', '8443',
                    '-redirect-pid', "$clientPid", '-listen', '127.0.0.1:8123',
                    '-no-proxy', '-data-dir', $dataDir) `
    -PassThru -WindowStyle Hidden -RedirectStandardOutput $engineLog -RedirectStandardError "$engineLog.err"

  Start-Sleep -Seconds 2
  $status = curl.exe -s 'http://127.0.0.1:8123/api/status' | ConvertFrom-Json
  Write-Host ("  engine capture = " + $status.capture) -ForegroundColor Cyan

  Write-Host "== waiting for the client's request ==" -ForegroundColor Cyan
  Wait-Process -Id $client.Id -Timeout 40 -ErrorAction SilentlyContinue
  Get-Content $clientLog -ErrorAction SilentlyContinue | ForEach-Object { "  client: $_" }

  Start-Sleep -Milliseconds 800
  Write-Host "== driver counters ==" -ForegroundColor Cyan
  & $engine -driverinfo

  $flows = curl.exe -s 'http://127.0.0.1:8123/api/flows' | ConvertFrom-Json
  Write-Host ("  flows captured: " + $flows.total) -ForegroundColor Cyan
  $flows.items | Where-Object { $_.scheme -eq 'https' } | Select-Object -First 5 | ForEach-Object {
    Write-Host ("   {0,-5} {1,-6} {2,-34} status={3} size={4} decoded={5}" -f $_.clientId, $_.method, $_.url, $_.status, $_.respBodySize, $_.decoded)
  }

  Write-Host "== engine stderr ==" -ForegroundColor Cyan
  Get-Content "$engineLog.err" -ErrorAction SilentlyContinue | Select-Object -Last 10 | ForEach-Object { "  $_" }

  $hit = $flows.items | Where-Object { $_.scheme -eq 'https' -and $_.respBodySize -gt 0 } | Select-Object -First 1
  if ($hit) {
    $body = (curl.exe -s ("http://127.0.0.1:8123/api/flows/" + $hit.id + "/body?side=response")) -join "`n"
    Write-Host "== response body (first 200 chars) ==" -ForegroundColor Green
    Write-Host ("  " + $body.Substring(0, [Math]::Min(200, $body.Length)))
    Write-Host "PASS: transparent HTTPS interception works" -ForegroundColor Green
  } else {
    Write-Host "FAIL: no decrypted https flow captured" -ForegroundColor Red
  }
}
finally {
  if ($srv) { Stop-Process -Id $srv.Id -Force -ErrorAction SilentlyContinue }
  if ($client) { Stop-Process -Id $client.Id -Force -ErrorAction SilentlyContinue }
  Start-Sleep -Milliseconds 800
  Write-Host "== teardown: normal HTTPS should still work ==" -ForegroundColor Cyan
  try { $r = Invoke-WebRequest -Uri 'https://example.com' -UseBasicParsing -TimeoutSec 15; "  direct https -> " + $r.StatusCode } catch { "  FAILED: " + $_.Exception.Message }
}
