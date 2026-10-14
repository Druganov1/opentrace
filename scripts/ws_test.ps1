#requires -Version 5
# Verify WebSocket capture through the redirect path: a client connects over
# wss:// with no proxy, sends a message, and the engine records the frames.
param([string]$Url = 'wss://ws.postman-echo.com/raw')
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

$engine = Join-Path $root 'otraced.exe'
$wsExe = Join-Path $root 'wstest.exe'
$dataDir = Join-Path $root '_m0data'
$wsLog = Join-Path $dataDir 'ws-client.log'
$engineLog = Join-Path $dataDir 'ws-engine.log'

$client = $null
$srv = $null
try {
  Write-Host "== starting ws client (10s delay) ==" -ForegroundColor Cyan
  Remove-Item $wsLog -Force -ErrorAction SilentlyContinue
  $client = Start-Process -FilePath $wsExe -ArgumentList @('-delay', '10s', '-url', $Url) `
    -PassThru -WindowStyle Hidden -RedirectStandardOutput $wsLog

  $clientPid = 0
  for ($i = 0; $i -lt 40 -and $clientPid -eq 0; $i++) {
    Start-Sleep -Milliseconds 200
    if (Test-Path $wsLog) {
      $m = Select-String -Path $wsLog -Pattern 'pid=(\d+)' | Select-Object -First 1
      if ($m) { $clientPid = [int]$m.Matches[0].Groups[1].Value }
    }
  }
  if ($clientPid -eq 0) { throw "ws client did not report its pid" }
  Write-Host "  client pid = $clientPid" -ForegroundColor Cyan

  Write-Host "== starting engine (redirect 443 -> 127.0.0.1:8443, pid $clientPid) ==" -ForegroundColor Cyan
  $srv = Start-Process -FilePath $engine `
    -ArgumentList @('-backend', 'driver', '-redirect', '443', '-redirect-to', '8443',
                    '-redirect-pid', "$clientPid", '-listen', '127.0.0.1:8123',
                    '-no-proxy', '-data-dir', $dataDir) `
    -PassThru -WindowStyle Hidden -RedirectStandardOutput $engineLog -RedirectStandardError "$engineLog.err"

  Start-Sleep -Seconds 2
  Wait-Process -Id $client.Id -Timeout 40 -ErrorAction SilentlyContinue
  Start-Sleep -Milliseconds 1500
  Write-Host "== ws client output ==" -ForegroundColor Cyan
  Get-Content $wsLog -ErrorAction SilentlyContinue | ForEach-Object { "  $_" }

  Write-Host "== engine redirect log ==" -ForegroundColor Cyan
  Get-Content "$engineLog.err" -ErrorAction SilentlyContinue | Select-Object -Last 6 | ForEach-Object { "  $_" }

  $flows = curl.exe -s 'http://127.0.0.1:8123/api/flows' | ConvertFrom-Json
  $ws = $flows.items | Where-Object { $_.isWebsocket } | Select-Object -First 1
  if (-not $ws) {
    Write-Host "FAIL: no websocket flow captured" -ForegroundColor Red
    return
  }
  Write-Host ("== ws flow: {0} {1} status={2} messages={3} ==" -f $ws.method, $ws.url, $ws.status, $ws.messageCount) -ForegroundColor Cyan

  $msgs = curl.exe -s ("http://127.0.0.1:8123/api/flows/" + $ws.id + "/messages") | ConvertFrom-Json
  $msgs.messages | Select-Object -First 8 | ForEach-Object {
    $text = $_.text
    if (-not $text) { $text = "<binary " + $_.size + ">" }
    Write-Host ("   {0,-7} {1,-5} {2}" -f $_.direction, $_.opcode, $text)
  }
  if ($msgs.count -ge 2) {
    Write-Host "PASS: websocket frames captured" -ForegroundColor Green
  } else {
    Write-Host "FAIL: expected at least 2 frames, got $($msgs.count)" -ForegroundColor Red
  }
}
finally {
  if ($srv) { Stop-Process -Id $srv.Id -Force -ErrorAction SilentlyContinue }
  if ($client) { Stop-Process -Id $client.Id -Force -ErrorAction SilentlyContinue }
}
