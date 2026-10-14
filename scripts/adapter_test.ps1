#requires -Version 5
# Adapter integration test: Python read client + live addon interception.
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root
$env:NO_PROXY = ''; $env:no_proxy = ''
$env:PYTHONPATH = Join-Path $root 'adapters\python'

function Fail($m) { Write-Host "FAIL: $m" -ForegroundColor Red; exit 1 }

Write-Host "== building + starting engine ==" -ForegroundColor Cyan
go build -o otraced.exe ./cmd/otraced
$data = Join-Path $root "_m0data"
New-Item -ItemType Directory -Force -Path $data | Out-Null
$srv = Start-Process -FilePath (Join-Path $root 'otraced.exe') `
  -ArgumentList @('-listen','127.0.0.1:8123','-proxy','127.0.0.1:8888','-data-dir',$data) `
  -PassThru -WindowStyle Hidden

$addonLog = Join-Path $data 'addon.log'
$addon = $null
try {
  Start-Sleep -Seconds 2

  Write-Host "== python read client ==" -ForegroundColor Cyan
  python (Join-Path $root 'scripts\py_read_selftest.py')
  if ($LASTEXITCODE -ne 0) { Fail "python read client" }

  Write-Host "== start live addon ==" -ForegroundColor Cyan
  $addon = Start-Process -FilePath 'python' -ArgumentList @('adapters\python\examples\addon_example.py') `
    -PassThru -WindowStyle Hidden -RedirectStandardOutput $addonLog -RedirectStandardError "$addonLog.err"
  Start-Sleep -Seconds 2

  Write-Host "== addon: synthetic response for /health ==" -ForegroundColor Cyan
  $health = curl.exe -s -x http://127.0.0.1:8888 http://example.com/health
  Write-Host ("  " + $health)
  if ($health -notmatch 'served_by') { Get-Content "$addonLog.err" -ErrorAction SilentlyContinue | Write-Host; Fail "addon did not answer /health" }

  Write-Host "== addon: header injection on /v1/ ==" -ForegroundColor Cyan
  curl.exe -s -x http://127.0.0.1:8888 http://example.com/v1/thing | Out-Null
  Start-Sleep -Milliseconds 800
  $flows = curl.exe -s 'http://127.0.0.1:8123/api/flows?limit=20' | ConvertFrom-Json
  $injected = $false
  foreach ($f in $flows.items) {
    if ($f.url -match '/v1/thing') {
      foreach ($h in $f.requestHeaders) { if ($h.name -eq 'X-Debug' -and $h.value -eq 'opentrace') { $injected = $true } }
    }
  }
  if (-not $injected) { Fail "X-Debug header was not injected by the addon" }
  Write-Host "  X-Debug header present on the captured request" -ForegroundColor Green

  Write-Host "PASS" -ForegroundColor Green
}
finally {
  Stop-Process -Id $srv.Id -Force -ErrorAction SilentlyContinue
  if ($addon) { Stop-Process -Id $addon.Id -Force -ErrorAction SilentlyContinue }
  Write-Host "== stopped ==" -ForegroundColor Cyan
}
