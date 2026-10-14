#requires -Version 5
# End-to-end smoke test for the OpenTrace M0 engine.
#   - builds otraced
#   - starts a local origin server
#   - sends one plain HTTP and one HTTPS (MITM) request through the proxy
#   - asserts the engine captured them and reports stats
#
# Note: -ssl-no-revoke is passed to curl because Windows schannel insists on
# certificate revocation checking, which a freshly minted local CA cannot
# provide. Browsers/OS stores do not require this.
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

# curl honours NO_PROXY; clear it so the loopback origin still goes via the proxy.
$env:NO_PROXY = ''
$env:no_proxy = ''

function Fail($msg) { Write-Host "FAIL: $msg" -ForegroundColor Red; exit 1 }

Write-Host "== building ==" -ForegroundColor Cyan
go build -o otraced.exe ./cmd/otraced

$data = Join-Path $root "_m0data"
New-Item -ItemType Directory -Force -Path $data | Out-Null

Write-Host "== starting engine + origin ==" -ForegroundColor Cyan
$srv = Start-Process -FilePath (Join-Path $root 'otraced.exe') `
  -ArgumentList @('-listen', '127.0.0.1:8123', '-proxy', '127.0.0.1:8888', '-data-dir', $data) `
  -PassThru -WindowStyle Hidden
$py = Start-Process -FilePath 'python' `
  -ArgumentList @('-m', 'http.server', '9099', '--bind', '127.0.0.1') `
  -PassThru -WindowStyle Hidden

try {
  Start-Sleep -Seconds 3
  $ca = Join-Path $data 'otrace-ca.crt'

  Write-Host "== sanity: origin reachable ==" -ForegroundColor Cyan
  $direct = (curl.exe -s http://127.0.0.1:9099/) -join "`n"
  if ($direct.Length -lt 100) { Fail "origin server on 127.0.0.1:9099 is not responding" }
  Write-Host ("  origin bytes: " + $direct.Length)

  Write-Host "== plain HTTP through proxy ==" -ForegroundColor Cyan
  $plain = (curl.exe -s -x http://127.0.0.1:8888 http://127.0.0.1:9099/) -join "`n"
  Write-Host ("  bytes: " + $plain.Length)
  if ($plain.Length -lt 100) { Fail "plain response too small; got: $plain" }

  Write-Host "== HTTPS through proxy (MITM) ==" -ForegroundColor Cyan
  $https = (curl.exe -s --ssl-no-revoke -x http://127.0.0.1:8888 --cacert $ca https://example.com/) -join "`n"
  Write-Host ("  bytes: " + $https.Length)
  if ($https.Length -lt 100) { Fail "https response too small" }

  Start-Sleep -Seconds 1
  Write-Host "== captured flows ==" -ForegroundColor Cyan
  $flows = curl.exe -s 'http://127.0.0.1:8123/api/flows?limit=50' | ConvertFrom-Json
  Write-Host ("  total: " + $flows.total)
  $flows.items | Select-Object clientId, method, host, status, scheme, @{n='size';e={$_.reqBodySize + $_.respBodySize}}, processName |
    Format-Table -AutoSize | Out-String | Write-Host

  if ($flows.total -lt 2) { Fail "expected at least 2 captured flows, got $($flows.total)" }

  $httpsFlow = $flows.items | Where-Object { $_.scheme -eq 'https' } | Select-Object -First 1
  if (-not $httpsFlow) { Fail "no https flow was captured" }
  if ($httpsFlow.status -ne 200) { Fail "https flow status = $($httpsFlow.status)" }

  Write-Host "== stats ==" -ForegroundColor Cyan
  (curl.exe -s 'http://127.0.0.1:8123/api/stats' | ConvertFrom-Json) | ConvertTo-Json -Compress | Write-Host

  Write-Host "== decoded HTTPS response body ==" -ForegroundColor Cyan
  $b = curl.exe -s ("http://127.0.0.1:8123/api/flows/" + $httpsFlow.id + "/body?side=response")
  Write-Host ("  first 120 bytes: " + $b.Substring(0, [Math]::Min(120, $b.Length)))

  Write-Host "== cURL export (first flow) ==" -ForegroundColor Cyan
  $c = curl.exe -s ("http://127.0.0.1:8123/api/flows/" + $flows.items[-1].id + "/curl") | ConvertFrom-Json
  Write-Host ("  " + ($c.curl -split "`n")[0])

  Write-Host "PASS" -ForegroundColor Green
}
finally {
  Stop-Process -Id $srv.Id -Force -ErrorAction SilentlyContinue
  Stop-Process -Id $py.Id -Force -ErrorAction SilentlyContinue
  Write-Host "== stopped ==" -ForegroundColor Cyan
}
