#requires -Version 5
# Sign the freshly built driver, install it, and probe it. One elevated shot.
#   powershell -File scripts\elev.ps1 -File drivers\otrace\deploy.ps1
$ErrorActionPreference = 'Stop'

& (Join-Path $PSScriptRoot 'sign.ps1') -CreateTestCert
& (Join-Path $PSScriptRoot 'install-and-probe.ps1')

# Trust the interception CA so applications accept the minted certificates.
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$engine = Join-Path $repo 'otraced.exe'
$dataDir = Join-Path $repo '_m0data'
if (Test-Path $engine) {
  Write-Host "== installing root CA ==" -ForegroundColor Cyan
  & $engine -install-ca -data-dir $dataDir
}
