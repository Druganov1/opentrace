#requires -Version 5
# Run ELEVATED. Installs the signed driver, starts the service, and proves it
# captures traffic.
#
#   powershell -File otrace\drivers\otrace\install-and-probe.ps1
#
# Use it after the test-signing reboot; it also works before a reboot if test
# mode is already active in the current boot.
$ErrorActionPreference = 'Stop'

$id = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)) {
  throw "must run elevated"
}

Write-Host "== test signing state ==" -ForegroundColor Cyan
$startOpts = ''
try {
  $startOpts = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control' `
      -Name SystemStartOptions -ErrorAction Stop).SystemStartOptions
} catch { }
if ($startOpts -match 'TESTSIGNING') {
  Write-Host "  test mode: ACTIVE  (SystemStartOptions: $startOpts)" -ForegroundColor Green
} else {
  Write-Host "  test mode: not active yet  (SystemStartOptions: '$startOpts')" -ForegroundColor Yellow
  Write-Host "  BCD entry:" -ForegroundColor Yellow
  (bcdedit /enum '{current}' 2>&1) | Select-String -Pattern 'testsigning|identifier' |
    ForEach-Object { "    $($_.Line.Trim())" }
  Write-Host "  A driver load failure below is expected until test mode is on." -ForegroundColor Yellow
}

Write-Host "== installing driver ==" -ForegroundColor Cyan
& (Join-Path $PSScriptRoot 'install.ps1')

$repo = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$engine = Join-Path $repo 'otraced.exe'
if (-not (Test-Path $engine)) { throw "engine not found: $engine (run: go build -o otraced.exe ./cmd/otraced)" }

Write-Host "== probing the driver ==" -ForegroundColor Cyan
& $engine -probe
if ($LASTEXITCODE -ne 0) {
  Write-Host ""
  Write-Host "probe did not see traffic (exit $LASTEXITCODE)." -ForegroundColor Yellow
  Write-Host "If the driver failed to start with error 577, test mode is not active" -ForegroundColor Yellow
  Write-Host "in this boot: reboot, then re-run this script." -ForegroundColor Yellow
}
