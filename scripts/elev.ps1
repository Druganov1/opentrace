#requires -Version 5
# Run a script elevated through a single UAC prompt and capture its output.
#
#   powershell -File scripts\elev.ps1 -File drivers\otrace\install.ps1
#   powershell -File scripts\elev.ps1 -File drivers\otrace\sign.ps1 -Args -CreateTestCert
#
# The caller (this shell) is not elevated, so Start-Process -Verb RunAs raises a
# UAC dialog the user approves. Output is redirected to a log file that the
# non-elevated caller can read back.
param(
  [Parameter(Mandatory)][string]$File,
  [string[]]$Args = @(),
  [string]$Log = (Join-Path $env:TEMP 'otrace-elev.log')
)
$ErrorActionPreference = 'Stop'

$script = (Resolve-Path $File).Path
if (-not (Test-Path $script)) { throw "not found: $script" }
Remove-Item $Log -Force -ErrorAction SilentlyContinue

$argText = if ($Args.Count) { ($Args -join ' ') } else { '' }
$inner = "& '$script' $argText *> '$Log'"

Write-Host "elevating: $script $argText" -ForegroundColor Cyan
Start-Process powershell.exe -Verb RunAs -Wait `
  -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-Command', $inner)

if (Test-Path $Log) {
  Get-Content $Log
} else {
  Write-Host "no output captured - the UAC prompt was probably dismissed" -ForegroundColor Yellow
  exit 1
}
