#requires -Version 5
# Install and start the OpenTrace capture driver. Run elevated.
param(
  [string]$Driver = (Join-Path $PSScriptRoot 'build\x64\Release\otrace.sys'),
  [string]$ServiceName = 'otracedrv',
  [string]$InstallDir = "$env:ProgramFiles\OpenTrace\drivers"
)
$ErrorActionPreference = 'Stop'

$id = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)) {
  throw "must run elevated"
}
if (-not (Test-Path $Driver)) { throw "driver not found: $Driver (build + sign first)" }

# 0. Stop any running engine FIRST. It holds the control device open, which
#    keeps the driver from unloading and leaves the .sys file locked.
Get-Process otraced -ErrorAction SilentlyContinue | ForEach-Object {
  Write-Host "stopping running engine (pid $($_.Id))" -ForegroundColor Cyan
  Stop-Process -Id $_.Id -Force -ErrorAction SilentlyContinue
}
Start-Sleep -Milliseconds 1200

# 1. Stop and remove any previous service, so the .sys file is not locked by a
#    running image. (Copying before this fails with "being used".)
& sc.exe query $ServiceName *> $null
if ($LASTEXITCODE -eq 0) {
  Write-Host "removing existing service $ServiceName" -ForegroundColor Cyan
  & sc.exe stop $ServiceName *> $null
  # wait for STOP_PENDING to clear
  for ($i = 0; $i -lt 20; $i++) {
    Start-Sleep -Milliseconds 500
    $state = (& sc.exe query $ServiceName 2>&1 | Select-String 'STATE') -join ''
    if ($state -notmatch 'STOP_PENDING' -and $state -notmatch 'STOP ') { break }
  }
  & sc.exe delete $ServiceName *> $null
  Start-Sleep -Milliseconds 800
}

# 2. Copy the signed driver into place, retrying while the image releases.
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
$target = Join-Path $InstallDir 'otrace.sys'
$copied = $false
for ($i = 0; $i -lt 15; $i++) {
  try {
    Copy-Item -Force $Driver $target -ErrorAction Stop
    $copied = $true
    break
  } catch {
    Start-Sleep -Milliseconds 800
  }
}
if (-not $copied) {
  throw ("cannot overwrite ${target}: a driver image is still mapped. " +
         "Close any running otraced.exe and 'sc stop otracedrv', or reboot, then re-run.")
}
Write-Host "installed to $target" -ForegroundColor Cyan

# 3. Create and start the kernel service.
& sc.exe create $ServiceName type= kernel start= auto error= normal binPath= $target
if ($LASTEXITCODE -ne 0) { throw "sc create failed" }

& sc.exe start $ServiceName
if ($LASTEXITCODE -ne 0) { throw "sc start failed (check signing / test signing / Secure Boot)" }

& sc.exe query $ServiceName
Write-Host "driver service '$ServiceName' running. Open \\.\OTrace from the engine." -ForegroundColor Green
