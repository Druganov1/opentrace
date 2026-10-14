#requires -Version 5
# Stop and remove the OpenTrace capture driver. Run elevated.
param([string]$ServiceName = 'otracedrv')
$ErrorActionPreference = 'Continue'

& sc.exe stop $ServiceName *> $null
Start-Sleep -Milliseconds 500
& sc.exe delete $ServiceName *> $null

$target = Join-Path "$env:ProgramFiles\OpenTrace\drivers" 'otrace.sys'
if (Test-Path $target) { Remove-Item -Force $target }

Write-Host "driver service '$ServiceName' removed." -ForegroundColor Green
