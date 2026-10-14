#requires -Version 5
# Build otrace.sys. Requires: Visual Studio 2022 + the Windows Driver Kit (WDK).
#   winget install Microsoft.WindowsWDK.10.0.26100
param(
  [ValidateSet('Release','Debug')] [string]$Configuration = 'Release',
  [string]$Platform = 'x64'
)
$ErrorActionPreference = 'Stop'
$here = $PSScriptRoot

function Find-VS {
  $vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
  if (-not (Test-Path $vswhere)) { throw "vswhere not found - install Visual Studio 2022." }
  $p = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
  if (-not $p) { throw "No Visual Studio C++ toolset found." }
  return $p
}

function Find-WDK {
  $root = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows Kits\Installed Roots' -ErrorAction SilentlyContinue).KitsRoot10
  if (-not $root) { throw "Windows Kits root not found." }
  if (-not (Test-Path (Join-Path $root 'build'))) {
    throw "WDK not installed (no 'build' directory under $root). Run: winget install Microsoft.WindowsWDK.10.0.26100"
  }
  return $root
}

$vs  = Find-VS
$wdk = Find-WDK
Write-Host "Visual Studio : $vs" -ForegroundColor Cyan
Write-Host "Windows Kits  : $wdk" -ForegroundColor Cyan

$msbuild = Join-Path $vs 'MSBuild\Current\Bin\MSBuild.exe'
if (-not (Test-Path $msbuild)) { throw "MSBuild not found at $msbuild" }

& $msbuild (Join-Path $here 'otrace.vcxproj') `
  /p:Configuration=$Configuration /p:Platform=$Platform `
  /p:WindowsTargetPlatformVersion=10.0.26100.0 `
  /p:SpectreMitigation=false `
  /m /v:minimal

if ($LASTEXITCODE -ne 0) { throw "driver build failed ($LASTEXITCODE)" }

$out = Join-Path $here "build\$Platform\$Configuration\otrace.sys"
if (-not (Test-Path $out)) { throw "build reported success but $out is missing" }
Write-Host "built: $out" -ForegroundColor Green
