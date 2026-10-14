#requires -Version 5
# Sign otrace.sys. Run elevated.
#
#   -CreateTestCert   create (or reuse) a self-signed code-signing cert, trust it
#                     locally, and sign with it. Requires test signing, which
#                     only takes effect AFTER A REBOOT:
#                        bcdedit /set testsigning on
#                        shutdown /r /t 0
#   -Pfx <path> [-Password <pw>]   sign with an existing certificate instead.
param(
  [string]$Driver = (Join-Path $PSScriptRoot 'build\x64\Release\otrace.sys'),
  [switch]$CreateTestCert,
  [string]$Pfx,
  [string]$Password,
  [string]$Subject = 'CN=OpenTrace Test Signing'
)
$ErrorActionPreference = 'Stop'

$id = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)) {
  throw "must run elevated (writes to the LocalMachine certificate stores)"
}

function Get-SignTool {
  $root = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows Kits\Installed Roots').KitsRoot10
  $cand = Get-ChildItem (Join-Path $root 'bin') -Directory |
          Sort-Object Name -Descending |
          ForEach-Object { Join-Path $_.FullName 'x64\signtool.exe' } |
          Where-Object { Test-Path $_ } | Select-Object -First 1
  if (-not $cand) { throw "signtool.exe not found under $root\bin (install the Windows SDK/WDK)." }
  return $cand
}

if (-not (Test-Path $Driver)) { throw "driver not found: $Driver (run build.ps1 first)" }
$signtool = Get-SignTool

if ($CreateTestCert) {
  # Reuse an existing cert for this subject so repeated runs stay idempotent.
  $cert = Get-ChildItem Cert:\LocalMachine\My |
          Where-Object { $_.Subject -eq $Subject -and $_.HasPrivateKey } |
          Select-Object -First 1

  if (-not $cert) {
    Write-Host "creating self-signed code-signing certificate" -ForegroundColor Cyan
    $cert = New-SelfSignedCertificate `
      -Type CodeSigningCert -Subject $Subject -CertStoreLocation Cert:\LocalMachine\My `
      -KeyUsage DigitalSignature -KeyExportPolicy Exportable -NotAfter (Get-Date).AddYears(5)
  } else {
    Write-Host "reusing existing certificate $($cert.Thumbprint)" -ForegroundColor Cyan
  }

  # Trust it for this machine so the loader accepts the signature.
  $cerPath = Join-Path $env:TEMP 'otrace-codesign.cer'
  Export-Certificate -Cert $cert -FilePath $cerPath -Force | Out-Null
  foreach ($store in 'Root', 'TrustedPublisher') {
    Import-Certificate -FilePath $cerPath -CertStoreLocation "Cert:\LocalMachine\$store" | Out-Null
  }
  Write-Host "trusted in LocalMachine\Root + TrustedPublisher (thumbprint $($cert.Thumbprint))" -ForegroundColor Cyan

  # Select by thumbprint: unambiguous, unlike /n plus /a.
  & $signtool sign /fd SHA256 /sha1 $cert.Thumbprint /sm $Driver
}
elseif ($Pfx) {
  $signArgs = @('sign', '/fd', 'SHA256', '/f', $Pfx)
  if ($Password) { $signArgs += @('/p', $Password) }
  $signArgs += $Driver
  & $signtool @signArgs
}
else {
  throw "choose -CreateTestCert or -Pfx <path>"
}

if ($LASTEXITCODE -ne 0) { throw "signtool failed ($LASTEXITCODE)" }
Write-Host "signed: $Driver" -ForegroundColor Green

# Authenticode verification against the local trust stores.
& $signtool verify /pa /v $Driver
if ($LASTEXITCODE -ne 0) {
  Write-Host "note: verify /pa did not pass, but the signature was applied." -ForegroundColor Yellow
}

Write-Host ""
Write-Host "NEXT STEPS" -ForegroundColor Yellow
Write-Host "  1. Test signing only applies after a reboot:"
Write-Host "       (check) bcdedit /enum {current} | findstr testsigning   -> expect 'testsigning Yes'"
Write-Host "       shutdown /r /t 0"
Write-Host "  2. After the reboot, run (elevated):"
Write-Host "       powershell -File `"$PSScriptRoot\install.ps1`""
Write-Host "  3. Then: otraced.exe -backend driver"
