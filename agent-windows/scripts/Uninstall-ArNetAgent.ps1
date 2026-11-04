<#
.SYNOPSIS
  Odinstalowanie agenta Ar-Net: usługa, binarka, certyfikat klienta (LocalMachine\My) i jego klucz.
  Uwaga: odinstalowanie NIE odwołuje agenta w panelu — zrób to w panelu (Agenci → Odwołaj).
.PARAMETER KeepData  Zachowaj %ProgramData%\ArNet\Agent (np. do diagnostyki).
#>
[CmdletBinding()]
param([switch]$KeepData, [string]$InstallDir = (Join-Path $env:ProgramFiles 'ArNet\Agent'))
$ErrorActionPreference = 'Stop'
$ServiceName = 'ArNetAgent'
$DataDir = Join-Path $env:ProgramData 'ArNet\Agent'

$svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($svc) {
  if ($svc.Status -ne 'Stopped') { Stop-Service -Name $ServiceName -Force; $svc.WaitForStatus('Stopped', '00:00:30') }
  & sc.exe delete $ServiceName | Out-Null
  Write-Host 'Usługa usunięta.'
}
$state = Join-Path $DataDir 'state.json'
if (Test-Path $state) {
  $s = Get-Content $state -Raw | ConvertFrom-Json
  if ($s.cert_thumbprint -and (Test-Path "Cert:\LocalMachine\My\$($s.cert_thumbprint)")) {
    Remove-Item "Cert:\LocalMachine\My\$($s.cert_thumbprint)" -DeleteKey
    Write-Host "Usunięto certyfikat klienta i klucz ($($s.cert_thumbprint))."
  }
}
if (Test-Path $InstallDir) { Remove-Item -Recurse -Force $InstallDir }
if (-not $KeepData -and (Test-Path $DataDir)) { Remove-Item -Recurse -Force $DataDir }
Write-Host 'Agent odinstalowany. Pamiętaj o odwołaniu go w panelu (Agenci → Odwołaj).'
