#Requires -RunAsAdministrator
# UTF-8 with BOM required for Windows PowerShell 5.1.
<#
.SYNOPSIS
  Odinstalowanie agenta Ar-Net: usluga, binarka, certyfikat klienta.
  Uwaga: odinstalowanie NIE odwoluje agenta w panelu - zrob to w panelu (Agenci -> Odwolaj).
.PARAMETER KeepData  Zachowaj %ProgramData%\ArNet\Agent.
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
  Write-Host 'Usluga usunieta.'
}
$state = Join-Path $DataDir 'state.json'
if (Test-Path $state) {
  $s = Get-Content $state -Raw | ConvertFrom-Json
  if ($s.cert_thumbprint -and (Test-Path "Cert:\LocalMachine\My\$($s.cert_thumbprint)")) {
    Remove-Item "Cert:\LocalMachine\My\$($s.cert_thumbprint)" -DeleteKey
    Write-Host "Usunieto certyfikat klienta i klucz ($($s.cert_thumbprint))."
  }
}
if (Test-Path $InstallDir) { Remove-Item -Recurse -Force $InstallDir }
if (-not $KeepData -and (Test-Path $DataDir)) { Remove-Item -Recurse -Force $DataDir }
Write-Host 'Agent odinstalowany. Pamietaj o odwolaniu go w panelu (Agenci -> Odwolaj).'
