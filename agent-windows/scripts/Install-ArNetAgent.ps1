#Requires -RunAsAdministrator
# UTF-8 with BOM required for Windows PowerShell 5.1.
<#
.SYNOPSIS
  Instalacja / aktualizacja agenta Ar-Net (usluga Windows "ArNetAgent") bez MSI.
.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\Install-ArNetAgent.ps1 -ServerUrl https://panel.firma.pl:8443 -LicenseKey AR-XXXXX-XXXXX-XXXXX-XXXXX
.EXAMPLE
  .\Install-Client.cmd
  # personalized ZIP from panel — reads install-config.json (no manual -ServerUrl / -LicenseKey)
.EXAMPLE
  .\Install-ArNetAgent.ps1 -ServerUrl https://panel.firma.pl:8443 -EnrollToken arnet-enr-XXXX
#>
[CmdletBinding()]
param(
  [string]$ServerUrl,
  [string]$LicenseKey,
  [string]$EnrollToken,
  # Domyslnie CA z paczki (obok skryptu). Pusta wartosc = TLS publiczny / magazyn systemowy.
  [string]$ServerCaFile,
  [string]$ServerPin,
  [string]$SourceExe,
  [string]$UpdatePublisherKey,
  [string]$InstallDir,
  [switch]$NoTpm,
  [int]$WaitSeconds = 90
)
$ErrorActionPreference = 'Stop'
$ServiceName = 'ArNetAgent'
$DataDir = Join-Path $env:ProgramData 'ArNet\Agent'

# PS 5.1: $PSScriptRoot bywa puste w defaultach param() — wyliczamy katalog skryptu tutaj.
$ScriptDir = $PSScriptRoot
if ([string]::IsNullOrWhiteSpace($ScriptDir)) {
  if ($MyInvocation.MyCommand.Path) { $ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path }
  else { $ScriptDir = (Get-Location).Path }
}
if (-not $PSBoundParameters.ContainsKey('ServerCaFile')) { $ServerCaFile = Join-Path $ScriptDir 'caddy-local-root.crt' }
if (-not $PSBoundParameters.ContainsKey('SourceExe')) { $SourceExe = Join-Path $ScriptDir 'ArNetAgent.exe' }
if (-not $PSBoundParameters.ContainsKey('InstallDir')) { $InstallDir = Join-Path $env:ProgramFiles 'ArNet\Agent' }

function Fail($msg) { Write-Host "BLAD: $msg" -ForegroundColor Red; exit 1 }

# Personalized ZIP from panel: install-config.json already has server_url + license_key.
$installConfigPath = Join-Path $ScriptDir 'install-config.json'
if (Test-Path -LiteralPath $installConfigPath) {
  try {
    $ic = Get-Content -LiteralPath $installConfigPath -Raw -Encoding UTF8 | ConvertFrom-Json
    if (-not $ServerUrl -and $ic.server_url) { $ServerUrl = [string]$ic.server_url }
    if (-not $LicenseKey -and $ic.license_key) { $LicenseKey = [string]$ic.license_key }
    if (-not $ServerPin -and $ic.server_pin) { $ServerPin = [string]$ic.server_pin }
  } catch {
    Fail "Nie mozna odczytac install-config.json: $($_.Exception.Message)"
  }
}

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { Fail 'Uruchom PowerShell jako Administrator.' }
if (-not [Environment]::Is64BitOperatingSystem) { Fail 'Wymagany 64-bitowy Windows (win-x64).' }
if ([string]::IsNullOrWhiteSpace($ServerUrl)) {
  Fail 'Podaj -ServerUrl https://HOST:8443 albo uzyj paczki klienta z install-config.json (panel -> Instalator).'
}
$uri = $null
if (-not [Uri]::TryCreate($ServerUrl.TrimEnd('/'), 'Absolute', [ref]$uri) -or $uri.Scheme -ne 'https') { Fail 'ServerUrl musi miec postac https://HOST:8443' }
if ($LicenseKey -and -not $LicenseKey.ToUpperInvariant().StartsWith('AR-')) { Fail 'LicenseKey musi zaczynac sie od AR-' }
if ($EnrollToken -and -not $EnrollToken.StartsWith('arnet-enr-')) { Fail 'EnrollToken musi zaczynac sie od arnet-enr-' }
if (-not (Test-Path -LiteralPath $SourceExe)) { Fail "Nie znaleziono $SourceExe" }
if ($PSBoundParameters.ContainsKey('ServerCaFile') -and [string]::IsNullOrWhiteSpace($ServerCaFile)) {
  $ServerCaFile = $null
} elseif ($ServerCaFile -and -not (Test-Path -LiteralPath $ServerCaFile)) {
  Fail "Nie znaleziono pliku CA serwera: $ServerCaFile (paczka musi zawierac caddy-local-root.crt obok Install-ArNetAgent.ps1, albo podaj -ServerCaFile '' dla TLS publicznego)."
}

$sig = Get-AuthenticodeSignature -FilePath $SourceExe
if ($sig.Status -ne 'Valid') {
  Write-Warning "ArNetAgent.exe nie ma waznego podpisu Authenticode ($($sig.Status)). Dopuszczalne wylacznie w srodowisku testowym."
} else { Write-Host "Podpis Authenticode OK: $($sig.SignerCertificate.Subject)" }

$svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($svc) {
  Write-Host 'Zatrzymuje istniejaca usluge...'
  if ($svc.Status -ne 'Stopped') { Stop-Service -Name $ServiceName -Force; $svc.WaitForStatus('Stopped', '00:00:30') }
}

New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
Copy-Item -Force -LiteralPath $SourceExe -Destination (Join-Path $InstallDir 'ArNetAgent.exe')
$exe = Join-Path $InstallDir 'ArNetAgent.exe'

New-Item -ItemType Directory -Force -Path $DataDir | Out-Null
& icacls.exe $DataDir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
if ($LASTEXITCODE -ne 0) { Fail 'Nie udalo sie ustawic ACL katalogu danych.' }
if (-not $UpdatePublisherKey) {
  foreach ($cand in @('update-publisher.pem', 'public.pem')) {
    $p = Join-Path $ScriptDir $cand
    if (Test-Path -LiteralPath $p) { $UpdatePublisherKey = $p; break }
  }
}
if ($UpdatePublisherKey) {
  & (Join-Path $ScriptDir 'Set-UpdatePublisherKey.ps1') -PublicKeyFile $UpdatePublisherKey
} elseif (-not (Test-Path -LiteralPath (Join-Path $env:ProgramFiles 'ArNet\Agent\update-publisher.pem'))) {
  Write-Warning 'Brak lokalnego klucza wydawcy: aktualizacje zdalne beda zablokowane.'
}

$cfgPath = Join-Path $DataDir 'agent.json'
$cfg = [ordered]@{ server_url = $uri.AbsoluteUri.TrimEnd('/') }
if ($ServerCaFile) {
  $caDst = Join-Path $DataDir 'server-ca.crt'
  Copy-Item -Force -LiteralPath $ServerCaFile -Destination $caDst
  $cfg.server_ca_file = $caDst
} elseif (Test-Path -LiteralPath $cfgPath) {
  $old = Get-Content -LiteralPath $cfgPath -Raw | ConvertFrom-Json
  if ($old.server_ca_file) { $cfg.server_ca_file = $old.server_ca_file }
}
if ($ServerPin) { $cfg.server_pin = $ServerPin } elseif (Test-Path -LiteralPath $cfgPath) {
  $old = Get-Content -LiteralPath $cfgPath -Raw | ConvertFrom-Json
  if ($old.server_pin) { $cfg.server_pin = $old.server_pin }
}
if ($NoTpm) { $cfg.use_tpm = 'false' }
if ($LicenseKey) { $cfg.license_key = $LicenseKey.Trim().ToUpperInvariant() }
if ($EnrollToken) { $cfg.enroll_token = $EnrollToken }
[IO.File]::WriteAllText($cfgPath, ($cfg | ConvertTo-Json), (New-Object Text.UTF8Encoding($false)))

$state = Join-Path $DataDir 'state.json'
if (-not $LicenseKey -and -not $EnrollToken -and -not (Test-Path -LiteralPath $state)) {
  Fail 'Agent nie jest zarejestrowany - podaj -LicenseKey (panel -> O programie / Klienci) lub legacy -EnrollToken.'
}

$agentVer = try { [Diagnostics.FileVersionInfo]::GetVersionInfo($exe).ProductVersion } catch { '' }
if (-not $agentVer) { $agentVer = try { [Diagnostics.FileVersionInfo]::GetVersionInfo($exe).FileVersion } catch { 'unknown' } }
$svcDescription = "Ar-Net Control Panel - agent $agentVer (heartbeat, inventory; outbound mTLS :8443 only)."

if (-not [Diagnostics.EventLog]::SourceExists($ServiceName)) { New-EventLog -LogName Application -Source $ServiceName }
if (-not $svc) {
  New-Service -Name $ServiceName -BinaryPathName "`"$exe`"" -DisplayName 'Ar-Net Agent' -StartupType Automatic `
    -Description $svcDescription | Out-Null
}
& sc.exe description $ServiceName "$svcDescription" | Out-Null
& sc.exe failure $ServiceName reset= 86400 actions= restart/60000/restart/60000/restart/300000 | Out-Null
& sc.exe sidtype $ServiceName unrestricted | Out-Null
$prevId = $null
if (Test-Path -LiteralPath $state) { $prevId = (Get-Content -LiteralPath $state -Raw | ConvertFrom-Json).agent_id }
Start-Service -Name $ServiceName
Write-Host 'Usluga ArNetAgent uruchomiona. Czekam na rejestracje...'

$deadline = (Get-Date).AddSeconds($WaitSeconds)
$agentId = $null
while ((Get-Date) -lt $deadline) {
  Start-Sleep -Seconds 3
  if (Test-Path -LiteralPath $state) {
    $s = Get-Content -LiteralPath $state -Raw | ConvertFrom-Json
    if ($s.agent_id -and -not $s.revoked -and (-not $EnrollToken -or $s.agent_id -ne $prevId)) { $agentId = $s.agent_id; break }
  }
}
if (-not $agentId) {
  Write-Warning 'Agent nie zarejestrowal sie w czasie oczekiwania. Sprawdz Event Viewer -> Application -> ArNetAgent (allowlista IP, token, CA/pin).'
  exit 2
}
$p = Get-CimInstance Win32_Service -Filter "Name='$ServiceName'"
$listen = Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | Where-Object OwningProcess -eq $p.ProcessId
if ($listen) { Write-Warning "Agent nasluchuje na portach: $($listen.LocalPort -join ', ') - to NIE powinno sie zdarzyc." }
else { Write-Host 'OK: agent nie nasluchuje na zadnym porcie (tylko polaczenia wychodzace).' }
Write-Host "Zarejestrowano. agent_id = $agentId - agent jest widoczny w panelu: Agenci." -ForegroundColor Green
