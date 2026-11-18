<#
.SYNOPSIS
  Instalacja / aktualizacja agenta Ar-Net (usługa Windows "ArNetAgent") bez MSI.

.DESCRIPTION
  - kopiuje ArNetAgent.exe do %ProgramFiles%\ArNet\Agent,
  - tworzy %ProgramData%\ArNet\Agent z ACL: tylko SYSTEM i Administratorzy,
  - zapisuje agent.json (ServerUrl, jednorazowy EnrollToken, CA/pin serwera) — token jest
    usuwany przez agenta zaraz po udanej rejestracji,
  - rejestruje usługę (LocalSystem, start automatyczny, restart po awarii) i ją uruchamia,
  - czeka na rejestrację (state.json) i sprawdza, że agent NIE nasłuchuje na żadnym porcie.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\Install-ArNetAgent.ps1 -ServerUrl https://panel.firma.pl:8443 -EnrollToken arnet-enr-XXXX

.EXAMPLE
  # serwer z TLS "internal" (Caddy) — CA serwera skopiowane z /opt/arnet/caddy-local-root.crt
  .\Install-ArNetAgent.ps1 -ServerUrl https://10.0.0.5:8443 -EnrollToken arnet-enr-XXXX -ServerCaFile .\caddy-local-root.crt -ServerPin 375e0c…

.EXAMPLE
  # aktualizacja binarki (agent już zarejestrowany, bez tokenu)
  .\Install-ArNetAgent.ps1 -ServerUrl https://panel.firma.pl:8443
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory = $true)][string]$ServerUrl,
  [string]$EnrollToken,
  # Domyślnie CA z paczki instalacyjnej (obok skryptu). Plik jest wymagany w paczce dla TLS internal.
  [string]$ServerCaFile = (Join-Path $PSScriptRoot 'caddy-local-root.crt'),
  [string]$ServerPin,
  [string]$SourceExe = (Join-Path $PSScriptRoot 'ArNetAgent.exe'),
  [string]$InstallDir = (Join-Path $env:ProgramFiles 'ArNet\Agent'),
  [switch]$NoTpm,
  [int]$WaitSeconds = 90
)
$ErrorActionPreference = 'Stop'
$ServiceName = 'ArNetAgent'
$DataDir = Join-Path $env:ProgramData 'ArNet\Agent'

function Fail($msg) { Write-Host "BŁĄD: $msg" -ForegroundColor Red; exit 1 }

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { Fail 'Uruchom PowerShell jako Administrator.' }
if (-not [Environment]::Is64BitOperatingSystem) { Fail 'Wymagany 64-bitowy Windows (win-x64).' }
$uri = $null
if (-not [Uri]::TryCreate($ServerUrl.TrimEnd('/'), 'Absolute', [ref]$uri) -or $uri.Scheme -ne 'https') { Fail 'ServerUrl musi mieć postać https://HOST:8443' }
if ($EnrollToken -and -not $EnrollToken.StartsWith('arnet-enr-')) { Fail 'EnrollToken musi zaczynać się od arnet-enr-' }
if (-not (Test-Path $SourceExe)) { Fail "Nie znaleziono $SourceExe" }
# Pusta wartość = świadomie bez CA (TLS publiczny / magazyn systemowy). Inaczej plik musi istnieć w paczce.
if ($PSBoundParameters.ContainsKey('ServerCaFile') -and [string]::IsNullOrWhiteSpace($ServerCaFile)) {
  $ServerCaFile = $null
} elseif ($ServerCaFile -and -not (Test-Path $ServerCaFile)) {
  Fail "Nie znaleziono pliku CA serwera: $ServerCaFile (paczka musi zawierać caddy-local-root.crt obok Install-ArNetAgent.ps1, albo podaj -ServerCaFile '' dla TLS publicznego)."
}

$sig = Get-AuthenticodeSignature $SourceExe
if ($sig.Status -ne 'Valid') {
  Write-Warning "ArNetAgent.exe nie ma ważnego podpisu Authenticode ($($sig.Status)). Dopuszczalne wyłącznie w środowisku testowym."
} else { Write-Host "Podpis Authenticode OK: $($sig.SignerCertificate.Subject)" }

# 1. Zatrzymaj istniejącą usługę (aktualizacja)
$svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($svc) {
  Write-Host 'Zatrzymuję istniejącą usługę…'
  if ($svc.Status -ne 'Stopped') { Stop-Service -Name $ServiceName -Force; $svc.WaitForStatus('Stopped', '00:00:30') }
}

# 2. Binarka
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
Copy-Item -Force $SourceExe (Join-Path $InstallDir 'ArNetAgent.exe')
$exe = Join-Path $InstallDir 'ArNetAgent.exe'

# 3. Katalog danych: tylko SYSTEM (S-1-5-18) i Administratorzy (S-1-5-32-544)
New-Item -ItemType Directory -Force -Path $DataDir | Out-Null
& icacls.exe $DataDir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
if ($LASTEXITCODE -ne 0) { Fail 'Nie udało się ustawić ACL katalogu danych.' }

# 4. Konfiguracja
$cfgPath = Join-Path $DataDir 'agent.json'
$cfg = [ordered]@{ server_url = $uri.AbsoluteUri.TrimEnd('/') }
if ($ServerCaFile) {
  $caDst = Join-Path $DataDir 'server-ca.crt'
  Copy-Item -Force $ServerCaFile $caDst
  $cfg.server_ca_file = $caDst
} elseif (Test-Path $cfgPath) {
  $old = Get-Content $cfgPath -Raw | ConvertFrom-Json
  if ($old.server_ca_file) { $cfg.server_ca_file = $old.server_ca_file }
}
if ($ServerPin) { $cfg.server_pin = $ServerPin } elseif (Test-Path $cfgPath) {
  $old = Get-Content $cfgPath -Raw | ConvertFrom-Json
  if ($old.server_pin) { $cfg.server_pin = $old.server_pin }
}
if ($NoTpm) { $cfg.use_tpm = 'false' }
if ($EnrollToken) { $cfg.enroll_token = $EnrollToken }
[IO.File]::WriteAllText($cfgPath, ($cfg | ConvertTo-Json), (New-Object Text.UTF8Encoding($false)))

$state = Join-Path $DataDir 'state.json'
if (-not $EnrollToken -and -not (Test-Path $state)) { Fail 'Agent nie jest zarejestrowany — podaj -EnrollToken (panel → Agenci → Tokeny rejestracji).' }

# 5. Dziennik zdarzeń + usługa
if (-not [Diagnostics.EventLog]::SourceExists($ServiceName)) { New-EventLog -LogName Application -Source $ServiceName }
if (-not $svc) {
  New-Service -Name $ServiceName -BinaryPathName "`"$exe`"" -DisplayName 'Ar-Net Agent' -StartupType Automatic `
    -Description 'Ar-Net Control Panel — agent (heartbeat, inwentaryzacja; połączenia wyłącznie wychodzące mTLS :8443).' | Out-Null
}
& sc.exe failure $ServiceName reset= 86400 actions= restart/60000/restart/60000/restart/300000 | Out-Null
& sc.exe sidtype $ServiceName unrestricted | Out-Null
$prevId = $null
if (Test-Path $state) { $prevId = (Get-Content $state -Raw | ConvertFrom-Json).agent_id }
Start-Service -Name $ServiceName
Write-Host 'Usługa ArNetAgent uruchomiona. Czekam na rejestrację…'

# 6. Weryfikacja
$deadline = (Get-Date).AddSeconds($WaitSeconds)
$agentId = $null
while ((Get-Date) -lt $deadline) {
  Start-Sleep -Seconds 3
  if (Test-Path $state) {
    $s = Get-Content $state -Raw | ConvertFrom-Json
    # z tokenem czekamy na NOWĄ rejestrację (nowy agent_id), bez tokenu wystarczy istniejąca
    if ($s.agent_id -and -not $s.revoked -and (-not $EnrollToken -or $s.agent_id -ne $prevId)) { $agentId = $s.agent_id; break }
  }
}
if (-not $agentId) {
  Write-Warning 'Agent nie zarejestrował się w czasie oczekiwania. Sprawdź Podgląd zdarzeń → Application → źródło ArNetAgent (allowlista IP agentów, token, CA/pin serwera).'
  exit 2
}
$p = Get-CimInstance Win32_Service -Filter "Name='$ServiceName'"
$listen = Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | Where-Object OwningProcess -eq $p.ProcessId
if ($listen) { Write-Warning "Agent nasłuchuje na portach: $($listen.LocalPort -join ', ') — to NIE powinno się zdarzyć." }
else { Write-Host 'OK: agent nie nasłuchuje na żadnym porcie (tylko połączenia wychodzące).' }
Write-Host "Zarejestrowano. agent_id = $agentId — agent jest widoczny w panelu: Agenci." -ForegroundColor Green
