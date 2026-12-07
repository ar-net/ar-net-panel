#Requires -RunAsAdministrator
# UTF-8 with BOM required for Windows PowerShell 5.1.
<#
.SYNOPSIS
  Diagnose and repair a stopped / unstartable ArNetAgent service after a failed OTA.
.DESCRIPTION
  Resets install-dir + service ACL (AgentProtect can leave Program Files too tight),
  tries ArNetAgent.exe.prev rollback, then optional reinstall from a ZIP / folder.
.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\Repair-ArNetAgent.ps1
.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\Repair-ArNetAgent.ps1 -ZipPath C:\Temp\ArNetAgent-0.10.16-win-x64.zip
.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\Repair-ArNetAgent.ps1 -PackageDir C:\Temp\ArNetAgent-0.10.16-win-x64 -ServerUrl https://192.168.2.9:9443
#>
[CmdletBinding()]
param(
  [string]$InstallDir = $(Join-Path $env:ProgramFiles 'ArNet\Agent'),
  [string]$DataDir = $(Join-Path $env:ProgramData 'ArNet\Agent'),
  [string]$ZipPath,
  [string]$PackageDir,
  [string]$ServerUrl,
  [switch]$SkipReinstall
)

$ErrorActionPreference = 'Continue'
$ServiceName = 'ArNetAgent'
$ExeName = 'ArNetAgent.exe'
$exe = Join-Path $InstallDir $ExeName
$prev = Join-Path $InstallDir ($ExeName + '.prev')

function Write-Step([string]$msg) { Write-Host "`n=== $msg ===" -ForegroundColor Cyan }
function Write-Ok([string]$msg) { Write-Host "OK: $msg" -ForegroundColor Green }
function Write-Warn2([string]$msg) { Write-Host "WARN: $msg" -ForegroundColor Yellow }
function Write-Err2([string]$msg) { Write-Host "ERR: $msg" -ForegroundColor Red }

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  Write-Err2 'Uruchom PowerShell jako Administrator.'
  exit 1
}

Write-Step 'Diagnosis'
sc.exe query $ServiceName
sc.exe qc $ServiceName
if (Test-Path -LiteralPath $exe) {
  Get-Item -LiteralPath $exe | Format-List FullName, Length, LastWriteTime
  try {
    $sig = Get-AuthenticodeSignature -FilePath $exe
    Write-Host ("Authenticode: {0}" -f $sig.Status)
  } catch { Write-Warn2 $_.Exception.Message }
  try {
    $ver = & $exe --version 2>&1
    Write-Host ("exe --version: {0}" -f ($ver | Out-String).Trim())
  } catch { Write-Warn2 ("exe --version failed: {0}" -f $_.Exception.Message) }
} else {
  Write-Err2 "Brak $exe"
}

Write-Host 'Recent Application log (ArNetAgent):'
Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'ArNetAgent' } -MaxEvents 8 -ErrorAction SilentlyContinue |
  ForEach-Object { '{0:u} id={1} {2}' -f $_.TimeCreated, $_.Id, ($_.Message -replace '\s+', ' ').Substring(0, [Math]::Min(180, $_.Message.Length)) }

Get-ChildItem -Path @($InstallDir, $DataDir, $env:TEMP) -Filter 'apply-update.log' -Recurse -ErrorAction SilentlyContinue |
  Select-Object -First 5 FullName, LastWriteTime |
  ForEach-Object {
    Write-Host ("apply-update.log: {0}" -f $_.FullName)
    Get-Content -LiteralPath $_.FullName -Tail 40 -ErrorAction SilentlyContinue
  }

Write-Step 'Reset ACL (Program Files + service SDDL)'
New-Item -ItemType Directory -Force -Path $InstallDir, $DataDir | Out-Null
# Re-enable inheritance then grant SYSTEM/Administrators full — OTA must be able to replace binaries.
& icacls.exe $InstallDir /inheritance:e | Out-Null
& icacls.exe $InstallDir /grant:r 'NT AUTHORITY\SYSTEM:(OI)(CI)F' 'BUILTIN\Administrators:(OI)(CI)F' 'BUILTIN\Users:(OI)(CI)RX' | Out-Null
& icacls.exe $DataDir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
# Default-ish service DACL: SYSTEM/BA full; Interactive query+start.
& sc.exe sdset $ServiceName 'D:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWRPLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)'
& sc.exe config $ServiceName start= auto | Out-Null
& sc.exe failure $ServiceName reset= 86400 actions= restart/5000/restart/15000/restart/60000 | Out-Null

Write-Step 'Try start current binary'
& sc.exe stop $ServiceName | Out-Null
Start-Sleep -Seconds 2
$startOut = & sc.exe start $ServiceName 2>&1 | Out-String
Write-Host $startOut
Start-Sleep -Seconds 3
$q = & sc.exe query $ServiceName | Out-String
Write-Host $q
if ($q -match 'RUNNING') {
  Write-Ok 'Usługa działa na bieżącym binarnym.'
  exit 0
}

if ((Test-Path -LiteralPath $prev) -and -not $SkipReinstall) {
  Write-Step 'Rollback to ArNetAgent.exe.prev'
  try {
    Copy-Item -LiteralPath $prev -Destination $exe -Force
    Write-Ok "Przywrócono $prev"
    & sc.exe start $ServiceName | Out-Host
    Start-Sleep -Seconds 3
    $q2 = & sc.exe query $ServiceName | Out-String
    Write-Host $q2
    if ($q2 -match 'RUNNING') {
      Write-Ok 'Usługa działa po rollbacku n-1. Zaplanuj OTA do latest z panelu.'
      exit 0
    }
  } catch {
    Write-Err2 $_.Exception.Message
  }
}

if ($SkipReinstall) {
  Write-Err2 'Start nadal nie działa. Uruchom ponownie bez -SkipReinstall i podaj -ZipPath / -PackageDir.'
  exit 2
}

# Unpack ZIP if needed
if ($ZipPath -and -not $PackageDir) {
  if (-not (Test-Path -LiteralPath $ZipPath)) { Write-Err2 "Brak ZIP: $ZipPath"; exit 3 }
  $PackageDir = Join-Path $env:TEMP ('ArNetAgent-repair-' + [guid]::NewGuid().ToString('N'))
  Write-Step "Unpack $ZipPath -> $PackageDir"
  New-Item -ItemType Directory -Force -Path $PackageDir | Out-Null
  Add-Type -AssemblyName System.IO.Compression.FileSystem
  [IO.Compression.ZipFile]::ExtractToDirectory($ZipPath, $PackageDir)
  # ZIP may contain a single top-level folder
  $inner = Get-ChildItem -LiteralPath $PackageDir -Directory | Select-Object -First 1
  $hasExe = Test-Path -LiteralPath (Join-Path $PackageDir $ExeName)
  if (-not $hasExe -and $inner) { $PackageDir = $inner.FullName }
}

if (-not $PackageDir -or -not (Test-Path -LiteralPath (Join-Path $PackageDir $ExeName))) {
  Write-Err2 @'
Start nadal nie działa. Na MAPY (admin PowerShell):

1) Skopiuj ArNetAgent-0.10.16-win-x64.zip z panelu (\\192.168.2.9 lub https://192.168.2.9:9443 po zalogowaniu)
2) Rozpakuj i uruchom:
   powershell -ExecutionPolicy Bypass -File .\Repair-ArNetAgent.ps1 -PackageDir C:\Temp\ArNetAgent-0.10.16-win-x64 -ServerUrl https://192.168.2.9:9443

Albo z istniejącego Install-ArNetAgent.ps1 w paczce (zachowa agent.json w ProgramData).
'@
  exit 4
}

Write-Step "Reinstall from $PackageDir"
$installPs1 = Join-Path $PackageDir 'Install-ArNetAgent.ps1'
$srcExe = Join-Path $PackageDir $ExeName
if (-not (Test-Path -LiteralPath $srcExe)) { Write-Err2 "Brak $srcExe"; exit 5 }

# Prefer official installer when present (keeps enrollment / agent.json).
if ((Test-Path -LiteralPath $installPs1) -and $ServerUrl) {
  $pub = Join-Path $PackageDir 'update-publisher.pem'
  $args = @{
    ServerUrl = $ServerUrl
    SourceExe = $srcExe
  }
  if (Test-Path -LiteralPath $pub) { $args['UpdatePublisherKey'] = $pub }
  # Empty CA = system store / already-pinned host; installer still copies crt if present.
  & $installPs1 @args
  exit $LASTEXITCODE
}

# Manual binary replace + start (keeps existing agent.json).
& sc.exe stop $ServiceName | Out-Null
Start-Sleep -Seconds 2
Copy-Item -LiteralPath $srcExe -Destination $exe -Force
$helper = Join-Path $PackageDir 'ArNet.RemoteHelper.exe'
if (Test-Path -LiteralPath $helper) {
  Copy-Item -LiteralPath $helper -Destination (Join-Path $InstallDir 'ArNet.RemoteHelper.exe') -Force
}
foreach ($pemName in @('update-publisher.pem', 'public.pem')) {
  $pem = Join-Path $PackageDir $pemName
  if (Test-Path -LiteralPath $pem) {
    Copy-Item -LiteralPath $pem -Destination (Join-Path $InstallDir 'update-publisher.pem') -Force -ErrorAction SilentlyContinue
    Copy-Item -LiteralPath $pem -Destination (Join-Path $DataDir 'update-publisher.pem') -Force -ErrorAction SilentlyContinue
  }
}
& sc.exe start $ServiceName | Out-Host
Start-Sleep -Seconds 4
$q3 = & sc.exe query $ServiceName | Out-String
Write-Host $q3
if ($q3 -match 'RUNNING') {
  Write-Ok 'Usługa naprawiona (binary replace).'
  exit 0
}
Write-Err2 'Reinstall nie uruchomił usługi — sprawdź Event Viewer → Application → ArNetAgent oraz Windows Logs → System (Service Control Manager).'
exit 6
