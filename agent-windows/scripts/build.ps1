<#
.SYNOPSIS
  Build agenta na Windows: testy, publish win-x64 (self-contained, single-file), ZIP,
  opcjonalnie podpis Authenticode oraz MSI (WiX v5) z osadzonym caddy-local-root.crt.
.EXAMPLE
  .\scripts\build.ps1                                   # exe + zip (+ MSI jeśli WiX/SDK OK)
  .\scripts\build.ps1 -SkipMsi                          # tylko katalog + zip
  .\scripts\build.ps1 -SignThumbprint 0123ABCD… -Msi    # podpis + wymuś MSI
.NOTES
  Wymagane: .NET SDK 8, (dla MSI) NuGet WixToolset.Sdk 5.x, (dla podpisu) signtool.exe.
  MSI instaluje do C:\Program Files\ArNet\Agent; CA → %ProgramData%\ArNet\Agent\server-ca.crt.
#>
[CmdletBinding()]
param(
  [string]$SignThumbprint,
  [string]$TimestampUrl = 'http://timestamp.digicert.com',
  # CA Caddy (TLS internal) — zawsze kopiowane do paczki / MSI jako caddy-local-root.crt
  [string]$CaddyRootCrt = $(if ($env:ARNET_CADDY_ROOT_CRT) { $env:ARNET_CADDY_ROOT_CRT } else { '' }),
  # Prefill w kreatorze MSI (oraz msiexec bez podawania URL/PIN)
  [string]$DefaultServerUrl = $(if ($env:ARNET_PANEL_URL) { $env:ARNET_PANEL_URL } else { 'https://panel.kolbaskowo.local:8443' }),
  [string]$DefaultServerPin = $(if ($env:ARNET_SERVER_PIN) { $env:ARNET_SERVER_PIN } else { '' }),
  [switch]$Msi,
  [switch]$SkipMsi
)
$ErrorActionPreference = 'Stop'
Set-Location (Split-Path $PSScriptRoot -Parent)
[xml]$proj = Get-Content src\ArNet.Agent\ArNet.Agent.csproj
$ver = ($proj.Project.PropertyGroup | Where-Object Version | Select-Object -First 1).Version
$out = "dist\ArNetAgent-$ver-win-x64"

dotnet test tests\ArNet.Agent.Tests\ArNet.Agent.Tests.csproj -c Release
if ($LASTEXITCODE) { throw 'Testy nie przeszły.' }
if (Test-Path $out) { Remove-Item -Recurse -Force $out }
dotnet publish src\ArNet.Agent\ArNet.Agent.csproj -c Release -r win-x64 --self-contained true `
  -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:EnableCompressionInSingleFile=true -p:DebugType=none -o $out
if ($LASTEXITCODE) { throw 'publish nie powiódł się.' }

function Sign($file) {
  if (-not $SignThumbprint) { return }
  $signtool = Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin\*\x64\signtool.exe" | Sort-Object FullName -Descending | Select-Object -First 1
  if (-not $signtool) { throw 'Nie znaleziono signtool.exe (Windows SDK).' }
  & $signtool.FullName sign /sha1 $SignThumbprint /fd SHA256 /tr $TimestampUrl /td SHA256 /d 'Ar-Net Agent' $file
  if ($LASTEXITCODE) { throw "Podpis $file nie powiódł się." }
  & $signtool.FullName verify /pa /v $file | Out-Null
  if ($LASTEXITCODE) { throw "Weryfikacja podpisu $file nie powiodła się." }
}
Sign "$out\ArNetAgent.exe"

# PowerShell 5.1 needs UTF-8 BOM for .ps1 scripts in the package.
$utf8Bom = New-Object System.Text.UTF8Encoding $true
foreach ($name in @('Install-ArNetAgent.ps1', 'Uninstall-ArNetAgent.ps1', 'Set-UpdatePublisherKey.ps1')) {
  $text = [IO.File]::ReadAllText((Join-Path 'scripts' $name))
  [IO.File]::WriteAllText((Join-Path $out $name), $text, $utf8Bom)
}
Copy-Item README.md "$out\README-agent.md"
[IO.File]::WriteAllText((Join-Path $out 'update-format.txt'), 'arnet-signed-update-v1', (New-Object System.Text.UTF8Encoding $false))

$caCandidates = @(
  $CaddyRootCrt,
  (Join-Path (Get-Location) 'caddy-local-root.crt'),
  (Join-Path (Get-Location) 'dist\caddy-local-root.crt')
) | Where-Object { $_ -and (Test-Path $_) }
if (-not $caCandidates) {
  throw "Brak caddy-local-root.crt — podaj -CaddyRootCrt / ARNET_CADDY_ROOT_CRT albo umieść plik w agent-windows\ lub agent-windows\dist\ (wymagany w ZIP i MSI)."
}
Copy-Item -Force $caCandidates[0] (Join-Path $out 'caddy-local-root.crt')
Write-Host "Dołączono CA serwera: $($caCandidates[0]) → $out\caddy-local-root.crt"

$pubCandidates = @(
  $env:ARNET_UPDATE_PUBLISHER_PEM,
  (Join-Path (Get-Location) 'update-publisher.pem'),
  (Join-Path (Get-Location) 'dist\update-publisher.pem'),
  (Join-Path (Get-Location) 'public.pem')
) | Where-Object { $_ -and (Test-Path $_) }
if ($pubCandidates) {
  Copy-Item -Force $pubCandidates[0] (Join-Path $out 'update-publisher.pem')
  Write-Host "Dołączono klucz wydawcy: $($pubCandidates[0]) → $out\update-publisher.pem"
} else {
  Write-Warning 'Brak update-publisher.pem — OTA będzie zablokowane do ręcznej instalacji klucza.'
}

# ZIP (obok MSI)
$zipPath = "dist\ArNetAgent-$ver-win-x64.zip"
if (Test-Path $zipPath) { Remove-Item -Force $zipPath }
Compress-Archive -Path (Join-Path $out '*') -DestinationPath $zipPath -CompressionLevel Optimal
Write-Host "ZIP: $zipPath"

# Defaults for MSI wizard (also written into publish dir for inspection)
if (-not $DefaultServerPin) {
  foreach ($pinFile in @('server-pin.txt', 'dist\server-pin.txt', (Join-Path $out 'server-pin.txt'))) {
    if ($pinFile -and (Test-Path $pinFile)) { $DefaultServerPin = (Get-Content -Raw $pinFile).Trim(); break }
  }
}
[IO.File]::WriteAllText((Join-Path $out 'install-defaults.url'), $DefaultServerUrl.Trim(), (New-Object System.Text.UTF8Encoding $false))
if ($DefaultServerPin) {
  [IO.File]::WriteAllText((Join-Path $out 'install-defaults.pin'), $DefaultServerPin.Trim(), (New-Object System.Text.UTF8Encoding $false))
}

$wantMsi = $Msi -or (-not $SkipMsi)
if ($wantMsi) {
  $publishAbs = (Resolve-Path $out).Path
  if (-not $publishAbs.EndsWith('\') -and -not $publishAbs.EndsWith('/')) { $publishAbs += '\' }
  Write-Host "Buduję MSI (WiX UI) PublishDir=$publishAbs URL=$DefaultServerUrl PIN=$([bool]$DefaultServerPin) ..."
  $msiArgs = @(
    'build', 'installer\ArNet.Agent.Installer.wixproj', '-c', 'Release',
    "-p:ProductVersion=$ver",
    "-p:PublishDir=$publishAbs",
    "-p:DefaultServerUrl=$DefaultServerUrl"
  )
  if ($DefaultServerPin) { $msiArgs += "-p:DefaultServerPin=$DefaultServerPin" }
  & dotnet @msiArgs
  if ($LASTEXITCODE) {
    if ($Msi) { throw 'Budowanie MSI nie powiodło się.' }
    Write-Warning "MSI pominięte (błąd WiX / brak .NET SDK obsługującego WixToolset). ZIP jest gotowy. Użyj -Msi aby wymusić błąd."
  } else {
    $msiFile = Get-ChildItem installer\bin\x64\Release\*.msi -ErrorAction SilentlyContinue |
      Sort-Object LastWriteTime -Descending | Select-Object -First 1
    if (-not $msiFile) { $msiFile = Get-ChildItem installer\bin -Recurse -Filter *.msi -ErrorAction SilentlyContinue | Select-Object -First 1 }
    if (-not $msiFile) { throw 'Nie znaleziono pliku .msi po buildzie WiX.' }
    $msiDest = "dist\ArNetAgent-$ver-x64.msi"
    Copy-Item -Force $msiFile.FullName $msiDest
    Sign $msiDest
    Write-Host "MSI: $msiDest"
    Write-Host @"
Instalacja:
  dwuklik / msiexec /i $msiDest          # kreator: URL i pin wstepnie wypelnione, wklej ENROLL_TOKEN
  msiexec /i $msiDest /qn SERVER_URL=$DefaultServerUrl ENROLL_TOKEN=arnet-enr-XXXX
CA + klucz wydawcy sa w MSI. Katalog: C:\Program Files\ArNet\Agent
"@
  }
}

Get-ChildItem $out, dist\*.msi, dist\*.zip -File -ErrorAction SilentlyContinue |
  Get-FileHash -Algorithm SHA256 | Format-Table Hash, Path -AutoSize
Write-Host "OK: $out"
