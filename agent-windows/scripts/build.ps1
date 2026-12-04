<#
.SYNOPSIS
  Build agenta na Windows: testy, publish win-x64 (self-contained, single-file), podpis Authenticode,
  opcjonalnie MSI (WiX v5) — również podpisane.
.EXAMPLE
  .\scripts\build.ps1                                   # bez podpisu (test)
  .\scripts\build.ps1 -SignThumbprint 0123ABCD… -Msi    # podpis certyfikatem Code Signing z magazynu + MSI
.NOTES
  Wymagane: .NET SDK 8, (dla -Msi) dostęp do NuGet (WixToolset.Sdk 5.x), (dla podpisu) signtool.exe z Windows SDK.
  Podpisuj certyfikatem EV/OV Code Signing z timestampem (RFC 3161), klucz na tokenie/HSM.
#>
[CmdletBinding()]
param(
  [string]$SignThumbprint,
  [string]$TimestampUrl = 'http://timestamp.digicert.com',
  # CA Caddy (TLS internal) — zawsze kopiowane do paczki jako caddy-local-root.crt
  [string]$CaddyRootCrt = $(if ($env:ARNET_CADDY_ROOT_CRT) { $env:ARNET_CADDY_ROOT_CRT } else { '' }),
  [switch]$Msi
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
  throw "Brak caddy-local-root.crt — podaj -CaddyRootCrt / ARNET_CADDY_ROOT_CRT albo umieść plik w agent-windows\ lub agent-windows\dist\ (wymagany w każdej paczce instalacyjnej)."
}
Copy-Item -Force $caCandidates[0] (Join-Path $out 'caddy-local-root.crt')
Write-Host "Dołączono CA serwera: $($caCandidates[0]) → $out\caddy-local-root.crt"

if ($Msi) {
  dotnet build installer\ArNet.Agent.Installer.wixproj -c Release -p:ProductVersion=$ver -p:PublishDir="$((Resolve-Path $out).Path)\"
  if ($LASTEXITCODE) { throw 'Budowanie MSI nie powiodło się.' }
  $msiFile = Get-ChildItem installer\bin\x64\Release\*.msi | Select-Object -First 1
  Copy-Item $msiFile.FullName "dist\ArNetAgent-$ver-x64.msi"
  Sign "dist\ArNetAgent-$ver-x64.msi"
}
Get-ChildItem $out, dist\*.msi -File -ErrorAction SilentlyContinue | Get-FileHash -Algorithm SHA256 | Format-Table Hash, Path -AutoSize
Write-Host "OK: $out"
