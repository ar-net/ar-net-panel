<#
.SYNOPSIS
  Build Windows agent: tests, publish win-x64 (self-contained, single-file), ZIP,
  optional Authenticode + MSI (WiX v5) with embedded caddy-local-root.crt and remote helper.
.EXAMPLE
  .\scripts\build.ps1                                   # exe + zip (+ MSI if WiX/SDK OK)
  .\scripts\build.ps1 -SkipMsi                          # directory + zip only
  .\scripts\build.ps1 -SignThumbprint 0123ABCD -Msi     # sign + force MSI
.NOTES
  Requires: .NET SDK 8, (MSI) NuGet WixToolset.Sdk 5.x, (sign) signtool.exe.
  MSI installs to C:\Program Files\ArNet\Agent; CA -> %ProgramData%\ArNet\Agent\server-ca.crt.
#>
[CmdletBinding()]
param(
  [string]$SignThumbprint,
  [string]$TimestampUrl = 'http://timestamp.digicert.com',
  [string]$CaddyRootCrt = $(if ($env:ARNET_CADDY_ROOT_CRT) { $env:ARNET_CADDY_ROOT_CRT } else { '' }),
  [string]$DefaultServerUrl = $(if ($env:ARNET_PANEL_URL) { $env:ARNET_PANEL_URL } else { 'https://panel.ar-net.info:9443' }),
  [string]$DefaultServerPin = $(if ($env:ARNET_SERVER_PIN) { $env:ARNET_SERVER_PIN } else { '' }),
  [switch]$Msi,
  [switch]$SkipMsi
)
$ErrorActionPreference = 'Stop'
Set-Location (Split-Path $PSScriptRoot -Parent)
[xml]$proj = Get-Content src\ArNet.Agent\ArNet.Agent.csproj
$ver = ($proj.Project.PropertyGroup | Where-Object Version | Select-Object -First 1).Version
$out = "dist\ArNetAgent-$ver-win-x64"

# Remote helper first (embedded into agent for OTA from <=0.5.0).
$embedDir = 'src\ArNet.Agent\Embedded'
New-Item -ItemType Directory -Force -Path $embedDir | Out-Null
$helperStage = Join-Path $env:TEMP ("arnet-helper-build-" + [guid]::NewGuid().ToString('N'))
dotnet publish src\ArNet.RemoteHelper\ArNet.RemoteHelper.csproj -c Release -r win-x64 --self-contained true `
  -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:EnableCompressionInSingleFile=true -p:DebugType=none -o $helperStage
if ($LASTEXITCODE) { throw 'publish ArNetRemoteHelper failed.' }
Copy-Item -Force (Join-Path $helperStage 'ArNetRemoteHelper.exe') (Join-Path $embedDir 'ArNetRemoteHelper.exe')
Remove-Item -Recurse -Force $helperStage
Write-Host "Prepared Embedded\ArNetRemoteHelper.exe"

$trayStage = Join-Path $env:TEMP ("arnet-tray-build-" + [guid]::NewGuid().ToString('N'))
dotnet publish src\ArNet.AgentTray\ArNet.AgentTray.csproj -c Release -r win-x64 --self-contained true `
  -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:EnableCompressionInSingleFile=true -p:DebugType=none -o $trayStage
if ($LASTEXITCODE) { throw 'publish ArNetAgentTray failed.' }
Copy-Item -Force (Join-Path $trayStage 'ArNetAgentTray.exe') (Join-Path $embedDir 'ArNetAgentTray.exe')
Remove-Item -Recurse -Force $trayStage
Write-Host "Prepared Embedded\ArNetAgentTray.exe"

dotnet test tests\ArNet.Agent.Tests\ArNet.Agent.Tests.csproj -c Release
if ($LASTEXITCODE) { throw 'Tests failed.' }
if (Test-Path $out) { Remove-Item -Recurse -Force $out }
dotnet publish src\ArNet.Agent\ArNet.Agent.csproj -c Release -r win-x64 --self-contained true `
  -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:EnableCompressionInSingleFile=true -p:DebugType=none -o $out
if ($LASTEXITCODE) { throw 'publish failed.' }

Copy-Item -Force (Join-Path $embedDir 'ArNetRemoteHelper.exe') (Join-Path $out 'ArNetRemoteHelper.exe')
Copy-Item -Force (Join-Path $embedDir 'ArNetAgentTray.exe') (Join-Path $out 'ArNetAgentTray.exe')
Write-Host "Included ArNetRemoteHelper.exe (Session 0 remote desktop + OTA embed)"
Write-Host "Included ArNetAgentTray.exe (interactive session tray)"
if (Test-Path 'assets\arnet-agent.ico') {
  Copy-Item -Force 'assets\arnet-agent.ico' (Join-Path $out 'arnet-agent.ico')
}

function Sign($file) {
  if (-not $SignThumbprint) { return }
  $signtool = Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin\*\x64\signtool.exe" | Sort-Object FullName -Descending | Select-Object -First 1
  if (-not $signtool) { throw 'signtool.exe not found (Windows SDK).' }
  & $signtool.FullName sign /sha1 $SignThumbprint /fd SHA256 /tr $TimestampUrl /td SHA256 /d 'Ar-Net Agent' $file
  if ($LASTEXITCODE) { throw "Sign $file failed." }
  & $signtool.FullName verify /pa /v $file | Out-Null
  if ($LASTEXITCODE) { throw "Verify $file failed." }
}
Sign "$out\ArNetAgent.exe"
Sign "$out\ArNetRemoteHelper.exe"
Sign "$out\ArNetAgentTray.exe"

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
  throw 'Missing caddy-local-root.crt — set -CaddyRootCrt / ARNET_CADDY_ROOT_CRT or place file in agent-windows\ or agent-windows\dist\.'
}
Copy-Item -Force $caCandidates[0] (Join-Path $out 'caddy-local-root.crt')
Write-Host "Included server CA: $($caCandidates[0]) -> $out\caddy-local-root.crt"

$pubCandidates = @(
  $env:ARNET_UPDATE_PUBLISHER_PEM,
  (Join-Path (Get-Location) 'update-publisher.pem'),
  (Join-Path (Get-Location) 'dist\update-publisher.pem'),
  (Join-Path (Get-Location) 'public.pem')
) | Where-Object { $_ -and (Test-Path $_) }
if ($pubCandidates) {
  Copy-Item -Force $pubCandidates[0] (Join-Path $out 'update-publisher.pem')
  Copy-Item -Force $pubCandidates[0] (Join-Path $out 'update-publisher-data.pem')
  Write-Host "Included publisher key: $($pubCandidates[0]) -> $out\update-publisher.pem"
} else {
  Write-Warning 'Missing update-publisher.pem — OTA blocked until key is installed manually.'
}

if (-not $DefaultServerPin) {
  foreach ($pinFile in @('server-pin.txt', 'dist\server-pin.txt', (Join-Path $out 'server-pin.txt'))) {
    if ($pinFile -and (Test-Path $pinFile)) { $DefaultServerPin = (Get-Content -Raw $pinFile).Trim(); break }
  }
}
[IO.File]::WriteAllText((Join-Path $out 'install-defaults.url'), $DefaultServerUrl.Trim(), (New-Object System.Text.UTF8Encoding $false))
if ($DefaultServerPin) {
  [IO.File]::WriteAllText((Join-Path $out 'install-defaults.pin'), $DefaultServerPin.Trim(), (New-Object System.Text.UTF8Encoding $false))
}

$zipPath = "dist\ArNetAgent-$ver-win-x64.zip"
if (Test-Path $zipPath) { Remove-Item -Force $zipPath }
Compress-Archive -Path (Join-Path $out '*') -DestinationPath $zipPath -CompressionLevel Optimal
Write-Host "ZIP: $zipPath"

$wantMsi = $Msi -or (-not $SkipMsi)
if ($wantMsi) {
  $publishAbs = (Resolve-Path $out).Path
  if (-not $publishAbs.EndsWith('\') -and -not $publishAbs.EndsWith('/')) { $publishAbs += '\' }
  # Stale WiX obj/bin from a previous ProductVersion can leave MSB3030 (missing target MSI).
  Remove-Item -Recurse -Force installer\obj, installer\bin -ErrorAction SilentlyContinue
  Write-Host "Building MSI PublishDir=$publishAbs URL=$DefaultServerUrl PIN=$([bool]$DefaultServerPin) ..."
  $msiArgs = @(
    'build', 'installer\ArNet.Agent.Installer.wixproj', '-c', 'Release',
    "-p:ProductVersion=$ver",
    "-p:PublishDir=$publishAbs",
    "-p:DefaultServerUrl=$DefaultServerUrl"
  )
  if ($DefaultServerPin) { $msiArgs += "-p:DefaultServerPin=$DefaultServerPin" }
  & dotnet @msiArgs
  if ($LASTEXITCODE) {
    if ($Msi) { throw 'MSI build failed.' }
    Write-Warning 'MSI skipped (WiX/.NET SDK issue). ZIP is ready. Use -Msi to fail hard.'
  } else {
    $msiFile = Get-ChildItem installer\bin\x64\Release\ArNetAgent-*.msi -ErrorAction SilentlyContinue |
      Sort-Object LastWriteTime -Descending | Select-Object -First 1
    if (-not $msiFile) { $msiFile = Get-ChildItem installer\bin -Recurse -Filter 'ArNetAgent-*.msi' -ErrorAction SilentlyContinue | Select-Object -First 1 }
    if (-not $msiFile) { throw 'MSI file not found after WiX build.' }
    $msiDest = "dist\ArNetAgent-$ver-x64.msi"
    Copy-Item -Force $msiFile.FullName $msiDest
    Sign $msiDest
    Write-Host "MSI: $msiDest"
    Write-Host @"
Install:
  msiexec /i $msiDest
  msiexec /i $msiDest /qn SERVER_URL=$DefaultServerUrl ENROLL_TOKEN=arnet-enr-XXXX
CA + publisher key are in MSI. Dir: C:\Program Files\ArNet\Agent
"@

    Write-Host "Building Scan Server MSI..."
    $scanArgs = @(
      'build', 'installer\ArNet.ScanServer.Installer.wixproj', '-c', 'Release',
      "-p:ProductVersion=$ver",
      "-p:PublishDir=$publishAbs",
      "-p:DefaultServerUrl=$DefaultServerUrl"
    )
    if ($DefaultServerPin) { $scanArgs += "-p:DefaultServerPin=$DefaultServerPin" }
    & dotnet @scanArgs
    if ($LASTEXITCODE) {
      if ($Msi) { throw 'Scan Server MSI build failed.' }
      Write-Warning 'Scan Server MSI skipped (WiX/.NET SDK issue).'
    } else {
      $scanFile = Get-ChildItem installer\bin\x64\Release\ArNetScanServer-*.msi -ErrorAction SilentlyContinue |
        Sort-Object LastWriteTime -Descending | Select-Object -First 1
      if (-not $scanFile) { $scanFile = Get-ChildItem installer\bin -Recurse -Filter 'ArNetScanServer-*.msi' -ErrorAction SilentlyContinue | Select-Object -First 1 }
      if (-not $scanFile) { throw 'Scan Server MSI file not found after WiX build.' }
      $scanDest = "dist\ArNetScanServer-$ver-x64.msi"
      Copy-Item -Force $scanFile.FullName $scanDest
      Sign $scanDest
      Write-Host "Scan Server MSI: $scanDest"
      Write-Host "Install: msiexec /i $scanDest /qn   Dir: C:\Program Files\ArNet\ScanServer"
    }
  }
}

Get-ChildItem $out, dist\*.msi, dist\*.zip -File -ErrorAction SilentlyContinue |
  Get-FileHash -Algorithm SHA256 | Format-Table Hash, Path -AutoSize
Write-Host "OK: $out"
