#Requires -RunAsAdministrator
# Install only a publisher key obtained and verified independently of the panel.
[CmdletBinding()]
param([Parameter(Mandatory = $true)][string]$PublicKeyFile)

$ErrorActionPreference = 'Stop'
$trustDir = Join-Path $env:ProgramFiles 'ArNet\Agent'
$updateDir = Join-Path $trustDir 'update'
$destination = Join-Path $trustDir 'update-publisher.pem'
$service = Get-Service -Name 'ArNetAgent' -ErrorAction SilentlyContinue
if ($service -and $service.Status -ne 'Stopped') { throw 'Zatrzymaj usluge ArNetAgent przed instalacja klucza.' }
if (-not (Test-Path -LiteralPath $PublicKeyFile -PathType Leaf)) { throw 'Brak pliku klucza publicznego.' }
if ([IO.Path]::GetFullPath($PublicKeyFile) -eq [IO.Path]::GetFullPath($destination)) { throw 'Zrodlo klucza musi byc innym plikiem niz plik docelowy.' }

function Set-PrivateAcl([string]$Path, [bool]$Directory) {
  if ((Get-Item -Force -LiteralPath $Path).Attributes -band [IO.FileAttributes]::ReparsePoint) {
    throw "Punkt przekierowania jest niedozwolony: $Path"
  }
  $acl = Get-Acl -LiteralPath $Path
  $acl.SetAccessRuleProtection($true, $false)
  foreach ($rule in @($acl.Access)) { [void]$acl.RemoveAccessRuleSpecific($rule) }
  $inherit = if ($Directory) { 'ContainerInherit, ObjectInherit' } else { 'None' }
  foreach ($sid in @('S-1-5-18', 'S-1-5-32-544')) {
    $identity = New-Object Security.Principal.SecurityIdentifier($sid)
    $rule = New-Object Security.AccessControl.FileSystemAccessRule($identity, 'FullControl', $inherit, 'None', 'Allow')
    $acl.AddAccessRule($rule)
  }
  $acl.SetOwner((New-Object Security.Principal.SecurityIdentifier('S-1-5-32-544')))
  Set-Acl -LiteralPath $Path -AclObject $acl
}

New-Item -ItemType Directory -Force -Path $trustDir | Out-Null
Set-PrivateAcl $trustDir $true
$exe = Join-Path $trustDir 'ArNetAgent.exe'
if (Test-Path -LiteralPath $exe) { Set-PrivateAcl $exe $false }
if (Test-Path -LiteralPath $updateDir) {
  Set-PrivateAcl $updateDir $true
  foreach ($item in @(Get-ChildItem -Force -Recurse -LiteralPath $updateDir)) {
    Set-PrivateAcl $item.FullName $item.PSIsContainer
  }
}
if (Test-Path -LiteralPath $destination) { Set-PrivateAcl $destination $false }
Copy-Item -LiteralPath $PublicKeyFile -Destination $destination -Force
Set-PrivateAcl $destination $false
Write-Host "Zainstalowano lokalny klucz wydawcy: $destination"
