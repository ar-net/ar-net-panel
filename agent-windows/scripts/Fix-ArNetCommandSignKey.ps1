#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Writes the panel command-signing public key into %ProgramData%\ArNet\Agent\state.json
  and restarts ArNetAgent. Use when commands fail with signature_rejected after key rotation.
.EXAMPLE
  .\Fix-ArNetCommandSignKey.ps1 -PublicKeyB64 'MFkwEwYHKoZIzj0CAQY...'
  .\Fix-ArNetCommandSignKey.ps1 -PublicKeyFile .\command-sign.pub.b64.txt
#>
param(
  [string]$PublicKeyB64,
  [string]$PublicKeyFile,
  [string]$DataDir = $(Join-Path $env:ProgramData 'ArNet\Agent')
)
$ErrorActionPreference = 'Stop'
if (-not $PublicKeyB64 -and $PublicKeyFile) { $PublicKeyB64 = (Get-Content -Raw $PublicKeyFile).Trim() }
if (-not $PublicKeyB64) { throw 'Pass -PublicKeyB64 or -PublicKeyFile (SPKI base64 from panel).' }
$PublicKeyB64 = ($PublicKeyB64 -replace '\s', '')
$statePath = Join-Path $DataDir 'state.json'
if (-not (Test-Path $statePath)) { throw "Missing $statePath — is the agent installed?" }
$json = Get-Content -Raw $statePath | ConvertFrom-Json
$json.server_sign_pubkey = $PublicKeyB64
if ($json.agent_id) { $json.agent_id = $json.agent_id.ToString().ToLowerInvariant() }
($json | ConvertTo-Json -Depth 8) | Set-Content -Encoding utf8 $statePath
Restart-Service ArNetAgent -ErrorAction SilentlyContinue
Write-Host "Updated server_sign_pubkey ($($PublicKeyB64.Length) chars) in $statePath"
if ($json.agent_id) { Write-Host "agent_id=$($json.agent_id)" }
