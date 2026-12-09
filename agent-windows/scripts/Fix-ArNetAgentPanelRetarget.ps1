# Fix endpoint agent ServerPin/ServerUrl after bad OTA / dual-write to ScanServer hive.
# Run elevated on workstation agents (MAPY / STRAZ). Does NOT touch ScanServer registry.
$ErrorActionPreference = 'Stop'
$Pin = '7a953e477c4ad42336d114bde85629dfe95b2213c486bcacbe8d40e7d7c6f7c4'
$Url = 'https://panel.ar-net.info:9443'
$reg = 'HKLM:\SOFTWARE\ArNet\Agent'
# Stale ScanServer\ServerUrl makes older agents prefer that hive and drop LicenseKey — clear it on endpoint hosts.
if (Test-Path 'HKLM:\SOFTWARE\ArNet\ScanServer') {
  $scanRole = [string](Get-ItemProperty 'HKLM:\SOFTWARE\ArNet\ScanServer' -EA SilentlyContinue).AgentRole
  if ($scanRole -ne 'scan_server') {
    Remove-Item 'HKLM:\SOFTWARE\ArNet\ScanServer' -Recurse -Force -EA SilentlyContinue
  }
}
if (-not (Test-Path $reg)) { New-Item -Path $reg -Force | Out-Null }
$existingLic = $null
try { $existingLic = [string](Get-ItemProperty $reg -EA SilentlyContinue).LicenseKey } catch {}
New-ItemProperty -Path $reg -Name ServerUrl -Value $Url -PropertyType String -Force | Out-Null
New-ItemProperty -Path $reg -Name ServerPin -Value $Pin -PropertyType String -Force | Out-Null
$cfgDir = "$env:ProgramData\ArNet\Agent"
New-Item -ItemType Directory -Force -Path $cfgDir | Out-Null
$cfg = @{ server_url = $Url; server_pin = $Pin }
if ($existingLic) { $cfg['license_key'] = $existingLic }
$cfg | ConvertTo-Json | Set-Content -Encoding UTF8 "$cfgDir\agent.json"
$msg = "Registry+agent.json set URL=$Url PIN=$($Pin.Substring(0,12))… license=$(if($existingLic){'kept'}else{'missing'})"
Write-Host $msg
Restart-Service ArNetAgent -Force -ErrorAction SilentlyContinue
Start-Sleep 2
Start-Service ArNetAgent -ErrorAction SilentlyContinue
$svc = Get-Service ArNetAgent -ErrorAction SilentlyContinue
$prop = Get-ItemProperty $reg -ErrorAction SilentlyContinue
$out = @($msg, ($svc | Format-List Name, Status, StartType | Out-String), ($prop | Select-Object ServerUrl, ServerPin, @{n='LicEnd';e={if($_.LicenseKey){$_.LicenseKey.Substring([Math]::Max(0,$_.LicenseKey.Length-5))}else{'NONE'}}} | Format-List | Out-String)) -join "`n"
$out | Tee-Object -FilePath 'C:\Windows\Temp\fix-arnet-agent-pin.log'
