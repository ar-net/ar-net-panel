# Fix agent ServerPin/ServerUrl after bad OTA (cert fingerprint was shipped instead of SPKI).
# Run elevated on MAPY / STRAZ, or remotely with admin rights.
$ErrorActionPreference = 'Stop'
$Pin = '26ac6ea8fe003d346decab5debbe2185e26768f06f7a38418e8173020bf7e473'
$Url = 'https://panel.ar-net.info:9443'
$reg = 'HKLM:\SOFTWARE\ArNet\Agent'
if (-not (Test-Path $reg)) { New-Item -Path $reg -Force | Out-Null }
New-ItemProperty -Path $reg -Name ServerUrl -Value $Url -PropertyType String -Force | Out-Null
New-ItemProperty -Path $reg -Name ServerPin -Value $Pin -PropertyType String -Force | Out-Null
$cfgDir = "$env:ProgramData\ArNet\Agent"
New-Item -ItemType Directory -Force -Path $cfgDir | Out-Null
@{ server_url = $Url; server_pin = $Pin } | ConvertTo-Json | Set-Content -Encoding UTF8 "$cfgDir\config.json"
$msg = "Registry+config set URL=$Url PIN=$($Pin.Substring(0,12))…"
Write-Host $msg
Restart-Service ArNetAgent -Force -ErrorAction SilentlyContinue
Start-Sleep 2
Start-Service ArNetAgent -ErrorAction SilentlyContinue
$svc = Get-Service ArNetAgent -ErrorAction SilentlyContinue
$prop = Get-ItemProperty $reg -ErrorAction SilentlyContinue
$out = @($msg, ($svc | Format-List Name, Status, StartType | Out-String), ($prop | Select-Object ServerUrl, ServerPin | Format-List | Out-String)) -join "`n"
$out | Tee-Object -FilePath 'C:\Windows\Temp\fix-arnet-agent-pin.log'
