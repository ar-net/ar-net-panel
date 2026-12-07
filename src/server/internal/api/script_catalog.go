package api

// BuiltinScript is an Axence-style remote console / library entry.
type BuiltinScript struct {
	Slug        string `json:"slug"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Engine      string `json:"engine"` // cmd | powershell
	Body        string `json:"body"`
}

// AxenceScriptLibrary mirrors common Axence remote command / script library examples
// (manual: remote_cmd / remote_console_scripts_and_commands).
var AxenceScriptLibrary = []BuiltinScript{
	{Slug: "systeminfo", Name: "Informacje o systemie", Description: "systeminfo — przegląd OS / wirtualizacja", Engine: "cmd", Body: "systeminfo"},
	{Slug: "ipconfig_all", Name: "Konfiguracja IP", Description: "ipconfig /all — interfejsy i DNS", Engine: "cmd", Body: "ipconfig /all"},
	{Slug: "netsh_wlan", Name: "Sieci Wi‑Fi", Description: "netsh wlan show all", Engine: "cmd", Body: "netsh wlan show all"},
	{Slug: "netstat_ports", Name: "Porty i procesy", Description: "netstat -abfo — nasłuch / połączenia", Engine: "cmd", Body: "netstat -abfo"},
	{Slug: "tracert_panel", Name: "Trasa do panelu", Description: "tracert do hosta panelu (ustaw IP w parametrze)", Engine: "cmd", Body: "tracert -d %PANEL_HOST%"},
	{Slug: "query_user", Name: "Sesje użytkowników", Description: "query user — zalogowane sesje", Engine: "cmd", Body: "query user"},
	{Slug: "tasklist_v", Name: "Lista procesów", Description: "tasklist /v — procesy i sesje", Engine: "cmd", Body: "tasklist /v"},
	{Slug: "tasklist_svc", Name: "Procesy ↔ usługi", Description: "tasklist /svc", Engine: "cmd", Body: "tasklist /svc"},
	{Slug: "services_running", Name: "Usługi uruchomione", Description: "sc query type= service state= all (skrót PowerShell)", Engine: "powershell", Body: "Get-Service | Where-Object Status -eq 'Running' | Format-Table -AutoSize Name,DisplayName,Status"},
	{Slug: "disk_space", Name: "Wolne miejsce na dyskach", Description: "Get-PSDrive — wolne GB", Engine: "powershell", Body: "Get-PSDrive -PSProvider FileSystem | Select-Object Name,@{N='FreeGB';E={[math]::Round($_.Free/1GB,2)}},@{N='UsedGB';E={[math]::Round(($_.Used)/1GB,2)}} | Format-Table -AutoSize"},
	{Slug: "event_errors", Name: "Ostatnie błędy System", Description: "Get-WinEvent System Error (20)", Engine: "powershell", Body: "Get-WinEvent -FilterHashtable @{LogName='System';Level=2} -MaxEvents 20 | Format-Table TimeCreated,Id,ProviderName,Message -Wrap"},
	{Slug: "security_4625", Name: "Nieudane logowania (4625)", Description: "Security Event 4625 — ostatnie 24 h", Engine: "powershell", Body: "Get-WinEvent -FilterHashtable @{LogName='Security';Id=4625;StartTime=(Get-Date).AddDays(-1)} -MaxEvents 30 -ErrorAction SilentlyContinue | Format-Table TimeCreated,Message -Wrap"},
	{Slug: "firewall_profiles", Name: "Profile zapory", Description: "Get-NetFirewallProfile", Engine: "powershell", Body: "Get-NetFirewallProfile | Format-Table Name,Enabled,DefaultInboundAction,DefaultOutboundAction"},
	{Slug: "bitlocker_status", Name: "Status BitLocker", Description: "Get-BitLockerVolume", Engine: "powershell", Body: "Get-BitLockerVolume -ErrorAction SilentlyContinue | Format-Table MountPoint,VolumeStatus,ProtectionStatus,EncryptionPercentage"},
	{Slug: "installed_hotfixes", Name: "Zainstalowane KB", Description: "Get-HotFix", Engine: "powershell", Body: "Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 40 HotFixID,Description,InstalledOn | Format-Table -AutoSize"},
	{Slug: "arp_cache", Name: "Cache ARP", Description: "arp -a", Engine: "cmd", Body: "arp -a"},
	{Slug: "route_print", Name: "Tablica routingu", Description: "route print", Engine: "cmd", Body: "route print"},
	{Slug: "dns_cache", Name: "Cache DNS", Description: "ipconfig /displaydns (skrót)", Engine: "cmd", Body: "ipconfig /displaydns"},
	{Slug: "gpresult_r", Name: "Wynik GPO (RSoP)", Description: "gpresult /r", Engine: "cmd", Body: "gpresult /r"},
	{Slug: "whoami_all", Name: "Kontekst tożsamości", Description: "whoami /all", Engine: "cmd", Body: "whoami /all"},
	{Slug: "dir_downloads", Name: "Pliki Downloads (bieżący profil)", Description: "dir downloads użytkownika", Engine: "powershell", Body: "Get-ChildItem -Path \"$env:USERPROFILE\\Downloads\" -Force -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 50 Name,Length,LastWriteTime | Format-Table -AutoSize"},
	{Slug: "restart_spooler", Name: "Restart Spooler (drukarka)", Description: "Restart-Service Spooler", Engine: "powershell", Body: "Restart-Service -Name Spooler -Force; Get-Service Spooler | Format-List *"},
	{Slug: "flush_dns", Name: "Wyczyść cache DNS", Description: "ipconfig /flushdns", Engine: "cmd", Body: "ipconfig /flushdns"},
	{Slug: "agent_selfcheck", Name: "Self-check agenta Ar-Net", Description: "Usługa, wersja, ścieżka instalacji", Engine: "powershell", Body: "$svc=Get-Service ArNetAgent -ErrorAction SilentlyContinue; $exe=Join-Path ${env:ProgramFiles} 'ArNet\\Agent\\ArNetAgent.exe'; [pscustomobject]@{Service=$svc.Status; Path=$exe; Exists=(Test-Path $exe); Version=if(Test-Path $exe){(Get-Item $exe).VersionInfo.FileVersion}else{$null}} | Format-List"},
	// Additional Axence-style remote console scripts
	{Slug: "get_computerinfo", Name: "ComputerInfo (PowerShell)", Description: "Get-ComputerInfo — skrót OS/domena/BIOS", Engine: "powershell", Body: "Get-ComputerInfo | Select-Object CsName,WindowsProductName,WindowsVersion,OsArchitecture,CsDomain,BiosSerialNumber,CsTotalPhysicalMemory | Format-List"},
	{Slug: "local_admins", Name: "Lokalni administratorzy", Description: "Członkowie Administrators", Engine: "powershell", Body: "Get-LocalGroupMember -Group 'Administrators' -ErrorAction SilentlyContinue | Format-Table -AutoSize Name,ObjectClass,PrincipalSource"},
	{Slug: "shares_list", Name: "Udziały SMB", Description: "Get-SmbShare", Engine: "powershell", Body: "Get-SmbShare -ErrorAction SilentlyContinue | Format-Table -AutoSize Name,Path,Description,EncryptData"},
	{Slug: "printers_list", Name: "Drukarki", Description: "Get-Printer", Engine: "powershell", Body: "Get-Printer -ErrorAction SilentlyContinue | Format-Table -AutoSize Name,DriverName,PortName,Shared,Published"},
	{Slug: "scheduled_tasks", Name: "Zaplanowane zadania (Top)", Description: "Get-ScheduledTask — nie Microsoft", Engine: "powershell", Body: "Get-ScheduledTask | Where-Object {$_.TaskPath -notlike '\\Microsoft*'} | Select-Object -First 40 TaskName,TaskPath,State | Format-Table -AutoSize"},
	{Slug: "startup_run_keys", Name: "Autostart HKLM Run", Description: "HKLM Run / RunOnce", Engine: "powershell", Body: "Get-ItemProperty 'HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run','HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce' -ErrorAction SilentlyContinue | Format-List"},
	{Slug: "usb_storage_policy", Name: "Polityka USB (RemovableStorage)", Description: "Deny_Write RemovableStorageDevices", Engine: "powershell", Body: "Get-ChildItem 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\RemovableStorageDevices' -Recurse -ErrorAction SilentlyContinue | ForEach-Object {Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue} | Format-List"},
	{Slug: "defender_status", Name: "Windows Defender status", Description: "Get-MpComputerStatus", Engine: "powershell", Body: "Get-MpComputerStatus -ErrorAction SilentlyContinue | Select-Object AMRunningMode,AntivirusEnabled,RealTimeProtectionEnabled,IoavProtectionEnabled,AntispywareSignatureLastUpdated | Format-List"},
	{Slug: "net_adapters", Name: "Karty sieciowe", Description: "Get-NetAdapter", Engine: "powershell", Body: "Get-NetAdapter | Format-Table -AutoSize Name,InterfaceDescription,Status,LinkSpeed,MacAddress"},
	{Slug: "listening_ports", Name: "Porty nasłuchu TCP", Description: "Get-NetTCPConnection Listen", Engine: "powershell", Body: "Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | Select-Object LocalAddress,LocalPort,OwningProcess | Sort-Object LocalPort | Format-Table -AutoSize"},
	{Slug: "uptime_boot", Name: "Czas od boot", Description: "Last boot + uptime", Engine: "powershell", Body: "$b=(Get-CimInstance Win32_OperatingSystem).LastBootUpTime; [pscustomobject]@{LastBoot=$b; UptimeHours=[math]::Round(((Get-Date)-$b).TotalHours,1)} | Format-List"},
	{Slug: "choco_outdated", Name: "Chocolatey outdated (jeśli jest)", Description: "choco outdated", Engine: "cmd", Body: "where choco >nul 2>&1 && choco outdated -r || echo Chocolatey not installed"},
}
