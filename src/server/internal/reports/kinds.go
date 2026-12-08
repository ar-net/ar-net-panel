package reports

import "time"

// AllowedKinds must stay in sync with migration report_jobs_kind_check.
var AllowedKinds = []string{
	"patch_compliance", "backup_rpo", "network_uptime",
	"license_compliance", "agent_outdated", "security_summary",
	"inventory_changes", "usb_events",
	"visited_websites", "app_usage", "app_usage_by_group", "work_time", "print_audit",
	"email_headers", "productivity_summary", "usb_file_audit",
	"alerts_summary", "helpdesk_sla", "inventory_snapshot",
	"block_violations", "bandwidth_summary",
	"asset_relations", "asset_ops", "login_audit", "network_map_uptime",
	"exe_inventory", "snmp_oid_status", "mobile_inventory_audit", "port_map_summary",
	"helpdesk_aging", "software_seats", "traps_summary", "dataguard_acl_summary", "smarttime_top_users",
	"port_traffic", "deploy_msi_status", "usb_temp_history", "deferred_deploys", "agent_online_summary",
	"syslog_summary", "netflow_summary", "file_scan_summary", "hd_approvals_pending", "script_runs_summary",
	"compliance_acks", "whistleblower_inbox", "startup_items", "registry_inventory",
	"screenshot_summary", "hd_broadcasts", "hd_chat_summary", "mobile_mdm_summary",
	"agent_rollouts", "check_failures", "msi_catalog", "offline_scans",
	"remote_sessions", "im_messages", "map_devices_by_group",
	"asset_attributes", "asset_types_catalog", "hd_custom_fields", "winget_commands",
	"trap_oid_detail", "after_hours_apps", "software_patterns", "ad_group_members",
	"network_sites_summary", "license_keys",
	"print_cost_summary", "productivity_rules", "mobile_mdm_commands",
	"quiet_hours_rules", "map_context_tools", "local_policy_apply", "alert_rules_catalog",
	"remote_file_transfers", "hd_broadcast_gaps", "hd_time_log", "hd_category_backlog",
	"hd_substitutions", "asset_by_type", "mobile_barcode_scans", "system_errors_summary",
	"commands_ops_summary", "bandwidth_by_process", "alert_action_log", "ad_sync_health",
	"dataguard_device_policy", "mib_oid_catalog", "audit_log_export",
	"winget_inventory", "dataguard_ntfs_paths",
	"business_hours_config", "winget_upgrades_due", "smtp_server_status", "trap_oid_labeled",
	"productivity_by_day",
	"work_time_by_day",
	"app_usage_top",
	"website_top",
	"idle_time_summary",
	"print_by_user",
	"screenshot_by_user",
	"email_volume_summary",
	"block_violations_by_day",
	"after_hours_www",
	"devices_by_site",
	"checks_by_kind",
	"alerts_open_aging",
	"snmp_interface_summary",
	"netflow_top_talkers",
	"discovery_hosts_summary",
	"map_uptime_by_device",
	"agents_by_version",
	"software_install_delta",
	"hardware_summary",
	"patch_missing_by_kb",
	"license_overuse",
	"winget_source_summary",
	"asset_relations_count",
	"usb_events_by_day",
	"usb_file_ops_summary",
	"dataguard_acl_principals",
	"device_policy_principals",
	"login_failures_summary",
	"alert_rules_fire_rate",
	"notify_channel_health",
	"hd_tickets_by_status",
	"hd_sla_breaches",
	"hd_agent_workload",
}

var allowedKindSet map[string]struct{}

func init() {
	allowedKindSet = make(map[string]struct{}, len(AllowedKinds))
	for _, k := range AllowedKinds {
		allowedKindSet[k] = struct{}{}
	}
}

// ValidKind reports whether kind is allowed for report_jobs and API create.
func ValidKind(kind string) bool {
	_, ok := allowedKindSet[kind]
	return ok
}

// KindTitle returns a short operator-facing title for the report kind.
func KindTitle(kind string) string {
	switch kind {
	case "patch_compliance":
		return "Brakujące KB / zgodność patchy"
	case "agent_outdated":
		return "Agenci outdated (OTA)"
	case "network_uptime":
		return "Sieć — uptime %"
	case "backup_rpo":
		return "Nakivo — status kopii"
	case "license_compliance":
		return "Licencje"
	case "security_summary":
		return "Aktywność logowań"
	case "inventory_snapshot":
		return "Inwentaryzacja — snapshot"
	case "inventory_changes":
		return "Zmiany inwentaryzacji"
	case "usb_events":
		return "USB / DataGuard"
	case "visited_websites":
		return "Odwiedzone strony WWW"
	case "app_usage":
		return "Użycie aplikacji"
	case "app_usage_by_group":
		return "Użycie aplikacji wg grupy"
	case "work_time":
		return "Czas pracy"
	case "print_audit":
		return "Audyt wydruków"
	case "email_headers":
		return "Nagłówki e-mail"
	case "productivity_summary":
		return "Produktywność"
	case "usb_file_audit":
		return "DataGuard file-audit"
	case "block_violations":
		return "Blokady app/WWW"
	case "bandwidth_summary":
		return "Łącze / bandwidth"
	case "alerts_summary":
		return "Alerty"
	case "helpdesk_sla":
		return "HelpDesk SLA"
	case "asset_relations":
		return "Relacje zasobów (CMDB)"
	case "asset_ops":
		return "Operacje zasobów / ticket↔asset"
	case "login_audit":
		return "Audyt logowań (Users)"
	case "network_map_uptime":
		return "Uptime mapy sieci"
	case "exe_inventory":
		return "Katalog EXE (hosty)"
	case "snmp_oid_status":
		return "SNMP OID / profile środowiskowe"
	case "mobile_inventory_audit":
		return "Audyt skanów mobile / barcode"
	case "port_map_summary":
		return "Port mapping (switch ↔ peer)"
	case "helpdesk_aging":
		return "HelpDesk — aging open tickets"
	case "software_seats":
		return "Licencje — seats vs installed"
	case "traps_summary":
		return "SNMP traps — summary"
	case "dataguard_acl_summary":
		return "DataGuard ACL summary"
	case "smarttime_top_users":
		return "SmartTime — top users"
	case "port_traffic":
		return "Port traffic (SNMP if counters)"
	case "deploy_msi_status":
		return "Dystrybucja MSI — status komend"
	case "usb_temp_history":
		return "DataGuard — tymczasowe odblokowania USB"
	case "deferred_deploys":
		return "Defer deploy — kolejka offline"
	case "agent_online_summary":
		return "Agenci — online / offline summary"
	case "syslog_summary":
		return "Syslog — summary"
	case "netflow_summary":
		return "NetFlow — summary"
	case "file_scan_summary":
		return "File scan — summary"
	case "hd_approvals_pending":
		return "HelpDesk — pending approvals"
	case "script_runs_summary":
		return "Scripts — run batches"
	case "compliance_acks":
		return "Compliance — potwierdzenia"
	case "whistleblower_inbox":
		return "Whistleblower — skrzynka"
	case "startup_items":
		return "Startup items (Run keys)"
	case "registry_inventory":
		return "Registry inventory"
	case "screenshot_summary":
		return "Screenshots — summary"
	case "hd_broadcasts":
		return "HelpDesk — broadcasty"
	case "hd_chat_summary":
		return "HelpDesk — chat summary"
	case "mobile_mdm_summary":
		return "Mobile MDM — devices"
	case "agent_rollouts":
		return "Agent rollouts (OTA)"
	case "check_failures":
		return "Network check failures"
	case "msi_catalog":
		return "Katalog MSI"
	case "offline_scans":
		return "Offline scanner sessions"
	case "remote_sessions":
		return "Remote desktop sessions"
	case "im_messages":
		return "Tray IM messages"
	case "map_devices_by_group":
		return "Mapa — urządzenia wg grupy"
	case "asset_attributes":
		return "Assets — atrybuty własne"
	case "asset_types_catalog":
		return "Assets — typy i schemat atrybutów"
	case "hd_custom_fields":
		return "HelpDesk — pola własne"
	case "winget_commands":
		return "WinGet upgrade — komendy"
	case "trap_oid_detail":
		return "SNMP traps — OID detail"
	case "after_hours_apps":
		return "SmartTime — after hours"
	case "software_patterns":
		return "Wzorce oprogramowania"
	case "ad_group_members":
		return "AD — członkowie grup"
	case "network_sites_summary":
		return "Sieć — summary lokalizacji"
	case "license_keys":
		return "Licencje — klucze (masked)"
	case "print_cost_summary":
		return "Wydruki — koszt"
	case "productivity_rules":
		return "Produktywność — reguły"
	case "mobile_mdm_commands":
		return "Mobile MDM — komendy"
	case "quiet_hours_rules":
		return "Alerty — quiet hours"
	case "map_context_tools":
		return "Mapa — narzędzia kontekstowe"
	case "local_policy_apply":
		return "Local policy — apply history"
	case "alert_rules_catalog":
		return "Alerty — katalog reguł"
	case "remote_file_transfers":
		return "RD — transfer plików"
	case "hd_broadcast_gaps":
		return "HelpDesk — broadcast ACK gaps"
	case "hd_time_log":
		return "HelpDesk — time log"
	case "hd_category_backlog":
		return "HelpDesk — backlog wg kategorii"
	case "hd_substitutions":
		return "HelpDesk — substytucje"
	case "asset_by_type":
		return "Assets — wg typu"
	case "mobile_barcode_scans":
		return "Mobile — barcode scans"
	case "system_errors_summary":
		return "System errors — summary"
	case "commands_ops_summary":
		return "Commands — ops summary"
	case "bandwidth_by_process":
		return "Bandwidth — per process"
	case "alert_action_log":
		return "Alerty — action log"
	case "ad_sync_health":
		return "AD — sync health"
	case "dataguard_device_policy":
		return "DataGuard — klasy urządzeń"
	case "mib_oid_catalog":
		return "MIB — katalog OID"
	case "audit_log_export":
		return "Audit log — export"
	case "winget_inventory":
		return "WinGet — inventory / upgrades"
	case "dataguard_ntfs_paths":
		return "DataGuard — NTFS path ACL"
	case "business_hours_config":
		return "Activity — godziny pracy"
	case "winget_upgrades_due":
		return "WinGet — dostępne aktualizacje"
	case "smtp_server_status":
		return "SMTP serwera — status"
	case "trap_oid_labeled":
		return "SNMP traps — OID + etykieta MIB"
	case "productivity_by_day":
		return "Produktywność wg dnia"
	case "work_time_by_day":
		return "Czas pracy wg dnia"
	case "app_usage_top":
		return "Top aplikacje"
	case "website_top":
		return "Top WWW"
	case "idle_time_summary":
		return "Podsumowanie idle"
	case "print_by_user":
		return "Wydruki per użytkownik"
	case "screenshot_by_user":
		return "Screenshoty per użytkownik"
	case "email_volume_summary":
		return "Wolumen e-mail"
	case "block_violations_by_day":
		return "Blokady wg dnia"
	case "after_hours_www":
		return "WWW po godzinach"
	case "devices_by_site":
		return "Urządzenia wg lokalizacji"
	case "checks_by_kind":
		return "Checki wg typu"
	case "alerts_open_aging":
		return "Otwarte alerty — aging"
	case "snmp_interface_summary":
		return "SNMP if counters"
	case "netflow_top_talkers":
		return "NetFlow top talkers"
	case "discovery_hosts_summary":
		return "Discovery hosts"
	case "map_uptime_by_device":
		return "Uptime per urządzenie"
	case "agents_by_version":
		return "Agenci wg wersji"
	case "software_install_delta":
		return "Delta oprogramowania"
	case "hardware_summary":
		return "Sprzęt — summary"
	case "patch_missing_by_kb":
		return "Brakujące KB (agregat)"
	case "license_overuse":
		return "Licencje — overuse"
	case "winget_source_summary":
		return "WinGet sources"
	case "asset_relations_count":
		return "Relacje assets — count"
	case "usb_events_by_day":
		return "USB events wg dnia"
	case "usb_file_ops_summary":
		return "USB file ops"
	case "dataguard_acl_principals":
		return "DataGuard ACL principals"
	case "device_policy_principals":
		return "Device policy per SID"
	case "login_failures_summary":
		return "Nieudane logowania"
	case "alert_rules_fire_rate":
		return "Alert rules fire rate"
	case "notify_channel_health":
		return "Kanały powiadomień"
	case "hd_tickets_by_status":
		return "HD tickety wg statusu"
	case "hd_sla_breaches":
		return "HD SLA breaches"
	case "hd_agent_workload":
		return "HD workload"
	default:
		return kind
	}
}

// Params optional date range and branch/map filter for report SQL.
type Params struct {
	From          time.Time
	To            time.Time
	BranchID      string
	NetworkMapID  string
}

// Window returns UTC [from, to]; zero To defaults to now, zero From defaults to defaultDays before To.
func (p Params) Window(defaultDays int) (from, to time.Time) {
	to = p.To
	if to.IsZero() {
		to = time.Now().UTC()
	}
	from = p.From
	if from.IsZero() {
		if defaultDays < 1 {
			defaultDays = 30
		}
		from = to.Add(-time.Duration(defaultDays) * 24 * time.Hour)
	}
	if from.After(to) {
		from, to = to, from
	}
	return from, to
}