// Package reports builds CSV (and simple text-PDF) compliance reports.
package reports

import (
	"context"
	"encoding/csv"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ar-net/ar-net-panel/server/internal/productivity"
)

// CollectRows builds tabular report data (header row first).
// Optional accounts filters Activity-related kinds to Windows SAM accounts (client self-scope).
func CollectRows(ctx context.Context, db *pgxpool.Pool, kind, tenantID string, params Params, accounts ...string) ([][]string, error) {
	if !ValidKind(kind) {
		return nil, fmt.Errorf("unknown report kind %q", kind)
	}
	switch kind {
	case "patch_compliance":
		return patchRows(ctx, db, tenantID, params)
	case "backup_rpo":
		return backupRows(ctx, db, tenantID, params)
	case "network_uptime":
		return networkRows(ctx, db, tenantID, params)
	case "license_compliance":
		return licenseRowsEnriched(ctx, db, tenantID, params)
	case "agent_outdated":
		return agentOutdatedRows(ctx, db, tenantID, params)
	case "security_summary":
		return securityRows(ctx, db, tenantID, params, accounts)
	case "inventory_changes":
		return inventoryChangeRows(ctx, db, tenantID, params)
	case "usb_events":
		return usbEventRows(ctx, db, tenantID, params)
	case "visited_websites":
		return visitedWebsiteRows(ctx, db, tenantID, params, accounts)
	case "app_usage":
		return appUsageRows(ctx, db, tenantID, params, accounts)
	case "app_usage_by_group":
		return appUsageByGroupRows(ctx, db, tenantID, params, accounts)
	case "work_time":
		return workTimeRows(ctx, db, tenantID, params, accounts)
	case "print_audit":
		return printAuditRows(ctx, db, tenantID, params, accounts)
	case "email_headers":
		return emailHeaderRows(ctx, db, tenantID, params, accounts)
	case "productivity_summary":
		return productivitySummaryRows(ctx, db, tenantID, params, accounts)
	case "usb_file_audit":
		return usbFileAuditRows(ctx, db, tenantID, params)
	case "alerts_summary":
		return alertsSummaryRows(ctx, db, tenantID, params)
	case "helpdesk_sla":
		return helpdeskSLARows(ctx, db, tenantID, params)
	case "inventory_snapshot":
		return inventorySnapshotRows(ctx, db, tenantID, params)
	case "block_violations":
		return blockViolationsRows(ctx, db, tenantID, params)
	case "bandwidth_summary":
		return bandwidthSummaryRows(ctx, db, tenantID, params, accounts)
	case "asset_relations":
		return assetRelationsRows(ctx, db, tenantID, params)
	case "asset_ops":
		return assetOpsRows(ctx, db, tenantID, params)
	case "login_audit":
		return loginAuditRows(ctx, db, tenantID, params, accounts)
	case "network_map_uptime":
		return networkMapUptimeRows(ctx, db, tenantID, params)
	case "exe_inventory":
		return exeInventoryRows(ctx, db, tenantID, params)
	case "snmp_oid_status":
		return snmpOidStatusRows(ctx, db, tenantID, params)
	case "mobile_inventory_audit":
		return mobileInventoryAuditRows(ctx, db, tenantID, params)
	case "port_map_summary":
		return portMapSummaryRows(ctx, db, tenantID, params)
	case "helpdesk_aging":
		return helpdeskAgingRows(ctx, db, tenantID, params)
	case "software_seats":
		return softwareSeatsRows(ctx, db, tenantID, params)
	case "traps_summary":
		return trapsSummaryRows(ctx, db, tenantID, params)
	case "dataguard_acl_summary":
		return dataguardACLSummaryRows(ctx, db, tenantID, params)
	case "smarttime_top_users":
		return smarttimeTopUsersRows(ctx, db, tenantID, params, accounts)
	case "port_traffic":
		return portTrafficRows(ctx, db, tenantID, params)
	case "deploy_msi_status":
		return deployMSIStatusRows(ctx, db, tenantID, params)
	case "usb_temp_history":
		return usbTempHistoryRows(ctx, db, tenantID, params)
	case "deferred_deploys":
		return deferredDeploysRows(ctx, db, tenantID, params)
	case "agent_online_summary":
		return agentOnlineSummaryRows(ctx, db, tenantID, params)
	case "syslog_summary":
		return syslogSummaryRows(ctx, db, tenantID, params)
	case "netflow_summary":
		return netflowSummaryRows(ctx, db, tenantID, params)
	case "file_scan_summary":
		return fileScanSummaryRows(ctx, db, tenantID, params)
	case "hd_approvals_pending":
		return hdApprovalsPendingRows(ctx, db, tenantID, params)
	case "script_runs_summary":
		return scriptRunsSummaryRows(ctx, db, tenantID, params)
	case "compliance_acks":
		return complianceAcksRows(ctx, db, tenantID, params)
	case "whistleblower_inbox":
		return whistleblowerInboxRows(ctx, db, tenantID, params)
	case "startup_items":
		return startupItemsRows(ctx, db, tenantID, params)
	case "registry_inventory":
		return registryInventoryRows(ctx, db, tenantID, params)
	case "screenshot_summary":
		return screenshotSummaryRows(ctx, db, tenantID, params)
	case "hd_broadcasts":
		return hdBroadcastsRows(ctx, db, tenantID, params)
	case "hd_chat_summary":
		return hdChatSummaryRows(ctx, db, tenantID, params)
	case "mobile_mdm_summary":
		return mobileMDMSummaryRows(ctx, db, tenantID, params)
	case "agent_rollouts":
		return agentRolloutsRows(ctx, db, tenantID, params)
	case "check_failures":
		return checkFailuresRows(ctx, db, tenantID, params)
	case "msi_catalog":
		return msiCatalogRows(ctx, db, tenantID, params)
	case "offline_scans":
		return offlineScansRows(ctx, db, tenantID, params)
	case "remote_sessions":
		return remoteSessionsRows(ctx, db, tenantID, params)
	case "im_messages":
		return imMessagesRows(ctx, db, tenantID, params)
	case "map_devices_by_group":
		return mapDevicesByGroupRows(ctx, db, tenantID, params)
	case "asset_attributes":
		return assetAttributesRows(ctx, db, tenantID, params)
	case "asset_types_catalog":
		return assetTypesCatalogRows(ctx, db, tenantID, params)
	case "hd_custom_fields":
		return hdCustomFieldsRows(ctx, db, tenantID, params)
	case "winget_commands":
		return wingetCommandsRows(ctx, db, tenantID, params)
	case "trap_oid_detail":
		return trapOidDetailRows(ctx, db, tenantID, params)
	case "after_hours_apps":
		return afterHoursAppsRows(ctx, db, tenantID, params)
	case "software_patterns":
		return softwarePatternsRows(ctx, db, tenantID, params)
	case "ad_group_members":
		return adGroupMembersRows(ctx, db, tenantID, params)
	case "network_sites_summary":
		return networkSitesSummaryRows(ctx, db, tenantID, params)
	case "license_keys":
		return licenseKeysRows(ctx, db, tenantID, params)
	case "print_cost_summary":
		return printCostSummaryRows(ctx, db, tenantID, params)
	case "productivity_rules":
		return productivityRulesRows(ctx, db, tenantID, params)
	case "mobile_mdm_commands":
		return mobileMDMCommandsRows(ctx, db, tenantID, params)
	case "quiet_hours_rules":
		return quietHoursRulesRows(ctx, db, tenantID, params)
	case "map_context_tools":
		return mapContextToolsRows(ctx, db, tenantID, params)
	case "local_policy_apply":
		return localPolicyApplyRows(ctx, db, tenantID, params)
	case "alert_rules_catalog":
		return alertRulesCatalogRows(ctx, db, tenantID, params)
	case "remote_file_transfers":
		return remoteFileTransfersRows(ctx, db, tenantID, params)
	case "hd_broadcast_gaps":
		return hdBroadcastGapsRows(ctx, db, tenantID, params)
	case "hd_time_log":
		return hdTimeLogRows(ctx, db, tenantID, params)
	case "hd_category_backlog":
		return hdCategoryBacklogRows(ctx, db, tenantID, params)
	case "hd_substitutions":
		return hdSubstitutionsRows(ctx, db, tenantID, params)
	case "asset_by_type":
		return assetByTypeRows(ctx, db, tenantID, params)
	case "mobile_barcode_scans":
		return mobileBarcodeScansRows(ctx, db, tenantID, params)
	case "system_errors_summary":
		return systemErrorsSummaryRows(ctx, db, tenantID, params)
	case "commands_ops_summary":
		return commandsOpsSummaryRows(ctx, db, tenantID, params)
	case "bandwidth_by_process":
		return bandwidthByProcessRows(ctx, db, tenantID, params)
	case "alert_action_log":
		return alertActionLogRows(ctx, db, tenantID, params)
	case "ad_sync_health":
		return adSyncHealthRows(ctx, db, tenantID, params)
	case "dataguard_device_policy":
		return dataguardDevicePolicyRows(ctx, db, tenantID, params)
	case "mib_oid_catalog":
		return mibOidCatalogRows(ctx, db, tenantID, params)
	case "audit_log_export":
		return auditLogExportRows(ctx, db, tenantID, params)
	case "winget_inventory":
		return wingetInventoryRows(ctx, db, tenantID, params)
	case "dataguard_ntfs_paths":
		return dataguardNtfsPathsRows(ctx, db, tenantID, params)
	case "business_hours_config":
		return businessHoursConfigRows(ctx, db, tenantID, params)
	case "winget_upgrades_due":
		return wingetUpgradesDueRows(ctx, db, tenantID, params)
	case "smtp_server_status":
		return smtpServerStatusRows(ctx, db, tenantID, params)
	case "trap_oid_labeled":
		return trapOidLabeledRows(ctx, db, tenantID, params)
	case "productivity_by_day":
		return productivityByDayRows(ctx, db, tenantID, params)
	case "work_time_by_day":
		return workTimeByDayRows(ctx, db, tenantID, params)
	case "app_usage_top":
		return appUsageTopRows(ctx, db, tenantID, params)
	case "website_top":
		return websiteTopRows(ctx, db, tenantID, params)
	case "idle_time_summary":
		return idleTimeSummaryRows(ctx, db, tenantID, params)
	case "print_by_user":
		return printByUserRows(ctx, db, tenantID, params)
	case "screenshot_by_user":
		return screenshotByUserRows(ctx, db, tenantID, params)
	case "email_volume_summary":
		return emailVolumeSummaryRows(ctx, db, tenantID, params)
	case "block_violations_by_day":
		return blockViolationsByDayRows(ctx, db, tenantID, params)
	case "after_hours_www":
		return afterHoursWwwRows(ctx, db, tenantID, params)
	case "devices_by_site":
		return devicesBySiteRows(ctx, db, tenantID, params)
	case "checks_by_kind":
		return checksByKindRows(ctx, db, tenantID, params)
	case "alerts_open_aging":
		return alertsOpenAgingRows(ctx, db, tenantID, params)
	case "snmp_interface_summary":
		return snmpInterfaceSummaryRows(ctx, db, tenantID, params)
	case "netflow_top_talkers":
		return netflowTopTalkersRows(ctx, db, tenantID, params)
	case "discovery_hosts_summary":
		return discoveryHostsSummaryRows(ctx, db, tenantID, params)
	case "map_uptime_by_device":
		return mapUptimeByDeviceRows(ctx, db, tenantID, params)
	case "agents_by_version":
		return agentsByVersionRows(ctx, db, tenantID, params)
	case "software_install_delta":
		return softwareInstallDeltaRows(ctx, db, tenantID, params)
	case "hardware_summary":
		return hardwareSummaryRows(ctx, db, tenantID, params)
	case "patch_missing_by_kb":
		return patchMissingByKbRows(ctx, db, tenantID, params)
	case "license_overuse":
		return licenseOveruseRows(ctx, db, tenantID, params)
	case "winget_source_summary":
		return wingetSourceSummaryRows(ctx, db, tenantID, params)
	case "asset_relations_count":
		return assetRelationsCountRows(ctx, db, tenantID, params)
	case "usb_events_by_day":
		return usbEventsByDayRows(ctx, db, tenantID, params)
	case "usb_file_ops_summary":
		return usbFileOpsSummaryRows(ctx, db, tenantID, params)
	case "dataguard_acl_principals":
		return dataguardAclPrincipalsRows(ctx, db, tenantID, params)
	case "device_policy_principals":
		return devicePolicyPrincipalsRows(ctx, db, tenantID, params)
	case "login_failures_summary":
		return loginFailuresSummaryRows(ctx, db, tenantID, params)
	case "alert_rules_fire_rate":
		return alertRulesFireRateRows(ctx, db, tenantID, params)
	case "notify_channel_health":
		return notifyChannelHealthRows(ctx, db, tenantID, params)
	case "hd_tickets_by_status":
		return hdTicketsByStatusRows(ctx, db, tenantID, params)
	case "hd_sla_breaches":
		return hdSlaBreachesRows(ctx, db, tenantID, params)
	case "hd_agent_workload":
		return hdAgentWorkloadRows(ctx, db, tenantID, params)
	default:
		return nil, fmt.Errorf("unknown report kind %q", kind)
	}
}

// Build writes a report file under outDir and returns its path.
// Optional accounts filters Activity-related kinds to Windows SAM accounts (client self-scope).
func Build(ctx context.Context, db *pgxpool.Pool, outDir, kind, format, tenantID string, params Params, accounts ...string) (string, error) {
	if err := os.MkdirAll(outDir, 0o750); err != nil {
		return "", err
	}
	tid := tenantID
	if len(tid) < 8 {
		tid = "default0"
	}
	name := fmt.Sprintf("%s-%s-%s.%s", kind, tid[:8], time.Now().UTC().Format("20060102T150405"), format)
	path := filepath.Join(outDir, name)
	rows, err := CollectRows(ctx, db, kind, tenantID, params, accounts...)
	if err != nil {
		return "", err
	}
	if format == "pdf" {
		return path, writeSimplePDF(path, kind, rows)
	}
	f, err := os.Create(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	w := csv.NewWriter(f)
	_ = w.WriteAll(rows)
	w.Flush()
	return path, w.Error()
}

func patchRows(ctx context.Context, db *pgxpool.Pool, tenantID string, _ Params) ([][]string, error) {
	rows := [][]string{{"hostname", "agent_version", "kb", "title", "severity", "installed", "detected_at"}}
	q, err := db.Query(ctx, `
		SELECT a.hostname, COALESCE(a.agent_version,''), p.kb, p.title, p.severity, p.installed::text, p.detected_at::text
		FROM patch_status p
		JOIN agents a ON a.id=p.agent_id
		WHERE ($1='' OR a.tenant_id=$1::uuid) AND a.status<>'revoked'
		ORDER BY a.hostname, p.kb`, tenantID)
	if err != nil {
		return nil, err
	}
	defer q.Close()
	for q.Next() {
		var host, ver, kb, title, sev, inst, at string
		if err := q.Scan(&host, &ver, &kb, &title, &sev, &inst, &at); err != nil {
			return nil, err
		}
		rows = append(rows, []string{host, ver, kb, title, sev, inst, at})
	}
	return rows, q.Err()
}

func backupRows(ctx context.Context, db *pgxpool.Pool, tenantID string, _ Params) ([][]string, error) {
	rows := [][]string{{"tenant", "job_name", "last_status", "last_success_at", "rpo_minutes", "in_rpo"}}
	q, err := db.Query(ctx, `
		SELECT COALESCE(t.name,'—'), j.name, COALESCE(j.last_status,''), COALESCE(j.last_success_at::text,''), j.rpo_minutes::text,
			(j.last_success_at IS NOT NULL AND j.last_success_at > now() - make_interval(mins => j.rpo_minutes))::text
		FROM backup_jobs j
		LEFT JOIN tenants t ON t.id=j.tenant_id
		WHERE ($1='' OR j.tenant_id=$1::uuid)
		ORDER BY t.name, j.name`, tenantID)
	if err != nil {
		return nil, err
	}
	defer q.Close()
	for q.Next() {
		var tenant, n, st, at, rpo, in string
		if err := q.Scan(&tenant, &n, &st, &at, &rpo, &in); err != nil {
			return nil, err
		}
		rows = append(rows, []string{tenant, n, st, at, rpo, in})
	}
	return rows, q.Err()
}

type statusEvt struct {
	at     time.Time
	status string
}

func networkRows(ctx context.Context, db *pgxpool.Pool, tenantID string, p Params) ([][]string, error) {
	rows := [][]string{{"site", "ip", "hostname", "status", "uptime_pct", "last_seen"}}
	windowStart, windowEnd := p.Window(7)
	hist := map[string][]statusEvt{}
	hq, err := db.Query(ctx, `
		SELECT h.device_id::text, h.observed_at, h.status
		FROM network_device_status_history h
		JOIN network_devices d ON d.id=h.device_id
		JOIN network_sites s ON s.id=d.site_id
		WHERE h.observed_at >= $2 AND h.observed_at <= $3 AND ($1='' OR s.tenant_id=$1::uuid)
		ORDER BY h.device_id, h.observed_at`, tenantID, windowStart, windowEnd)
	if err == nil {
		defer hq.Close()
		for hq.Next() {
			var id, st string
			var at time.Time
			if hq.Scan(&id, &at, &st) == nil {
				hist[id] = append(hist[id], statusEvt{at: at, status: st})
			}
		}
	}
	q, err := db.Query(ctx, `
		SELECT d.id::text, s.name, host(d.ip), d.hostname, d.status, COALESCE(d.last_seen_at::text,'')
		FROM network_devices d JOIN network_sites s ON s.id=d.site_id
		WHERE ($1='' OR s.tenant_id=$1::uuid) ORDER BY s.name, d.ip`, tenantID)
	if err != nil {
		return nil, err
	}
	defer q.Close()
	now := windowEnd
	windowSec := now.Sub(windowStart).Seconds()
	if windowSec < 1 {
		windowSec = 1
	}
	for q.Next() {
		var id, site, ip, host, st, at string
		if err := q.Scan(&id, &site, &ip, &host, &st, &at); err != nil {
			return nil, err
		}
		pct := formatUptimePct(hist[id], windowStart, now, st, windowSec)
		rows = append(rows, []string{site, ip, host, st, pct, at})
	}
	return rows, q.Err()
}

func formatUptimePct(evts []statusEvt, windowStart, now time.Time, current string, windowSec float64) string {
	if len(evts) == 0 {
		if current == "up" {
			return "100.0"
		}
		if current == "down" {
			return "0.0"
		}
		return "—"
	}
	// Status before first event in window: opposite of first transition, prefer current if only one sample.
	cur := current
	if cur != "up" && cur != "down" {
		cur = evts[0].status
	}
	// Walk backwards: before first event, assume previous status lasted from windowStart.
	// Simpler: start at windowStart with status of first event (conservative) or infer from first event.
	status := evts[0].status
	if len(evts) > 0 && evts[0].at.After(windowStart) {
		// Unknown before first observation — treat as current for remainder of pre-window gap as "down" only if first is up? Use first status from windowStart.
		status = evts[0].status
	}
	cursor := windowStart
	var upSec float64
	for _, e := range evts {
		if e.at.Before(windowStart) {
			status = e.status
			continue
		}
		end := e.at
		if end.After(now) {
			end = now
		}
		if end.After(cursor) {
			dur := end.Sub(cursor).Seconds()
			if status == "up" {
				upSec += dur
			}
			cursor = end
		}
		status = e.status
	}
	if now.After(cursor) {
		dur := now.Sub(cursor).Seconds()
		if status == "up" {
			upSec += dur
		}
	}
	_ = cur
	pct := upSec * 100 / windowSec
	if pct < 0 {
		pct = 0
	}
	if pct > 100 {
		pct = 100
	}
	return fmt.Sprintf("%.1f", pct)
}

func agentOutdatedRows(ctx context.Context, db *pgxpool.Pool, tenantID string, _ Params) ([][]string, error) {
	rows := [][]string{{"tenant", "hostname", "agent_version", "status", "last_heartbeat"}}
	latest := ""
	_ = db.QueryRow(ctx, `SELECT COALESCE(MAX(agent_version),'') FROM agents WHERE status<>'revoked'`).Scan(&latest)
	q, err := db.Query(ctx, `
		SELECT COALESCE(t.name,'—'), a.hostname, COALESCE(a.agent_version,''), a.status,
			COALESCE(a.last_heartbeat_at::text,'')
		FROM agents a LEFT JOIN tenants t ON t.id=a.tenant_id
		WHERE a.status<>'revoked' AND ($1='' OR a.tenant_id=$1::uuid)
		ORDER BY t.name, a.hostname`, tenantID)
	if err != nil {
		return nil, err
	}
	defer q.Close()
	for q.Next() {
		var tenant, host, ver, st, hb string
		if err := q.Scan(&tenant, &host, &ver, &st, &hb); err != nil {
			return nil, err
		}
		if latest != "" && ver != "" && compareVer(ver, latest) < 0 {
			rows = append(rows, []string{tenant, host, ver, st, hb})
		}
	}
	if len(rows) == 1 {
		rows = append(rows, []string{"—", "(brak outdated)", latest, "", ""})
	}
	return rows, q.Err()
}

func securityRows(ctx context.Context, db *pgxpool.Pool, tenantID string, p Params, accounts []string) ([][]string, error) {
	from, to := p.Window(7)
	rows := [][]string{{"time", "hostname", "event_id", "account", "ip", "status"}}
	branch := strings.TrimSpace(p.BranchID)
	// security_events has account/source_ip/logon_type/raw — not details (see 00001_init).
	q, err := db.Query(ctx, `
		SELECT e.time_created::text, a.hostname, e.event_id::text,
			COALESCE(NULLIF(e.account,''), e.raw->'fields'->>'TargetUserName', ''),
			COALESCE(host(e.source_ip), NULLIF(e.raw->'fields'->>'IpAddress','-'), ''),
			CASE WHEN e.event_id=4625 THEN 'failed' WHEN e.event_id=4624 THEN 'success' ELSE e.event_id::text END
		FROM security_events e JOIN agents a ON a.id=e.agent_id
		WHERE e.event_id IN (4624,4625) AND e.time_created >= $2 AND e.time_created <= $3
		  AND ($1='' OR a.tenant_id=$1::uuid)
		  AND ($4='' OR a.branch_id=$4::uuid)
		ORDER BY e.time_created DESC LIMIT 5000`, tenantID, from, to, branch)
	if err != nil {
		return nil, err
	}
	defer q.Close()
	for q.Next() {
		var at, host, eid, acct, ip, st string
		if err := q.Scan(&at, &host, &eid, &acct, &ip, &st); err != nil {
			return nil, err
		}
		if !accountAllowedReport(acct, accounts) {
			continue
		}
		rows = append(rows, []string{at, host, eid, acct, ip, st})
	}
	return rows, q.Err()
}

func inventoryChangeRows(ctx context.Context, db *pgxpool.Pool, tenantID string, p Params) ([][]string, error) {
	from, to := p.Window(30)
	branch := strings.TrimSpace(p.BranchID)
	rows := [][]string{{"time", "hostname", "category", "change", "item", "summary"}}
	q, err := db.Query(ctx, `
		SELECT c.observed_at::text, a.hostname, c.category, c.change_type, c.item_key, COALESCE(c.summary,'')
		FROM inventory_changes c JOIN agents a ON a.id=c.agent_id
		WHERE c.observed_at >= $2 AND c.observed_at <= $3
		  AND ($1='' OR a.tenant_id=$1::uuid)
		  AND ($4='' OR a.branch_id=$4::uuid)
		ORDER BY c.observed_at DESC LIMIT 5000`, tenantID, from, to, branch)
	if err != nil {
		return nil, err
	}
	defer q.Close()
	for q.Next() {
		var at, host, cat, ch, item, sum string
		if err := q.Scan(&at, &host, &cat, &ch, &item, &sum); err != nil {
			return nil, err
		}
		rows = append(rows, []string{at, host, cat, ch, item, sum})
	}
	return rows, q.Err()
}

func usbEventRows(ctx context.Context, db *pgxpool.Pool, tenantID string, p Params) ([][]string, error) {
	from, to := p.Window(30)
	branch := strings.TrimSpace(p.BranchID)
	rows := [][]string{{"time", "hostname", "device", "class", "action"}}
	q, err := db.Query(ctx, `
		SELECT e.observed_at::text, COALESCE(a.hostname,'—'),
			COALESCE(NULLIF(e.device_name,''), e.device_id), e.device_class, e.action
		FROM usb_events e LEFT JOIN agents a ON a.id=e.agent_id
		WHERE e.observed_at >= $2 AND e.observed_at <= $3
		  AND ($1='' OR e.tenant_id=$1::uuid OR a.tenant_id=$1::uuid)
		  AND ($4='' OR a.branch_id=$4::uuid)
		ORDER BY e.observed_at DESC LIMIT 5000`, tenantID, from, to, branch)
	if err != nil {
		// table may not exist yet on old DBs — return header only
		if strings.Contains(err.Error(), "usb_events") {
			return rows, nil
		}
		return nil, err
	}
	defer q.Close()
	for q.Next() {
		var at, host, dev, cls, act string
		if err := q.Scan(&at, &host, &dev, &cls, &act); err != nil {
			return nil, err
		}
		rows = append(rows, []string{at, host, dev, cls, act})
	}
	return rows, q.Err()
}

func accountAllowedReport(account string, accounts []string) bool {
	if len(accounts) == 0 {
		return true
	}
	a := strings.ToLower(strings.TrimSpace(account))
	if i := strings.LastIndex(a, `\`); i >= 0 {
		a = a[i+1:]
	}
	for _, want := range accounts {
		w := strings.ToLower(strings.TrimSpace(want))
		if j := strings.LastIndex(w, `\`); j >= 0 {
			w = w[j+1:]
		}
		if a != "" && a == w {
			return true
		}
	}
	return false
}

func visitedWebsiteRows(ctx context.Context, db *pgxpool.Pool, tenantID string, p Params, accounts []string) ([][]string, error) {
	from, to := p.Window(30)
	branch := strings.TrimSpace(p.BranchID)
	rows := [][]string{{"section", "day", "hostname", "account", "host", "visits", "active_seconds", "level", "category", "examples"}}
	match := loadProductivityMatcher(ctx, db, tenantID)
	type agg struct {
		sec, visits int64
		hosts       []struct {
			host string
			sec  int64
		}
	}
	byLevel := map[string]*agg{}
	ensure := func(lvl string) *agg {
		a := byLevel[lvl]
		if a == nil {
			a = &agg{}
			byLevel[lvl] = a
		}
		return a
	}
	q, err := db.Query(ctx, `
		SELECT w.day::text, COALESCE(a.hostname,'—'), w.account, w.host, w.visits::text, w.active_seconds::text
		FROM activity_websites w LEFT JOIN agents a ON a.id=w.agent_id
		WHERE w.day >= $2::date AND w.day <= $3::date AND ($1='' OR w.tenant_id=$1::uuid)
		  AND ($4='' OR a.branch_id=$4::uuid)
		ORDER BY w.day DESC, w.visits DESC LIMIT 5000`, tenantID, from.Format("2006-01-02"), to.Format("2006-01-02"), branch)
	if err != nil {
		if strings.Contains(err.Error(), "activity_websites") {
			return rows, nil
		}
		return nil, err
	}
	defer q.Close()
	var details [][]string
	for q.Next() {
		var day, host, acct, site, visits, sec string
		if err := q.Scan(&day, &host, &acct, &site, &visits, &sec); err != nil {
			return nil, err
		}
		if !accountAllowedReport(acct, accounts) {
			continue
		}
		level, category := match("website", site)
		var secN, visN int64
		fmt.Sscanf(sec, "%d", &secN)
		fmt.Sscanf(visits, "%d", &visN)
		a := ensure(level)
		a.sec += secN
		a.visits += visN
		a.hosts = append(a.hosts, struct {
			host string
			sec  int64
		}{host: site, sec: secN})
		details = append(details, []string{"detail", day, host, acct, site, visits, sec, level, category, ""})
	}
	if err := q.Err(); err != nil {
		return nil, err
	}
	// Builtin taxonomy examples (for empty usage / operator reference).
	for _, c := range productivity.DefaultCategories {
		ex := strings.Join(productivity.ExamplePatterns(c.Name, "website", 8), ", ")
		rows = append(rows, []string{"taxonomy_example", "", "", "", "", "", "", c.Level, c.Name, ex})
	}
	for _, lvl := range []string{"productive", "neutral", "unproductive", "unclassified"} {
		a := byLevel[lvl]
		if a == nil {
			continue
		}
		sort.Slice(a.hosts, func(i, j int) bool { return a.hosts[i].sec > a.hosts[j].sec })
		exParts := make([]string, 0, 5)
		for i, h := range a.hosts {
			if i >= 5 {
				break
			}
			exParts = append(exParts, h.host)
			rows = append(rows, []string{"top_example", "", "", "", h.host, "", fmt.Sprintf("%d", h.sec), lvl, "", ""})
		}
		rows = append(rows, []string{"level_summary", "", "", "", "",
			fmt.Sprintf("%d", a.visits), fmt.Sprintf("%d", a.sec), lvl, "", strings.Join(exParts, ", ")})
	}
	rows = append(rows, details...)
	return rows, nil
}

func appUsageRows(ctx context.Context, db *pgxpool.Pool, tenantID string, p Params, accounts []string) ([][]string, error) {
	from, to := p.Window(30)
	branch := strings.TrimSpace(p.BranchID)
	rows := [][]string{{"day", "hostname", "account", "exe", "group", "active_ms", "running_ms", "level", "category"}}
	match := loadProductivityMatcher(ctx, db, tenantID)
	q, err := db.Query(ctx, `
		SELECT u.day::text, COALESCE(a.hostname,'—'), u.account, u.exe_name,
		       COALESCE(NULLIF(u.display_name,''), u.exe_name), u.active_ms::text, u.running_ms::text
		FROM activity_app_usage u LEFT JOIN agents a ON a.id=u.agent_id
		WHERE u.day >= $2::date AND u.day <= $3::date AND ($1='' OR u.tenant_id=$1::uuid)
		  AND ($4='' OR a.branch_id=$4::uuid)
		ORDER BY u.day DESC, u.active_ms DESC LIMIT 8000`, tenantID, from.Format("2006-01-02"), to.Format("2006-01-02"), branch)
	if err != nil {
		if strings.Contains(err.Error(), "activity_app_usage") {
			return rows, nil
		}
		return nil, err
	}
	defer q.Close()
	for q.Next() {
		var day, host, acct, exe, display, act, run string
		if err := q.Scan(&day, &host, &acct, &exe, &display, &act, &run); err != nil {
			return nil, err
		}
		if !accountAllowedReport(acct, accounts) {
			continue
		}
		if productivity.IsSystemNoise(exe) || productivity.IsSystemNoise(display) {
			continue
		}
		level, category := match("app", exe)
		group := productivity.AppGroup(exe)
		if group == productivity.GroupUnassigned {
			group = productivity.AppGroup(display)
		}
		rows = append(rows, []string{day, host, acct, exe, group, act, run, level, category})
		if len(rows) > 5001 {
			break
		}
	}
	return rows, q.Err()
}

func appUsageByGroupRows(ctx context.Context, db *pgxpool.Pool, tenantID string, p Params, accounts []string) ([][]string, error) {
	from, to := p.Window(30)
	branch := strings.TrimSpace(p.BranchID)
	rows := [][]string{{"group", "active_ms", "running_ms", "apps", "share_pct"}}
	type agg struct {
		active, running int64
		apps            int
	}
	by := map[string]*agg{}
	q, err := db.Query(ctx, `
		SELECT COALESCE(u.account,''), COALESCE(NULLIF(u.exe_name,''), ''), COALESCE(NULLIF(u.display_name,''), ''),
		       COALESCE(SUM(u.active_ms),0)::bigint, COALESCE(SUM(u.running_ms),0)::bigint
		FROM activity_app_usage u LEFT JOIN agents a ON a.id=u.agent_id
		WHERE u.day >= $2::date AND u.day <= $3::date AND ($1='' OR u.tenant_id=$1::uuid)
		  AND ($4='' OR a.branch_id=$4::uuid)
		GROUP BY 1, 2, 3`, tenantID, from.Format("2006-01-02"), to.Format("2006-01-02"), branch)
	if err != nil {
		if strings.Contains(err.Error(), "activity_app_usage") {
			return rows, nil
		}
		return nil, err
	}
	defer q.Close()
	var totalActive int64
	for q.Next() {
		var acct, exe, display string
		var act, run int64
		if q.Scan(&acct, &exe, &display, &act, &run) != nil {
			continue
		}
		if !accountAllowedReport(acct, accounts) {
			continue
		}
		if productivity.IsSystemNoise(exe) || productivity.IsSystemNoise(display) {
			continue
		}
		label := exe
		if label == "" {
			label = display
		}
		g := productivity.AppGroup(label)
		if g == productivity.GroupUnassigned && display != "" {
			g = productivity.AppGroup(display)
		}
		a := by[g]
		if a == nil {
			a = &agg{}
			by[g] = a
		}
		a.active += act
		a.running += run
		a.apps++
		totalActive += act
	}
	if err := q.Err(); err != nil {
		return nil, err
	}
	type row struct {
		group string
		a     *agg
	}
	ordered := make([]row, 0, len(by))
	for g, a := range by {
		ordered = append(ordered, row{g, a})
	}
	sort.Slice(ordered, func(i, j int) bool {
		if ordered[i].a.active == ordered[j].a.active {
			return ordered[i].group < ordered[j].group
		}
		return ordered[i].a.active > ordered[j].a.active
	})
	for _, r := range ordered {
		pct := ""
		if totalActive > 0 {
			pct = fmt.Sprintf("%.1f", float64(r.a.active)*100/float64(totalActive))
		}
		rows = append(rows, []string{
			r.group,
			fmt.Sprintf("%d", r.a.active),
			fmt.Sprintf("%d", r.a.running),
			fmt.Sprintf("%d", r.a.apps),
			pct,
		})
	}
	return rows, nil
}

func workTimeRows(ctx context.Context, db *pgxpool.Pool, tenantID string, p Params, accounts []string) ([][]string, error) {
	from, to := p.Window(30)
	branch := strings.TrimSpace(p.BranchID)
	rows := [][]string{{"started_at", "ended_at", "hostname", "account", "active_seconds", "idle_seconds"}}
	q, err := db.Query(ctx, `
		SELECT s.started_at::text, s.ended_at::text, COALESCE(a.hostname,'—'), s.account,
			s.active_seconds::text, s.idle_seconds::text
		FROM activity_sessions s LEFT JOIN agents a ON a.id=s.agent_id
		WHERE s.started_at >= $2 AND s.started_at <= $3 AND ($1='' OR s.tenant_id=$1::uuid)
		  AND ($4='' OR a.branch_id=$4::uuid)
		ORDER BY s.started_at DESC LIMIT 5000`, tenantID, from, to, branch)
	if err != nil {
		if strings.Contains(err.Error(), "activity_sessions") {
			return rows, nil
		}
		return nil, err
	}
	defer q.Close()
	for q.Next() {
		var start, end, host, acct, act, idle string
		if err := q.Scan(&start, &end, &host, &acct, &act, &idle); err != nil {
			return nil, err
		}
		if !accountAllowedReport(acct, accounts) {
			continue
		}
		rows = append(rows, []string{start, end, host, acct, act, idle})
	}
	return rows, q.Err()
}

func printAuditRows(ctx context.Context, db *pgxpool.Pool, tenantID string, p Params, accounts []string) ([][]string, error) {
	from, to := p.Window(30)
	branch := strings.TrimSpace(p.BranchID)
	rows := [][]string{{"time", "hostname", "account", "printer", "document", "pages", "est_cost"}}
	q, err := db.Query(ctx, `
		SELECT p.observed_at::text, COALESCE(a.hostname,'—'), p.account, p.printer, p.document_name, p.pages::text,
			ROUND(p.pages * COALESCE((
				SELECT print_cost_per_page FROM activity_policies ap WHERE ap.tenant_id=p.tenant_id LIMIT 1
			), 0.05), 4)::text
		FROM activity_prints p LEFT JOIN agents a ON a.id=p.agent_id
		WHERE p.observed_at >= $2 AND p.observed_at <= $3 AND ($1='' OR p.tenant_id=$1::uuid)
		  AND ($4='' OR a.branch_id=$4::uuid)
		ORDER BY p.observed_at DESC LIMIT 5000`, tenantID, from, to, branch)
	if err != nil {
		if strings.Contains(err.Error(), "activity_prints") {
			return rows, nil
		}
		return nil, err
	}
	defer q.Close()
	for q.Next() {
		var at, host, acct, printer, doc, pages, cost string
		if err := q.Scan(&at, &host, &acct, &printer, &doc, &pages, &cost); err != nil {
			return nil, err
		}
		if !accountAllowedReport(acct, accounts) {
			continue
		}
		rows = append(rows, []string{at, host, acct, printer, doc, pages, cost})
	}
	return rows, q.Err()
}

func emailHeaderRows(ctx context.Context, db *pgxpool.Pool, tenantID string, p Params, accounts []string) ([][]string, error) {
	from, to := p.Window(30)
	branch := strings.TrimSpace(p.BranchID)
	rows := [][]string{{"time", "hostname", "account", "direction", "from", "to", "subject"}}
	q, err := db.Query(ctx, `
		SELECT e.observed_at::text, COALESCE(a.hostname,'—'), e.account, e.direction,
			e.mail_from, e.mail_to, e.subject
		FROM activity_emails e LEFT JOIN agents a ON a.id=e.agent_id
		WHERE e.observed_at >= $2 AND e.observed_at <= $3 AND ($1='' OR e.tenant_id=$1::uuid)
		  AND ($4='' OR a.branch_id=$4::uuid)
		ORDER BY e.observed_at DESC LIMIT 5000`, tenantID, from, to, branch)
	if err != nil {
		if strings.Contains(err.Error(), "activity_emails") {
			return rows, nil
		}
		return nil, err
	}
	defer q.Close()
	for q.Next() {
		var at, host, acct, dir, from, to, subj string
		if err := q.Scan(&at, &host, &acct, &dir, &from, &to, &subj); err != nil {
			return nil, err
		}
		if !accountAllowedReport(acct, accounts) {
			continue
		}
		rows = append(rows, []string{at, host, acct, dir, from, to, subj})
	}
	return rows, q.Err()
}

func loadProductivityMatcher(ctx context.Context, db *pgxpool.Pool, tenantID string) func(kind, name string) (level, category string) {
	return productivity.Matcher(ctx, db, tenantID)
}

func productivitySummaryRows(ctx context.Context, db *pgxpool.Pool, tenantID string, p Params, accounts []string) ([][]string, error) {
	from, to := p.Window(7)
	rows := [][]string{{"section", "account", "label", "kind", "level", "active_ms", "productive_pct", "category"}}
	for _, c := range productivity.DefaultCategories {
		ex := strings.Join(productivity.ExamplePatterns(c.Name, "website", 8), ", ")
		rows = append(rows, []string{"taxonomy_example", "", ex, "website", c.Level, "", "", c.Name})
	}
	matchFull := loadProductivityMatcher(ctx, db, tenantID)
	type uAgg struct {
		by map[string]int64
	}
	users := map[string]*uAgg{}
	ensure := func(account string) *uAgg {
		if account == "" {
			account = "(nieznane)"
		}
		u := users[account]
		if u == nil {
			u = &uAgg{by: map[string]int64{}}
			users[account] = u
		}
		return u
	}
		aq, err := db.Query(ctx, `
		SELECT COALESCE(NULLIF(account,''), '(nieznane)'), COALESCE(NULLIF(display_name,''), exe_name), SUM(active_ms)::bigint
		FROM activity_app_usage
		WHERE day >= $2::date AND day <= $3::date AND ($1='' OR tenant_id=$1::uuid)
		GROUP BY 1, 2 ORDER BY 3 DESC LIMIT 8000`, tenantID, from.Format("2006-01-02"), to.Format("2006-01-02"))
	if err == nil {
		defer aq.Close()
		for aq.Next() {
			var account, name string
			var ms int64
			if aq.Scan(&account, &name, &ms) != nil {
				continue
			}
			if !accountAllowedReport(account, accounts) {
				continue
			}
			if productivity.IsSystemNoise(name) {
				continue
			}
			lvl, cat := matchFull("app", name)
			ensure(account).by[lvl] += ms
			rows = append(rows, []string{"detail", account, name, "app", lvl, fmt.Sprintf("%d", ms), "", cat})
		}
	}
	wq, err := db.Query(ctx, `
		SELECT COALESCE(NULLIF(account,''), '(nieznane)'), host, SUM(active_seconds)::bigint*1000
		FROM activity_websites
		WHERE day >= $2::date AND day <= $3::date AND ($1='' OR tenant_id=$1::uuid)
		GROUP BY 1, 2 ORDER BY 3 DESC LIMIT 5000`, tenantID, from.Format("2006-01-02"), to.Format("2006-01-02"))
	if err == nil {
		defer wq.Close()
		for wq.Next() {
			var account, host string
			var ms int64
			if wq.Scan(&account, &host, &ms) != nil {
				continue
			}
			if !accountAllowedReport(account, accounts) {
				continue
			}
			lvl, cat := matchFull("website", host)
			ensure(account).by[lvl] += ms
			rows = append(rows, []string{"detail", account, host, "website", lvl, fmt.Sprintf("%d", ms), "", cat})
		}
	}
	type sumRow struct {
		account string
		total   int64
		by      map[string]int64
	}
	sums := make([]sumRow, 0, len(users))
	for account, u := range users {
		var total int64
		for _, v := range u.by {
			total += v
		}
		sums = append(sums, sumRow{account: account, total: total, by: u.by})
	}
	sort.Slice(sums, func(i, j int) bool { return sums[i].total > sums[j].total })
	overall := map[string]int64{}
	var overallTotal int64
	for _, s := range sums {
		prod := s.by["productive"]
		pct := 0.0
		if s.total > 0 {
			pct = float64(prod) * 100 / float64(s.total)
		}
		overallTotal += s.total
		for k, v := range s.by {
			overall[k] += v
		}
		rows = append(rows, []string{"user_summary", s.account, "", "all", "productive",
			fmt.Sprintf("%d", s.total), fmt.Sprintf("%.1f", pct), ""})
		for _, lvl := range []string{"productive", "neutral", "unproductive", "unclassified"} {
			ms := s.by[lvl]
			lp := 0.0
			if s.total > 0 {
				lp = float64(ms) * 100 / float64(s.total)
			}
			rows = append(rows, []string{"user_level", s.account, lvl, "all", lvl,
				fmt.Sprintf("%d", ms), fmt.Sprintf("%.1f", lp), ""})
		}
	}
	if overallTotal > 0 {
		op := float64(overall["productive"]) * 100 / float64(overallTotal)
		rows = append(rows, []string{"overall_summary", "", "", "all", "productive",
			fmt.Sprintf("%d", overallTotal), fmt.Sprintf("%.1f", op), ""})
		for _, lvl := range []string{"productive", "neutral", "unproductive", "unclassified"} {
			ms := overall[lvl]
			lp := float64(ms) * 100 / float64(overallTotal)
			rows = append(rows, []string{"overall_level", "", lvl, "all", lvl,
				fmt.Sprintf("%d", ms), fmt.Sprintf("%.1f", lp), ""})
		}
	}
	return rows, nil
}

func usbFileAuditRows(ctx context.Context, db *pgxpool.Pool, tenantID string, p Params) ([][]string, error) {
	from, to := p.Window(30)
	branch := strings.TrimSpace(p.BranchID)
	rows := [][]string{{"time", "hostname", "device", "operation", "path", "bytes", "account"}}
	q, err := db.Query(ctx, `
		SELECT e.observed_at::text, COALESCE(a.hostname,'—'), e.device_id, e.operation, e.path, e.bytes::text, e.account
		FROM usb_file_events e LEFT JOIN agents a ON a.id=e.agent_id
		WHERE e.observed_at >= $2 AND e.observed_at <= $3 AND ($1='' OR e.tenant_id=$1::uuid)
		  AND ($4='' OR a.branch_id=$4::uuid)
		ORDER BY e.observed_at DESC LIMIT 5000`, tenantID, from, to, branch)
	if err != nil {
		if strings.Contains(err.Error(), "usb_file_events") {
			return rows, nil
		}
		return nil, err
	}
	defer q.Close()
	for q.Next() {
		var at, host, dev, op, path, bytes, acct string
		if err := q.Scan(&at, &host, &dev, &op, &path, &bytes, &acct); err != nil {
			return nil, err
		}
		rows = append(rows, []string{at, host, dev, op, path, bytes, acct})
	}
	return rows, q.Err()
}

func compareVer(a, b string) int {
	pa, pb := strings.Split(a, "."), strings.Split(b, ".")
	n := len(pa)
	if len(pb) > n {
		n = len(pb)
	}
	for i := 0; i < n; i++ {
		var x, y int
		if i < len(pa) {
			fmt.Sscanf(pa[i], "%d", &x)
		}
		if i < len(pb) {
			fmt.Sscanf(pb[i], "%d", &y)
		}
		if x < y {
			return -1
		}
		if x > y {
			return 1
		}
	}
	return 0
}

func assetRelationsRows(ctx context.Context, db *pgxpool.Pool, tenantID string, _ Params) ([][]string, error) {
	rows := [][]string{{"from_tag", "from_name", "relation", "to_kind", "to_name", "label", "created_at"}}
	q, err := db.Query(ctx, `
		SELECT COALESCE(fa.tag,''), fa.name, r.relation_type,
			CASE
			  WHEN r.to_asset_id IS NOT NULL THEN 'asset'
			  WHEN r.to_user_id IS NOT NULL THEN 'user'
			  WHEN r.to_license_id IS NOT NULL THEN 'license'
			  ELSE 'other'
			END,
			COALESCE(ta.name, u.email, sl.name, ''),
			COALESCE(r.label,''), r.created_at::text
		FROM asset_relations r
		JOIN assets fa ON fa.id=r.from_asset_id
		LEFT JOIN assets ta ON ta.id=r.to_asset_id
		LEFT JOIN users u ON u.id=r.to_user_id
		LEFT JOIN software_licenses sl ON sl.id=r.to_license_id
		WHERE ($1='' OR fa.tenant_id=$1::uuid OR r.tenant_id=$1::uuid)
		ORDER BY fa.name, r.relation_type
		LIMIT 5000`, tenantID)
	if err != nil {
		return nil, err
	}
	defer q.Close()
	for q.Next() {
		var fromTag, fromName, rel, toKind, toName, label, at string
		if err := q.Scan(&fromTag, &fromName, &rel, &toKind, &toName, &label, &at); err != nil {
			return nil, err
		}
		rows = append(rows, []string{fromTag, fromName, rel, toKind, toName, label, at})
	}
	return rows, q.Err()
}

func assetOpsRows(ctx context.Context, db *pgxpool.Pool, tenantID string, p Params) ([][]string, error) {
	from, to := p.Window(90)
	rows := [][]string{{"ticket_number", "ticket_subject", "ticket_status", "asset_tag", "asset_name", "linked_at", "note"}}
	q, err := db.Query(ctx, `
		SELECT t.number::text, t.subject, t.status, COALESCE(a.tag,''), a.name,
		       ta.linked_at::text, COALESCE(ta.note,'')
		FROM hd_ticket_assets ta
		JOIN hd_tickets t ON t.id=ta.ticket_id
		JOIN assets a ON a.id=ta.asset_id
		WHERE ta.linked_at >= $2 AND ta.linked_at <= $3
		  AND ($1='' OR t.tenant_id=$1::uuid OR a.tenant_id=$1::uuid)
		ORDER BY ta.linked_at DESC
		LIMIT 5000`, tenantID, from, to)
	if err != nil {
		return nil, err
	}
	defer q.Close()
	for q.Next() {
		var num, subject, status, tag, name, at, note string
		if err := q.Scan(&num, &subject, &status, &tag, &name, &at, &note); err != nil {
			return nil, err
		}
		rows = append(rows, []string{num, subject, status, tag, name, at, note})
	}
	return rows, q.Err()
}

func loginAuditRows(ctx context.Context, db *pgxpool.Pool, tenantID string, p Params, accounts []string) ([][]string, error) {
	from, to := p.Window(7)
	branch := strings.TrimSpace(p.BranchID)
	rows := [][]string{{"time", "hostname", "event_id", "account", "domain", "logon_type", "ip", "status", "workstation"}}
	// Align with security_events schema: account/source_ip/logon_type + raw.fields (not e.details).
	q, err := db.Query(ctx, `
		SELECT e.time_created::text, a.hostname, e.event_id::text,
			COALESCE(NULLIF(e.account,''), e.raw->'fields'->>'TargetUserName', ''),
			COALESCE(
				NULLIF(e.raw->'fields'->>'TargetDomainName',''),
				NULLIF(split_part(e.account, chr(92), 1), e.account),
				''
			),
			COALESCE(e.logon_type::text, NULLIF(e.raw->'fields'->>'LogonType',''), ''),
			COALESCE(host(e.source_ip), NULLIF(e.raw->'fields'->>'IpAddress','-'), ''),
			CASE WHEN e.event_id=4625 THEN 'failed' WHEN e.event_id=4624 THEN 'success' ELSE e.event_id::text END,
			COALESCE(e.raw->'fields'->>'WorkstationName', '')
		FROM security_events e JOIN agents a ON a.id=e.agent_id
		WHERE e.event_id IN (4624,4625) AND e.time_created >= $2 AND e.time_created <= $3
		  AND ($1='' OR a.tenant_id=$1::uuid)
		  AND ($4='' OR a.branch_id=$4::uuid)
		ORDER BY e.time_created DESC LIMIT 5000`, tenantID, from, to, branch)
	if err != nil {
		return nil, err
	}
	defer q.Close()
	for q.Next() {
		var at, host, eid, acct, dom, ltype, ip, st, ws string
		if err := q.Scan(&at, &host, &eid, &acct, &dom, &ltype, &ip, &st, &ws); err != nil {
			return nil, err
		}
		if !accountAllowedReport(acct, accounts) {
			continue
		}
		rows = append(rows, []string{at, host, eid, acct, dom, ltype, ip, st, ws})
	}
	return rows, q.Err()
}

func networkMapUptimeRows(ctx context.Context, db *pgxpool.Pool, tenantID string, p Params) ([][]string, error) {
	mapID := strings.TrimSpace(p.NetworkMapID)
	windowStart, windowEnd := p.Window(7)
	rows := [][]string{{"map", "hostname", "ip", "status", "uptime_pct", "last_seen"}}
	hist := map[string][]statusEvt{}
	hq, err := db.Query(ctx, `
		SELECT h.device_id::text, h.observed_at, h.status
		FROM network_device_status_history h
		JOIN network_map_members mm ON mm.device_id=h.device_id
		JOIN network_maps m ON m.id=mm.map_id
		WHERE h.observed_at >= $2 AND h.observed_at <= $3
		  AND ($1='' OR m.tenant_id=$1::uuid)
		  AND ($4='' OR m.id=$4::uuid)
		ORDER BY h.device_id, h.observed_at`, tenantID, windowStart, windowEnd, mapID)
	if err == nil {
		defer hq.Close()
		for hq.Next() {
			var id, st string
			var at time.Time
			if hq.Scan(&id, &at, &st) == nil {
				hist[id] = append(hist[id], statusEvt{at: at, status: st})
			}
		}
	}
	q, err := db.Query(ctx, `
		SELECT d.id::text, m.name, COALESCE(d.hostname,''), host(d.ip), d.status,
		       COALESCE(d.last_seen_at::text,'')
		FROM network_maps m
		JOIN network_map_members mm ON mm.map_id=m.id
		JOIN network_devices d ON d.id=mm.device_id
		WHERE ($1='' OR m.tenant_id=$1::uuid)
		  AND ($2='' OR m.id=$2::uuid)
		ORDER BY m.name, d.hostname
		LIMIT 5000`, tenantID, mapID)
	if err != nil {
		return nil, err
	}
	defer q.Close()
	now := windowEnd
	windowSec := now.Sub(windowStart).Seconds()
	if windowSec < 1 {
		windowSec = 1
	}
	for q.Next() {
		var id, mapName, host, ip, st, seen string
		if err := q.Scan(&id, &mapName, &host, &ip, &st, &seen); err != nil {
			return nil, err
		}
		pct := formatUptimePct(hist[id], windowStart, now, st, windowSec)
		rows = append(rows, []string{mapName, host, ip, st, pct, seen})
	}
	return rows, q.Err()
}

// WriteTempPDF writes a minimal PDF table to a temp file and returns its path.
func WriteTempPDF(title string, rows [][]string) (string, error) {
	f, err := os.CreateTemp("", "arnet-pdf-*.pdf")
	if err != nil {
		return "", err
	}
	path := f.Name()
	_ = f.Close()
	if err := writeSimplePDF(path, title, rows); err != nil {
		_ = os.Remove(path)
		return "", err
	}
	return path, nil
}

func writeSimplePDF(path, title string, rows [][]string) error {
	var b strings.Builder
	b.WriteString(title + "\n")
	for _, r := range rows {
		b.WriteString(strings.Join(r, " | "))
		b.WriteByte('\n')
		if b.Len() > 40_000 {
			break
		}
	}
	content := b.String()
	stream := "BT /F1 8 Tf 40 800 Td 12 TL (" + pdfEscape(content) + ") Tj ET"
	objs := []string{
		"1 0 obj<< /Type /Catalog /Pages 2 0 R >>endobj\n",
		"2 0 obj<< /Type /Pages /Kids [3 0 R] /Count 1 >>endobj\n",
		"3 0 obj<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources<< /Font<< /F1 5 0 R >> >> >>endobj\n",
		fmt.Sprintf("4 0 obj<< /Length %d >>stream\n%s\nendstream endobj\n", len(stream), stream),
		"5 0 obj<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>endobj\n",
	}
	var out strings.Builder
	out.WriteString("%PDF-1.4\n")
	offsets := make([]int, len(objs)+1)
	for i, o := range objs {
		offsets[i+1] = out.Len()
		out.WriteString(o)
	}
	xref := out.Len()
	out.WriteString(fmt.Sprintf("xref\n0 %d\n0000000000 65535 f \n", len(objs)+1))
	for i := 1; i <= len(objs); i++ {
		out.WriteString(fmt.Sprintf("%010d 00000 n \n", offsets[i]))
	}
	out.WriteString(fmt.Sprintf("trailer<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", len(objs)+1, xref))
	return os.WriteFile(path, []byte(out.String()), 0o640)
}

func pdfEscape(s string) string {
	s = strings.ReplaceAll(s, "\\", "\\\\")
	s = strings.ReplaceAll(s, "(", "\\(")
	s = strings.ReplaceAll(s, ")", "\\)")
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", ") Tj T* (")
	return s
}
