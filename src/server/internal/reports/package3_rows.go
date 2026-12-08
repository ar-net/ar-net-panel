package reports

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ar-net/ar-net-panel/server/internal/productivity"
)

func scanSoft(ctx context.Context, db *pgxpool.Pool, header []string, q string, args ...any) ([][]string, error) {
	out := [][]string{header}
	rows, err := db.Query(ctx, q, args...)
	if err != nil {
		return out, nil
	}
	defer rows.Close()
	n := len(header)
	for rows.Next() {
		vals := make([]any, n)
		ptrs := make([]any, n)
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		if rows.Scan(ptrs...) != nil {
			continue
		}
		line := make([]string, n)
		for i, v := range vals {
			if v == nil {
				line[i] = ""
				continue
			}
			switch t := v.(type) {
			case []byte:
				line[i] = string(t)
			default:
				line[i] = fmt.Sprint(t)
			}
		}
		out = append(out, line)
	}
	return out, rows.Err()
}

func productivityByDayRows(ctx context.Context, db *pgxpool.Pool, tenantID string, p Params) ([][]string, error) {
	from, to := p.Window(30)
	return scanSoft(ctx, db, []string{"day", "account", "active_ms", "level"}, `
		SELECT day::text, COALESCE(account,''), COALESCE(SUM(active_ms),0)::text, 'unclassified'
		FROM activity_app_usage
		WHERE day >= $2::date AND day <= $3::date AND ($1='' OR tenant_id=$1::uuid)
		GROUP BY day, account ORDER BY day DESC, account LIMIT 20000`, tenantID, from, to)
}

func workTimeByDayRows(ctx context.Context, db *pgxpool.Pool, tenantID string, p Params) ([][]string, error) {
	from, to := p.Window(30)
	return scanSoft(ctx, db, []string{"day", "account", "active_seconds", "idle_seconds"}, `
		SELECT date_trunc('day', started_at)::date::text, COALESCE(account,''),
		       COALESCE(SUM(active_seconds),0)::text, COALESCE(SUM(idle_seconds),0)::text
		FROM activity_sessions
		WHERE started_at >= $2 AND started_at <= $3 AND ($1='' OR tenant_id=$1::uuid)
		GROUP BY 1, 2 ORDER BY 1 DESC, 2 LIMIT 20000`, tenantID, from, to)
}

func appUsageTopRows(ctx context.Context, db *pgxpool.Pool, tenantID string, p Params) ([][]string, error) {
	from, to := p.Window(30)
	raw, err := scanSoft(ctx, db, []string{"exe_name", "display_name", "active_ms", "sessions", "group"}, `
		SELECT COALESCE(exe_name,''), COALESCE(display_name,''),
		       COALESCE(SUM(active_ms),0)::text, COUNT(*)::text, ''
		FROM activity_app_usage
		WHERE day >= $2::date AND day <= $3::date AND ($1='' OR tenant_id=$1::uuid)
		GROUP BY 1, 2 ORDER BY SUM(active_ms) DESC NULLS LAST LIMIT 2000`, tenantID, from, to)
	if err != nil {
		return raw, err
	}
	out := [][]string{{"exe_name", "display_name", "group", "active_ms", "sessions"}}
	for i, line := range raw {
		if i == 0 {
			continue
		}
		if len(line) < 4 {
			continue
		}
		exe, display := line[0], line[1]
		if productivity.IsSystemNoise(exe) || productivity.IsSystemNoise(display) {
			continue
		}
		g := productivity.AppGroup(exe)
		if g == productivity.GroupUnassigned {
			g = productivity.AppGroup(display)
		}
		out = append(out, []string{exe, display, g, line[2], line[3]})
		if len(out) > 501 {
			break
		}
	}
	return out, nil
}

func websiteTopRows(ctx context.Context, db *pgxpool.Pool, tenantID string, p Params) ([][]string, error) {
	from, to := p.Window(30)
	return scanSoft(ctx, db, []string{"host", "visits", "active_seconds"}, `
		SELECT COALESCE(host,''), COALESCE(SUM(visits),0)::text, COALESCE(SUM(active_seconds),0)::text
		FROM activity_websites
		WHERE day >= $2::date AND day <= $3::date AND ($1='' OR tenant_id=$1::uuid)
		GROUP BY 1 ORDER BY SUM(visits) DESC NULLS LAST LIMIT 500`, tenantID, from, to)
}

func idleTimeSummaryRows(ctx context.Context, db *pgxpool.Pool, tenantID string, p Params) ([][]string, error) {
	from, to := p.Window(30)
	return scanSoft(ctx, db, []string{"account", "idle_seconds", "active_seconds", "sessions"}, `
		SELECT COALESCE(account,''), COALESCE(SUM(idle_seconds),0)::text,
		       COALESCE(SUM(active_seconds),0)::text, COUNT(*)::text
		FROM activity_sessions
		WHERE started_at >= $2 AND started_at <= $3 AND ($1='' OR tenant_id=$1::uuid)
		GROUP BY 1 ORDER BY SUM(idle_seconds) DESC NULLS LAST LIMIT 5000`, tenantID, from, to)
}

func printByUserRows(ctx context.Context, db *pgxpool.Pool, tenantID string, p Params) ([][]string, error) {
	from, to := p.Window(30)
	return scanSoft(ctx, db, []string{"account", "jobs", "pages"}, `
		SELECT COALESCE(account,''), COUNT(*)::text, COALESCE(SUM(pages),0)::text
		FROM activity_prints
		WHERE observed_at >= $2 AND observed_at <= $3 AND ($1='' OR tenant_id=$1::uuid)
		GROUP BY 1 ORDER BY SUM(pages) DESC NULLS LAST LIMIT 5000`, tenantID, from, to)
}

func screenshotByUserRows(ctx context.Context, db *pgxpool.Pool, tenantID string, p Params) ([][]string, error) {
	from, to := p.Window(30)
	return scanSoft(ctx, db, []string{"account", "screenshots"}, `
		SELECT COALESCE(account,''), COUNT(*)::text
		FROM activity_screenshots
		WHERE captured_at >= $2 AND captured_at <= $3 AND ($1='' OR tenant_id=$1::uuid)
		GROUP BY 1 ORDER BY COUNT(*) DESC LIMIT 5000`, tenantID, from, to)
}

func emailVolumeSummaryRows(ctx context.Context, db *pgxpool.Pool, tenantID string, p Params) ([][]string, error) {
	from, to := p.Window(30)
	return scanSoft(ctx, db, []string{"day", "account", "messages"}, `
		SELECT date_trunc('day', observed_at)::date::text, COALESCE(account,''), COUNT(*)::text
		FROM activity_emails
		WHERE observed_at >= $2 AND observed_at <= $3 AND ($1='' OR tenant_id=$1::uuid)
		GROUP BY 1, 2 ORDER BY 1 DESC LIMIT 10000`, tenantID, from, to)
}

func blockViolationsByDayRows(ctx context.Context, db *pgxpool.Pool, tenantID string, p Params) ([][]string, error) {
	from, to := p.Window(30)
	return scanSoft(ctx, db, []string{"day", "kind", "count"}, `
		SELECT date_trunc('day', observed_at)::date::text, COALESCE(kind,''), COUNT(*)::text
		FROM activity_block_violations
		WHERE observed_at >= $2 AND observed_at <= $3 AND ($1='' OR tenant_id=$1::uuid)
		GROUP BY 1, 2 ORDER BY 1 DESC LIMIT 5000`, tenantID, from, to)
}

func afterHoursWwwRows(ctx context.Context, db *pgxpool.Pool, tenantID string, p Params) ([][]string, error) {
	from, to := p.Window(30)
	return scanSoft(ctx, db, []string{"host", "account", "visits", "last_seen_at"}, `
		SELECT COALESCE(host,''), COALESCE(account,''), COALESCE(visits,0)::text, last_seen_at::text
		FROM activity_websites
		WHERE last_seen_at >= $2 AND last_seen_at <= $3 AND ($1='' OR tenant_id=$1::uuid)
		  AND (
		    EXTRACT(ISODOW FROM last_seen_at AT TIME ZONE 'Europe/Warsaw') IN (6,7)
		    OR EXTRACT(HOUR FROM last_seen_at AT TIME ZONE 'Europe/Warsaw') < 8
		    OR EXTRACT(HOUR FROM last_seen_at AT TIME ZONE 'Europe/Warsaw') >= 17
		  )
		ORDER BY last_seen_at DESC LIMIT 5000`, tenantID, from, to)
}

func devicesBySiteRows(ctx context.Context, db *pgxpool.Pool, tenantID string, _ Params) ([][]string, error) {
	return scanSoft(ctx, db, []string{"site", "devices", "up", "down"}, `
		SELECT COALESCE(s.name,''), COUNT(d.id)::text,
		       COUNT(*) FILTER (WHERE d.status='up')::text,
		       COUNT(*) FILTER (WHERE d.status='down')::text
		FROM network_sites s
		LEFT JOIN network_devices d ON d.site_id=s.id
		WHERE ($1='' OR s.tenant_id=$1::uuid)
		GROUP BY s.name ORDER BY COUNT(d.id) DESC LIMIT 2000`, tenantID)
}

func checksByKindRows(ctx context.Context, db *pgxpool.Pool, tenantID string, _ Params) ([][]string, error) {
	return scanSoft(ctx, db, []string{"kind", "total", "enabled"}, `
		SELECT COALESCE(c.kind,''), COUNT(*)::text, COUNT(*) FILTER (WHERE c.enabled)::text
		FROM network_checks c
		JOIN network_devices d ON d.id=c.device_id
		JOIN network_sites s ON s.id=d.site_id
		WHERE ($1='' OR s.tenant_id=$1::uuid)
		GROUP BY 1 ORDER BY COUNT(*) DESC`, tenantID)
}

func alertsOpenAgingRows(ctx context.Context, db *pgxpool.Pool, tenantID string, _ Params) ([][]string, error) {
	return scanSoft(ctx, db, []string{"id", "severity", "title", "host", "age_hours", "created_at"}, `
		SELECT id::text, severity, title, COALESCE(host,''),
		       ROUND(EXTRACT(EPOCH FROM (now()-created_at))/3600)::text, created_at::text
		FROM alerts
		WHERE status='open' AND ($1='' OR tenant_id=$1::uuid)
		ORDER BY created_at ASC LIMIT 5000`, tenantID)
}

func snmpInterfaceSummaryRows(ctx context.Context, db *pgxpool.Pool, tenantID string, p Params) ([][]string, error) {
	from, to := p.Window(7)
	return scanSoft(ctx, db, []string{"device", "if_index", "samples", "last_in", "last_out"}, `
		SELECT COALESCE(d.hostname, host(d.ip), ''), COALESCE(c.if_index::text,''), COUNT(*)::text,
		       COALESCE(MAX(c.in_octets),0)::text, COALESCE(MAX(c.out_octets),0)::text
		FROM snmp_interface_counters c
		JOIN network_devices d ON d.id=c.device_id
		JOIN network_sites s ON s.id=d.site_id
		WHERE c.observed_at >= $2 AND c.observed_at <= $3 AND ($1='' OR s.tenant_id=$1::uuid)
		GROUP BY 1, 2 ORDER BY COUNT(*) DESC LIMIT 5000`, tenantID, from, to)
}

func netflowTopTalkersRows(ctx context.Context, db *pgxpool.Pool, tenantID string, p Params) ([][]string, error) {
	from, to := p.Window(7)
	return scanSoft(ctx, db, []string{"day", "bytes_in", "bytes_out", "flows"}, `
		SELECT day::text, COALESCE(SUM(bytes_in),0)::text, COALESCE(SUM(bytes_out),0)::text, COALESCE(SUM(flows),0)::text
		FROM network_netflow_agg
		WHERE day >= $2::date AND day <= $3::date AND ($1='' OR tenant_id=$1::uuid)
		GROUP BY day ORDER BY day DESC LIMIT 500`, tenantID, from, to)
}

func discoveryHostsSummaryRows(ctx context.Context, db *pgxpool.Pool, tenantID string, _ Params) ([][]string, error) {
	return scanSoft(ctx, db, []string{"site", "with_agent", "without_agent"}, `
		SELECT COALESCE(s.name,''),
		       COUNT(*) FILTER (WHERE d.agent_id IS NOT NULL)::text,
		       COUNT(*) FILTER (WHERE d.agent_id IS NULL)::text
		FROM network_devices d
		JOIN network_sites s ON s.id=d.site_id
		WHERE ($1='' OR s.tenant_id=$1::uuid)
		GROUP BY s.name ORDER BY s.name LIMIT 2000`, tenantID)
}

func mapUptimeByDeviceRows(ctx context.Context, db *pgxpool.Pool, tenantID string, p Params) ([][]string, error) {
	from, to := p.Window(30)
	return scanSoft(ctx, db, []string{"device", "checks", "ok", "uptime_pct"}, `
		SELECT COALESCE(NULLIF(d.hostname,''), host(d.ip)), COUNT(*)::text,
		       COUNT(*) FILTER (WHERE h.ok)::text,
		       CASE WHEN COUNT(*)=0 THEN '0'
		            ELSE ROUND(100.0*COUNT(*) FILTER (WHERE h.ok)/COUNT(*),1)::text END
		FROM network_check_history h
		JOIN network_checks c ON c.id=h.check_id
		JOIN network_devices d ON d.id=c.device_id
		JOIN network_sites s ON s.id=d.site_id
		WHERE h.observed_at >= $2 AND h.observed_at <= $3 AND ($1='' OR s.tenant_id=$1::uuid)
		GROUP BY 1 ORDER BY 1 LIMIT 5000`, tenantID, from, to)
}

func agentsByVersionRows(ctx context.Context, db *pgxpool.Pool, tenantID string, _ Params) ([][]string, error) {
	return scanSoft(ctx, db, []string{"version", "agents", "online"}, `
		SELECT COALESCE(version,'unknown'), COUNT(*)::text,
		       COUNT(*) FILTER (WHERE last_seen_at > now() - interval '5 minutes')::text
		FROM agents
		WHERE status <> 'revoked' AND ($1='' OR tenant_id=$1::uuid)
		GROUP BY 1 ORDER BY COUNT(*) DESC`, tenantID)
}

func softwareInstallDeltaRows(ctx context.Context, db *pgxpool.Pool, tenantID string, p Params) ([][]string, error) {
	from, to := p.Window(30)
	return scanSoft(ctx, db, []string{"day", "change", "count"}, `
		SELECT date_trunc('day', created_at)::date::text, COALESCE(kind,''), COUNT(*)::text
		FROM inventory_changes
		WHERE created_at >= $2 AND created_at <= $3 AND ($1='' OR tenant_id=$1::uuid)
		GROUP BY 1, 2 ORDER BY 1 DESC LIMIT 5000`, tenantID, from, to)
}

func hardwareSummaryRows(ctx context.Context, db *pgxpool.Pool, tenantID string, _ Params) ([][]string, error) {
	return scanSoft(ctx, db, []string{"hostname", "cpu", "ram_gb", "disk_gb", "os"}, `
		SELECT a.hostname,
		       COALESCE(NULLIF(i.data->>'cpu_model',''), NULLIF(i.data->'hardware'->'cpu'->>'name',''), ''),
		       COALESCE(
		         NULLIF(ROUND((
		           SELECT SUM((m->>'size_gb')::numeric)
		           FROM jsonb_array_elements(COALESCE(i.data->'hardware'->'memory_modules','[]'::jsonb)) m
		         )::numeric, 1)::text, ''),
		         CASE WHEN NULLIF(i.data->>'memory_mb','') IS NOT NULL
		              THEN ROUND((i.data->>'memory_mb')::numeric / 1024, 1)::text END,
		         ''),
		       COALESCE((
		         SELECT ROUND(SUM(COALESCE((d->>'total_gb')::numeric,(d->>'size_gb')::numeric)),1)::text
		         FROM jsonb_array_elements(COALESCE(i.data->'disks','[]'::jsonb)) d
		       ), ''),
		       COALESCE(NULLIF(i.data->>'os_version',''), NULLIF(i.data->'os'->>'caption',''), '')
		FROM agents a
		LEFT JOIN LATERAL (
		  SELECT data FROM agent_inventory ai WHERE ai.agent_id=a.id ORDER BY collected_at DESC LIMIT 1
		) i ON true
		WHERE a.status <> 'revoked' AND ($1='' OR a.tenant_id=$1::uuid)
		ORDER BY a.hostname LIMIT 5000`, tenantID)
}

func patchMissingByKbRows(ctx context.Context, db *pgxpool.Pool, tenantID string, _ Params) ([][]string, error) {
	return scanSoft(ctx, db, []string{"kb", "hosts"}, `
		SELECT COALESCE(kb,''), COUNT(DISTINCT agent_id)::text
		FROM patch_status
		WHERE NOT installed AND ($1='' OR tenant_id=$1::uuid OR agent_id IN (SELECT id FROM agents WHERE tenant_id=$1::uuid))
		GROUP BY 1 ORDER BY COUNT(DISTINCT agent_id) DESC LIMIT 2000`, tenantID)
}

func licenseOveruseRows(ctx context.Context, db *pgxpool.Pool, tenantID string, _ Params) ([][]string, error) {
	return scanSoft(ctx, db, []string{"product", "seats", "installed", "delta"}, `
		SELECT COALESCE(name,''), COALESCE(seats,0)::text, '0', COALESCE((-seats),0)::text
		FROM software_licenses
		WHERE enabled AND ($1='' OR tenant_id=$1::uuid)
		ORDER BY seats DESC LIMIT 2000`, tenantID)
}

func wingetSourceSummaryRows(ctx context.Context, db *pgxpool.Pool, tenantID string, _ Params) ([][]string, error) {
	return scanSoft(ctx, db, []string{"source", "packages", "upgrades"}, `
		SELECT COALESCE(source,'(none)'), COUNT(*)::text,
		       COUNT(*) FILTER (WHERE upgrade_available)::text
		FROM inventory_winget_packages
		WHERE ($1='' OR tenant_id=$1::uuid)
		GROUP BY 1 ORDER BY COUNT(*) DESC LIMIT 500`, tenantID)
}

func assetRelationsCountRows(ctx context.Context, db *pgxpool.Pool, tenantID string, _ Params) ([][]string, error) {
	return scanSoft(ctx, db, []string{"relation_type", "count"}, `
		SELECT COALESCE(relation_type,''), COUNT(*)::text
		FROM asset_relations
		WHERE ($1='' OR tenant_id=$1::uuid)
		GROUP BY 1 ORDER BY COUNT(*) DESC`, tenantID)
}

func usbEventsByDayRows(ctx context.Context, db *pgxpool.Pool, tenantID string, p Params) ([][]string, error) {
	from, to := p.Window(30)
	return scanSoft(ctx, db, []string{"day", "events", "blocked"}, `
		SELECT date_trunc('day', observed_at)::date::text, COUNT(*)::text,
		       COUNT(*) FILTER (WHERE action ILIKE '%block%')::text
		FROM usb_events
		WHERE observed_at >= $2 AND observed_at <= $3 AND ($1='' OR tenant_id=$1::uuid)
		GROUP BY 1 ORDER BY 1 DESC LIMIT 2000`, tenantID, from, to)
}

func usbFileOpsSummaryRows(ctx context.Context, db *pgxpool.Pool, tenantID string, p Params) ([][]string, error) {
	from, to := p.Window(30)
	return scanSoft(ctx, db, []string{"op", "count"}, `
		SELECT COALESCE(operation,''), COUNT(*)::text
		FROM dataguard_file_audit
		WHERE observed_at >= $2 AND observed_at <= $3 AND ($1='' OR tenant_id=$1::uuid)
		GROUP BY 1 ORDER BY COUNT(*) DESC LIMIT 500`, tenantID, from, to)
}

func dataguardAclPrincipalsRows(ctx context.Context, db *pgxpool.Pool, tenantID string, _ Params) ([][]string, error) {
	return scanSoft(ctx, db, []string{"principal", "principal_type", "scope", "can_write", "apply_on_logon"}, `
		SELECT COALESCE(principal,''), COALESCE(principal_type,''), COALESCE(scope,''),
		       can_write::text, apply_on_logon::text
		FROM dataguard_acls
		WHERE ($1='' OR tenant_id=$1::uuid)
		ORDER BY principal LIMIT 5000`, tenantID)
}

func devicePolicyPrincipalsRows(ctx context.Context, db *pgxpool.Pool, tenantID string, _ Params) ([][]string, error) {
	return scanSoft(ctx, db, []string{"principal", "principal_sid", "block_bluetooth", "block_wpd", "deny_write_removable"}, `
		SELECT COALESCE(principal,''), COALESCE(principal_sid,''),
		       block_bluetooth::text, block_wpd::text, deny_write_removable::text
		FROM dataguard_device_policy_principals
		WHERE ($1='' OR tenant_id=$1::uuid)
		ORDER BY principal LIMIT 5000`, tenantID)
}

func loginFailuresSummaryRows(ctx context.Context, db *pgxpool.Pool, tenantID string, p Params) ([][]string, error) {
	from, to := p.Window(7)
	return scanSoft(ctx, db, []string{"day", "host", "failures"}, `
		SELECT date_trunc('day', time_created)::date::text, COALESCE(host,''), COUNT(*)::text
		FROM security_events
		WHERE event_id=4625 AND time_created >= $2 AND time_created <= $3
		  AND ($1='' OR tenant_id=$1::uuid)
		GROUP BY 1, 2 ORDER BY COUNT(*) DESC LIMIT 5000`, tenantID, from, to)
}

func alertRulesFireRateRows(ctx context.Context, db *pgxpool.Pool, tenantID string, p Params) ([][]string, error) {
	from, to := p.Window(30)
	return scanSoft(ctx, db, []string{"rule", "event_type", "actions"}, `
		SELECT COALESCE(r.name,''), COALESCE(r.event_type,''), COUNT(*)::text
		FROM alert_action_log l
		LEFT JOIN alert_rules r ON r.id=l.rule_id
		WHERE l.created_at >= $2 AND l.created_at <= $3
		  AND ($1='' OR l.tenant_id=$1::uuid OR r.tenant_id=$1::uuid)
		GROUP BY 1, 2 ORDER BY COUNT(*) DESC LIMIT 2000`, tenantID, from, to)
}

func notifyChannelHealthRows(ctx context.Context, db *pgxpool.Pool, tenantID string, _ Params) ([][]string, error) {
	return scanSoft(ctx, db, []string{"name", "kind", "enabled", "tenant"}, `
		SELECT c.name, c.kind, c.enabled::text, COALESCE(t.name,'')
		FROM notification_channels c
		LEFT JOIN tenants t ON t.id=c.tenant_id
		WHERE ($1='' OR c.tenant_id IS NULL OR c.tenant_id=$1::uuid)
		ORDER BY c.name LIMIT 2000`, tenantID)
}

func hdTicketsByStatusRows(ctx context.Context, db *pgxpool.Pool, tenantID string, _ Params) ([][]string, error) {
	return scanSoft(ctx, db, []string{"status", "priority", "count"}, `
		SELECT COALESCE(status,''), COALESCE(priority,''), COUNT(*)::text
		FROM hd_tickets
		WHERE ($1='' OR tenant_id=$1::uuid)
		GROUP BY 1, 2 ORDER BY COUNT(*) DESC`, tenantID)
}

func hdSlaBreachesRows(ctx context.Context, db *pgxpool.Pool, tenantID string, _ Params) ([][]string, error) {
	return scanSoft(ctx, db, []string{"id", "subject", "priority", "resolve_due", "status"}, `
		SELECT id::text, COALESCE(subject,''), COALESCE(priority,''),
		       COALESCE(resolve_due::text,''), COALESCE(status,'')
		FROM hd_tickets
		WHERE resolve_due IS NOT NULL AND resolve_due < now()
		  AND status NOT IN ('closed','resolved','done')
		  AND ($1='' OR tenant_id=$1::uuid)
		ORDER BY resolve_due ASC LIMIT 5000`, tenantID)
}

func hdAgentWorkloadRows(ctx context.Context, db *pgxpool.Pool, tenantID string, _ Params) ([][]string, error) {
	return scanSoft(ctx, db, []string{"assignee", "open_tickets"}, `
		SELECT COALESCE(u.email, t.assignee_user_id::text, '(unassigned)'), COUNT(*)::text
		FROM hd_tickets t
		LEFT JOIN users u ON u.id=t.assignee_user_id
		WHERE t.status NOT IN ('closed','resolved','done')
		  AND ($1='' OR t.tenant_id=$1::uuid)
		GROUP BY 1 ORDER BY COUNT(*) DESC LIMIT 2000`, tenantID)
}
