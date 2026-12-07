package reports

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"github.com/jackc/pgx/v5/pgxpool"
)

func alertsSummaryRows(ctx context.Context, db *pgxpool.Pool, tenantID string, p Params) ([][]string, error) {
	from, to := p.Window(30)
	rows := [][]string{{"time", "kind", "severity", "status", "hostname", "title"}}
	q, err := db.Query(ctx, `
		SELECT a.created_at::text, a.kind, a.severity, a.status::text,
			COALESCE(g.hostname,'—'), COALESCE(a.title,'')
		FROM alerts a
		LEFT JOIN agents g ON g.id=a.agent_id
		WHERE a.created_at >= $2 AND a.created_at <= $3
		  AND ($1='' OR a.tenant_id=$1::uuid)
		  AND ($4='' OR g.branch_id=$4::uuid OR g.id IS NULL)
		ORDER BY a.created_at DESC LIMIT 5000`, tenantID, from, to, strings.TrimSpace(p.BranchID))
	if err != nil {
		return nil, err
	}
	defer q.Close()
	for q.Next() {
		var at, kind, sev, st, host, title string
		if err := q.Scan(&at, &kind, &sev, &st, &host, &title); err != nil {
			return nil, err
		}
		rows = append(rows, []string{at, kind, sev, st, host, title})
	}
	return rows, q.Err()
}

func helpdeskSLARows(ctx context.Context, db *pgxpool.Pool, tenantID string, p Params) ([][]string, error) {
	from, to := p.Window(90)
	rows := [][]string{{"created_at", "ticket_id", "subject", "status", "priority", "resolve_due_at", "resolved_at", "sla_breached"}}
	q, err := db.Query(ctx, `
		SELECT t.created_at::text, t.id::text, t.subject, t.status, t.priority,
			COALESCE(t.resolve_due_at::text,''), COALESCE(t.resolved_at::text,''),
			(t.resolve_due_at IS NOT NULL AND COALESCE(t.resolved_at, now()) > t.resolve_due_at)::text
		FROM hd_tickets t
		WHERE t.created_at >= $2 AND t.created_at <= $3
		  AND ($1='' OR t.tenant_id=$1::uuid)
		ORDER BY t.created_at DESC LIMIT 5000`, tenantID, from, to)
	if err != nil {
		return nil, err
	}
	defer q.Close()
	for q.Next() {
		var created, id, subj, st, prio, due, resolved, breached string
		if err := q.Scan(&created, &id, &subj, &st, &prio, &due, &resolved, &breached); err != nil {
			return nil, err
		}
		rows = append(rows, []string{created, id, subj, st, prio, due, resolved, breached})
	}
	return rows, q.Err()
}

func inventorySnapshotRows(ctx context.Context, db *pgxpool.Pool, tenantID string, p Params) ([][]string, error) {
	rows := [][]string{{"hostname", "tenant", "branch", "agent_version", "status", "last_heartbeat", "os_version", "software_count"}}
	q, err := db.Query(ctx, `
		SELECT a.hostname, COALESCE(t.name,'—'), COALESCE(b.name,'—'),
			COALESCE(a.agent_version,''), a.status, COALESCE(a.last_heartbeat_at::text,''),
			COALESCE(a.os_version,''),
			jsonb_array_length(COALESCE(i.data->'software','[]'::jsonb))::text
		FROM agents a
		LEFT JOIN tenants t ON t.id=a.tenant_id
		LEFT JOIN branches b ON b.id=a.branch_id
		LEFT JOIN LATERAL (
			SELECT data FROM agent_inventory WHERE agent_id=a.id ORDER BY collected_at DESC LIMIT 1
		) i ON true
		WHERE a.status<>'revoked'
		  AND ($1='' OR a.tenant_id=$1::uuid)
		  AND ($2='' OR a.branch_id=$2::uuid)
		ORDER BY t.name, a.hostname`, tenantID, strings.TrimSpace(p.BranchID))
	if err != nil {
		return nil, err
	}
	defer q.Close()
	for q.Next() {
		var host, tenant, branch, ver, st, hb, os, sw string
		if err := q.Scan(&host, &tenant, &branch, &ver, &st, &hb, &os, &sw); err != nil {
			return nil, err
		}
		rows = append(rows, []string{host, tenant, branch, ver, st, hb, os, sw})
	}
	return rows, q.Err()
}

func blockViolationsRows(ctx context.Context, db *pgxpool.Pool, tenantID string, p Params) ([][]string, error) {
	from, to := p.Window(30)
	rows := [][]string{{"time", "hostname", "account", "kind", "target", "detail", "url", "count"}}
	q, err := db.Query(ctx, `
		SELECT v.observed_at::text, COALESCE(a.hostname,'—'), v.account, v.kind, v.target,
			COALESCE(v.detail,''), COALESCE(v.url,''), v.count::text
		FROM activity_block_violations v
		LEFT JOIN agents a ON a.id=v.agent_id
		WHERE v.observed_at >= $2 AND v.observed_at <= $3
		  AND ($1='' OR v.tenant_id=$1::uuid)
		  AND ($4='' OR a.branch_id=$4::uuid)
		ORDER BY v.observed_at DESC LIMIT 5000`, tenantID, from, to, strings.TrimSpace(p.BranchID))
	if err != nil {
		if strings.Contains(err.Error(), "activity_block_violations") {
			return rows, nil
		}
		return nil, err
	}
	defer q.Close()
	for q.Next() {
		var at, host, acct, kind, target, detail, url, cnt string
		if err := q.Scan(&at, &host, &acct, &kind, &target, &detail, &url, &cnt); err != nil {
			return nil, err
		}
		rows = append(rows, []string{at, host, acct, kind, target, detail, url, cnt})
	}
	return rows, q.Err()
}

func bandwidthSummaryRows(ctx context.Context, db *pgxpool.Pool, tenantID string, p Params, accounts []string) ([][]string, error) {
	from, to := p.Window(30)
	rows := [][]string{{"day", "hostname", "account", "bytes_in_inet", "bytes_out_inet", "bytes_in_lan", "bytes_out_lan"}}
	q, err := db.Query(ctx, `
		SELECT b.day::text, COALESCE(a.hostname,'—'), b.account,
			b.bytes_in_internet::text, b.bytes_out_internet::text,
			b.bytes_in_local::text, b.bytes_out_local::text
		FROM activity_bandwidth b
		LEFT JOIN agents a ON a.id=b.agent_id
		WHERE b.day >= $2::date AND b.day <= $3::date
		  AND ($1='' OR b.tenant_id=$1::uuid)
		  AND ($4='' OR a.branch_id=$4::uuid)
		ORDER BY b.day DESC, b.bytes_out_internet DESC LIMIT 5000`,
		tenantID, from.Format("2006-01-02"), to.Format("2006-01-02"), strings.TrimSpace(p.BranchID))
	if err != nil {
		if strings.Contains(err.Error(), "activity_bandwidth") {
			return rows, nil
		}
		return nil, err
	}
	defer q.Close()
	for q.Next() {
		var day, host, acct, bi, bo, bli, blo string
		if err := q.Scan(&day, &host, &acct, &bi, &bo, &bli, &blo); err != nil {
			return nil, err
		}
		if !accountAllowedReport(acct, accounts) {
			continue
		}
		rows = append(rows, []string{day, host, acct, bi, bo, bli, blo})
	}
	return rows, q.Err()
}

func licenseRowsEnriched(ctx context.Context, db *pgxpool.Pool, tenantID string, _ Params) ([][]string, error) {
	rows := [][]string{{"tenant", "license", "pattern", "seats", "installed", "delta", "compliant", "enabled"}}
	q, err := db.Query(ctx, `
		SELECT l.tenant_id::text, t.name, l.name, l.product_pattern, l.seats::text, l.enabled::text,
			COALESCE(l.pattern_id::text,''), COALESCE(sp.product_regex,''), COALESCE(sp.publisher_regex,'')
		FROM software_licenses l
		JOIN tenants t ON t.id=l.tenant_id
		LEFT JOIN software_patterns sp ON sp.id=l.pattern_id
		WHERE ($1='' OR l.tenant_id=$1::uuid)
		ORDER BY t.name, l.name`, tenantID)
	if err != nil {
		return nil, err
	}
	defer q.Close()
	type licRow struct {
		tenantID, tenant, name, pattern, seats, enabled, patternID, prodRe, pubRe string
	}
	var pending []licRow
	for q.Next() {
		var r licRow
		if err := q.Scan(&r.tenantID, &r.tenant, &r.name, &r.pattern, &r.seats, &r.enabled, &r.patternID, &r.prodRe, &r.pubRe); err != nil {
			return nil, err
		}
		pending = append(pending, r)
	}
	if err := q.Err(); err != nil {
		return nil, err
	}
	for _, r := range pending {
		matchPat := r.pattern
		if r.prodRe != "" {
			matchPat = r.prodRe
		}
		installed := countSoftwareMatchesCtx(ctx, db, r.tenantID, matchPat, r.pubRe)
		seatsN := 0
		fmt.Sscanf(r.seats, "%d", &seatsN)
		delta := installed - seatsN
		compliant := "true"
		if seatsN > 0 && installed > seatsN {
			compliant = "false"
		}
		rows = append(rows, []string{
			r.tenant, r.name, matchPat, r.seats,
			fmt.Sprintf("%d", installed), fmt.Sprintf("%d", delta), compliant, r.enabled,
		})
	}
	return rows, nil
}

func countSoftwareMatchesCtx(ctx context.Context, db *pgxpool.Pool, tenantID, productPattern, publisherPattern string) int {
	productPattern = strings.TrimSpace(productPattern)
	publisherPattern = strings.TrimSpace(publisherPattern)
	if productPattern == "" && publisherPattern == "" {
		return 0
	}
	prodRe := compileSoftMatchReport(productPattern)
	pubRe := compileSoftMatchReport(publisherPattern)
	invRows, err := db.Query(ctx, `
		SELECT COALESCE(i.data->'software', '[]'::jsonb)
		FROM agents a
		JOIN LATERAL (
			SELECT data FROM agent_inventory WHERE agent_id=a.id ORDER BY collected_at DESC LIMIT 1
		) i ON true
		WHERE a.status<>'revoked' AND a.tenant_id=$1::uuid`, tenantID)
	if err != nil {
		return 0
	}
	defer invRows.Close()
	n := 0
	for invRows.Next() {
		var raw []byte
		if err := invRows.Scan(&raw); err != nil || len(raw) == 0 {
			continue
		}
		var apps []map[string]any
		if json.Unmarshal(raw, &apps) != nil {
			continue
		}
		for _, app := range apps {
			name, _ := app["name"].(string)
			pub, _ := app["publisher"].(string)
			if publisherPattern != "" && !softMatchReport(pubRe, publisherPattern, pub) {
				continue
			}
			if productPattern != "" && !softMatchReport(prodRe, productPattern, name) {
				continue
			}
			n++
		}
	}
	return n
}

func compileSoftMatchReport(pat string) *regexp.Regexp {
	pat = strings.TrimSpace(pat)
	if pat == "" {
		return nil
	}
	re, err := regexp.Compile("(?i)" + pat)
	if err != nil {
		return nil
	}
	return re
}

func softMatchReport(re *regexp.Regexp, rawPat, value string) bool {
	if re != nil {
		return re.MatchString(value)
	}
	return strings.Contains(strings.ToLower(value), strings.ToLower(strings.TrimSpace(rawPat)))
}

func exeInventoryRows(ctx context.Context, db *pgxpool.Pool, tenantID string, p Params) ([][]string, error) {
	rows := [][]string{{"hostname", "product_name", "company", "file_version", "size_bytes", "path", "scanned_at"}}
	q, err := db.Query(ctx, `
		SELECT COALESCE(a.hostname,'—'), e.product_name, e.company, e.file_version,
		       COALESCE(e.size_bytes,0)::text, e.path, e.scanned_at::text
		FROM inventory_exe_files e
		JOIN agents a ON a.id=e.agent_id
		WHERE ($1='' OR e.tenant_id=$1::uuid OR a.tenant_id=$1::uuid)
		  AND ($2='' OR a.branch_id=$2::uuid)
		ORDER BY a.hostname, e.product_name, e.path
		LIMIT 10000`, tenantID, strings.TrimSpace(p.BranchID))
	if err != nil {
		return nil, err
	}
	defer q.Close()
	for q.Next() {
		var host, product, company, ver, size, path, at string
		if err := q.Scan(&host, &product, &company, &ver, &size, &path, &at); err != nil {
			return nil, err
		}
		rows = append(rows, []string{host, product, company, ver, size, path, at})
	}
	return rows, q.Err()
}

func snmpOidStatusRows(ctx context.Context, db *pgxpool.Pool, tenantID string, p Params) ([][]string, error) {
	rows := [][]string{{"site", "device", "ip", "check_name", "oid", "last_ok", "latency_ms", "last_run_at", "message"}}
	q, err := db.Query(ctx, `
		SELECT COALESCE(s.name,'—'), COALESCE(NULLIF(d.hostname,''), host(d.ip)), host(d.ip),
		       COALESCE(NULLIF(c.name,''), c.kind), COALESCE(c.params->>'oid',''),
		       CASE WHEN c.last_ok IS NULL THEN '' WHEN c.last_ok THEN 'ok' ELSE 'fail' END,
		       COALESCE(c.last_latency_ms::text,''), COALESCE(c.last_run_at::text,''),
		       COALESCE(c.last_message,'')
		FROM network_checks c
		JOIN network_devices d ON d.id=c.device_id
		JOIN network_sites s ON s.id=d.site_id
		WHERE c.kind IN ('snmp_oid','snmp')
		  AND ($1='' OR s.tenant_id=$1::uuid)
		  AND ($2='' OR s.branch_id=$2::uuid)
		ORDER BY s.name, d.hostname, c.name
		LIMIT 5000`, tenantID, strings.TrimSpace(p.BranchID))
	if err != nil {
		return nil, err
	}
	defer q.Close()
	for q.Next() {
		var site, dev, ip, name, oid, ok, lat, at, msg string
		if err := q.Scan(&site, &dev, &ip, &name, &oid, &ok, &lat, &at, &msg); err != nil {
			return nil, err
		}
		rows = append(rows, []string{site, dev, ip, name, oid, ok, lat, at, msg})
	}
	return rows, q.Err()
}

func mobileInventoryAuditRows(ctx context.Context, db *pgxpool.Pool, tenantID string, p Params) ([][]string, error) {
	from, to := p.Window(30)
	rows := [][]string{{"created_at", "audit_label", "barcode", "match_status", "asset_tag", "asset_name"}}
	q, err := db.Query(ctx, `
		SELECT s.created_at::text, COALESCE(s.audit_label,''), s.barcode, s.match_status,
		       COALESCE(a.tag,''), COALESCE(a.name,'')
		FROM mobile_inventory_scans s
		LEFT JOIN assets a ON a.id=s.matched_asset_id
		WHERE s.created_at >= $2 AND s.created_at <= $3
		  AND ($1='' OR s.tenant_id=$1::uuid)
		ORDER BY s.created_at DESC LIMIT 10000`, tenantID, from, to)
	if err != nil {
		return nil, err
	}
	defer q.Close()
	for q.Next() {
		var at, label, barcode, status, tag, name string
		if err := q.Scan(&at, &label, &barcode, &status, &tag, &name); err != nil {
			return nil, err
		}
		rows = append(rows, []string{at, label, barcode, status, tag, name})
	}
	return rows, q.Err()
}

func portMapSummaryRows(ctx context.Context, db *pgxpool.Pool, tenantID string, p Params) ([][]string, error) {
	rows := [][]string{{"device", "ip", "if_index", "if_name", "peer_device", "peer_if", "notes", "updated_at"}}
	q, err := db.Query(ctx, `
		SELECT COALESCE(NULLIF(d.hostname,''), host(d.ip)), host(d.ip),
		       p.if_index::text, COALESCE(p.if_name,''),
		       COALESCE(NULLIF(pd.hostname,''), host(pd.ip), ''), COALESCE(p.peer_if_name,''),
		       COALESCE(p.notes,''), p.updated_at::text
		FROM network_port_maps p
		JOIN network_devices d ON d.id=p.device_id
		JOIN network_sites s ON s.id=d.site_id
		LEFT JOIN network_devices pd ON pd.id=p.peer_device_id
		WHERE ($1='' OR s.tenant_id=$1::uuid)
		  AND ($2='' OR s.branch_id=$2::uuid)
		ORDER BY d.hostname, p.if_index
		LIMIT 10000`, tenantID, strings.TrimSpace(p.BranchID))
	if err != nil {
		return nil, err
	}
	defer q.Close()
	for q.Next() {
		var dev, ip, idx, ifn, peer, peerIf, notes, at string
		if err := q.Scan(&dev, &ip, &idx, &ifn, &peer, &peerIf, &notes, &at); err != nil {
			return nil, err
		}
		rows = append(rows, []string{dev, ip, idx, ifn, peer, peerIf, notes, at})
	}
	return rows, q.Err()
}

func helpdeskAgingRows(ctx context.Context, db *pgxpool.Pool, tenantID string, p Params) ([][]string, error) {
	rows := [][]string{{"ticket_id", "subject", "status", "priority", "age_days", "created_at", "assignee", "resolve_due_at"}}
	q, err := db.Query(ctx, `
		SELECT t.id::text, t.subject, t.status, t.priority,
		       ((EXTRACT(EPOCH FROM (now() - t.created_at))/86400)::int)::text,
		       t.created_at::text, COALESCE(u.email,''), COALESCE(t.resolve_due_at::text,'')
		FROM hd_tickets t
		LEFT JOIN users u ON u.id=t.assignee_user_id
		WHERE t.status IN ('open','pending','on_hold')
		  AND ($1='' OR t.tenant_id=$1::uuid)
		ORDER BY t.created_at ASC
		LIMIT 5000`, tenantID)
	if err != nil {
		return nil, err
	}
	defer q.Close()
	for q.Next() {
		var id, subj, st, prio, age, created, assignee, due string
		if err := q.Scan(&id, &subj, &st, &prio, &age, &created, &assignee, &due); err != nil {
			return nil, err
		}
		rows = append(rows, []string{id, subj, st, prio, age, created, assignee, due})
	}
	return rows, q.Err()
}

func softwareSeatsRows(ctx context.Context, db *pgxpool.Pool, tenantID string, p Params) ([][]string, error) {
	// Reuse enriched license compliance with a seats-focused header alias.
	base, err := licenseRowsEnriched(ctx, db, tenantID, p)
	if err != nil {
		return nil, err
	}
	if len(base) == 0 {
		return [][]string{{"tenant", "license", "pattern", "seats", "installed", "delta", "compliant", "enabled"}}, nil
	}
	base[0] = []string{"tenant", "license", "pattern", "seats", "installed", "delta", "compliant", "enabled"}
	return base, nil
}

func trapsSummaryRows(ctx context.Context, db *pgxpool.Pool, tenantID string, p Params) ([][]string, error) {
	from, to := p.Window(30)
	rows := [][]string{{"day", "source_ip", "oid", "protocol", "count"}}
	q, err := db.Query(ctx, `
		SELECT date_trunc('day', created_at)::date::text,
		       COALESCE(host(source_ip),''), COALESCE(oid,''), COALESCE(protocol,''),
		       COUNT(*)::text
		FROM network_trap_events
		WHERE created_at >= $2 AND created_at <= $3
		  AND ($1='' OR tenant_id=$1::uuid OR tenant_id IS NULL)
		GROUP BY 1, 2, 3, 4
		ORDER BY 1 DESC, 5 DESC
		LIMIT 5000`, tenantID, from, to)
	if err != nil {
		return nil, err
	}
	defer q.Close()
	for q.Next() {
		var day, ip, oid, proto, cnt string
		if err := q.Scan(&day, &ip, &oid, &proto, &cnt); err != nil {
			return nil, err
		}
		rows = append(rows, []string{day, ip, oid, proto, cnt})
	}
	return rows, q.Err()
}

func dataguardACLSummaryRows(ctx context.Context, db *pgxpool.Pool, tenantID string, _ Params) ([][]string, error) {
	rows := [][]string{{"tenant", "principal_type", "principal", "scope", "can_read", "can_write", "can_execute", "apply_on_logon", "agent", "map", "path_prefix", "deny_paths", "created_at"}}
	q, err := db.Query(ctx, `
		SELECT COALESCE(t.name,'—'), a.principal_type, a.principal, a.scope,
		       a.can_read::text, a.can_write::text, a.can_execute::text,
		       COALESCE(a.apply_on_logon,false)::text,
		       COALESCE(ag.hostname,''), COALESCE(m.name,''),
		       COALESCE(a.path_prefix,''), COALESCE(a.deny_paths::text,'[]'),
		       a.created_at::text
		FROM dataguard_acls a
		JOIN tenants t ON t.id=a.tenant_id
		LEFT JOIN agents ag ON ag.id=a.agent_id
		LEFT JOIN network_maps m ON m.id=a.network_map_id
		WHERE ($1='' OR a.tenant_id=$1::uuid)
		ORDER BY t.name, a.principal
		LIMIT 5000`, tenantID)
	if err != nil {
		return nil, err
	}
	defer q.Close()
	for q.Next() {
		var tenant, ptype, principal, scope, r, w, x, logon, agent, mapName, prefix, deny, at string
		if err := q.Scan(&tenant, &ptype, &principal, &scope, &r, &w, &x, &logon, &agent, &mapName, &prefix, &deny, &at); err != nil {
			return nil, err
		}
		rows = append(rows, []string{tenant, ptype, principal, scope, r, w, x, logon, agent, mapName, prefix, deny, at})
	}
	return rows, q.Err()
}

func smarttimeTopUsersRows(ctx context.Context, db *pgxpool.Pool, tenantID string, p Params, accounts []string) ([][]string, error) {
	from, to := p.Window(30)
	rows := [][]string{{"account", "hostname", "active_hours", "running_hours", "days"}}
	q, err := db.Query(ctx, `
		SELECT u.account, COALESCE(a.hostname,'—'),
		       ROUND(SUM(u.active_ms)/3600000.0, 2)::text,
		       ROUND(SUM(u.running_ms)/3600000.0, 2)::text,
		       COUNT(DISTINCT u.day)::text
		FROM activity_app_usage u
		LEFT JOIN agents a ON a.id=u.agent_id
		WHERE u.day >= $2::date AND u.day <= $3::date
		  AND ($1='' OR u.tenant_id=$1::uuid)
		  AND ($4='' OR a.branch_id=$4::uuid)
		GROUP BY u.account, a.hostname
		ORDER BY SUM(u.active_ms) DESC
		LIMIT 500`, tenantID, from, to, strings.TrimSpace(p.BranchID))
	if err != nil {
		return nil, err
	}
	defer q.Close()
	for q.Next() {
		var acct, host, active, running, days string
		if err := q.Scan(&acct, &host, &active, &running, &days); err != nil {
			return nil, err
		}
		if !accountAllowedReport(acct, accounts) {
			continue
		}
		rows = append(rows, []string{acct, host, active, running, days})
	}
	return rows, q.Err()
}

func portTrafficRows(ctx context.Context, db *pgxpool.Pool, tenantID string, p Params) ([][]string, error) {
	from, to := p.Window(7)
	rows := [][]string{{"device", "ip", "if_index", "if_name", "in_octets", "out_octets", "sampled_at"}}
	q, err := db.Query(ctx, `
		SELECT COALESCE(NULLIF(d.hostname,''), host(d.ip)), host(d.ip),
		       c.if_index::text, COALESCE(c.if_name,''),
		       c.in_octets::text, c.out_octets::text, c.sampled_at::text
		FROM snmp_interface_counters c
		JOIN network_devices d ON d.id=c.device_id
		JOIN network_sites s ON s.id=d.site_id
		WHERE c.sampled_at >= $2 AND c.sampled_at <= $3
		  AND ($1='' OR s.tenant_id=$1::uuid)
		  AND ($4='' OR s.branch_id=$4::uuid)
		  AND EXISTS (
		    SELECT 1 FROM network_port_maps p
		    WHERE p.device_id=c.device_id AND p.if_index=c.if_index
		  )
		ORDER BY c.sampled_at DESC
		LIMIT 10000`, tenantID, from, to, strings.TrimSpace(p.BranchID))
	if err != nil {
		return rows, nil
	}
	defer q.Close()
	for q.Next() {
		var dev, ip, idx, ifn, inO, outO, at string
		if err := q.Scan(&dev, &ip, &idx, &ifn, &inO, &outO, &at); err != nil {
			return nil, err
		}
		rows = append(rows, []string{dev, ip, idx, ifn, inO, outO, at})
	}
	return rows, q.Err()
}

func deployMSIStatusRows(ctx context.Context, db *pgxpool.Pool, tenantID string, p Params) ([][]string, error) {
	from, to := p.Window(30)
	rows := [][]string{{"created_at", "hostname", "status", "package", "error"}}
	q, err := db.Query(ctx, `
		SELECT c.created_at::text, COALESCE(a.hostname,'—'), c.status,
		       COALESCE(c.payload->>'package_id', c.payload->>'name', c.payload->>'package', ''),
		       COALESCE(c.result->>'error', c.result->>'message', '')
		FROM commands c
		JOIN agents a ON a.id=c.agent_id
		WHERE c.type='deploy_msi'
		  AND c.created_at >= $2 AND c.created_at <= $3
		  AND ($1='' OR a.tenant_id=$1::uuid)
		  AND ($4='' OR a.branch_id=$4::uuid)
		ORDER BY c.created_at DESC
		LIMIT 5000`, tenantID, from, to, strings.TrimSpace(p.BranchID))
	if err != nil {
		return nil, err
	}
	defer q.Close()
	for q.Next() {
		var at, host, st, pkg, errMsg string
		if err := q.Scan(&at, &host, &st, &pkg, &errMsg); err != nil {
			return nil, err
		}
		rows = append(rows, []string{at, host, st, pkg, errMsg})
	}
	return rows, q.Err()
}

func usbTempHistoryRows(ctx context.Context, db *pgxpool.Pool, tenantID string, p Params) ([][]string, error) {
	from, to := p.Window(90)
	rows := [][]string{{"created_at", "hostname", "device_id", "reason", "expires_at", "revoked_at"}}
	q, err := db.Query(ctx, `
		SELECT u.created_at::text, COALESCE(a.hostname,'—'), COALESCE(u.device_id,''),
		       COALESCE(u.reason,''), u.expires_at::text, COALESCE(u.revoked_at::text,'')
		FROM usb_temp_unblocks u
		JOIN agents a ON a.id=u.agent_id
		WHERE u.created_at >= $2 AND u.created_at <= $3
		  AND ($1='' OR a.tenant_id=$1::uuid)
		  AND ($4='' OR a.branch_id=$4::uuid)
		ORDER BY u.created_at DESC
		LIMIT 5000`, tenantID, from, to, strings.TrimSpace(p.BranchID))
	if err != nil {
		return rows, nil
	}
	defer q.Close()
	for q.Next() {
		var at, host, device, reason, exp, rev string
		if err := q.Scan(&at, &host, &device, &reason, &exp, &rev); err != nil {
			return nil, err
		}
		rows = append(rows, []string{at, host, device, reason, exp, rev})
	}
	return rows, q.Err()
}

func deferredDeploysRows(ctx context.Context, db *pgxpool.Pool, tenantID string, p Params) ([][]string, error) {
	rows := [][]string{{"created_at", "hostname", "status", "package", "expires_at", "last_error"}}
	q, err := db.Query(ctx, `
		SELECT d.created_at::text, COALESCE(a.hostname,'—'), d.status,
		       COALESCE(d.package,''),
		       COALESCE(d.expires_at::text,''), COALESCE(d.last_error,'')
		FROM deploy_deferred d
		JOIN agents a ON a.id=d.agent_id
		WHERE ($1='' OR a.tenant_id=$1::uuid)
		  AND ($2='' OR a.branch_id=$2::uuid)
		ORDER BY d.created_at DESC
		LIMIT 5000`, tenantID, strings.TrimSpace(p.BranchID))
	if err != nil {
		return rows, nil
	}
	defer q.Close()
	for q.Next() {
		var at, host, st, pkg, exp, errMsg string
		if err := q.Scan(&at, &host, &st, &pkg, &exp, &errMsg); err != nil {
			return nil, err
		}
		rows = append(rows, []string{at, host, st, pkg, exp, errMsg})
	}
	return rows, q.Err()
}

func agentOnlineSummaryRows(ctx context.Context, db *pgxpool.Pool, tenantID string, p Params) ([][]string, error) {
	rows := [][]string{{"tenant", "branch", "hostname", "status", "online", "last_heartbeat", "agent_version", "last_ip"}}
	q, err := db.Query(ctx, `
		SELECT COALESCE(t.name,'—'), COALESCE(b.name,'—'), a.hostname, a.status,
		       (a.last_heartbeat_at IS NOT NULL AND a.last_heartbeat_at > now() - interval '3 minutes')::text,
		       COALESCE(a.last_heartbeat_at::text,''), COALESCE(a.agent_version,''),
		       COALESCE(host(a.last_ip),'')
		FROM agents a
		LEFT JOIN tenants t ON t.id=a.tenant_id
		LEFT JOIN branches b ON b.id=a.branch_id
		WHERE a.status <> 'revoked'
		  AND ($1='' OR a.tenant_id=$1::uuid)
		  AND ($2='' OR a.branch_id=$2::uuid)
		ORDER BY t.name, a.hostname
		LIMIT 10000`, tenantID, strings.TrimSpace(p.BranchID))
	if err != nil {
		return nil, err
	}
	defer q.Close()
	for q.Next() {
		var tenant, branch, host, st, online, hb, ver, ip string
		if err := q.Scan(&tenant, &branch, &host, &st, &online, &hb, &ver, &ip); err != nil {
			return nil, err
		}
		rows = append(rows, []string{tenant, branch, host, st, online, hb, ver, ip})
	}
	return rows, q.Err()
}

func syslogSummaryRows(ctx context.Context, db *pgxpool.Pool, tenantID string, p Params) ([][]string, error) {
	from, to := p.Window(7)
	rows := [][]string{{"day", "severity", "facility", "hostname", "app", "count"}}
	q, err := db.Query(ctx, `
		SELECT date_trunc('day', received_at)::date::text, severity::text, facility::text,
		       COALESCE(NULLIF(hostname,''),'—'), COALESCE(NULLIF(app_name,''),'—'), COUNT(*)::text
		FROM syslog_events
		WHERE received_at >= $2 AND received_at <= $3
		  AND ($1='' OR tenant_id=$1::uuid OR tenant_id IS NULL)
		GROUP BY 1, 2, 3, 4, 5
		ORDER BY 1 DESC, 6 DESC
		LIMIT 5000`, tenantID, from, to)
	if err != nil {
		return rows, nil
	}
	defer q.Close()
	for q.Next() {
		var day, sev, fac, host, app, cnt string
		if err := q.Scan(&day, &sev, &fac, &host, &app, &cnt); err != nil {
			return nil, err
		}
		rows = append(rows, []string{day, sev, fac, host, app, cnt})
	}
	return rows, q.Err()
}

func netflowSummaryRows(ctx context.Context, db *pgxpool.Pool, tenantID string, p Params) ([][]string, error) {
	from, to := p.Window(30)
	rows := [][]string{{"day", "src_ip", "dst_ip", "proto", "bytes_in", "bytes_out", "flows"}}
	q, err := db.Query(ctx, `
		SELECT day::text, COALESCE(host(src_ip),''), COALESCE(host(dst_ip),''), proto::text,
		       bytes_in::text, bytes_out::text, flows::text
		FROM network_netflow_agg
		WHERE day >= $2::date AND day <= $3::date
		  AND ($1='' OR tenant_id=$1::uuid OR tenant_id IS NULL)
		ORDER BY day DESC, bytes_in+bytes_out DESC
		LIMIT 10000`, tenantID, from, to)
	if err != nil {
		return rows, nil
	}
	defer q.Close()
	for q.Next() {
		var day, src, dst, proto, bi, bo, flows string
		if err := q.Scan(&day, &src, &dst, &proto, &bi, &bo, &flows); err != nil {
			return nil, err
		}
		rows = append(rows, []string{day, src, dst, proto, bi, bo, flows})
	}
	return rows, q.Err()
}

func fileScanSummaryRows(ctx context.Context, db *pgxpool.Pool, tenantID string, p Params) ([][]string, error) {
	from, to := p.Window(30)
	rows := [][]string{{"scanned_at", "hostname", "path", "kind", "size_bytes", "mime"}}
	q, err := db.Query(ctx, `
		SELECT f.scanned_at::text, COALESCE(a.hostname,'—'), f.path, f.kind, f.size_bytes::text,
		       COALESCE(f.mime,'')
		FROM file_scan_results f
		JOIN agents a ON a.id=f.agent_id
		WHERE f.scanned_at >= $2 AND f.scanned_at <= $3
		  AND ($1='' OR f.tenant_id=$1::uuid OR a.tenant_id=$1::uuid)
		  AND ($4='' OR a.branch_id=$4::uuid)
		ORDER BY f.scanned_at DESC
		LIMIT 10000`, tenantID, from, to, strings.TrimSpace(p.BranchID))
	if err != nil {
		return rows, nil
	}
	defer q.Close()
	for q.Next() {
		var at, host, path, kind, size, mime string
		if err := q.Scan(&at, &host, &path, &kind, &size, &mime); err != nil {
			return nil, err
		}
		rows = append(rows, []string{at, host, path, kind, size, mime})
	}
	return rows, q.Err()
}

func hdApprovalsPendingRows(ctx context.Context, db *pgxpool.Pool, tenantID string, p Params) ([][]string, error) {
	rows := [][]string{{"created_at", "ticket_id", "subject", "status", "note", "requested_by"}}
	q, err := db.Query(ctx, `
		SELECT a.created_at::text, t.id::text, t.subject, a.status, COALESCE(a.note,''),
		       COALESCE(u.email,'')
		FROM hd_ticket_approvals a
		JOIN hd_tickets t ON t.id=a.ticket_id
		LEFT JOIN users u ON u.id=a.requested_by
		WHERE a.status='pending'
		  AND ($1='' OR t.tenant_id=$1::uuid)
		ORDER BY a.created_at ASC
		LIMIT 5000`, tenantID)
	if err != nil {
		return rows, nil
	}
	defer q.Close()
	for q.Next() {
		var at, tid, subj, st, note, by string
		if err := q.Scan(&at, &tid, &subj, &st, &note, &by); err != nil {
			return nil, err
		}
		rows = append(rows, []string{at, tid, subj, st, note, by})
	}
	return rows, q.Err()
}

func scriptRunsSummaryRows(ctx context.Context, db *pgxpool.Pool, tenantID string, p Params) ([][]string, error) {
	from, to := p.Window(30)
	rows := [][]string{{"created_at", "slug", "engine", "ticket_id", "created_by"}}
	q, err := db.Query(ctx, `
		SELECT b.created_at::text, COALESCE(b.slug,''), COALESCE(b.engine,''),
		       COALESCE(b.ticket_id::text,''), COALESCE(u.email,'')
		FROM script_run_batches b
		LEFT JOIN users u ON u.id=b.created_by
		WHERE b.created_at >= $2 AND b.created_at <= $3
		  AND ($1='' OR b.tenant_id=$1::uuid OR b.tenant_id IS NULL)
		ORDER BY b.created_at DESC
		LIMIT 5000`, tenantID, from, to)
	if err != nil {
		return rows, nil
	}
	defer q.Close()
	for q.Next() {
		var at, slug, eng, ticket, by string
		if err := q.Scan(&at, &slug, &eng, &ticket, &by); err != nil {
			return nil, err
		}
		rows = append(rows, []string{at, slug, eng, ticket, by})
	}
	return rows, q.Err()
}