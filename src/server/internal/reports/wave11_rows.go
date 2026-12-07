package reports

import (
	"context"
	"strings"

	"github.com/jackc/pgx/v5/pgxpool"
)

func complianceAcksRows(ctx context.Context, db *pgxpool.Pool, tenantID string, p Params) ([][]string, error) {
	from, to := p.Window(90)
	rows := [][]string{{"created_at", "notice", "user_email", "actor_label", "tenant"}}
	q, err := db.Query(ctx, `
		SELECT a.created_at::text, COALESCE(n.title,''), COALESCE(u.email,''),
		       COALESCE(a.actor_label,''), COALESCE(t.name,'—')
		FROM compliance_acks a
		JOIN compliance_notices n ON n.id=a.notice_id
		LEFT JOIN users u ON u.id=a.user_id
		LEFT JOIN tenants t ON t.id=n.tenant_id
		WHERE a.created_at >= $2 AND a.created_at <= $3
		  AND ($1='' OR n.tenant_id=$1::uuid OR n.tenant_id IS NULL)
		ORDER BY a.created_at DESC LIMIT 5000`, tenantID, from, to)
	if err != nil {
		return rows, nil
	}
	defer q.Close()
	for q.Next() {
		var at, notice, email, actor, tenant string
		if q.Scan(&at, &notice, &email, &actor, &tenant) != nil {
			continue
		}
		rows = append(rows, []string{at, notice, email, actor, tenant})
	}
	return rows, q.Err()
}

func whistleblowerInboxRows(ctx context.Context, db *pgxpool.Pool, tenantID string, p Params) ([][]string, error) {
	from, to := p.Window(90)
	rows := [][]string{{"created_at", "subject", "category", "status", "contact"}}
	q, err := db.Query(ctx, `
		SELECT created_at::text, subject, COALESCE(category,''), COALESCE(status,''), COALESCE(contact_email,'')
		FROM whistleblower_reports
		WHERE created_at >= $2 AND created_at <= $3
		  AND ($1='' OR tenant_id=$1::uuid)
		ORDER BY created_at DESC LIMIT 5000`, tenantID, from, to)
	if err != nil {
		return rows, nil
	}
	defer q.Close()
	for q.Next() {
		var at, subj, cat, st, contact string
		if q.Scan(&at, &subj, &cat, &st, &contact) != nil {
			continue
		}
		rows = append(rows, []string{at, subj, cat, st, contact})
	}
	return rows, q.Err()
}

func startupItemsRows(ctx context.Context, db *pgxpool.Pool, tenantID string, p Params) ([][]string, error) {
	rows := [][]string{{"hostname", "kind", "name", "command", "location", "user_context"}}
	q, err := db.Query(ctx, `
		SELECT COALESCE(a.hostname,'—'), COALESCE(i.kind,''), COALESCE(i.name,''), COALESCE(i.command,''),
		       COALESCE(i.location,''), COALESCE(i.user_context,'')
		FROM inventory_startup_items i
		JOIN agents a ON a.id=i.agent_id
		WHERE ($1='' OR a.tenant_id=$1::uuid)
		  AND ($2='' OR a.branch_id=$2::uuid)
		ORDER BY a.hostname, i.name
		LIMIT 10000`, tenantID, strings.TrimSpace(p.BranchID))
	if err != nil {
		return rows, nil
	}
	defer q.Close()
	for q.Next() {
		var host, kind, name, cmd, loc, user string
		if q.Scan(&host, &kind, &name, &cmd, &loc, &user) != nil {
			continue
		}
		rows = append(rows, []string{host, kind, name, cmd, loc, user})
	}
	return rows, q.Err()
}

func registryInventoryRows(ctx context.Context, db *pgxpool.Pool, tenantID string, p Params) ([][]string, error) {
	rows := [][]string{{"hostname", "hive", "path", "name", "value_text"}}
	q, err := db.Query(ctx, `
		SELECT COALESCE(a.hostname,'—'), COALESCE(r.hive,''), COALESCE(r.path,''),
		       COALESCE(r.name,''), COALESCE(r.value_text,'')
		FROM inventory_registry_entries r
		JOIN agents a ON a.id=r.agent_id
		WHERE ($1='' OR a.tenant_id=$1::uuid)
		  AND ($2='' OR a.branch_id=$2::uuid)
		ORDER BY a.hostname, r.path
		LIMIT 10000`, tenantID, strings.TrimSpace(p.BranchID))
	if err != nil {
		return rows, nil
	}
	defer q.Close()
	for q.Next() {
		var host, hive, path, name, data string
		if q.Scan(&host, &hive, &path, &name, &data) != nil {
			continue
		}
		rows = append(rows, []string{host, hive, path, name, data})
	}
	return rows, q.Err()
}

func screenshotSummaryRows(ctx context.Context, db *pgxpool.Pool, tenantID string, p Params) ([][]string, error) {
	from, to := p.Window(30)
	rows := [][]string{{"day", "hostname", "account", "count"}}
	q, err := db.Query(ctx, `
		SELECT date_trunc('day', s.taken_at)::date::text, COALESCE(a.hostname,'—'),
		       COALESCE(s.account,''), COUNT(*)::text
		FROM activity_screenshots s
		LEFT JOIN agents a ON a.id=s.agent_id
		WHERE s.taken_at >= $2 AND s.taken_at <= $3
		  AND ($1='' OR s.tenant_id=$1::uuid)
		  AND ($4='' OR a.branch_id=$4::uuid)
		GROUP BY 1, 2, 3
		ORDER BY 1 DESC, 4 DESC
		LIMIT 5000`, tenantID, from, to, strings.TrimSpace(p.BranchID))
	if err != nil {
		return rows, nil
	}
	defer q.Close()
	for q.Next() {
		var day, host, acct, cnt string
		if q.Scan(&day, &host, &acct, &cnt) != nil {
			continue
		}
		rows = append(rows, []string{day, host, acct, cnt})
	}
	return rows, q.Err()
}

func hdBroadcastsRows(ctx context.Context, db *pgxpool.Pool, tenantID string, p Params) ([][]string, error) {
	from, to := p.Window(90)
	rows := [][]string{{"created_at", "message", "acks", "tenant"}}
	q, err := db.Query(ctx, `
		SELECT b.created_at::text, left(COALESCE(b.message,''), 200),
		       (SELECT COUNT(*) FROM hd_broadcast_acks a WHERE a.broadcast_id=b.id)::text,
		       COALESCE(t.name,'—')
		FROM hd_broadcasts b
		LEFT JOIN tenants t ON t.id=b.tenant_id
		WHERE b.created_at >= $2 AND b.created_at <= $3
		  AND ($1='' OR b.tenant_id=$1::uuid)
		ORDER BY b.created_at DESC LIMIT 2000`, tenantID, from, to)
	if err != nil {
		return rows, nil
	}
	defer q.Close()
	for q.Next() {
		var at, msg, acks, tenant string
		if q.Scan(&at, &msg, &acks, &tenant) != nil {
			continue
		}
		rows = append(rows, []string{at, msg, acks, tenant})
	}
	return rows, q.Err()
}

func hdChatSummaryRows(ctx context.Context, db *pgxpool.Pool, tenantID string, p Params) ([][]string, error) {
	from, to := p.Window(30)
	rows := [][]string{{"created_at", "thread_id", "messages", "ticket_id"}}
	q, err := db.Query(ctx, `
		SELECT th.created_at::text, th.id::text,
		       (SELECT COUNT(*) FROM hd_chat_messages m WHERE m.thread_id=th.id
		         AND m.created_at >= $2 AND m.created_at <= $3)::text,
		       COALESCE(th.ticket_id::text,'')
		FROM hd_chat_threads th
		WHERE ($1='' OR th.tenant_id=$1::uuid)
		ORDER BY th.created_at DESC LIMIT 2000`, tenantID, from, to)
	if err != nil {
		return rows, nil
	}
	defer q.Close()
	for q.Next() {
		var at, tid, msgs, ticket string
		if q.Scan(&at, &tid, &msgs, &ticket) != nil {
			continue
		}
		rows = append(rows, []string{at, tid, msgs, ticket})
	}
	return rows, q.Err()
}

func mobileMDMSummaryRows(ctx context.Context, db *pgxpool.Pool, tenantID string, _ Params) ([][]string, error) {
	rows := [][]string{{"device_id", "platform", "model", "os", "agent_version", "last_seen"}}
	q, err := db.Query(ctx, `
		SELECT device_id, platform, COALESCE(model,''), COALESCE(os_version,''),
		       COALESCE(agent_version,''), COALESCE(last_seen_at::text,'')
		FROM mobile_devices
		WHERE ($1='' OR tenant_id=$1::uuid)
		ORDER BY last_seen_at DESC NULLS LAST
		LIMIT 5000`, tenantID)
	if err != nil {
		return rows, nil
	}
	defer q.Close()
	for q.Next() {
		var id, plat, model, os, ver, seen string
		if q.Scan(&id, &plat, &model, &os, &ver, &seen) != nil {
			continue
		}
		rows = append(rows, []string{id, plat, model, os, ver, seen})
	}
	return rows, q.Err()
}

func agentRolloutsRows(ctx context.Context, db *pgxpool.Pool, _ string, _ Params) ([][]string, error) {
	rows := [][]string{{"created_at", "stage", "status", "target_percent", "progress"}}
	q, err := db.Query(ctx, `
		SELECT r.created_at::text, r.stage, r.status, r.target_percent::text,
		       (SELECT COUNT(*) FILTER (WHERE res.status='succeeded') FROM agent_rollout_results res WHERE res.rollout_id=r.id)::text
		       || '/' ||
		       (SELECT COUNT(*) FROM agent_rollout_results res WHERE res.rollout_id=r.id)::text
		FROM agent_rollouts r
		ORDER BY r.created_at DESC LIMIT 500`)
	if err != nil {
		return rows, nil
	}
	defer q.Close()
	for q.Next() {
		var at, stage, st, pct, prog string
		if q.Scan(&at, &stage, &st, &pct, &prog) != nil {
			continue
		}
		rows = append(rows, []string{at, stage, st, pct, prog})
	}
	return rows, q.Err()
}

func checkFailuresRows(ctx context.Context, db *pgxpool.Pool, tenantID string, p Params) ([][]string, error) {
	from, to := p.Window(14)
	rows := [][]string{{"observed_at", "device", "check", "kind", "message", "latency_ms"}}
	q, err := db.Query(ctx, `
		SELECT r.observed_at::text,
		       COALESCE(NULLIF(d.hostname,''), host(d.ip)),
		       c.kind, c.kind,
		       COALESCE(r.message,''), COALESCE(r.latency_ms::text,'')
		FROM network_check_results r
		JOIN network_checks c ON c.id=r.check_id
		JOIN network_devices d ON d.id=c.device_id
		JOIN network_sites s ON s.id=d.site_id
		WHERE r.ok = false
		  AND r.observed_at >= $2 AND r.observed_at <= $3
		  AND ($1='' OR s.tenant_id=$1::uuid)
		  AND ($4='' OR s.branch_id=$4::uuid)
		ORDER BY r.observed_at DESC LIMIT 10000`, tenantID, from, to, strings.TrimSpace(p.BranchID))
	if err != nil {
		return rows, nil
	}
	defer q.Close()
	for q.Next() {
		var at, dev, name, kind, msg, lat string
		if q.Scan(&at, &dev, &name, &kind, &msg, &lat) != nil {
			continue
		}
		rows = append(rows, []string{at, dev, name, kind, msg, lat})
	}
	return rows, q.Err()
}

func msiCatalogRows(ctx context.Context, db *pgxpool.Pool, tenantID string, _ Params) ([][]string, error) {
	rows := [][]string{{"pkg_name", "display_name", "version", "enabled", "created_at"}}
	q, err := db.Query(ctx, `
		SELECT COALESCE(pkg_name,''), COALESCE(display_name,''), COALESCE(version,''),
		       enabled::text, created_at::text
		FROM msi_catalog
		WHERE ($1='' OR tenant_id=$1::uuid OR tenant_id IS NULL)
		ORDER BY pkg_name LIMIT 5000`, tenantID)
	if err != nil {
		return rows, nil
	}
	defer q.Close()
	for q.Next() {
		var name, disp, ver, en, at string
		if q.Scan(&name, &disp, &ver, &en, &at) != nil {
			continue
		}
		rows = append(rows, []string{name, disp, ver, en, at})
	}
	return rows, q.Err()
}

func offlineScansRows(ctx context.Context, db *pgxpool.Pool, tenantID string, _ Params) ([][]string, error) {
	rows := [][]string{{"created_at", "source_host", "status", "imported_at"}}
	q, err := db.Query(ctx, `
		SELECT created_at::text, COALESCE(source_host,''), COALESCE(status,''), COALESCE(imported_at::text,'')
		FROM offline_scan_sessions
		WHERE ($1='' OR tenant_id=$1::uuid OR tenant_id IS NULL)
		ORDER BY created_at DESC LIMIT 2000`, tenantID)
	if err != nil {
		return rows, nil
	}
	defer q.Close()
	for q.Next() {
		var at, host, st, imp string
		if q.Scan(&at, &host, &st, &imp) != nil {
			continue
		}
		rows = append(rows, []string{at, host, st, imp})
	}
	return rows, q.Err()
}

func remoteSessionsRows(ctx context.Context, db *pgxpool.Pool, tenantID string, p Params) ([][]string, error) {
	from, to := p.Window(30)
	rows := [][]string{{"created_at", "hostname", "status", "view_only", "ended_at"}}
	q, err := db.Query(ctx, `
		SELECT s.created_at::text, COALESCE(a.hostname,'—'), COALESCE(s.status,''),
		       s.view_only::text, COALESCE(s.ended_at::text,'')
		FROM remote_sessions s
		JOIN agents a ON a.id=s.agent_id
		WHERE s.created_at >= $2 AND s.created_at <= $3
		  AND ($1='' OR a.tenant_id=$1::uuid)
		  AND ($4='' OR a.branch_id=$4::uuid)
		ORDER BY s.created_at DESC LIMIT 5000`, tenantID, from, to, strings.TrimSpace(p.BranchID))
	if err != nil {
		return rows, nil
	}
	defer q.Close()
	for q.Next() {
		var at, host, st, vo, end string
		if q.Scan(&at, &host, &st, &vo, &end) != nil {
			continue
		}
		rows = append(rows, []string{at, host, st, vo, end})
	}
	return rows, q.Err()
}

func imMessagesRows(ctx context.Context, db *pgxpool.Pool, tenantID string, p Params) ([][]string, error) {
	from, to := p.Window(30)
	rows := [][]string{{"created_at", "hostname", "direction", "body"}}
	q, err := db.Query(ctx, `
		SELECT m.created_at::text, COALESCE(a.hostname,'—'), COALESCE(m.direction,''),
		       left(COALESCE(m.body,''), 200)
		FROM hd_tray_im_messages m
		JOIN agents a ON a.id=m.agent_id
		WHERE m.created_at >= $2 AND m.created_at <= $3
		  AND ($1='' OR a.tenant_id=$1::uuid)
		ORDER BY m.created_at DESC LIMIT 5000`, tenantID, from, to)
	if err != nil {
		return rows, nil
	}
	defer q.Close()
	for q.Next() {
		var at, host, dir, body string
		if q.Scan(&at, &host, &dir, &body) != nil {
			continue
		}
		rows = append(rows, []string{at, host, dir, body})
	}
	return rows, q.Err()
}

func mapDevicesByGroupRows(ctx context.Context, db *pgxpool.Pool, tenantID string, p Params) ([][]string, error) {
	rows := [][]string{{"map", "device", "ip", "device_type", "status", "group"}}
	q, err := db.Query(ctx, `
		SELECT COALESCE(m.name,'—'),
		       COALESCE(NULLIF(d.hostname,''), host(d.ip)),
		       host(d.ip), COALESCE(d.device_type,''), COALESCE(d.status,''),
		       CASE
		         WHEN lower(d.device_type) LIKE '%switch%' THEN 'Switch'
		         WHEN lower(d.device_type) LIKE '%router%' OR lower(d.device_type) LIKE '%firewall%' THEN 'Firewall'
		         WHEN lower(d.device_type) LIKE '%printer%' THEN 'Printer'
		         WHEN lower(d.device_type) LIKE '%nas%' OR lower(d.device_type) LIKE '%storage%' THEN 'NAS'
		         ELSE COALESCE(NULLIF(d.device_type,''),'Other')
		       END
		FROM network_map_members mm
		JOIN network_maps m ON m.id=mm.map_id
		JOIN network_devices d ON d.id=mm.device_id
		WHERE ($1='' OR m.tenant_id=$1::uuid)
		  AND ($2='' OR m.id=$2::uuid)
		ORDER BY m.name, 6, d.hostname
		LIMIT 10000`, tenantID, strings.TrimSpace(p.NetworkMapID))
	if err != nil {
		return rows, nil
	}
	defer q.Close()
	for q.Next() {
		var mapName, dev, ip, dtype, st, grp string
		if q.Scan(&mapName, &dev, &ip, &dtype, &st, &grp) != nil {
			continue
		}
		rows = append(rows, []string{mapName, dev, ip, dtype, st, grp})
	}
	return rows, q.Err()
}
