package reports

import (
	"context"
	"strings"

	"github.com/jackc/pgx/v5/pgxpool"
)

func remoteFileTransfersRows(ctx context.Context, db *pgxpool.Pool, tenantID string, p Params) ([][]string, error) {
	from, to := p.Window(30)
	rows := [][]string{{"created_at", "hostname", "direction", "filename", "size_bytes", "status"}}
	q, err := db.Query(ctx, `
		SELECT t.created_at::text, COALESCE(a.hostname,'—'), t.direction, t.filename,
		       t.size_bytes::text, t.status
		FROM remote_file_transfers t
		JOIN remote_sessions s ON s.id=t.session_id
		JOIN agents a ON a.id=s.agent_id
		WHERE t.created_at >= $2 AND t.created_at <= $3
		  AND ($1='' OR a.tenant_id=$1::uuid)
		ORDER BY t.created_at DESC LIMIT 5000`, tenantID, from, to)
	if err != nil {
		return rows, nil
	}
	defer q.Close()
	for q.Next() {
		var at, host, dir, name, size, st string
		if q.Scan(&at, &host, &dir, &name, &size, &st) != nil {
			continue
		}
		rows = append(rows, []string{at, host, dir, name, size, st})
	}
	return rows, q.Err()
}

func hdBroadcastGapsRows(ctx context.Context, db *pgxpool.Pool, tenantID string, p Params) ([][]string, error) {
	from, to := p.Window(90)
	rows := [][]string{{"created_at", "message", "delivered", "acked", "gap"}}
	q, err := db.Query(ctx, `
		SELECT b.created_at::text, left(COALESCE(b.message,''), 120),
		       (SELECT COUNT(*) FROM hd_broadcast_deliveries d WHERE d.broadcast_id=b.id)::text,
		       (SELECT COUNT(*) FROM hd_broadcast_acks a WHERE a.broadcast_id=b.id)::text,
		       GREATEST(0,
		         (SELECT COUNT(*) FROM hd_broadcast_deliveries d WHERE d.broadcast_id=b.id) -
		         (SELECT COUNT(*) FROM hd_broadcast_acks a WHERE a.broadcast_id=b.id)
		       )::text
		FROM hd_broadcasts b
		WHERE b.created_at >= $2 AND b.created_at <= $3
		  AND ($1='' OR b.tenant_id=$1::uuid)
		ORDER BY b.created_at DESC LIMIT 2000`, tenantID, from, to)
	if err != nil {
		return rows, nil
	}
	defer q.Close()
	for q.Next() {
		var at, msg, del, ack, gap string
		if q.Scan(&at, &msg, &del, &ack, &gap) != nil {
			continue
		}
		rows = append(rows, []string{at, msg, del, ack, gap})
	}
	return rows, q.Err()
}

func hdTimeLogRows(ctx context.Context, db *pgxpool.Pool, tenantID string, p Params) ([][]string, error) {
	from, to := p.Window(90)
	rows := [][]string{{"created_at", "ticket", "subject", "kind", "minutes", "body"}}
	q, err := db.Query(ctx, `
		SELECT e.created_at::text, t.number::text, COALESCE(t.subject,''), e.kind,
		       e.time_spent_min::text, left(COALESCE(e.body,''), 120)
		FROM hd_ticket_events e
		JOIN hd_tickets t ON t.id=e.ticket_id
		WHERE e.time_spent_min > 0
		  AND e.created_at >= $2 AND e.created_at <= $3
		  AND ($1='' OR t.tenant_id=$1::uuid)
		ORDER BY e.created_at DESC LIMIT 5000`, tenantID, from, to)
	if err != nil {
		return rows, nil
	}
	defer q.Close()
	for q.Next() {
		var at, num, subj, kind, mins, body string
		if q.Scan(&at, &num, &subj, &kind, &mins, &body) != nil {
			continue
		}
		rows = append(rows, []string{at, num, subj, kind, mins, body})
	}
	return rows, q.Err()
}

func hdCategoryBacklogRows(ctx context.Context, db *pgxpool.Pool, tenantID string, _ Params) ([][]string, error) {
	rows := [][]string{{"category", "status", "count"}}
	q, err := db.Query(ctx, `
		SELECT COALESCE(c.name,'(bez kategorii)'), t.status, COUNT(*)::text
		FROM hd_tickets t
		LEFT JOIN hd_ticket_categories c ON c.id=t.category_id
		WHERE t.status IN ('open','pending','on_hold')
		  AND ($1='' OR t.tenant_id=$1::uuid)
		GROUP BY 1, 2
		ORDER BY 3 DESC, 1
		LIMIT 2000`, tenantID)
	if err != nil {
		return rows, nil
	}
	defer q.Close()
	for q.Next() {
		var cat, st, cnt string
		if q.Scan(&cat, &st, &cnt) != nil {
			continue
		}
		rows = append(rows, []string{cat, st, cnt})
	}
	return rows, q.Err()
}

func hdSubstitutionsRows(ctx context.Context, db *pgxpool.Pool, tenantID string, _ Params) ([][]string, error) {
	rows := [][]string{{"assignee", "substitute", "starts_at", "ends_at"}}
	q, err := db.Query(ctx, `
		SELECT COALESCE(u1.email,''), COALESCE(u2.email,''),
		       s.starts_at::text, COALESCE(s.ends_at::text,'')
		FROM hd_ticket_substitutions s
		JOIN users u1 ON u1.id=s.user_id
		JOIN users u2 ON u2.id=s.substitute_user_id
		WHERE ($1='' OR s.tenant_id=$1::uuid)
		ORDER BY s.starts_at DESC LIMIT 2000`, tenantID)
	if err != nil {
		return rows, nil
	}
	defer q.Close()
	for q.Next() {
		var a, b, from, to string
		if q.Scan(&a, &b, &from, &to) != nil {
			continue
		}
		rows = append(rows, []string{a, b, from, to})
	}
	return rows, q.Err()
}

func assetByTypeRows(ctx context.Context, db *pgxpool.Pool, tenantID string, p Params) ([][]string, error) {
	rows := [][]string{{"type", "count", "sample_tags"}}
	q, err := db.Query(ctx, `
		SELECT COALESCE(t.name,'(bez typu)'), COUNT(*)::text,
		       string_agg(NULLIF(a.tag,''), ', ' ORDER BY a.tag)
		FROM assets a
		LEFT JOIN asset_types t ON t.id=a.type_id
		WHERE ($1='' OR a.tenant_id=$1::uuid)
		  AND ($2='' OR a.branch_id=$2::uuid)
		GROUP BY 1
		ORDER BY 2 DESC
		LIMIT 500`, tenantID, strings.TrimSpace(p.BranchID))
	if err != nil {
		return rows, nil
	}
	defer q.Close()
	for q.Next() {
		var typ, cnt, tags string
		if q.Scan(&typ, &cnt, &tags) != nil {
			continue
		}
		if len(tags) > 200 {
			tags = tags[:200] + "…"
		}
		rows = append(rows, []string{typ, cnt, tags})
	}
	return rows, q.Err()
}

func mobileBarcodeScansRows(ctx context.Context, db *pgxpool.Pool, tenantID string, p Params) ([][]string, error) {
	from, to := p.Window(90)
	rows := [][]string{{"match_status", "count", "matched"}}
	q, err := db.Query(ctx, `
		SELECT COALESCE(match_status,''), COUNT(*)::text,
		       COUNT(matched_asset_id)::text
		FROM mobile_inventory_scans
		WHERE created_at >= $2 AND created_at <= $3
		  AND ($1='' OR tenant_id=$1::uuid)
		GROUP BY 1
		ORDER BY 2 DESC
		LIMIT 100`, tenantID, from, to)
	if err != nil {
		return rows, nil
	}
	defer q.Close()
	for q.Next() {
		var st, cnt, matched string
		if q.Scan(&st, &cnt, &matched) != nil {
			continue
		}
		rows = append(rows, []string{st, cnt, matched})
	}
	return rows, q.Err()
}

func systemErrorsSummaryRows(ctx context.Context, db *pgxpool.Pool, tenantID string, p Params) ([][]string, error) {
	from, to := p.Window(14)
	rows := [][]string{{"hostname", "log_name", "level", "count", "last_seen"}}
	q, err := db.Query(ctx, `
		SELECT COALESCE(a.hostname,'—'), COALESCE(se.log_name,''), COALESCE(se.level,''),
		       COUNT(*)::text, MAX(se.time_created)::text
		FROM system_errors se
		JOIN agents a ON a.id=se.agent_id
		WHERE se.time_created >= $2 AND se.time_created <= $3
		  AND ($1='' OR a.tenant_id=$1::uuid)
		  AND ($4='' OR a.branch_id=$4::uuid)
		GROUP BY 1, 2, 3
		ORDER BY 4 DESC
		LIMIT 5000`, tenantID, from, to, strings.TrimSpace(p.BranchID))
	if err != nil {
		return rows, nil
	}
	defer q.Close()
	for q.Next() {
		var host, log, level, cnt, last string
		if q.Scan(&host, &log, &level, &cnt, &last) != nil {
			continue
		}
		rows = append(rows, []string{host, log, level, cnt, last})
	}
	return rows, q.Err()
}

func commandsOpsSummaryRows(ctx context.Context, db *pgxpool.Pool, tenantID string, p Params) ([][]string, error) {
	from, to := p.Window(30)
	rows := [][]string{{"type", "status", "count"}}
	q, err := db.Query(ctx, `
		SELECT c.type, c.status, COUNT(*)::text
		FROM commands c
		JOIN agents a ON a.id=c.agent_id
		WHERE c.created_at >= $2 AND c.created_at <= $3
		  AND ($1='' OR a.tenant_id=$1::uuid)
		  AND c.type IN ('winget_upgrade','file_distribute','run_script','reboot_host','apply_local_policy','deploy_msi')
		GROUP BY 1, 2
		ORDER BY 1, 2
		LIMIT 500`, tenantID, from, to)
	if err != nil {
		return rows, nil
	}
	defer q.Close()
	for q.Next() {
		var typ, st, cnt string
		if q.Scan(&typ, &st, &cnt) != nil {
			continue
		}
		rows = append(rows, []string{typ, st, cnt})
	}
	return rows, q.Err()
}

func bandwidthByProcessRows(ctx context.Context, db *pgxpool.Pool, tenantID string, p Params) ([][]string, error) {
	from, to := p.Window(14)
	rows := [][]string{{"day", "hostname", "process", "internet_mb", "local_mb"}}
	q, err := db.Query(ctx, `
		SELECT p.day::text, COALESCE(a.hostname,'—'), COALESCE(NULLIF(p.name,''), p.pid::text),
		       ROUND((p.bytes_in_internet + p.bytes_out_internet)/1048576.0, 2)::text,
		       ROUND((p.bytes_in_local + p.bytes_out_local)/1048576.0, 2)::text
		FROM activity_bandwidth_processes p
		LEFT JOIN agents a ON a.id=p.agent_id
		WHERE p.day >= $2::date AND p.day <= $3::date
		  AND ($1='' OR p.tenant_id=$1::uuid)
		  AND ($4='' OR a.branch_id=$4::uuid)
		ORDER BY p.day DESC, (p.bytes_in_internet + p.bytes_out_internet) DESC
		LIMIT 5000`, tenantID, from.Format("2006-01-02"), to.Format("2006-01-02"), strings.TrimSpace(p.BranchID))
	if err != nil {
		return rows, nil
	}
	defer q.Close()
	for q.Next() {
		var day, host, proc, inet, loc string
		if q.Scan(&day, &host, &proc, &inet, &loc) != nil {
			continue
		}
		rows = append(rows, []string{day, host, proc, inet, loc})
	}
	return rows, q.Err()
}

func alertActionLogRows(ctx context.Context, db *pgxpool.Pool, tenantID string, p Params) ([][]string, error) {
	from, to := p.Window(30)
	rows := [][]string{{"created_at", "action", "target", "success", "detail", "rule"}}
	q, err := db.Query(ctx, `
		SELECT l.created_at::text, l.action, COALESCE(l.target,''), l.success::text,
		       left(COALESCE(l.detail,''), 120), COALESCE(r.name,'')
		FROM alert_action_log l
		LEFT JOIN alert_rules r ON r.id=l.rule_id
		WHERE l.created_at >= $2 AND l.created_at <= $3
		  AND ($1='' OR l.tenant_id=$1::uuid OR l.tenant_id IS NULL)
		ORDER BY l.created_at DESC LIMIT 5000`, tenantID, from, to)
	if err != nil {
		return rows, nil
	}
	defer q.Close()
	for q.Next() {
		var at, action, target, ok, detail, rule string
		if q.Scan(&at, &action, &target, &ok, &detail, &rule) != nil {
			continue
		}
		rows = append(rows, []string{at, action, target, ok, detail, rule})
	}
	return rows, q.Err()
}

func adSyncHealthRows(ctx context.Context, db *pgxpool.Pool, tenantID string, _ Params) ([][]string, error) {
	rows := [][]string{{"name", "host", "enabled", "last_sync_at", "last_error"}}
	q, err := db.Query(ctx, `
		SELECT name, host, enabled::text, COALESCE(last_sync_at::text,''), COALESCE(last_error,'')
		FROM ad_connectors
		WHERE ($1='' OR tenant_id=$1::uuid)
		ORDER BY name LIMIT 500`, tenantID)
	if err != nil {
		return rows, nil
	}
	defer q.Close()
	for q.Next() {
		var name, host, en, sync, errMsg string
		if q.Scan(&name, &host, &en, &sync, &errMsg) != nil {
			continue
		}
		rows = append(rows, []string{name, host, en, sync, errMsg})
	}
	return rows, q.Err()
}

func dataguardDevicePolicyRows(ctx context.Context, db *pgxpool.Pool, tenantID string, p Params) ([][]string, error) {
	rows := [][]string{{"tenant", "branch", "bluetooth", "serial", "irda", "1394", "imaging", "wpd", "cd_dvd"}}
	q, err := db.Query(ctx, `
		SELECT COALESCE(t.name,'—'), COALESCE(b.name,'—'),
		       p.block_bluetooth::text, p.block_serial::text, p.block_irda::text,
		       p.block_1394::text, p.block_imaging::text, p.block_wpd::text, p.block_cd_dvd::text
		FROM dataguard_device_policies p
		JOIN tenants t ON t.id=p.tenant_id
		LEFT JOIN branches b ON b.id=p.branch_id
		WHERE ($1='' OR p.tenant_id=$1::uuid)
		  AND ($2='' OR p.branch_id=$2::uuid OR p.branch_id IS NULL)
		ORDER BY t.name, b.name
		LIMIT 2000`, tenantID, strings.TrimSpace(p.BranchID))
	if err != nil {
		return rows, nil
	}
	defer q.Close()
	for q.Next() {
		var tenant, branch, bt, ser, irda, f1394, img, wpd, cd string
		if q.Scan(&tenant, &branch, &bt, &ser, &irda, &f1394, &img, &wpd, &cd) != nil {
			continue
		}
		rows = append(rows, []string{tenant, branch, bt, ser, irda, f1394, img, wpd, cd})
	}
	return rows, q.Err()
}

func mibOidCatalogRows(ctx context.Context, db *pgxpool.Pool, tenantID string, _ Params) ([][]string, error) {
	rows := [][]string{{"mib", "oid", "label"}}
	q, err := db.Query(ctx, `
		WITH RECURSIVE flat AS (
		  SELECT m.name AS mib, e->>'name' AS label, e->>'oid' AS oid, e->'children' AS children
		  FROM network_mibs m
		  CROSS JOIN LATERAL jsonb_array_elements(CASE WHEN jsonb_typeof(m.oid_tree)='array' THEN m.oid_tree ELSE '[]'::jsonb END) e
		  WHERE ($1='' OR m.tenant_id=$1::uuid OR m.tenant_id IS NULL)
		  UNION ALL
		  SELECT f.mib, c->>'name', c->>'oid', c->'children'
		  FROM flat f
		  CROSS JOIN LATERAL jsonb_array_elements(CASE WHEN jsonb_typeof(f.children)='array' THEN f.children ELSE '[]'::jsonb END) c
		)
		SELECT mib, COALESCE(oid,''), COALESCE(label,'')
		FROM flat
		WHERE COALESCE(oid,'') <> ''
		ORDER BY mib, oid
		LIMIT 10000`, tenantID)
	if err != nil {
		return rows, nil
	}
	defer q.Close()
	for q.Next() {
		var mib, oid, label string
		if q.Scan(&mib, &oid, &label) != nil {
			continue
		}
		rows = append(rows, []string{mib, oid, label})
	}
	return rows, q.Err()
}

func auditLogExportRows(ctx context.Context, db *pgxpool.Pool, _ string, p Params) ([][]string, error) {
	from, to := p.Window(14)
	rows := [][]string{{"ts", "actor_type", "actor_id", "action", "object_type", "object_id", "result"}}
	q, err := db.Query(ctx, `
		SELECT ts::text, actor_type::text, COALESCE(actor_id,''), action,
		       COALESCE(object_type,''), COALESCE(object_id,''), result::text
		FROM audit_log
		WHERE ts >= $1 AND ts <= $2
		ORDER BY ts DESC LIMIT 10000`, from, to)
	if err != nil {
		return rows, nil
	}
	defer q.Close()
	for q.Next() {
		var ts, atype, aid, action, otype, oid, res string
		if q.Scan(&ts, &atype, &aid, &action, &otype, &oid, &res) != nil {
			continue
		}
		rows = append(rows, []string{ts, atype, aid, action, otype, oid, res})
	}
	return rows, q.Err()
}
