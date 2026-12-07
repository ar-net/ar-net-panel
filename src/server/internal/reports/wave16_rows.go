package reports

import (
	"context"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5/pgxpool"
)

func businessHoursConfigRows(ctx context.Context, db *pgxpool.Pool, tenantID string, _ Params) ([][]string, error) {
	rows := [][]string{{"tenant", "days", "start_min", "end_min", "window"}}
	q, err := db.Query(ctx, `
		SELECT COALESCE(t.name,'—'),
		       COALESCE(ap.business_hours->'days','[1,2,3,4,5]'::jsonb)::text,
		       COALESCE((ap.business_hours->>'start_min')::int, 480)::text,
		       COALESCE((ap.business_hours->>'end_min')::int, 1020)::text,
		       lpad((COALESCE((ap.business_hours->>'start_min')::int,480)/60)::text,2,'0') || ':' ||
		       lpad((COALESCE((ap.business_hours->>'start_min')::int,480)%60)::text,2,'0') || '-' ||
		       lpad((COALESCE((ap.business_hours->>'end_min')::int,1020)/60)::text,2,'0') || ':' ||
		       lpad((COALESCE((ap.business_hours->>'end_min')::int,1020)%60)::text,2,'0')
		FROM activity_policies ap
		LEFT JOIN tenants t ON t.id = ap.tenant_id
		WHERE ($1='' OR ap.tenant_id=$1::uuid)
		ORDER BY t.name
		LIMIT 5000`, tenantID)
	if err != nil {
		return rows, nil
	}
	defer q.Close()
	for q.Next() {
		var tenant, days, start, end, window string
		if q.Scan(&tenant, &days, &start, &end, &window) != nil {
			continue
		}
		rows = append(rows, []string{tenant, days, start, end, window})
	}
	return rows, q.Err()
}

func wingetUpgradesDueRows(ctx context.Context, db *pgxpool.Pool, tenantID string, p Params) ([][]string, error) {
	from, to := p.Window(90)
	rows := [][]string{{"hostname", "package_id", "name", "version", "available", "source", "scanned_at"}}
	q, err := db.Query(ctx, `
		SELECT a.hostname, w.package_id, w.name, w.version, COALESCE(w.available_version,''),
		       COALESCE(w.source,''), w.scanned_at::text
		FROM inventory_winget_packages w
		JOIN agents a ON a.id = w.agent_id
		WHERE w.upgrade_available = true
		  AND ($1='' OR w.tenant_id=$1::uuid OR a.tenant_id=$1::uuid)
		  AND w.scanned_at >= $2 AND w.scanned_at <= $3
		ORDER BY a.hostname, w.name
		LIMIT 20000`, tenantID, from, to)
	if err != nil {
		return rows, nil
	}
	defer q.Close()
	for q.Next() {
		var host, pkg, name, ver, avail, source, scanned string
		if q.Scan(&host, &pkg, &name, &ver, &avail, &source, &scanned) != nil {
			continue
		}
		rows = append(rows, []string{host, pkg, name, ver, avail, source, scanned})
	}
	return rows, q.Err()
}

func smtpServerStatusRows(ctx context.Context, db *pgxpool.Pool, _ string, _ Params) ([][]string, error) {
	rows := [][]string{{"enabled", "host", "port", "from_addr", "tls", "username", "has_password", "default_channel"}}
	var enabled, tlsOn, hasPass bool
	var host, fromAddr, username, chID string
	var port int
	err := db.QueryRow(ctx, `
		SELECT enabled, COALESCE(host,''), COALESCE(port,0), COALESCE(from_addr,''),
		       COALESCE(tls,true), COALESCE(username,''),
		       (password_enc IS NOT NULL AND length(password_enc) > 0),
		       COALESCE(default_channel_id::text,'')
		FROM server_smtp_settings WHERE id=1`).Scan(
		&enabled, &host, &port, &fromAddr, &tlsOn, &username, &hasPass, &chID)
	if err != nil {
		rows = append(rows, []string{"false", "", "0", "", "true", "", "no", ""})
		return rows, nil
	}
	en, pass, tls := "false", "no", "false"
	if enabled {
		en = "true"
	}
	if hasPass {
		pass = "yes"
	}
	if tlsOn {
		tls = "true"
	}
	rows = append(rows, []string{en, host, fmt.Sprintf("%d", port), fromAddr, tls, username, pass, chID})
	return rows, nil
}

func trapOidLabeledRows(ctx context.Context, db *pgxpool.Pool, tenantID string, p Params) ([][]string, error) {
	from, to := p.Window(30)
	labels := map[string]string{}
	lq, err := db.Query(ctx, `
		WITH RECURSIVE flat AS (
		  SELECT e->>'name' AS label, e->>'oid' AS oid, e->'children' AS children
		  FROM network_mibs m
		  CROSS JOIN LATERAL jsonb_array_elements(
		    CASE WHEN jsonb_typeof(m.oid_tree)='array' THEN m.oid_tree ELSE '[]'::jsonb END
		  ) e
		  WHERE ($1='' OR m.tenant_id=$1::uuid OR m.tenant_id IS NULL)
		  UNION ALL
		  SELECT c->>'name', c->>'oid', c->'children'
		  FROM flat f
		  CROSS JOIN LATERAL jsonb_array_elements(
		    CASE WHEN jsonb_typeof(f.children)='array' THEN f.children ELSE '[]'::jsonb END
		  ) c
		)
		SELECT oid, label FROM flat WHERE COALESCE(oid,'') <> '' LIMIT 20000`, tenantID)
	if err == nil {
		defer lq.Close()
		for lq.Next() {
			var oid, label string
			if lq.Scan(&oid, &label) != nil {
				continue
			}
			if oid != "" && label != "" {
				if _, ok := labels[oid]; !ok {
					labels[oid] = label
				}
			}
		}
	}
	rows := [][]string{{"created_at", "source_ip", "protocol", "oid", "oid_label", "payload"}}
	q, err := db.Query(ctx, `
		SELECT created_at::text, host(source_ip), COALESCE(protocol,''), COALESCE(oid,''),
		       COALESCE(payload::text,'{}')
		FROM network_trap_events
		WHERE created_at >= $2 AND created_at <= $3
		  AND ($1='' OR tenant_id=$1::uuid)
		ORDER BY created_at DESC
		LIMIT 5000`, tenantID, from, to)
	if err != nil {
		return rows, nil
	}
	defer q.Close()
	for q.Next() {
		var at, ip, proto, oid, payload string
		if q.Scan(&at, &ip, &proto, &oid, &payload) != nil {
			continue
		}
		label := labels[oid]
		if len(payload) > 200 {
			payload = payload[:200]
		}
		rows = append(rows, []string{at, ip, proto, oid, label, strings.TrimSpace(payload)})
	}
	return rows, q.Err()
}
