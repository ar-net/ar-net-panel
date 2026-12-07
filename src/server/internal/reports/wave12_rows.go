package reports

import (
	"context"
	"strings"

	"github.com/jackc/pgx/v5/pgxpool"
)

func assetAttributesRows(ctx context.Context, db *pgxpool.Pool, tenantID string, p Params) ([][]string, error) {
	rows := [][]string{{"tag", "name", "type", "attributes_json"}}
	q, err := db.Query(ctx, `
		SELECT COALESCE(a.tag,''), a.name, COALESCE(t.name,''), COALESCE(a.attributes::text,'{}')
		FROM assets a
		LEFT JOIN asset_types t ON t.id=a.type_id
		WHERE ($1='' OR a.tenant_id=$1::uuid)
		  AND ($2='' OR a.branch_id=$2::uuid)
		  AND a.attributes <> '{}'::jsonb
		ORDER BY a.name LIMIT 5000`, tenantID, strings.TrimSpace(p.BranchID))
	if err != nil {
		return rows, nil
	}
	defer q.Close()
	for q.Next() {
		var tag, name, typ, attrs string
		if q.Scan(&tag, &name, &typ, &attrs) != nil {
			continue
		}
		rows = append(rows, []string{tag, name, typ, attrs})
	}
	return rows, q.Err()
}

func assetTypesCatalogRows(ctx context.Context, db *pgxpool.Pool, tenantID string, _ Params) ([][]string, error) {
	rows := [][]string{{"type", "attr_key", "attr_label", "data_type", "required"}}
	q, err := db.Query(ctx, `
		SELECT t.name, COALESCE(a.key,''), COALESCE(a.label,''), COALESCE(a.data_type,''), COALESCE(a.required::text,'false')
		FROM asset_types t
		LEFT JOIN asset_type_attributes a ON a.type_id=t.id
		WHERE ($1='' OR t.tenant_id=$1::uuid OR t.tenant_id IS NULL)
		ORDER BY t.name, a.sort_order, a.key
		LIMIT 5000`, tenantID)
	if err != nil {
		return rows, nil
	}
	defer q.Close()
	for q.Next() {
		var typ, key, label, dtype, req string
		if q.Scan(&typ, &key, &label, &dtype, &req) != nil {
			continue
		}
		rows = append(rows, []string{typ, key, label, dtype, req})
	}
	return rows, q.Err()
}

func hdCustomFieldsRows(ctx context.Context, db *pgxpool.Pool, tenantID string, p Params) ([][]string, error) {
	from, to := p.Window(90)
	rows := [][]string{{"ticket", "subject", "field", "value", "updated_at"}}
	q, err := db.Query(ctx, `
		SELECT t.id::text, COALESCE(t.subject,''), COALESCE(d.label, d.field_key),
		       COALESCE(v.value_text,''), COALESCE(v.updated_at::text,'')
		FROM hd_ticket_field_values v
		JOIN hd_ticket_field_defs d ON d.id=v.field_id
		JOIN hd_tickets t ON t.id=v.ticket_id
		WHERE COALESCE(v.updated_at, t.created_at) >= $2 AND COALESCE(v.updated_at, t.created_at) <= $3
		  AND ($1='' OR t.tenant_id=$1::uuid OR d.tenant_id=$1::uuid OR d.tenant_id IS NULL)
		ORDER BY v.updated_at DESC NULLS LAST
		LIMIT 5000`, tenantID, from, to)
	if err != nil {
		return rows, nil
	}
	defer q.Close()
	for q.Next() {
		var tid, subj, field, val, at string
		if q.Scan(&tid, &subj, &field, &val, &at) != nil {
			continue
		}
		rows = append(rows, []string{tid, subj, field, val, at})
	}
	return rows, q.Err()
}

func wingetCommandsRows(ctx context.Context, db *pgxpool.Pool, tenantID string, p Params) ([][]string, error) {
	from, to := p.Window(30)
	rows := [][]string{{"created_at", "hostname", "status", "package_id", "result"}}
	q, err := db.Query(ctx, `
		SELECT c.created_at::text, COALESCE(a.hostname,'—'), COALESCE(c.status,''),
		       COALESCE(c.payload->>'package_id',''),
		       left(COALESCE(c.result->>'error', c.result->>'message', c.result::text, ''), 120)
		FROM commands c
		JOIN agents a ON a.id=c.agent_id
		WHERE c.type='winget_upgrade'
		  AND c.created_at >= $2 AND c.created_at <= $3
		  AND ($1='' OR a.tenant_id=$1::uuid)
		  AND ($4='' OR a.branch_id=$4::uuid)
		ORDER BY c.created_at DESC LIMIT 5000`, tenantID, from, to, strings.TrimSpace(p.BranchID))
	if err != nil {
		return rows, nil
	}
	defer q.Close()
	for q.Next() {
		var at, host, st, pkg, res string
		if q.Scan(&at, &host, &st, &pkg, &res) != nil {
			continue
		}
		rows = append(rows, []string{at, host, st, pkg, res})
	}
	return rows, q.Err()
}

func trapOidDetailRows(ctx context.Context, db *pgxpool.Pool, tenantID string, p Params) ([][]string, error) {
	from, to := p.Window(14)
	rows := [][]string{{"created_at", "source_ip", "protocol", "oid", "payload"}}
	q, err := db.Query(ctx, `
		SELECT created_at::text, host(source_ip), COALESCE(protocol,''), COALESCE(oid,''),
		       left(COALESCE(payload::text,''), 200)
		FROM network_trap_events
		WHERE created_at >= $2 AND created_at <= $3
		  AND ($1='' OR tenant_id=$1::uuid OR tenant_id IS NULL)
		ORDER BY created_at DESC LIMIT 10000`, tenantID, from, to)
	if err != nil {
		return rows, nil
	}
	defer q.Close()
	for q.Next() {
		var at, ip, proto, oid, payload string
		if q.Scan(&at, &ip, &proto, &oid, &payload) != nil {
			continue
		}
		rows = append(rows, []string{at, ip, proto, oid, payload})
	}
	return rows, q.Err()
}

func afterHoursAppsRows(ctx context.Context, db *pgxpool.Pool, tenantID string, p Params) ([][]string, error) {
	from, to := p.Window(14)
	rows := [][]string{{"started_at", "account", "hostname", "active_seconds", "idle_seconds"}}
	// Outside tenant business_hours (ISO DOW + start/end minutes, Europe/Warsaw). Defaults Mon–Fri 08:00–17:00.
	q, err := db.Query(ctx, `
		SELECT s.started_at::text, COALESCE(s.account,''), COALESCE(a.hostname,'—'),
		       s.active_seconds::text, s.idle_seconds::text
		FROM activity_sessions s
		LEFT JOIN agents a ON a.id=s.agent_id
		LEFT JOIN activity_policies ap ON ap.tenant_id = s.tenant_id
		WHERE s.started_at >= $2 AND s.started_at <= $3
		  AND ($1='' OR s.tenant_id=$1::uuid)
		  AND ($4='' OR a.branch_id=$4::uuid)
		  AND NOT (
		    EXTRACT(ISODOW FROM s.started_at AT TIME ZONE 'Europe/Warsaw')::int = ANY (
		      SELECT jsonb_array_elements_text(
		        COALESCE(ap.business_hours->'days', '[1,2,3,4,5]'::jsonb)
		      )::int
		    )
		    AND (
		      EXTRACT(HOUR FROM s.started_at AT TIME ZONE 'Europe/Warsaw')::int * 60
		      + EXTRACT(MINUTE FROM s.started_at AT TIME ZONE 'Europe/Warsaw')::int
		    ) >= COALESCE((ap.business_hours->>'start_min')::int, 480)
		    AND (
		      EXTRACT(HOUR FROM s.started_at AT TIME ZONE 'Europe/Warsaw')::int * 60
		      + EXTRACT(MINUTE FROM s.started_at AT TIME ZONE 'Europe/Warsaw')::int
		    ) < COALESCE((ap.business_hours->>'end_min')::int, 1020)
		  )
		ORDER BY s.started_at DESC
		LIMIT 5000`, tenantID, from, to, strings.TrimSpace(p.BranchID))
	if err != nil {
		return rows, nil
	}
	defer q.Close()
	for q.Next() {
		var at, acct, host, act, idle string
		if q.Scan(&at, &acct, &host, &act, &idle) != nil {
			continue
		}
		rows = append(rows, []string{at, acct, host, act, idle})
	}
	return rows, q.Err()
}

func softwarePatternsRows(ctx context.Context, db *pgxpool.Pool, tenantID string, _ Params) ([][]string, error) {
	rows := [][]string{{"name", "category", "publisher_regex", "product_regex"}}
	q, err := db.Query(ctx, `
		SELECT name, COALESCE(category,''), COALESCE(publisher_regex,''), COALESCE(product_regex,'')
		FROM software_patterns
		WHERE ($1='' OR tenant_id=$1::uuid OR tenant_id IS NULL)
		ORDER BY name LIMIT 5000`, tenantID)
	if err != nil {
		return rows, nil
	}
	defer q.Close()
	for q.Next() {
		var name, cat, pub, prod string
		if q.Scan(&name, &cat, &pub, &prod) != nil {
			continue
		}
		rows = append(rows, []string{name, cat, pub, prod})
	}
	return rows, q.Err()
}

func adGroupMembersRows(ctx context.Context, db *pgxpool.Pool, tenantID string, _ Params) ([][]string, error) {
	rows := [][]string{{"group", "user", "mail", "sam"}}
	q, err := db.Query(ctx, `
		SELECT COALESCE(g.name,''), COALESCE(NULLIF(u.display_name,''), u.sam),
		       COALESCE(u.mail,''), COALESCE(u.sam,'')
		FROM ad_group_members m
		JOIN ad_groups g ON g.id=m.group_id
		JOIN ad_users u ON u.id=m.user_id
		WHERE ($1='' OR g.tenant_id=$1::uuid)
		ORDER BY g.name, u.display_name
		LIMIT 10000`, tenantID)
	if err != nil {
		return rows, nil
	}
	defer q.Close()
	for q.Next() {
		var grp, user, email, sam string
		if q.Scan(&grp, &user, &email, &sam) != nil {
			continue
		}
		rows = append(rows, []string{grp, user, email, sam})
	}
	return rows, q.Err()
}

func networkSitesSummaryRows(ctx context.Context, db *pgxpool.Pool, tenantID string, p Params) ([][]string, error) {
	rows := [][]string{{"site", "devices", "up", "down", "unknown", "branch"}}
	q, err := db.Query(ctx, `
		SELECT s.name,
		       COUNT(d.id)::text,
		       COUNT(*) FILTER (WHERE d.status='up')::text,
		       COUNT(*) FILTER (WHERE d.status='down')::text,
		       COUNT(*) FILTER (WHERE d.status='unknown' OR d.status IS NULL)::text,
		       COALESCE(b.name,'—')
		FROM network_sites s
		LEFT JOIN network_devices d ON d.site_id=s.id
		LEFT JOIN branches b ON b.id=s.branch_id
		WHERE ($1='' OR s.tenant_id=$1::uuid)
		  AND ($2='' OR s.branch_id=$2::uuid)
		GROUP BY s.id, s.name, b.name
		ORDER BY s.name
		LIMIT 2000`, tenantID, strings.TrimSpace(p.BranchID))
	if err != nil {
		return rows, nil
	}
	defer q.Close()
	for q.Next() {
		var site, total, up, down, unk, branch string
		if q.Scan(&site, &total, &up, &down, &unk, &branch) != nil {
			continue
		}
		rows = append(rows, []string{site, total, up, down, unk, branch})
	}
	return rows, q.Err()
}

func licenseKeysRows(ctx context.Context, db *pgxpool.Pool, tenantID string, _ Params) ([][]string, error) {
	rows := [][]string{{"name", "seats", "has_key", "product_pattern", "tenant"}}
	q, err := db.Query(ctx, `
		SELECT l.name, l.seats::text,
		       CASE WHEN COALESCE(l.license_key,'')='' THEN 'no' ELSE 'yes' END,
		       COALESCE(l.product_pattern,''), COALESCE(t.name,'—')
		FROM software_licenses l
		LEFT JOIN tenants t ON t.id=l.tenant_id
		WHERE ($1='' OR l.tenant_id=$1::uuid)
		ORDER BY l.name LIMIT 5000`, tenantID)
	if err != nil {
		return rows, nil
	}
	defer q.Close()
	for q.Next() {
		var name, seats, has, pat, tenant string
		if q.Scan(&name, &seats, &has, &pat, &tenant) != nil {
			continue
		}
		rows = append(rows, []string{name, seats, has, pat, tenant})
	}
	return rows, q.Err()
}
