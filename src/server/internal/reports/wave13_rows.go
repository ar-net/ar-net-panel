package reports

import (
	"context"
	"strings"

	"github.com/jackc/pgx/v5/pgxpool"
)

func printCostSummaryRows(ctx context.Context, db *pgxpool.Pool, tenantID string, p Params) ([][]string, error) {
	from, to := p.Window(30)
	rows := [][]string{{"day", "hostname", "account", "pages", "est_cost"}}
	q, err := db.Query(ctx, `
		SELECT date_trunc('day', p.observed_at)::date::text,
		       COALESCE(a.hostname,'—'), COALESCE(p.account,''),
		       SUM(p.pages)::text,
		       ROUND(SUM(p.pages) * COALESCE((
		         SELECT ap.print_cost_per_page FROM activity_policies ap
		         WHERE ap.tenant_id=p.tenant_id LIMIT 1
		       ), 0.05)::numeric, 2)::text
		FROM activity_prints p
		LEFT JOIN agents a ON a.id=p.agent_id
		WHERE p.observed_at >= $2 AND p.observed_at <= $3
		  AND ($1='' OR p.tenant_id=$1::uuid)
		  AND ($4='' OR a.branch_id=$4::uuid)
		GROUP BY 1, 2, 3, p.tenant_id
		ORDER BY 1 DESC, 4 DESC
		LIMIT 5000`, tenantID, from, to, strings.TrimSpace(p.BranchID))
	if err != nil {
		return rows, nil
	}
	defer q.Close()
	for q.Next() {
		var day, host, acct, pages, cost string
		if q.Scan(&day, &host, &acct, &pages, &cost) != nil {
			continue
		}
		rows = append(rows, []string{day, host, acct, pages, cost})
	}
	return rows, q.Err()
}

func productivityRulesRows(ctx context.Context, db *pgxpool.Pool, tenantID string, _ Params) ([][]string, error) {
	rows := [][]string{{"category", "kind", "pattern", "tenant"}}
	q, err := db.Query(ctx, `
		SELECT COALESCE(c.name,''), r.kind, r.pattern, COALESCE(t.name,'—')
		FROM productivity_rules r
		JOIN productivity_categories c ON c.id=r.category_id
		LEFT JOIN tenants t ON t.id=r.tenant_id
		WHERE ($1='' OR r.tenant_id=$1::uuid)
		ORDER BY c.name, r.kind, r.pattern
		LIMIT 5000`, tenantID)
	if err != nil {
		return rows, nil
	}
	defer q.Close()
	for q.Next() {
		var cat, kind, pat, tenant string
		if q.Scan(&cat, &kind, &pat, &tenant) != nil {
			continue
		}
		rows = append(rows, []string{cat, kind, pat, tenant})
	}
	return rows, q.Err()
}

func mobileMDMCommandsRows(ctx context.Context, db *pgxpool.Pool, tenantID string, p Params) ([][]string, error) {
	from, to := p.Window(90)
	rows := [][]string{{"created_at", "device_id", "kind", "status", "message"}}
	q, err := db.Query(ctx, `
		SELECT c.created_at::text, COALESCE(d.device_id,''), c.kind, c.status, COALESCE(c.message,'')
		FROM mobile_device_commands c
		JOIN mobile_devices d ON d.id=c.device_id
		WHERE c.created_at >= $2 AND c.created_at <= $3
		  AND ($1='' OR c.tenant_id=$1::uuid)
		ORDER BY c.created_at DESC LIMIT 5000`, tenantID, from, to)
	if err != nil {
		return rows, nil
	}
	defer q.Close()
	for q.Next() {
		var at, dev, kind, st, msg string
		if q.Scan(&at, &dev, &kind, &st, &msg) != nil {
			continue
		}
		rows = append(rows, []string{at, dev, kind, st, msg})
	}
	return rows, q.Err()
}

func quietHoursRulesRows(ctx context.Context, db *pgxpool.Pool, tenantID string, _ Params) ([][]string, error) {
	rows := [][]string{{"name", "event_type", "enabled", "quiet_hours", "tenant"}}
	q, err := db.Query(ctx, `
		SELECT r.name, r.event_type, r.enabled::text, COALESCE(r.quiet_hours::text,'{}'),
		       COALESCE(t.name,'—')
		FROM alert_rules r
		LEFT JOIN tenants t ON t.id=r.tenant_id
		WHERE ($1='' OR r.tenant_id=$1::uuid OR r.tenant_id IS NULL)
		  AND COALESCE(r.quiet_hours,'{}'::jsonb) <> '{}'::jsonb
		ORDER BY r.name LIMIT 2000`, tenantID)
	if err != nil {
		return rows, nil
	}
	defer q.Close()
	for q.Next() {
		var name, et, en, qh, tenant string
		if q.Scan(&name, &et, &en, &qh, &tenant) != nil {
			continue
		}
		rows = append(rows, []string{name, et, en, qh, tenant})
	}
	return rows, q.Err()
}

func mapContextToolsRows(ctx context.Context, db *pgxpool.Pool, tenantID string, _ Params) ([][]string, error) {
	rows := [][]string{{"name", "tool_kind", "url_template", "enabled"}}
	q, err := db.Query(ctx, `
		SELECT name, tool_kind, COALESCE(url_template,''), enabled::text
		FROM map_context_tools
		WHERE ($1='' OR tenant_id=$1::uuid OR tenant_id IS NULL)
		ORDER BY sort_order, name LIMIT 2000`, tenantID)
	if err != nil {
		return rows, nil
	}
	defer q.Close()
	for q.Next() {
		var name, kind, url, en string
		if q.Scan(&name, &kind, &url, &en) != nil {
			continue
		}
		rows = append(rows, []string{name, kind, url, en})
	}
	return rows, q.Err()
}

func localPolicyApplyRows(ctx context.Context, db *pgxpool.Pool, tenantID string, p Params) ([][]string, error) {
	from, to := p.Window(30)
	rows := [][]string{{"created_at", "hostname", "status", "template"}}
	q, err := db.Query(ctx, `
		SELECT c.created_at::text, COALESCE(a.hostname,'—'), COALESCE(c.status,''),
		       COALESCE(c.payload->>'template_id', c.payload->>'name', '')
		FROM commands c
		JOIN agents a ON a.id=c.agent_id
		WHERE c.type='apply_local_policy'
		  AND c.created_at >= $2 AND c.created_at <= $3
		  AND ($1='' OR a.tenant_id=$1::uuid)
		  AND ($4='' OR a.branch_id=$4::uuid)
		ORDER BY c.created_at DESC LIMIT 5000`, tenantID, from, to, strings.TrimSpace(p.BranchID))
	if err != nil {
		return rows, nil
	}
	defer q.Close()
	for q.Next() {
		var at, host, st, tmpl string
		if q.Scan(&at, &host, &st, &tmpl) != nil {
			continue
		}
		rows = append(rows, []string{at, host, st, tmpl})
	}
	return rows, q.Err()
}

func alertRulesCatalogRows(ctx context.Context, db *pgxpool.Pool, tenantID string, _ Params) ([][]string, error) {
	rows := [][]string{{"name", "event_type", "enabled", "threshold", "actions", "tenant"}}
	q, err := db.Query(ctx, `
		SELECT r.name, r.event_type, r.enabled::text, r.threshold::text,
		       COALESCE(r.actions::text,'[]'), COALESCE(t.name,'—')
		FROM alert_rules r
		LEFT JOIN tenants t ON t.id=r.tenant_id
		WHERE ($1='' OR r.tenant_id=$1::uuid OR r.tenant_id IS NULL)
		ORDER BY r.event_type, r.name LIMIT 5000`, tenantID)
	if err != nil {
		return rows, nil
	}
	defer q.Close()
	for q.Next() {
		var name, et, en, thr, actions, tenant string
		if q.Scan(&name, &et, &en, &thr, &actions, &tenant) != nil {
			continue
		}
		rows = append(rows, []string{name, et, en, thr, actions, tenant})
	}
	return rows, q.Err()
}
