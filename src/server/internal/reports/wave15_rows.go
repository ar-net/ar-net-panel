package reports

import (
	"context"

	"github.com/jackc/pgx/v5/pgxpool"
)

func wingetInventoryRows(ctx context.Context, db *pgxpool.Pool, tenantID string, p Params) ([][]string, error) {
	from, to := p.Window(90)
	q := `
		SELECT a.hostname, w.package_id, w.name, w.version, w.available_version, w.source,
		       CASE WHEN w.upgrade_available THEN 'yes' ELSE 'no' END, w.scanned_at::text
		FROM inventory_winget_packages w
		JOIN agents a ON a.id = w.agent_id
		WHERE ($1='' OR w.tenant_id=$1::uuid OR a.tenant_id=$1::uuid)
		  AND w.scanned_at >= $2 AND w.scanned_at <= $3
		ORDER BY w.upgrade_available DESC, a.hostname, w.name
		LIMIT 20000`
	rows, err := db.Query(ctx, q, tenantID, from, to)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := [][]string{{"hostname", "package_id", "name", "version", "available", "source", "upgrade", "scanned_at"}}
	for rows.Next() {
		var host, pkgID, name, ver, avail, source, up, scanned string
		if err := rows.Scan(&host, &pkgID, &name, &ver, &avail, &source, &up, &scanned); err != nil {
			return nil, err
		}
		out = append(out, []string{host, pkgID, name, ver, avail, source, up, scanned})
	}
	return out, rows.Err()
}

func dataguardNtfsPathsRows(ctx context.Context, db *pgxpool.Pool, tenantID string, p Params) ([][]string, error) {
	_ = p
	q := `
		SELECT COALESCE(t.name,''), COALESCE(ag.hostname,''), a.principal_type, a.principal,
		       CASE WHEN a.can_read THEN 'Y' ELSE 'N' END,
		       CASE WHEN a.can_write THEN 'Y' ELSE 'N' END,
		       CASE WHEN a.can_execute THEN 'Y' ELSE 'N' END,
		       COALESCE(a.path_prefix,''),
		       COALESCE(a.deny_paths::text,'[]'),
		       CASE WHEN a.apply_on_logon THEN 'Y' ELSE 'N' END
		FROM dataguard_acls a
		LEFT JOIN tenants t ON t.id = a.tenant_id
		LEFT JOIN agents ag ON ag.id = a.agent_id
		WHERE ($1='' OR a.tenant_id=$1::uuid)
		  AND (COALESCE(a.path_prefix,'') <> '' OR COALESCE(a.deny_paths,'[]'::jsonb) <> '[]'::jsonb)
		ORDER BY t.name, ag.hostname, a.principal
		LIMIT 10000`
	rows, err := db.Query(ctx, q, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := [][]string{{"tenant", "hostname", "principal_type", "principal", "R", "W", "X", "path_prefix", "deny_paths", "apply_on_logon"}}
	for rows.Next() {
		var tenant, host, pType, principal, r, w, x, pathPrefix, deny, logon string
		if err := rows.Scan(&tenant, &host, &pType, &principal, &r, &w, &x, &pathPrefix, &deny, &logon); err != nil {
			return nil, err
		}
		out = append(out, []string{tenant, host, pType, principal, r, w, x, pathPrefix, deny, logon})
	}
	return out, rows.Err()
}
