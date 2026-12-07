package agentapi

import (
	"context"
	"encoding/json"

	"github.com/jackc/pgx/v5"
)

// applyWingetInventoryResult replaces WinGet package inventory rows for an agent.
func applyWingetInventoryResult(ctx context.Context, tx pgx.Tx, agentID, tenantID string, details map[string]any) error {
	if details == nil {
		return nil
	}
	var ten any
	if tenantID != "" {
		ten = tenantID
	}
	if _, err := tx.Exec(ctx, `DELETE FROM inventory_winget_packages WHERE agent_id=$1::uuid`, agentID); err != nil {
		return err
	}
	raw, ok := details["packages"]
	if !ok || raw == nil {
		return nil
	}
	b, err := json.Marshal(raw)
	if err != nil {
		return err
	}
	var items []map[string]any
	if err := json.Unmarshal(b, &items); err != nil {
		return err
	}
	for _, it := range items {
		pkgID, _ := it["package_id"].(string)
		if pkgID == "" {
			continue
		}
		name, _ := it["name"].(string)
		version, _ := it["version"].(string)
		avail, _ := it["available_version"].(string)
		source, _ := it["source"].(string)
		upgrade := false
		switch v := it["upgrade_available"].(type) {
		case bool:
			upgrade = v
		case string:
			upgrade = v == "true" || v == "1"
		}
		if avail != "" && !upgrade {
			upgrade = true
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO inventory_winget_packages
				(agent_id, tenant_id, package_id, name, version, available_version, source, upgrade_available)
			VALUES ($1::uuid, $2::uuid, $3, $4, $5, $6, $7, $8)
			ON CONFLICT (agent_id, package_id) DO UPDATE SET
				name=EXCLUDED.name, version=EXCLUDED.version,
				available_version=EXCLUDED.available_version, source=EXCLUDED.source,
				upgrade_available=EXCLUDED.upgrade_available, scanned_at=now()`,
			agentID, ten, pkgID, name, version, avail, source, upgrade); err != nil {
			return err
		}
	}
	return nil
}
