package agentapi

import (
	"context"
	"encoding/json"

	"github.com/jackc/pgx/v5"
)

// applyExeRegistryResult replaces EXE + Run-key inventory rows for an agent.
func applyExeRegistryResult(ctx context.Context, tx pgx.Tx, agentID, tenantID string, details map[string]any) error {
	if details == nil {
		return nil
	}
	var ten any
	if tenantID != "" {
		ten = tenantID
	}
	if _, err := tx.Exec(ctx, `DELETE FROM inventory_exe_files WHERE agent_id=$1::uuid`, agentID); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM inventory_registry_entries WHERE agent_id=$1::uuid`, agentID); err != nil {
		return err
	}

	if raw, ok := details["exe_files"]; ok && raw != nil {
		b, err := json.Marshal(raw)
		if err != nil {
			return err
		}
		var items []map[string]any
		if err := json.Unmarshal(b, &items); err != nil {
			return err
		}
		for _, it := range items {
			path, _ := it["path"].(string)
			if path == "" {
				continue
			}
			product, _ := it["product_name"].(string)
			company, _ := it["company"].(string)
			fver, _ := it["file_version"].(string)
			pver, _ := it["product_version"].(string)
			size := toInt64Any(it["size_bytes"])
			if _, err := tx.Exec(ctx, `
				INSERT INTO inventory_exe_files
					(agent_id, tenant_id, path, product_name, company, file_version, product_version, size_bytes)
				VALUES ($1::uuid, $2::uuid, $3, $4, $5, $6, $7, $8)`,
				agentID, ten, path, product, company, fver, pver, size); err != nil {
				return err
			}
		}
	}

	if raw, ok := details["registry_entries"]; ok && raw != nil {
		b, err := json.Marshal(raw)
		if err != nil {
			return err
		}
		var items []map[string]any
		if err := json.Unmarshal(b, &items); err != nil {
			return err
		}
		for _, it := range items {
			path, _ := it["path"].(string)
			if path == "" {
				continue
			}
			hive, _ := it["hive"].(string)
			if hive == "" {
				hive = "HKLM"
			}
			name, _ := it["name"].(string)
			value, _ := it["value_text"].(string)
			kind, _ := it["kind"].(string)
			if kind == "" {
				kind = "string"
			}
			if _, err := tx.Exec(ctx, `
				INSERT INTO inventory_registry_entries
					(agent_id, tenant_id, hive, path, name, value_text, kind)
				VALUES ($1::uuid, $2::uuid, $3, $4, $5, $6, $7)`,
				agentID, ten, hive, path, name, value, kind); err != nil {
				return err
			}
		}
	}
	return nil
}
