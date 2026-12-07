package agentapi

import (
	"context"
	"encoding/json"
	"time"

	"github.com/jackc/pgx/v5"
)

// applyFileScanResult replaces stored multimedia/ZIP inventory rows for an agent.
func applyFileScanResult(ctx context.Context, tx pgx.Tx, agentID, tenantID, commandID string, details map[string]any) error {
	if details == nil {
		return nil
	}
	raw, ok := details["results"]
	if !ok || raw == nil {
		return nil
	}
	b, err := json.Marshal(raw)
	if err != nil {
		return err
	}
	var results []map[string]any
	if err := json.Unmarshal(b, &results); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM file_scan_results WHERE agent_id=$1::uuid`, agentID); err != nil {
		return err
	}
	var ten any
	if tenantID != "" {
		ten = tenantID
	}
	var cmd any
	if commandID != "" {
		cmd = commandID
	}
	for _, res := range results {
		path, _ := res["path"].(string)
		if path == "" {
			continue
		}
		kind, _ := res["kind"].(string)
		if kind == "" {
			kind = "file"
		}
		sizeBytes := toInt64Any(res["size_bytes"])
		sha, _ := res["sha256"].(string)
		mime, _ := res["mime"].(string)
		preview, _ := res["preview_text"].(string)
		var mtime any
		if s, ok := res["mtime"].(string); ok && s != "" {
			if t, err := time.Parse(time.RFC3339, s); err == nil {
				mtime = t
			}
		}
		zipJSON := []byte("[]")
		if z, ok := res["zip_entries"]; ok && z != nil {
			if zb, err := json.Marshal(z); err == nil {
				zipJSON = zb
			}
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO file_scan_results
				(agent_id, tenant_id, path, kind, size_bytes, mtime, sha256, mime, zip_entries, preview_text, command_id)
			VALUES ($1::uuid, $2::uuid, $3, $4, $5, $6, $7, $8, $9::jsonb, $10, $11::uuid)`,
			agentID, ten, path, kind, sizeBytes, mtime, sha, mime, zipJSON, preview, cmd); err != nil {
			return err
		}
	}
	_, _ = tx.Exec(ctx, `UPDATE agents SET file_scan_last_at=now() WHERE id=$1::uuid`, agentID)
	return nil
}

func toInt64Any(v any) int64 {
	switch n := v.(type) {
	case float64:
		return int64(n)
	case int64:
		return n
	case int:
		return int64(n)
	case json.Number:
		i, _ := n.Int64()
		return i
	default:
		return 0
	}
}
