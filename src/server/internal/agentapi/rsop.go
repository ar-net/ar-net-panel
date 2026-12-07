package agentapi

import (
	"context"
	"encoding/json"

	"github.com/jackc/pgx/v5"
)

// applyGpResultSnapshot stores the latest RSoP summary for an agent (from collect_gpresult details).
func applyGpResultSnapshot(ctx context.Context, tx pgx.Tx, agentID, commandID string, details map[string]any) error {
	if details == nil {
		return nil
	}
	var summary map[string]any
	if raw, ok := details["summary"].(map[string]any); ok {
		summary = raw
	} else {
		summary = map[string]any{
			"computer": details["computer"],
			"user":     details["user"],
		}
	}
	excerpt, _ := details["log_excerpt"].(string)
	sumJSON, err := json.Marshal(summary)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `
		INSERT INTO agent_rsop (agent_id, command_id, summary, log_excerpt, collected_at)
		VALUES ($1::uuid, NULLIF($2,'')::uuid, $3::jsonb, $4, now())
		ON CONFLICT (agent_id) DO UPDATE SET
		  command_id = EXCLUDED.command_id,
		  summary = EXCLUDED.summary,
		  log_excerpt = EXCLUDED.log_excerpt,
		  collected_at = now()`,
		agentID, commandID, sumJSON, cleanText(excerpt, 8000))
	return err
}