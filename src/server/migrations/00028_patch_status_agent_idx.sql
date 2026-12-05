-- +goose Up
-- Speed up agents list missing-KB aggregation (and future per-agent patch queries).
CREATE INDEX IF NOT EXISTS patch_status_agent_missing_idx
  ON patch_status (agent_id)
  WHERE NOT installed;

CREATE INDEX IF NOT EXISTS patch_status_agent_idx
  ON patch_status (agent_id);

-- +goose Down
DROP INDEX IF EXISTS patch_status_agent_missing_idx;
DROP INDEX IF EXISTS patch_status_agent_idx;
