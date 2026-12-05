-- +goose Up
CREATE TABLE IF NOT EXISTS inventory_changes (
  id bigserial PRIMARY KEY,
  agent_id uuid NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
  observed_at timestamptz NOT NULL DEFAULT now(),
  category text NOT NULL CHECK (category IN ('software','hardware','disk','other')),
  change_type text NOT NULL CHECK (change_type IN ('added','removed','changed')),
  item_key text NOT NULL DEFAULT '',
  summary text NOT NULL DEFAULT '',
  details jsonb NOT NULL DEFAULT '{}'::jsonb
);
CREATE INDEX IF NOT EXISTS inventory_changes_agent_time
  ON inventory_changes (agent_id, observed_at DESC);

-- +goose Down
DROP TABLE IF EXISTS inventory_changes;
