-- +goose Up
-- Client portal: map panel user → Windows account(s) for activity self-scope.
ALTER TABLE users ADD COLUMN IF NOT EXISTS windows_accounts text[] NOT NULL DEFAULT '{}';

-- Live metrics history (≈1 sample/min per agent, pruned to 24h).
CREATE TABLE IF NOT EXISTS agent_live_metrics (
  agent_id uuid NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
  observed_at timestamptz NOT NULL DEFAULT now(),
  cpu_pct real,
  mem_pct real,
  disk_pct real,
  PRIMARY KEY (agent_id, observed_at)
);
CREATE INDEX IF NOT EXISTS agent_live_metrics_agent_time ON agent_live_metrics (agent_id, observed_at DESC);

-- +goose Down
DROP TABLE IF EXISTS agent_live_metrics;
ALTER TABLE users DROP COLUMN IF EXISTS windows_accounts;
