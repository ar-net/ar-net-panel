-- +goose Up
CREATE TABLE IF NOT EXISTS activity_bandwidth_processes (
  agent_id uuid NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
  tenant_id uuid REFERENCES tenants(id) ON DELETE SET NULL,
  day date NOT NULL,
  pid integer NOT NULL,
  name text NOT NULL DEFAULT '',
  bytes_in_local bigint NOT NULL DEFAULT 0,
  bytes_out_local bigint NOT NULL DEFAULT 0,
  bytes_in_internet bigint NOT NULL DEFAULT 0,
  bytes_out_internet bigint NOT NULL DEFAULT 0,
  PRIMARY KEY (agent_id, day, pid)
);
CREATE INDEX IF NOT EXISTS activity_bandwidth_processes_tenant_day_idx
  ON activity_bandwidth_processes (tenant_id, day DESC);

-- +goose Down
DROP TABLE IF EXISTS activity_bandwidth_processes;
