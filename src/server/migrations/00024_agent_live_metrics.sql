-- +goose Up
-- Live host metrics from heartbeat (Ar-Net WMI counters light).
ALTER TABLE agents ADD COLUMN IF NOT EXISTS live_cpu_pct real;
ALTER TABLE agents ADD COLUMN IF NOT EXISTS live_mem_pct real;
ALTER TABLE agents ADD COLUMN IF NOT EXISTS live_disk_pct real;
ALTER TABLE agents ADD COLUMN IF NOT EXISTS live_metrics_at timestamptz;

-- +goose Down
ALTER TABLE agents DROP COLUMN IF EXISTS live_metrics_at;
ALTER TABLE agents DROP COLUMN IF EXISTS live_disk_pct;
ALTER TABLE agents DROP COLUMN IF EXISTS live_mem_pct;
ALTER TABLE agents DROP COLUMN IF EXISTS live_cpu_pct;
