-- +goose Up
-- Network depth: HTTP checks, latency thresholds, run tracking, device status history.

ALTER TABLE network_checks DROP CONSTRAINT IF EXISTS network_checks_kind_check;
ALTER TABLE network_checks
  ADD CONSTRAINT network_checks_kind_check CHECK (kind IN ('icmp', 'tcp_port', 'snmp', 'http'));

ALTER TABLE network_checks
  ADD COLUMN IF NOT EXISTS name text NOT NULL DEFAULT '',
  ADD COLUMN IF NOT EXISTS threshold_ms double precision,
  ADD COLUMN IF NOT EXISTS fail_threshold int NOT NULL DEFAULT 2 CHECK (fail_threshold BETWEEN 1 AND 20),
  ADD COLUMN IF NOT EXISTS consecutive_fails int NOT NULL DEFAULT 0,
  ADD COLUMN IF NOT EXISTS last_run_at timestamptz,
  ADD COLUMN IF NOT EXISTS last_ok boolean,
  ADD COLUMN IF NOT EXISTS last_latency_ms double precision,
  ADD COLUMN IF NOT EXISTS last_message text NOT NULL DEFAULT '';

CREATE INDEX IF NOT EXISTS network_checks_due
  ON network_checks (enabled, last_run_at)
  WHERE enabled = true;

CREATE TABLE IF NOT EXISTS network_device_status_history (
  id bigserial PRIMARY KEY,
  device_id uuid NOT NULL REFERENCES network_devices(id) ON DELETE CASCADE,
  observed_at timestamptz NOT NULL DEFAULT now(),
  status text NOT NULL CHECK (status IN ('up', 'down', 'unknown')),
  source text NOT NULL DEFAULT 'check',
  details jsonb NOT NULL DEFAULT '{}'::jsonb
);
CREATE INDEX IF NOT EXISTS network_device_status_history_device_time
  ON network_device_status_history (device_id, observed_at DESC);

-- +goose Down
DROP TABLE IF EXISTS network_device_status_history;
DROP INDEX IF EXISTS network_checks_due;
ALTER TABLE network_checks
  DROP COLUMN IF EXISTS name,
  DROP COLUMN IF EXISTS threshold_ms,
  DROP COLUMN IF EXISTS fail_threshold,
  DROP COLUMN IF EXISTS consecutive_fails,
  DROP COLUMN IF EXISTS last_run_at,
  DROP COLUMN IF EXISTS last_ok,
  DROP COLUMN IF EXISTS last_latency_ms,
  DROP COLUMN IF EXISTS last_message;
ALTER TABLE network_checks DROP CONSTRAINT IF EXISTS network_checks_kind_check;
ALTER TABLE network_checks
  ADD CONSTRAINT network_checks_kind_check CHECK (kind IN ('icmp', 'tcp_port', 'snmp'));
