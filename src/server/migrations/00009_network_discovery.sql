-- +goose Up
ALTER TABLE network_sites
  ADD COLUMN IF NOT EXISTS last_probe_at timestamptz,
  ADD COLUMN IF NOT EXISTS probe_interval_min integer NOT NULL DEFAULT 5;

COMMENT ON COLUMN network_sites.probe_interval_min IS 'Automatic CIDR discovery interval in minutes (0 = disabled).';
COMMENT ON COLUMN network_sites.last_probe_at IS 'When the last discovery probe finished (panel or agent).';

-- +goose Down
ALTER TABLE network_sites
  DROP COLUMN IF EXISTS last_probe_at,
  DROP COLUMN IF EXISTS probe_interval_min;
