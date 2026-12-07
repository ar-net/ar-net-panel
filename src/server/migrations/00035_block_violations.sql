-- +goose Up
-- Ar-Net Users: "Naruszenia blokad" — attempts to open blocked WWW, run blocked apps, forbidden file extensions.

CREATE TABLE IF NOT EXISTS activity_block_violations (
  id bigserial PRIMARY KEY,
  observed_at timestamptz NOT NULL DEFAULT now(),
  agent_id uuid NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
  tenant_id uuid REFERENCES tenants(id) ON DELETE SET NULL,
  account text NOT NULL DEFAULT '',
  kind text NOT NULL CHECK (kind IN ('website','app','file_ext','usb')),
  target text NOT NULL DEFAULT '',
  detail text NOT NULL DEFAULT '',
  url text NOT NULL DEFAULT '',
  count int NOT NULL DEFAULT 1 CHECK (count > 0)
);
CREATE INDEX IF NOT EXISTS activity_block_violations_tenant_time
  ON activity_block_violations(tenant_id, observed_at DESC);
CREATE INDEX IF NOT EXISTS activity_block_violations_agent_time
  ON activity_block_violations(agent_id, observed_at DESC);
CREATE INDEX IF NOT EXISTS activity_block_violations_kind_time
  ON activity_block_violations(kind, observed_at DESC);

ALTER TABLE alert_rules DROP CONSTRAINT IF EXISTS alert_rules_event_type_check;
ALTER TABLE alert_rules ADD CONSTRAINT alert_rules_event_type_check CHECK (event_type IN (
  'agent_offline','check_down','missing_kb','usb_connect','wu_failed','network_down','patch_critical',
  'backup_rpo','productivity_daily','report_ready',
  'live_cpu_high','live_mem_high','live_disk_high',
  'block_violation'
));

-- +goose Down
ALTER TABLE alert_rules DROP CONSTRAINT IF EXISTS alert_rules_event_type_check;
ALTER TABLE alert_rules ADD CONSTRAINT alert_rules_event_type_check CHECK (event_type IN (
  'agent_offline','check_down','missing_kb','usb_connect','wu_failed','network_down','patch_critical',
  'backup_rpo','productivity_daily','report_ready',
  'live_cpu_high','live_mem_high','live_disk_high'
));
DROP TABLE IF EXISTS activity_block_violations;
