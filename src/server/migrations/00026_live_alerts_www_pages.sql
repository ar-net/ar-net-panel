-- +goose Up
-- Live metric threshold alerts + per-URL WWW pages (Ar-Net SmartTime light).

ALTER TABLE alert_rules DROP CONSTRAINT IF EXISTS alert_rules_event_type_check;
ALTER TABLE alert_rules ADD CONSTRAINT alert_rules_event_type_check CHECK (event_type IN (
  'agent_offline','check_down','missing_kb','usb_connect','wu_failed','network_down','patch_critical',
  'backup_rpo','productivity_daily','report_ready',
  'live_cpu_high','live_mem_high','live_disk_high'
));

CREATE TABLE IF NOT EXISTS activity_website_pages (
  id bigserial PRIMARY KEY,
  agent_id uuid NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
  tenant_id uuid REFERENCES tenants(id) ON DELETE SET NULL,
  day date NOT NULL,
  account text NOT NULL DEFAULT '',
  host text NOT NULL,
  url text NOT NULL,
  title text NOT NULL DEFAULT '',
  visits int NOT NULL DEFAULT 0,
  active_seconds int NOT NULL DEFAULT 0,
  last_seen_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (agent_id, day, account, url)
);
CREATE INDEX IF NOT EXISTS activity_website_pages_tenant_day ON activity_website_pages(tenant_id, day DESC);
CREATE INDEX IF NOT EXISTS activity_website_pages_host_day ON activity_website_pages(host, day DESC);

-- +goose Down
DROP TABLE IF EXISTS activity_website_pages;
ALTER TABLE alert_rules DROP CONSTRAINT IF EXISTS alert_rules_event_type_check;
ALTER TABLE alert_rules ADD CONSTRAINT alert_rules_event_type_check CHECK (event_type IN (
  'agent_offline','check_down','missing_kb','usb_connect','wu_failed','network_down','patch_critical'
));
