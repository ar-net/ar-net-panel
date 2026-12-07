-- +goose Up
-- Wave B/F additions: offline scanner sessions, asset QR metadata, SMS channels,
-- alert action log, IMAP polling state column, desktop_notify queue.

-- Offline inventory scanner sessions (Wave B).
CREATE TABLE IF NOT EXISTS offline_scan_sessions (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid REFERENCES tenants(id) ON DELETE CASCADE,
  created_by uuid REFERENCES users(id) ON DELETE SET NULL,
  status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','imported','error')),
  source_host text NOT NULL DEFAULT '',
  import_error text NOT NULL DEFAULT '',
  inventory_snapshot jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_at timestamptz NOT NULL DEFAULT now(),
  imported_at timestamptz
);
CREATE INDEX IF NOT EXISTS offline_scan_tenant ON offline_scan_sessions(tenant_id, created_at DESC);

-- Asset QR code metadata (Wave B). Actual PNG/SVG is generated on-the-fly; this caches generation params.
CREATE TABLE IF NOT EXISTS asset_qr_codes (
  asset_id uuid NOT NULL REFERENCES assets(id) ON DELETE CASCADE PRIMARY KEY,
  qr_data text NOT NULL DEFAULT '',
  qr_format text NOT NULL DEFAULT 'svg' CHECK (qr_format IN ('svg','png')),
  generated_at timestamptz NOT NULL DEFAULT now()
);

-- SMS notification gateway configuration (Wave F).
-- Stored alongside other notification channels; kind='sms_gateway' distinguishes.
ALTER TABLE notification_channels ADD COLUMN IF NOT EXISTS gateway_url text NOT NULL DEFAULT '';

-- Alert action log — records write_to_file, send_snmp_trap, desktop_notify outcomes (Wave F).
CREATE TABLE IF NOT EXISTS alert_action_log (
  id bigserial PRIMARY KEY,
  rule_id uuid REFERENCES alert_rules(id) ON DELETE SET NULL,
  tenant_id uuid REFERENCES tenants(id) ON DELETE SET NULL,
  action text NOT NULL,
  target text NOT NULL DEFAULT '',
  success boolean NOT NULL DEFAULT false,
  detail text NOT NULL DEFAULT '',
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS alert_action_log_time ON alert_action_log(created_at DESC);

-- IMAP poller tracking columns (Wave D).
ALTER TABLE hd_mail_inboxes ADD COLUMN IF NOT EXISTS uid_next int NOT NULL DEFAULT 0;
ALTER TABLE hd_mail_inboxes ADD COLUMN IF NOT EXISTS poll_interval_sec int NOT NULL DEFAULT 300;
ALTER TABLE hd_mail_inboxes ADD COLUMN IF NOT EXISTS default_category_id uuid REFERENCES hd_ticket_categories(id) ON DELETE SET NULL;
ALTER TABLE hd_mail_inboxes ADD COLUMN IF NOT EXISTS default_sla_policy_id uuid REFERENCES hd_sla_policies(id) ON DELETE SET NULL;

-- Desktop notify message queue sent to agents (Wave F).
CREATE TABLE IF NOT EXISTS agent_notify_queue (
  id bigserial PRIMARY KEY,
  agent_id uuid NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
  tenant_id uuid REFERENCES tenants(id) ON DELETE SET NULL,
  kind text NOT NULL DEFAULT 'tray_balloon' CHECK (kind IN ('tray_balloon','hd_message')),
  title text NOT NULL DEFAULT '',
  body text NOT NULL DEFAULT '',
  delivered boolean NOT NULL DEFAULT false,
  created_at timestamptz NOT NULL DEFAULT now(),
  delivered_at timestamptz
);
CREATE INDEX IF NOT EXISTS agent_notify_queue_pending ON agent_notify_queue(agent_id, delivered);

-- +goose Down
DROP TABLE IF EXISTS agent_notify_queue;
DROP TABLE IF EXISTS alert_action_log;
DROP TABLE IF EXISTS asset_qr_codes;
DROP TABLE IF EXISTS offline_scan_sessions;
