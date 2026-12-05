-- +goose Up
-- Explicit event→action rules (Axence Alarmowanie light).

CREATE TABLE IF NOT EXISTS alert_rules (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  created_at timestamptz NOT NULL DEFAULT now(),
  tenant_id uuid REFERENCES tenants(id) ON DELETE CASCADE,
  name text NOT NULL DEFAULT 'rule',
  event_type text NOT NULL CHECK (event_type IN (
    'agent_offline','check_down','missing_kb','usb_connect','wu_failed','network_down','patch_critical'
  )),
  actions jsonb NOT NULL DEFAULT '["create_alert","email"]'::jsonb,
  channel_id uuid REFERENCES notification_channels(id) ON DELETE SET NULL,
  threshold int NOT NULL DEFAULT 0,
  enabled boolean NOT NULL DEFAULT true
);
CREATE INDEX IF NOT EXISTS alert_rules_event ON alert_rules(event_type) WHERE enabled;
CREATE INDEX IF NOT EXISTS alert_rules_tenant ON alert_rules(tenant_id);

-- +goose Down
DROP TABLE IF EXISTS alert_rules;
