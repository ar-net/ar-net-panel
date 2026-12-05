-- +goose Up
-- DataGuard light + alert subscriptions expand + report kinds.

CREATE TABLE IF NOT EXISTS usb_policies (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  created_at timestamptz NOT NULL DEFAULT now(),
  tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  branch_id uuid REFERENCES branches(id) ON DELETE SET NULL,
  name text NOT NULL DEFAULT 'USB policy',
  mode text NOT NULL DEFAULT 'audit' CHECK (mode IN ('audit','block')),
  allow_list jsonb NOT NULL DEFAULT '[]'::jsonb,
  enabled boolean NOT NULL DEFAULT true
);
CREATE INDEX IF NOT EXISTS usb_policies_tenant ON usb_policies(tenant_id);

CREATE TABLE IF NOT EXISTS usb_events (
  id bigserial PRIMARY KEY,
  observed_at timestamptz NOT NULL DEFAULT now(),
  agent_id uuid NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
  tenant_id uuid REFERENCES tenants(id) ON DELETE SET NULL,
  device_id text NOT NULL DEFAULT '',
  device_name text NOT NULL DEFAULT '',
  device_class text NOT NULL DEFAULT '',
  action text NOT NULL DEFAULT 'connect',
  details jsonb NOT NULL DEFAULT '{}'::jsonb
);
CREATE INDEX IF NOT EXISTS usb_events_agent_time ON usb_events(agent_id, observed_at DESC);
CREATE INDEX IF NOT EXISTS usb_events_tenant_time ON usb_events(tenant_id, observed_at DESC);

ALTER TABLE report_jobs DROP CONSTRAINT IF EXISTS report_jobs_kind_check;
ALTER TABLE report_jobs ADD CONSTRAINT report_jobs_kind_check
  CHECK (kind IN (
    'patch_compliance','backup_rpo','network_uptime',
    'license_compliance','agent_outdated','security_summary',
    'inventory_changes','usb_events'
  ));

CREATE TABLE IF NOT EXISTS report_schedules (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  created_at timestamptz NOT NULL DEFAULT now(),
  tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  kind text NOT NULL,
  format text NOT NULL DEFAULT 'csv' CHECK (format IN ('csv','pdf')),
  cron_expr text NOT NULL DEFAULT '0 7 * * 1',
  channel_id uuid REFERENCES notification_channels(id) ON DELETE SET NULL,
  enabled boolean NOT NULL DEFAULT true,
  last_run_at timestamptz
);

-- +goose Down
DROP TABLE IF EXISTS report_schedules;
ALTER TABLE report_jobs DROP CONSTRAINT IF EXISTS report_jobs_kind_check;
ALTER TABLE report_jobs ADD CONSTRAINT report_jobs_kind_check
  CHECK (kind IN ('patch_compliance','backup_rpo','network_uptime'));
DROP TABLE IF EXISTS usb_events;
DROP TABLE IF EXISTS usb_policies;
