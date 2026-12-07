-- +goose Up
-- Ar-Net compatibility wave (no HelpDesk): blocks, productivity, screenshots, email headers,
-- DataGuard file audit, SNMP OID depth, branch-scoped activity policies.

ALTER TABLE activity_policies
  ADD COLUMN IF NOT EXISTS screenshots boolean NOT NULL DEFAULT false,
  ADD COLUMN IF NOT EXISTS emails boolean NOT NULL DEFAULT false,
  ADD COLUMN IF NOT EXISTS block_apps boolean NOT NULL DEFAULT false,
  ADD COLUMN IF NOT EXISTS block_websites boolean NOT NULL DEFAULT false,
  ADD COLUMN IF NOT EXISTS screenshot_interval_min int NOT NULL DEFAULT 15
    CHECK (screenshot_interval_min BETWEEN 1 AND 120);

CREATE TABLE IF NOT EXISTS activity_block_rules (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  created_at timestamptz NOT NULL DEFAULT now(),
  tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  branch_id uuid REFERENCES branches(id) ON DELETE CASCADE,
  kind text NOT NULL CHECK (kind IN ('website','app')),
  pattern text NOT NULL,
  action text NOT NULL DEFAULT 'block' CHECK (action IN ('block','allow')),
  enabled boolean NOT NULL DEFAULT true
);
CREATE INDEX IF NOT EXISTS activity_block_rules_tenant ON activity_block_rules(tenant_id);

CREATE TABLE IF NOT EXISTS productivity_categories (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  name text NOT NULL,
  level text NOT NULL DEFAULT 'neutral' CHECK (level IN ('productive','neutral','unproductive')),
  UNIQUE (tenant_id, name)
);

CREATE TABLE IF NOT EXISTS productivity_rules (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  category_id uuid NOT NULL REFERENCES productivity_categories(id) ON DELETE CASCADE,
  kind text NOT NULL CHECK (kind IN ('website','app')),
  pattern text NOT NULL
);
CREATE INDEX IF NOT EXISTS productivity_rules_tenant ON productivity_rules(tenant_id);

CREATE TABLE IF NOT EXISTS activity_screenshots (
  id bigserial PRIMARY KEY,
  taken_at timestamptz NOT NULL DEFAULT now(),
  agent_id uuid NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
  tenant_id uuid REFERENCES tenants(id) ON DELETE SET NULL,
  account text NOT NULL DEFAULT '',
  width int NOT NULL DEFAULT 0,
  height int NOT NULL DEFAULT 0,
  content_type text NOT NULL DEFAULT 'image/jpeg',
  data bytea NOT NULL
);
CREATE INDEX IF NOT EXISTS activity_screenshots_agent_time ON activity_screenshots(agent_id, taken_at DESC);
CREATE INDEX IF NOT EXISTS activity_screenshots_tenant_time ON activity_screenshots(tenant_id, taken_at DESC);

CREATE TABLE IF NOT EXISTS activity_emails (
  id bigserial PRIMARY KEY,
  observed_at timestamptz NOT NULL DEFAULT now(),
  agent_id uuid NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
  tenant_id uuid REFERENCES tenants(id) ON DELETE SET NULL,
  account text NOT NULL DEFAULT '',
  direction text NOT NULL DEFAULT 'out' CHECK (direction IN ('in','out')),
  mail_from text NOT NULL DEFAULT '',
  mail_to text NOT NULL DEFAULT '',
  subject text NOT NULL DEFAULT '',
  message_id text NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS activity_emails_tenant_time ON activity_emails(tenant_id, observed_at DESC);

CREATE TABLE IF NOT EXISTS usb_file_events (
  id bigserial PRIMARY KEY,
  observed_at timestamptz NOT NULL DEFAULT now(),
  agent_id uuid NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
  tenant_id uuid REFERENCES tenants(id) ON DELETE SET NULL,
  device_id text NOT NULL DEFAULT '',
  path text NOT NULL DEFAULT '',
  operation text NOT NULL DEFAULT 'write' CHECK (operation IN ('create','modify','delete','rename','read','write')),
  bytes bigint NOT NULL DEFAULT 0,
  account text NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS usb_file_events_agent_time ON usb_file_events(agent_id, observed_at DESC);
CREATE INDEX IF NOT EXISTS usb_file_events_tenant_time ON usb_file_events(tenant_id, observed_at DESC);

-- Branch overlay for Activity policy (light AD / oddział inheritance).
CREATE TABLE IF NOT EXISTS activity_branch_policies (
  branch_id uuid PRIMARY KEY REFERENCES branches(id) ON DELETE CASCADE,
  tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  updated_at timestamptz NOT NULL DEFAULT now(),
  work_time boolean NOT NULL DEFAULT true,
  apps boolean NOT NULL DEFAULT true,
  websites boolean NOT NULL DEFAULT true,
  prints boolean NOT NULL DEFAULT true,
  bandwidth boolean NOT NULL DEFAULT true,
  screenshots boolean NOT NULL DEFAULT false,
  emails boolean NOT NULL DEFAULT false,
  block_apps boolean NOT NULL DEFAULT false,
  block_websites boolean NOT NULL DEFAULT false,
  idle_break_minutes int NOT NULL DEFAULT 5 CHECK (idle_break_minutes BETWEEN 1 AND 120),
  screenshot_interval_min int NOT NULL DEFAULT 15 CHECK (screenshot_interval_min BETWEEN 1 AND 120)
);

-- SNMP OID depth: allow snmp_oid check kind (params.oid / params.oids).
ALTER TABLE network_checks DROP CONSTRAINT IF EXISTS network_checks_kind_check;
ALTER TABLE network_checks ADD CONSTRAINT network_checks_kind_check
  CHECK (kind IN ('icmp', 'tcp_port', 'snmp', 'http', 'snmp_oid'));

ALTER TABLE report_jobs DROP CONSTRAINT IF EXISTS report_jobs_kind_check;
ALTER TABLE report_jobs ADD CONSTRAINT report_jobs_kind_check
  CHECK (kind IN (
    'patch_compliance','backup_rpo','network_uptime',
    'license_compliance','agent_outdated','security_summary',
    'inventory_changes','usb_events',
    'visited_websites','app_usage','work_time','print_audit',
    'email_headers','productivity_summary','usb_file_audit'
  ));

ALTER TABLE commands DROP CONSTRAINT IF EXISTS commands_type_check;
ALTER TABLE commands ADD CONSTRAINT commands_type_check CHECK (type = ANY (ARRAY[
  'wu_scan'::text, 'wu_install'::text, 'collect_inventory'::text, 'collect_events'::text,
  'self_update'::text, 'network_probe'::text, 'network_check_run'::text, 'remote_desktop'::text,
  'set_local_password'::text, 'deploy_msi'::text, 'collect_activity'::text
]));

-- +goose Down
ALTER TABLE report_jobs DROP CONSTRAINT IF EXISTS report_jobs_kind_check;
ALTER TABLE report_jobs ADD CONSTRAINT report_jobs_kind_check
  CHECK (kind IN (
    'patch_compliance','backup_rpo','network_uptime',
    'license_compliance','agent_outdated','security_summary',
    'inventory_changes','usb_events',
    'visited_websites','app_usage','work_time','print_audit'
  ));
ALTER TABLE network_checks DROP CONSTRAINT IF EXISTS network_checks_kind_check;
ALTER TABLE network_checks ADD CONSTRAINT network_checks_kind_check
  CHECK (kind IN ('icmp', 'tcp_port', 'snmp', 'http'));
DROP TABLE IF EXISTS activity_branch_policies;
DROP TABLE IF EXISTS usb_file_events;
DROP TABLE IF EXISTS activity_emails;
DROP TABLE IF EXISTS activity_screenshots;
DROP TABLE IF EXISTS productivity_rules;
DROP TABLE IF EXISTS productivity_categories;
DROP TABLE IF EXISTS activity_block_rules;
ALTER TABLE activity_policies
  DROP COLUMN IF EXISTS screenshots,
  DROP COLUMN IF EXISTS emails,
  DROP COLUMN IF EXISTS block_apps,
  DROP COLUMN IF EXISTS block_websites,
  DROP COLUMN IF EXISTS screenshot_interval_min;
