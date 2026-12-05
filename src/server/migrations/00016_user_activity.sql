-- +goose Up
-- Users / SmartTime-style activity (work time, apps, websites, prints, bandwidth).

CREATE TABLE IF NOT EXISTS activity_policies (
  tenant_id uuid PRIMARY KEY REFERENCES tenants(id) ON DELETE CASCADE,
  updated_at timestamptz NOT NULL DEFAULT now(),
  work_time boolean NOT NULL DEFAULT true,
  apps boolean NOT NULL DEFAULT true,
  websites boolean NOT NULL DEFAULT true,
  prints boolean NOT NULL DEFAULT true,
  bandwidth boolean NOT NULL DEFAULT true,
  idle_break_minutes int NOT NULL DEFAULT 5 CHECK (idle_break_minutes BETWEEN 1 AND 120)
);

CREATE TABLE IF NOT EXISTS activity_sessions (
  id bigserial PRIMARY KEY,
  agent_id uuid NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
  tenant_id uuid REFERENCES tenants(id) ON DELETE SET NULL,
  account text NOT NULL DEFAULT '',
  started_at timestamptz NOT NULL,
  ended_at timestamptz NOT NULL,
  active_seconds int NOT NULL DEFAULT 0,
  idle_seconds int NOT NULL DEFAULT 0,
  UNIQUE (agent_id, account, started_at)
);
CREATE INDEX IF NOT EXISTS activity_sessions_tenant_time ON activity_sessions(tenant_id, started_at DESC);
CREATE INDEX IF NOT EXISTS activity_sessions_agent_time ON activity_sessions(agent_id, started_at DESC);

CREATE TABLE IF NOT EXISTS activity_app_usage (
  id bigserial PRIMARY KEY,
  agent_id uuid NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
  tenant_id uuid REFERENCES tenants(id) ON DELETE SET NULL,
  day date NOT NULL,
  account text NOT NULL DEFAULT '',
  exe_name text NOT NULL DEFAULT '',
  display_name text NOT NULL DEFAULT '',
  active_ms bigint NOT NULL DEFAULT 0,
  running_ms bigint NOT NULL DEFAULT 0,
  elevated boolean NOT NULL DEFAULT false,
  UNIQUE (agent_id, day, account, exe_name)
);
CREATE INDEX IF NOT EXISTS activity_app_usage_tenant_day ON activity_app_usage(tenant_id, day DESC);

CREATE TABLE IF NOT EXISTS activity_websites (
  id bigserial PRIMARY KEY,
  agent_id uuid NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
  tenant_id uuid REFERENCES tenants(id) ON DELETE SET NULL,
  day date NOT NULL,
  account text NOT NULL DEFAULT '',
  host text NOT NULL DEFAULT '',
  visits int NOT NULL DEFAULT 0,
  active_seconds int NOT NULL DEFAULT 0,
  last_seen_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (agent_id, day, account, host)
);
CREATE INDEX IF NOT EXISTS activity_websites_tenant_day ON activity_websites(tenant_id, day DESC);
CREATE INDEX IF NOT EXISTS activity_websites_host ON activity_websites(host);

CREATE TABLE IF NOT EXISTS activity_prints (
  id bigserial PRIMARY KEY,
  observed_at timestamptz NOT NULL DEFAULT now(),
  agent_id uuid NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
  tenant_id uuid REFERENCES tenants(id) ON DELETE SET NULL,
  account text NOT NULL DEFAULT '',
  printer text NOT NULL DEFAULT '',
  document_name text NOT NULL DEFAULT '',
  pages int NOT NULL DEFAULT 0,
  job_status text NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS activity_prints_tenant_time ON activity_prints(tenant_id, observed_at DESC);
CREATE INDEX IF NOT EXISTS activity_prints_agent_time ON activity_prints(agent_id, observed_at DESC);

CREATE TABLE IF NOT EXISTS activity_bandwidth (
  id bigserial PRIMARY KEY,
  agent_id uuid NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
  tenant_id uuid REFERENCES tenants(id) ON DELETE SET NULL,
  day date NOT NULL,
  account text NOT NULL DEFAULT '',
  bytes_in_local bigint NOT NULL DEFAULT 0,
  bytes_out_local bigint NOT NULL DEFAULT 0,
  bytes_in_internet bigint NOT NULL DEFAULT 0,
  bytes_out_internet bigint NOT NULL DEFAULT 0,
  UNIQUE (agent_id, day, account)
);
CREATE INDEX IF NOT EXISTS activity_bandwidth_tenant_day ON activity_bandwidth(tenant_id, day DESC);

ALTER TABLE report_jobs DROP CONSTRAINT IF EXISTS report_jobs_kind_check;
ALTER TABLE report_jobs ADD CONSTRAINT report_jobs_kind_check
  CHECK (kind IN (
    'patch_compliance','backup_rpo','network_uptime',
    'license_compliance','agent_outdated','security_summary',
    'inventory_changes','usb_events',
    'visited_websites','app_usage','work_time','print_audit'
  ));

-- +goose Down
ALTER TABLE report_jobs DROP CONSTRAINT IF EXISTS report_jobs_kind_check;
ALTER TABLE report_jobs ADD CONSTRAINT report_jobs_kind_check
  CHECK (kind IN (
    'patch_compliance','backup_rpo','network_uptime',
    'license_compliance','agent_outdated','security_summary',
    'inventory_changes','usb_events'
  ));
DROP TABLE IF EXISTS activity_bandwidth;
DROP TABLE IF EXISTS activity_prints;
DROP TABLE IF EXISTS activity_websites;
DROP TABLE IF EXISTS activity_app_usage;
DROP TABLE IF EXISTS activity_sessions;
DROP TABLE IF EXISTS activity_policies;
