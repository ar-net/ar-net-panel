-- +goose Up
-- Command signing is enforced in application code; columns already exist on commands.
-- OTA rollout plans, network monitoring, notifications, report jobs.

CREATE TABLE IF NOT EXISTS agent_rollouts (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  created_at timestamptz NOT NULL DEFAULT now(),
  release_id uuid NOT NULL REFERENCES agent_releases(id),
  stage text NOT NULL DEFAULT 'canary' CHECK (stage IN ('canary','staged','full')),
  target_percent int NOT NULL DEFAULT 5 CHECK (target_percent BETWEEN 1 AND 100),
  agent_ids uuid[] NOT NULL DEFAULT '{}',
  status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','running','paused','succeeded','failed','rolled_back')),
  fail_threshold_percent int NOT NULL DEFAULT 20 CHECK (fail_threshold_percent BETWEEN 1 AND 100),
  previous_version text NOT NULL DEFAULT '',
  note text NOT NULL DEFAULT '',
  started_at timestamptz,
  finished_at timestamptz,
  created_by uuid REFERENCES users(id)
);

CREATE TABLE IF NOT EXISTS agent_rollout_results (
  rollout_id uuid NOT NULL REFERENCES agent_rollouts(id) ON DELETE CASCADE,
  agent_id uuid NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
  command_id uuid REFERENCES commands(id),
  status text NOT NULL DEFAULT 'queued' CHECK (status IN ('queued','succeeded','failed','skipped','rolled_back')),
  from_version text NOT NULL DEFAULT '',
  to_version text NOT NULL DEFAULT '',
  log_tail text NOT NULL DEFAULT '',
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (rollout_id, agent_id)
);

-- tenant_agent_policy already has min_agent_version + channel; extend with fail-closed auto rollout flag.
-- Separate ALTER statements (goose splits on ';').
ALTER TABLE tenant_agent_policy
  ADD COLUMN IF NOT EXISTS auto_update_channel text NOT NULL DEFAULT 'stable';
ALTER TABLE tenant_agent_policy
  DROP CONSTRAINT IF EXISTS tenant_agent_policy_auto_update_channel_check;
ALTER TABLE tenant_agent_policy
  ADD CONSTRAINT tenant_agent_policy_auto_update_channel_check
    CHECK (auto_update_channel IN ('stable','canary','off'));

CREATE TABLE IF NOT EXISTS network_sites (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  created_at timestamptz NOT NULL DEFAULT now(),
  tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  name text NOT NULL,
  cidrs text[] NOT NULL DEFAULT '{}',
  probe_agent_id uuid REFERENCES agents(id) ON DELETE SET NULL,
  enabled boolean NOT NULL DEFAULT true,
  UNIQUE (tenant_id, name)
);

CREATE TABLE IF NOT EXISTS network_devices (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  created_at timestamptz NOT NULL DEFAULT now(),
  site_id uuid NOT NULL REFERENCES network_sites(id) ON DELETE CASCADE,
  ip inet NOT NULL,
  mac macaddr,
  hostname text NOT NULL DEFAULT '',
  vendor text NOT NULL DEFAULT '',
  device_type text NOT NULL DEFAULT 'unknown',
  status text NOT NULL DEFAULT 'unknown' CHECK (status IN ('up','down','unknown')),
  last_seen_at timestamptz,
  first_seen_at timestamptz NOT NULL DEFAULT now(),
  snmp_sysdescr text NOT NULL DEFAULT '',
  meta jsonb NOT NULL DEFAULT '{}'::jsonb,
  UNIQUE (site_id, ip)
);
CREATE INDEX network_devices_site ON network_devices(site_id);

CREATE TABLE IF NOT EXISTS network_checks (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  created_at timestamptz NOT NULL DEFAULT now(),
  device_id uuid NOT NULL REFERENCES network_devices(id) ON DELETE CASCADE,
  kind text NOT NULL CHECK (kind IN ('icmp','tcp_port','snmp')),
  params jsonb NOT NULL DEFAULT '{}'::jsonb,
  interval_sec int NOT NULL DEFAULT 60 CHECK (interval_sec BETWEEN 15 AND 86400),
  enabled boolean NOT NULL DEFAULT true
);
CREATE INDEX network_checks_device ON network_checks(device_id);

CREATE TABLE IF NOT EXISTS network_check_results (
  id bigserial PRIMARY KEY,
  check_id uuid NOT NULL REFERENCES network_checks(id) ON DELETE CASCADE,
  observed_at timestamptz NOT NULL DEFAULT now(),
  ok boolean NOT NULL,
  latency_ms double precision,
  message text NOT NULL DEFAULT '',
  details jsonb NOT NULL DEFAULT '{}'::jsonb
);
CREATE INDEX network_check_results_check_time ON network_check_results(check_id, observed_at DESC);

CREATE TABLE IF NOT EXISTS network_alerts (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  created_at timestamptz NOT NULL DEFAULT now(),
  site_id uuid NOT NULL REFERENCES network_sites(id) ON DELETE CASCADE,
  device_id uuid REFERENCES network_devices(id) ON DELETE SET NULL,
  check_id uuid REFERENCES network_checks(id) ON DELETE SET NULL,
  severity text NOT NULL DEFAULT 'warning' CHECK (severity IN ('info','warning','critical')),
  title text NOT NULL,
  status text NOT NULL DEFAULT 'open' CHECK (status IN ('open','ack','closed')),
  details jsonb NOT NULL DEFAULT '{}'::jsonb,
  closed_at timestamptz
);

CREATE TABLE IF NOT EXISTS network_map_layout (
  site_id uuid PRIMARY KEY REFERENCES network_sites(id) ON DELETE CASCADE,
  updated_at timestamptz NOT NULL DEFAULT now(),
  nodes jsonb NOT NULL DEFAULT '{}'::jsonb
);

CREATE TABLE IF NOT EXISTS update_schedules (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  created_at timestamptz NOT NULL DEFAULT now(),
  tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  name text NOT NULL,
  cron_expr text NOT NULL DEFAULT '0 20 * * 1-5',
  mode text NOT NULL DEFAULT 'scan' CHECK (mode IN ('scan','install')),
  kb_filter text NOT NULL DEFAULT '',
  agent_ids uuid[] NOT NULL DEFAULT '{}',
  allow_reboot boolean NOT NULL DEFAULT false,
  window_start time NOT NULL DEFAULT '20:00',
  window_end time NOT NULL DEFAULT '02:00',
  enabled boolean NOT NULL DEFAULT true,
  last_run_at timestamptz,
  created_by uuid REFERENCES users(id)
);

CREATE TABLE IF NOT EXISTS notification_channels (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  created_at timestamptz NOT NULL DEFAULT now(),
  tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  kind text NOT NULL CHECK (kind IN ('email','webhook')),
  name text NOT NULL,
  config_enc bytea,
  config_meta jsonb NOT NULL DEFAULT '{}'::jsonb,
  enabled boolean NOT NULL DEFAULT true,
  created_by uuid REFERENCES users(id)
);

CREATE TABLE IF NOT EXISTS notification_subscriptions (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  channel_id uuid NOT NULL REFERENCES notification_channels(id) ON DELETE CASCADE,
  event_type text NOT NULL,
  min_severity text NOT NULL DEFAULT 'warning' CHECK (min_severity IN ('info','warning','critical')),
  UNIQUE (channel_id, event_type)
);

CREATE TABLE IF NOT EXISTS report_jobs (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  created_at timestamptz NOT NULL DEFAULT now(),
  tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  kind text NOT NULL CHECK (kind IN ('patch_compliance','backup_rpo','network_uptime')),
  format text NOT NULL DEFAULT 'csv' CHECK (format IN ('csv','pdf')),
  status text NOT NULL DEFAULT 'queued' CHECK (status IN ('queued','running','succeeded','failed')),
  params jsonb NOT NULL DEFAULT '{}'::jsonb,
  result_path text NOT NULL DEFAULT '',
  error text NOT NULL DEFAULT '',
  finished_at timestamptz,
  requested_by uuid REFERENCES users(id)
);

ALTER TABLE commands DROP CONSTRAINT IF EXISTS commands_type_check;
ALTER TABLE commands ADD CONSTRAINT commands_type_check
  CHECK (type IN ('wu_scan','wu_install','collect_inventory','collect_events','self_update','network_probe'));

-- +goose Down
ALTER TABLE commands DROP CONSTRAINT IF EXISTS commands_type_check;
ALTER TABLE commands ADD CONSTRAINT commands_type_check
  CHECK (type IN ('wu_scan','wu_install','collect_inventory','collect_events','self_update'));
DROP TABLE IF EXISTS report_jobs, notification_subscriptions, notification_channels, update_schedules;
DROP TABLE IF EXISTS network_map_layout, network_alerts, network_check_results, network_checks, network_devices, network_sites;
ALTER TABLE tenant_agent_policy DROP COLUMN IF EXISTS auto_update_channel;
ALTER TABLE tenant_agent_policy DROP COLUMN IF EXISTS min_agent_version;
DROP TABLE IF EXISTS agent_rollout_results, agent_rollouts;
