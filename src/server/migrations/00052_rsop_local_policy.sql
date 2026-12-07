-- +goose Up
-- RSoP inventory (gpresult) and local LGPO/registry policy apply — no DC writes.

CREATE TABLE agent_rsop (
  agent_id uuid PRIMARY KEY REFERENCES agents(id) ON DELETE CASCADE,
  collected_at timestamptz NOT NULL DEFAULT now(),
  command_id uuid REFERENCES commands(id) ON DELETE SET NULL,
  summary jsonb NOT NULL DEFAULT '{}'::jsonb,
  log_excerpt text NOT NULL DEFAULT ''
);
CREATE INDEX agent_rsop_collected_idx ON agent_rsop (collected_at DESC);

CREATE TABLE local_policy_templates (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid REFERENCES tenants(id) ON DELETE CASCADE,
  name text NOT NULL,
  description text NOT NULL DEFAULT '',
  payload jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX local_policy_templates_tenant_name ON local_policy_templates (
  COALESCE(tenant_id, '00000000-0000-0000-0000-000000000000'::uuid), lower(name));

ALTER TABLE commands DROP CONSTRAINT IF EXISTS commands_type_check;
ALTER TABLE commands ADD CONSTRAINT commands_type_check CHECK (type = ANY (ARRAY[
  'wu_scan'::text, 'wu_install'::text, 'collect_inventory'::text, 'collect_events'::text,
  'self_update'::text, 'network_probe'::text, 'network_check_run'::text, 'remote_desktop'::text,
  'set_local_password'::text, 'deploy_msi'::text, 'collect_activity'::text,
  'snmp_poll_interfaces'::text, 'restart_service'::text, 'run_command'::text,
  'run_script'::text, 'reboot_host'::text, 'shutdown_host'::text, 'wake_on_lan'::text,
  'file_scan'::text, 'hd_message'::text,
  'service_control'::text, 'write_event_log'::text,
  'uninstall_msi'::text, 'desktop_notify'::text, 'apply_dataguard_acls'::text,
  'collect_gpresult'::text, 'apply_local_policy'::text
]));

-- Global default template (tenant_id NULL) — proxy PAC + optional USB deny flags.
INSERT INTO local_policy_templates (tenant_id, name, description, payload) VALUES (
  NULL,
  'arnet-baseline',
  'Ar-Net baseline: HKLM proxy PAC path, optional RemovableStorage Deny_Write (local registry only).',
  '{"proxy_auto_config_url":"","deny_write_removable":false,"gpupdate":true}'::jsonb
);

-- +goose Down
ALTER TABLE commands DROP CONSTRAINT IF EXISTS commands_type_check;
ALTER TABLE commands ADD CONSTRAINT commands_type_check CHECK (type = ANY (ARRAY[
  'wu_scan'::text, 'wu_install'::text, 'collect_inventory'::text, 'collect_events'::text,
  'self_update'::text, 'network_probe'::text, 'network_check_run'::text, 'remote_desktop'::text,
  'set_local_password'::text, 'deploy_msi'::text, 'collect_activity'::text,
  'snmp_poll_interfaces'::text, 'restart_service'::text, 'run_command'::text,
  'run_script'::text, 'reboot_host'::text, 'shutdown_host'::text, 'wake_on_lan'::text,
  'file_scan'::text, 'hd_message'::text,
  'service_control'::text, 'write_event_log'::text,
  'uninstall_msi'::text, 'desktop_notify'::text, 'apply_dataguard_acls'::text
]));

DROP TABLE IF EXISTS local_policy_templates;
DROP TABLE IF EXISTS agent_rsop;