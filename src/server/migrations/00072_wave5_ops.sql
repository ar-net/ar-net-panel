-- +goose Up
-- Wave 5: packet-loss column, map context tools, report spaces, exclude printers, process ops commands.

ALTER TABLE network_checks
  ADD COLUMN IF NOT EXISTS last_packet_loss_pct double precision;

ALTER TABLE usb_policies
  ADD COLUMN IF NOT EXISTS exclude_printers boolean NOT NULL DEFAULT false;

CREATE TABLE IF NOT EXISTS map_context_tools (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid REFERENCES tenants(id) ON DELETE CASCADE,
  name text NOT NULL,
  tool_kind text NOT NULL DEFAULT 'url'
    CHECK (tool_kind IN ('url','script','builtin')),
  url_template text NOT NULL DEFAULT '',
  script_slug text NOT NULL DEFAULT '',
  builtin_action text NOT NULL DEFAULT '',
  sort_order int NOT NULL DEFAULT 100,
  enabled boolean NOT NULL DEFAULT true,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS map_context_tools_tenant
  ON map_context_tools(tenant_id, sort_order);

CREATE TABLE IF NOT EXISTS report_spaces (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid REFERENCES tenants(id) ON DELETE CASCADE,
  name text NOT NULL,
  description text NOT NULL DEFAULT '',
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS report_spaces_tenant_name
  ON report_spaces (COALESCE(tenant_id, '00000000-0000-0000-0000-000000000000'::uuid), lower(name));

ALTER TABLE report_favorites
  ADD COLUMN IF NOT EXISTS space_id uuid REFERENCES report_spaces(id) ON DELETE SET NULL;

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
  'collect_gpresult'::text, 'apply_local_policy'::text,
  'hd_im'::text, 'usb_temp_unblock'::text, 'remote_control'::text,
  'winget_upgrade'::text,
  'process_list'::text, 'process_kill'::text
]));

-- Seed a few default map tools (global, tenant_id NULL).
INSERT INTO map_context_tools (tenant_id, name, tool_kind, url_template, builtin_action, sort_order)
SELECT NULL, v.name, v.tool_kind, v.url_template, v.builtin_action, v.sort_order
FROM (VALUES
  ('Ping (panel)', 'builtin', '', 'run_icmp', 10),
  ('Otwórz HTTP', 'url', 'http://{ip}/', '', 20),
  ('Otwórz HTTPS', 'url', 'https://{ip}/', '', 30),
  ('RDP client hint', 'builtin', '', 'rdp_hint', 40)
) AS v(name, tool_kind, url_template, builtin_action, sort_order)
WHERE NOT EXISTS (SELECT 1 FROM map_context_tools WHERE tenant_id IS NULL AND name = v.name);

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
  'uninstall_msi'::text, 'desktop_notify'::text, 'apply_dataguard_acls'::text,
  'collect_gpresult'::text, 'apply_local_policy'::text,
  'hd_im'::text, 'usb_temp_unblock'::text, 'remote_control'::text,
  'winget_upgrade'::text
]));

ALTER TABLE report_favorites DROP COLUMN IF EXISTS space_id;
DROP TABLE IF EXISTS report_spaces;
DROP TABLE IF EXISTS map_context_tools;
ALTER TABLE usb_policies DROP COLUMN IF EXISTS exclude_printers;
ALTER TABLE network_checks DROP COLUMN IF EXISTS last_packet_loss_pct;
