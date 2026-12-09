-- +goose Up
-- Nakivo Director sync via LAN Scan Server / probe agent (panel never dials private Director).

ALTER TABLE nakivo_connections
  ADD COLUMN IF NOT EXISTS probe_agent_id uuid REFERENCES agents(id) ON DELETE SET NULL;

CREATE INDEX IF NOT EXISTS nakivo_connections_probe_agent_idx
  ON nakivo_connections (probe_agent_id) WHERE probe_agent_id IS NOT NULL;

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
  'process_list'::text, 'process_kill'::text,
  'registry_read'::text, 'registry_write'::text,
  'collect_exe_registry'::text, 'file_distribute'::text,
  'collect_winget'::text,
  'file_list'::text, 'file_get'::text, 'file_put'::text,
  'nakivo_sync'::text
]));

-- +goose Down
ALTER TABLE nakivo_connections DROP COLUMN IF EXISTS probe_agent_id;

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
  'process_list'::text, 'process_kill'::text,
  'registry_read'::text, 'registry_write'::text,
  'collect_exe_registry'::text, 'file_distribute'::text,
  'collect_winget'::text,
  'file_list'::text, 'file_get'::text, 'file_put'::text
]));
