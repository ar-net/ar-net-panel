-- +goose Up
-- Wave 7: SNMP environmental profiles, EXE/registry inventory, file distribute command.

CREATE TABLE IF NOT EXISTS snmp_oid_profiles (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  name text NOT NULL,
  device_class text NOT NULL DEFAULT 'generic'
    CHECK (device_class IN ('printer','ups','environment','generic')),
  description text NOT NULL DEFAULT '',
  oids jsonb NOT NULL DEFAULT '[]'::jsonb,
  -- oids: [{ "name":"toner_black", "oid":"1.3.6...", "unit":"%", "kind":"gauge" }, ...]
  enabled boolean NOT NULL DEFAULT true,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS snmp_oid_profiles_name ON snmp_oid_profiles (lower(name));

CREATE TABLE IF NOT EXISTS inventory_exe_files (
  id bigserial PRIMARY KEY,
  agent_id uuid NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
  tenant_id uuid REFERENCES tenants(id) ON DELETE SET NULL,
  path text NOT NULL,
  product_name text NOT NULL DEFAULT '',
  company text NOT NULL DEFAULT '',
  file_version text NOT NULL DEFAULT '',
  product_version text NOT NULL DEFAULT '',
  size_bytes bigint,
  scanned_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS inventory_exe_files_agent ON inventory_exe_files(agent_id, scanned_at DESC);

CREATE TABLE IF NOT EXISTS inventory_registry_entries (
  id bigserial PRIMARY KEY,
  agent_id uuid NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
  tenant_id uuid REFERENCES tenants(id) ON DELETE SET NULL,
  hive text NOT NULL DEFAULT 'HKLM',
  path text NOT NULL,
  name text NOT NULL DEFAULT '',
  value_text text NOT NULL DEFAULT '',
  kind text NOT NULL DEFAULT 'string',
  scanned_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS inventory_registry_entries_agent ON inventory_registry_entries(agent_id, scanned_at DESC);

INSERT INTO snmp_oid_profiles (name, device_class, description, oids)
SELECT v.name, v.device_class, v.description, v.oids::jsonb
FROM (VALUES
  ('Printer toner (Printer-MIB)', 'printer', 'Toner / supply levels (hrDeviceStatus + prtMarkerSupplies)',
   '[{"name":"sysDescr","oid":"1.3.6.1.2.1.1.1.0","unit":"","kind":"string"},{"name":"prtMarkerSuppliesDescription","oid":"1.3.6.1.2.1.43.11.1.1.6.1.1","unit":"","kind":"string"},{"name":"prtMarkerSuppliesLevel","oid":"1.3.6.1.2.1.43.11.1.1.9.1.1","unit":"","kind":"gauge"},{"name":"prtMarkerSuppliesMax","oid":"1.3.6.1.2.1.43.11.1.1.8.1.1","unit":"","kind":"gauge"}]'),
  ('UPS battery (UPS-MIB)', 'ups', 'Battery status / charge / temperature',
   '[{"name":"upsIdentModel","oid":"1.3.6.1.2.1.33.1.1.2.0","unit":"","kind":"string"},{"name":"upsBatteryStatus","oid":"1.3.6.1.2.1.33.1.2.1.0","unit":"","kind":"gauge"},{"name":"upsEstimatedChargeRemaining","oid":"1.3.6.1.2.1.33.1.2.4.0","unit":"%","kind":"gauge"},{"name":"upsBatteryTemperature","oid":"1.3.6.1.2.1.33.1.2.7.0","unit":"C","kind":"gauge"}]'),
  ('Environment humidity/temp (ENTITY)', 'environment', 'Generic environmental sensors (vendor-specific OID placeholders)',
   '[{"name":"sysDescr","oid":"1.3.6.1.2.1.1.1.0","unit":"","kind":"string"},{"name":"entPhySensorValue","oid":"1.3.6.1.2.1.99.1.1.1.4.1","unit":"","kind":"gauge"}]')
) AS v(name, device_class, description, oids)
WHERE NOT EXISTS (SELECT 1 FROM snmp_oid_profiles WHERE lower(name)=lower(v.name));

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
  'collect_exe_registry'::text, 'file_distribute'::text
]));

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
  'winget_upgrade'::text,
  'process_list'::text, 'process_kill'::text,
  'registry_read'::text, 'registry_write'::text
]));

DROP TABLE IF EXISTS inventory_registry_entries;
DROP TABLE IF EXISTS inventory_exe_files;
DROP TABLE IF EXISTS snmp_oid_profiles;
