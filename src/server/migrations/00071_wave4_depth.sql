-- +goose Up
-- Wave 4: file-scan metadata/ZIP/preview, RD multi-monitor + screen mask,
-- encrypted USB allow, report favorites/history, Android inventory barcode, WinGet cmd.

ALTER TABLE file_scan_results
  ADD COLUMN IF NOT EXISTS mtime timestamptz,
  ADD COLUMN IF NOT EXISTS sha256 text NOT NULL DEFAULT '',
  ADD COLUMN IF NOT EXISTS mime text NOT NULL DEFAULT '',
  ADD COLUMN IF NOT EXISTS zip_entries jsonb NOT NULL DEFAULT '[]'::jsonb,
  ADD COLUMN IF NOT EXISTS preview_text text NOT NULL DEFAULT '',
  ADD COLUMN IF NOT EXISTS command_id uuid REFERENCES commands(id) ON DELETE SET NULL;
CREATE INDEX IF NOT EXISTS file_scan_results_agent_mtime
  ON file_scan_results(agent_id, scanned_at DESC);

ALTER TABLE remote_sessions
  ADD COLUMN IF NOT EXISTS monitor_index int NOT NULL DEFAULT 0,
  ADD COLUMN IF NOT EXISTS screen_mask jsonb NOT NULL DEFAULT 'null'::jsonb,
  ADD COLUMN IF NOT EXISTS multi_admin boolean NOT NULL DEFAULT false;

ALTER TABLE usb_policies
  ADD COLUMN IF NOT EXISTS allow_encrypted_removable boolean NOT NULL DEFAULT false;

CREATE TABLE IF NOT EXISTS report_favorites (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  tenant_id uuid REFERENCES tenants(id) ON DELETE CASCADE,
  kind text NOT NULL,
  label text NOT NULL DEFAULT '',
  params jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS report_favorites_user_kind_tenant
  ON report_favorites (
    user_id, kind, COALESCE(tenant_id, '00000000-0000-0000-0000-000000000000'::uuid)
  );
CREATE INDEX IF NOT EXISTS report_favorites_user ON report_favorites(user_id, created_at DESC);

-- Soft history view over report_jobs (no new table required); index for recent lookups.
CREATE INDEX IF NOT EXISTS report_jobs_requested_user
  ON report_jobs(requested_by, created_at DESC);

CREATE TABLE IF NOT EXISTS mobile_inventory_scans (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid REFERENCES tenants(id) ON DELETE CASCADE,
  device_id uuid REFERENCES mobile_devices(id) ON DELETE SET NULL,
  barcode text NOT NULL,
  raw_payload jsonb NOT NULL DEFAULT '{}'::jsonb,
  matched_asset_id uuid REFERENCES assets(id) ON DELETE SET NULL,
  match_status text NOT NULL DEFAULT 'unmatched'
    CHECK (match_status IN ('matched','unmatched','conflict','created')),
  scanned_by uuid REFERENCES users(id) ON DELETE SET NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS mobile_inventory_scans_tenant
  ON mobile_inventory_scans(tenant_id, created_at DESC);
CREATE INDEX IF NOT EXISTS mobile_inventory_scans_barcode
  ON mobile_inventory_scans(barcode);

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
  'hd_im'::text, 'usb_temp_unblock'::text, 'remote_control'::text
]));

DROP TABLE IF EXISTS mobile_inventory_scans;
DROP INDEX IF EXISTS report_jobs_created_user;
DROP TABLE IF EXISTS report_favorites;
ALTER TABLE usb_policies DROP COLUMN IF EXISTS allow_encrypted_removable;
ALTER TABLE remote_sessions DROP COLUMN IF EXISTS multi_admin;
ALTER TABLE remote_sessions DROP COLUMN IF EXISTS screen_mask;
ALTER TABLE remote_sessions DROP COLUMN IF EXISTS monitor_index;
ALTER TABLE file_scan_results DROP COLUMN IF EXISTS command_id;
ALTER TABLE file_scan_results DROP COLUMN IF EXISTS preview_text;
ALTER TABLE file_scan_results DROP COLUMN IF EXISTS zip_entries;
ALTER TABLE file_scan_results DROP COLUMN IF EXISTS mime;
ALTER TABLE file_scan_results DROP COLUMN IF EXISTS sha256;
ALTER TABLE file_scan_results DROP COLUMN IF EXISTS mtime;
