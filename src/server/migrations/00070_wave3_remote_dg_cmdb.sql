-- +goose Up
-- Wave 3: RD block_input + file transfer, tray IM, temp USB unblock,
-- deferred MSI deploy, script run batches, asset types/attributes.

ALTER TABLE remote_sessions
  ADD COLUMN IF NOT EXISTS block_input boolean NOT NULL DEFAULT false;

CREATE TABLE IF NOT EXISTS remote_file_transfers (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  session_id uuid NOT NULL REFERENCES remote_sessions(id) ON DELETE CASCADE,
  direction text NOT NULL CHECK (direction IN ('upload','download')),
  filename text NOT NULL,
  size_bytes bigint NOT NULL DEFAULT 0,
  status text NOT NULL DEFAULT 'pending'
    CHECK (status IN ('pending','transferring','done','failed','cancelled')),
  storage_path text NOT NULL DEFAULT '',
  error text NOT NULL DEFAULT '',
  created_by uuid REFERENCES users(id) ON DELETE SET NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  finished_at timestamptz
);
CREATE INDEX IF NOT EXISTS remote_file_transfers_session ON remote_file_transfers(session_id, created_at DESC);

CREATE TABLE IF NOT EXISTS hd_tray_im_messages (
  id bigserial PRIMARY KEY,
  thread_id uuid REFERENCES hd_chat_threads(id) ON DELETE CASCADE,
  agent_id uuid NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
  direction text NOT NULL CHECK (direction IN ('operator','host')),
  body text NOT NULL,
  delivered_at timestamptz,
  created_by uuid REFERENCES users(id) ON DELETE SET NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS hd_tray_im_agent ON hd_tray_im_messages(agent_id, created_at DESC);
CREATE INDEX IF NOT EXISTS hd_tray_im_thread ON hd_tray_im_messages(thread_id, id);

ALTER TABLE hd_chat_messages
  ADD COLUMN IF NOT EXISTS source text NOT NULL DEFAULT 'panel';
ALTER TABLE hd_chat_messages
  ADD COLUMN IF NOT EXISTS agent_id uuid REFERENCES agents(id) ON DELETE SET NULL;

CREATE TABLE IF NOT EXISTS usb_temp_unblocks (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  agent_id uuid NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
  device_id text NOT NULL DEFAULT '',
  reason text NOT NULL DEFAULT '',
  created_by uuid REFERENCES users(id) ON DELETE SET NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL,
  revoked_at timestamptz,
  audit jsonb NOT NULL DEFAULT '{}'::jsonb
);
CREATE INDEX IF NOT EXISTS usb_temp_unblocks_active
  ON usb_temp_unblocks(agent_id, expires_at)
  WHERE revoked_at IS NULL;

CREATE TABLE IF NOT EXISTS deploy_deferred (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid REFERENCES tenants(id) ON DELETE CASCADE,
  agent_id uuid NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
  package text NOT NULL,
  args text NOT NULL DEFAULT '',
  batch_id text NOT NULL DEFAULT '',
  status text NOT NULL DEFAULT 'waiting'
    CHECK (status IN ('waiting','queued','succeeded','failed','cancelled')),
  command_id uuid REFERENCES commands(id) ON DELETE SET NULL,
  created_by uuid REFERENCES users(id) ON DELETE SET NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL,
  last_error text NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS deploy_deferred_waiting
  ON deploy_deferred(agent_id, status)
  WHERE status = 'waiting';

CREATE TABLE IF NOT EXISTS script_run_batches (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid REFERENCES tenants(id) ON DELETE CASCADE,
  slug text NOT NULL DEFAULT '',
  engine text NOT NULL DEFAULT 'powershell',
  body_hash text NOT NULL DEFAULT '',
  ticket_id uuid REFERENCES hd_tickets(id) ON DELETE SET NULL,
  created_by uuid REFERENCES users(id) ON DELETE SET NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS script_run_batches_created ON script_run_batches(created_at DESC);

CREATE TABLE IF NOT EXISTS asset_types (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid REFERENCES tenants(id) ON DELETE CASCADE,
  slug text NOT NULL,
  name text NOT NULL,
  icon text NOT NULL DEFAULT '',
  enabled boolean NOT NULL DEFAULT true,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, slug)
);
CREATE UNIQUE INDEX IF NOT EXISTS asset_types_global_slug
  ON asset_types(slug) WHERE tenant_id IS NULL;

CREATE TABLE IF NOT EXISTS asset_type_attributes (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  type_id uuid NOT NULL REFERENCES asset_types(id) ON DELETE CASCADE,
  key text NOT NULL,
  label text NOT NULL,
  data_type text NOT NULL DEFAULT 'string'
    CHECK (data_type IN ('string','int','bool','date','enum')),
  required boolean NOT NULL DEFAULT false,
  enum_values jsonb NOT NULL DEFAULT '[]'::jsonb,
  sort_order int NOT NULL DEFAULT 0,
  UNIQUE (type_id, key)
);

ALTER TABLE assets
  ADD COLUMN IF NOT EXISTS type_id uuid REFERENCES asset_types(id) ON DELETE SET NULL;
ALTER TABLE assets
  ADD COLUMN IF NOT EXISTS attributes jsonb NOT NULL DEFAULT '{}'::jsonb;
CREATE INDEX IF NOT EXISTS assets_type_id ON assets(type_id) WHERE type_id IS NOT NULL;

INSERT INTO asset_types (tenant_id, slug, name, icon)
SELECT NULL, v.slug, v.name, v.icon
FROM (VALUES
  ('computer', 'Komputer', 'pc'),
  ('server', 'Serwer', 'server'),
  ('printer', 'Drukarka', 'printer'),
  ('network', 'Urządzenie sieciowe', 'network'),
  ('other', 'Inne', 'box')
) AS v(slug, name, icon)
WHERE NOT EXISTS (
  SELECT 1 FROM asset_types t WHERE t.tenant_id IS NULL AND t.slug = v.slug
);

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
  'collect_gpresult'::text, 'apply_local_policy'::text
]));

ALTER TABLE assets DROP COLUMN IF EXISTS attributes;
ALTER TABLE assets DROP COLUMN IF EXISTS type_id;
DROP TABLE IF EXISTS asset_type_attributes;
DROP TABLE IF EXISTS asset_types;
DROP TABLE IF EXISTS script_run_batches;
DROP TABLE IF EXISTS deploy_deferred;
DROP TABLE IF EXISTS usb_temp_unblocks;
ALTER TABLE hd_chat_messages DROP COLUMN IF EXISTS agent_id;
ALTER TABLE hd_chat_messages DROP COLUMN IF EXISTS source;
DROP TABLE IF EXISTS hd_tray_im_messages;
DROP TABLE IF EXISTS remote_file_transfers;
ALTER TABLE remote_sessions DROP COLUMN IF EXISTS block_input;
