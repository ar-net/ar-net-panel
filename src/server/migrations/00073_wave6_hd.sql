-- +goose Up
-- Wave 6: HelpDesk custom fields + approvals, AD business-card columns, registry commands.

CREATE TABLE IF NOT EXISTS hd_ticket_field_defs (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid REFERENCES tenants(id) ON DELETE CASCADE,
  field_key text NOT NULL,
  label text NOT NULL,
  field_type text NOT NULL DEFAULT 'text'
    CHECK (field_type IN ('text','number','select','bool','date')),
  options jsonb NOT NULL DEFAULT '[]'::jsonb,
  required boolean NOT NULL DEFAULT false,
  sort_order int NOT NULL DEFAULT 100,
  enabled boolean NOT NULL DEFAULT true,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS hd_ticket_field_defs_tenant_key
  ON hd_ticket_field_defs (COALESCE(tenant_id, '00000000-0000-0000-0000-000000000000'::uuid), lower(field_key));

CREATE TABLE IF NOT EXISTS hd_ticket_field_values (
  ticket_id uuid NOT NULL REFERENCES hd_tickets(id) ON DELETE CASCADE,
  field_id uuid NOT NULL REFERENCES hd_ticket_field_defs(id) ON DELETE CASCADE,
  value_text text NOT NULL DEFAULT '',
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (ticket_id, field_id)
);

ALTER TABLE hd_tickets
  ADD COLUMN IF NOT EXISTS requires_approval boolean NOT NULL DEFAULT false;

CREATE TABLE IF NOT EXISTS hd_ticket_approvals (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  ticket_id uuid NOT NULL REFERENCES hd_tickets(id) ON DELETE CASCADE,
  status text NOT NULL DEFAULT 'pending'
    CHECK (status IN ('pending','approved','rejected')),
  requested_by uuid REFERENCES users(id) ON DELETE SET NULL,
  decided_by uuid REFERENCES users(id) ON DELETE SET NULL,
  note text NOT NULL DEFAULT '',
  created_at timestamptz NOT NULL DEFAULT now(),
  decided_at timestamptz
);
CREATE INDEX IF NOT EXISTS hd_ticket_approvals_ticket
  ON hd_ticket_approvals(ticket_id, created_at DESC);

CREATE TABLE IF NOT EXISTS hd_ticket_substitutions (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid REFERENCES tenants(id) ON DELETE CASCADE,
  user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  substitute_user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  starts_at timestamptz NOT NULL DEFAULT now(),
  ends_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  CHECK (user_id <> substitute_user_id)
);
CREATE INDEX IF NOT EXISTS hd_ticket_substitutions_active
  ON hd_ticket_substitutions(user_id, starts_at, ends_at);

ALTER TABLE ad_users
  ADD COLUMN IF NOT EXISTS mail text NOT NULL DEFAULT '',
  ADD COLUMN IF NOT EXISTS telephone text NOT NULL DEFAULT '',
  ADD COLUMN IF NOT EXISTS mobile text NOT NULL DEFAULT '',
  ADD COLUMN IF NOT EXISTS title text NOT NULL DEFAULT '',
  ADD COLUMN IF NOT EXISTS department text NOT NULL DEFAULT '',
  ADD COLUMN IF NOT EXISTS manager_dn text NOT NULL DEFAULT '',
  ADD COLUMN IF NOT EXISTS manager_name text NOT NULL DEFAULT '';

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
  'process_list'::text, 'process_kill'::text
]));

ALTER TABLE ad_users
  DROP COLUMN IF EXISTS mail,
  DROP COLUMN IF EXISTS telephone,
  DROP COLUMN IF EXISTS mobile,
  DROP COLUMN IF EXISTS title,
  DROP COLUMN IF EXISTS department,
  DROP COLUMN IF EXISTS manager_dn,
  DROP COLUMN IF EXISTS manager_name;

DROP TABLE IF EXISTS hd_ticket_substitutions;
DROP TABLE IF EXISTS hd_ticket_approvals;
ALTER TABLE hd_tickets DROP COLUMN IF EXISTS requires_approval;
DROP TABLE IF EXISTS hd_ticket_field_values;
DROP TABLE IF EXISTS hd_ticket_field_defs;
