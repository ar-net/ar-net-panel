-- +goose Up
-- Wave 9: encrypted USB cert trust, mobile audit sessions, report pack expansion.

ALTER TABLE usb_policies
  ADD COLUMN IF NOT EXISTS encrypted_cert_thumbprints jsonb NOT NULL DEFAULT '[]'::jsonb;

CREATE TABLE IF NOT EXISTS mobile_inventory_audits (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  label text NOT NULL,
  notes text NOT NULL DEFAULT '',
  created_by uuid REFERENCES users(id) ON DELETE SET NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, label)
);
CREATE INDEX IF NOT EXISTS mobile_inventory_audits_tenant_time
  ON mobile_inventory_audits (tenant_id, created_at DESC);

ALTER TABLE report_jobs DROP CONSTRAINT IF EXISTS report_jobs_kind_check;
ALTER TABLE report_jobs ADD CONSTRAINT report_jobs_kind_check
  CHECK (kind IN (
    'patch_compliance','backup_rpo','network_uptime',
    'license_compliance','agent_outdated','security_summary',
    'inventory_changes','usb_events',
    'visited_websites','app_usage','work_time','print_audit',
    'email_headers','productivity_summary','usb_file_audit',
    'alerts_summary','helpdesk_sla','inventory_snapshot',
    'block_violations','bandwidth_summary',
    'asset_relations','asset_ops','login_audit','network_map_uptime',
    'exe_inventory','snmp_oid_status','mobile_inventory_audit','port_map_summary',
    'helpdesk_aging','software_seats','traps_summary','dataguard_acl_summary','smarttime_top_users'
  ));

-- +goose Down
ALTER TABLE report_jobs DROP CONSTRAINT IF EXISTS report_jobs_kind_check;
ALTER TABLE report_jobs ADD CONSTRAINT report_jobs_kind_check
  CHECK (kind IN (
    'patch_compliance','backup_rpo','network_uptime',
    'license_compliance','agent_outdated','security_summary',
    'inventory_changes','usb_events',
    'visited_websites','app_usage','work_time','print_audit',
    'email_headers','productivity_summary','usb_file_audit',
    'alerts_summary','helpdesk_sla','inventory_snapshot',
    'block_violations','bandwidth_summary',
    'asset_relations','asset_ops','login_audit','network_map_uptime',
    'exe_inventory','snmp_oid_status','mobile_inventory_audit','port_map_summary'
  ));

DROP TABLE IF EXISTS mobile_inventory_audits;
ALTER TABLE usb_policies DROP COLUMN IF EXISTS encrypted_cert_thumbprints;
