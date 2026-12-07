-- +goose Up
-- Wave 8: DataGuard Atlas hierarchy (map/host), ACL apply-on-logon,
-- mobile inventory audit compare support, report pack expansion.

ALTER TABLE usb_policies
  ADD COLUMN IF NOT EXISTS network_map_id uuid REFERENCES network_maps(id) ON DELETE SET NULL,
  ADD COLUMN IF NOT EXISTS agent_id uuid REFERENCES agents(id) ON DELETE CASCADE;

CREATE INDEX IF NOT EXISTS usb_policies_map ON usb_policies(network_map_id) WHERE network_map_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS usb_policies_agent ON usb_policies(agent_id) WHERE agent_id IS NOT NULL;

ALTER TABLE dataguard_acls
  ADD COLUMN IF NOT EXISTS apply_on_logon boolean NOT NULL DEFAULT false;

CREATE INDEX IF NOT EXISTS dataguard_acls_logon
  ON dataguard_acls(tenant_id) WHERE apply_on_logon;

-- Optional audit batch label on mobile barcode scans (compare two audits).
ALTER TABLE mobile_inventory_scans
  ADD COLUMN IF NOT EXISTS audit_label text NOT NULL DEFAULT '';

CREATE INDEX IF NOT EXISTS mobile_inventory_scans_audit
  ON mobile_inventory_scans(tenant_id, audit_label, created_at DESC)
  WHERE audit_label <> '';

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
    'asset_relations','asset_ops','login_audit','network_map_uptime'
  ));

DROP INDEX IF EXISTS mobile_inventory_scans_audit;
ALTER TABLE mobile_inventory_scans DROP COLUMN IF EXISTS audit_label;

DROP INDEX IF EXISTS dataguard_acls_logon;
ALTER TABLE dataguard_acls DROP COLUMN IF EXISTS apply_on_logon;

DROP INDEX IF EXISTS usb_policies_agent;
DROP INDEX IF EXISTS usb_policies_map;
ALTER TABLE usb_policies DROP COLUMN IF EXISTS agent_id;
ALTER TABLE usb_policies DROP COLUMN IF EXISTS network_map_id;
