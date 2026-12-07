-- +goose Up
-- Axence-like report kinds parity + nullable tenant for MSP all-tenant jobs.
ALTER TABLE report_jobs ALTER COLUMN tenant_id DROP NOT NULL;

ALTER TABLE report_jobs DROP CONSTRAINT IF EXISTS report_jobs_kind_check;
ALTER TABLE report_jobs ADD CONSTRAINT report_jobs_kind_check
  CHECK (kind IN (
    'patch_compliance','backup_rpo','network_uptime',
    'license_compliance','agent_outdated','security_summary',
    'inventory_changes','usb_events',
    'visited_websites','app_usage','work_time','print_audit',
    'email_headers','productivity_summary','usb_file_audit',
    'alerts_summary','helpdesk_sla','inventory_snapshot',
    'block_violations','bandwidth_summary'
  ));

-- +goose Down
ALTER TABLE report_jobs DROP CONSTRAINT IF EXISTS report_jobs_kind_check;
ALTER TABLE report_jobs ADD CONSTRAINT report_jobs_kind_check
  CHECK (kind IN (
    'patch_compliance','backup_rpo','network_uptime',
    'license_compliance','agent_outdated','security_summary',
    'inventory_changes','usb_events',
    'visited_websites','app_usage','work_time','print_audit',
    'email_headers','productivity_summary','usb_file_audit'
  ));