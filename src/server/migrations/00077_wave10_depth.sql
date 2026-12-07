-- +goose Up
-- Wave 10: port-map traffic join readiness, ACL host bind, SNMP trap alert match, report pack.

ALTER TABLE dataguard_acls
  ADD COLUMN IF NOT EXISTS agent_id uuid REFERENCES agents(id) ON DELETE CASCADE,
  ADD COLUMN IF NOT EXISTS network_map_id uuid REFERENCES network_maps(id) ON DELETE SET NULL,
  ADD COLUMN IF NOT EXISTS path_prefix text NOT NULL DEFAULT '',
  ADD COLUMN IF NOT EXISTS deny_paths jsonb NOT NULL DEFAULT '[]'::jsonb;
CREATE INDEX IF NOT EXISTS dataguard_acls_agent
  ON dataguard_acls(agent_id) WHERE agent_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS dataguard_acls_map
  ON dataguard_acls(network_map_id) WHERE network_map_id IS NOT NULL;

CREATE UNIQUE INDEX IF NOT EXISTS network_port_maps_device_if
  ON network_port_maps (device_id, if_index)
  WHERE device_id IS NOT NULL;

ALTER TABLE alert_rules
  ADD COLUMN IF NOT EXISTS match_oid_prefix text NOT NULL DEFAULT '';

ALTER TABLE alert_rules DROP CONSTRAINT IF EXISTS alert_rules_event_type_check;
ALTER TABLE alert_rules ADD CONSTRAINT alert_rules_event_type_check CHECK (event_type IN (
  'agent_offline','check_down','missing_kb','usb_connect','wu_failed','network_down','patch_critical',
  'backup_rpo','productivity_daily','report_ready',
  'live_cpu_high','live_mem_high','live_disk_high',
  'block_violation','snmp_trap'
));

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
    'helpdesk_aging','software_seats','traps_summary','dataguard_acl_summary','smarttime_top_users',
    'port_traffic','deploy_msi_status','usb_temp_history','deferred_deploys','agent_online_summary',
    'syslog_summary','netflow_summary','file_scan_summary','hd_approvals_pending','script_runs_summary'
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
    'exe_inventory','snmp_oid_status','mobile_inventory_audit','port_map_summary',
    'helpdesk_aging','software_seats','traps_summary','dataguard_acl_summary','smarttime_top_users'
  ));

ALTER TABLE alert_rules DROP CONSTRAINT IF EXISTS alert_rules_event_type_check;
ALTER TABLE alert_rules ADD CONSTRAINT alert_rules_event_type_check CHECK (event_type IN (
  'agent_offline','check_down','missing_kb','usb_connect','wu_failed','network_down','patch_critical',
  'backup_rpo','productivity_daily','report_ready',
  'live_cpu_high','live_mem_high','live_disk_high',
  'block_violation'
));

ALTER TABLE alert_rules DROP COLUMN IF EXISTS match_oid_prefix;
DROP INDEX IF EXISTS network_port_maps_device_if;
DROP INDEX IF EXISTS dataguard_acls_map;
DROP INDEX IF EXISTS dataguard_acls_agent;
ALTER TABLE dataguard_acls
  DROP COLUMN IF EXISTS deny_paths,
  DROP COLUMN IF EXISTS path_prefix,
  DROP COLUMN IF EXISTS network_map_id,
  DROP COLUMN IF EXISTS agent_id;
