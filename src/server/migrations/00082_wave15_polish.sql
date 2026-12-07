-- +goose Up
-- Wave 15: WinGet inventory list + NTFS path ACL polish + residual report kinds.

CREATE TABLE IF NOT EXISTS inventory_winget_packages (
  id bigserial PRIMARY KEY,
  agent_id uuid NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
  tenant_id uuid REFERENCES tenants(id) ON DELETE SET NULL,
  package_id text NOT NULL,
  name text NOT NULL DEFAULT '',
  version text NOT NULL DEFAULT '',
  available_version text NOT NULL DEFAULT '',
  source text NOT NULL DEFAULT '',
  upgrade_available boolean NOT NULL DEFAULT false,
  scanned_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (agent_id, package_id)
);
CREATE INDEX IF NOT EXISTS inventory_winget_packages_agent
  ON inventory_winget_packages(agent_id, scanned_at DESC);
CREATE INDEX IF NOT EXISTS inventory_winget_packages_tenant
  ON inventory_winget_packages(tenant_id) WHERE tenant_id IS NOT NULL;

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
  'collect_winget'::text
]));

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
    'syslog_summary','netflow_summary','file_scan_summary','hd_approvals_pending','script_runs_summary',
    'compliance_acks','whistleblower_inbox','startup_items','registry_inventory',
    'screenshot_summary','hd_broadcasts','hd_chat_summary','mobile_mdm_summary',
    'agent_rollouts','check_failures','msi_catalog','offline_scans',
    'remote_sessions','im_messages','map_devices_by_group',
    'asset_attributes','asset_types_catalog','hd_custom_fields','winget_commands',
    'trap_oid_detail','after_hours_apps','software_patterns','ad_group_members',
    'network_sites_summary','license_keys',
    'print_cost_summary','productivity_rules','mobile_mdm_commands',
    'quiet_hours_rules','map_context_tools','local_policy_apply','alert_rules_catalog',
    'remote_file_transfers','hd_broadcast_gaps','hd_time_log','hd_category_backlog',
    'hd_substitutions','asset_by_type','mobile_barcode_scans','system_errors_summary',
    'commands_ops_summary','bandwidth_by_process','alert_action_log','ad_sync_health',
    'dataguard_device_policy','mib_oid_catalog','audit_log_export',
    'winget_inventory','dataguard_ntfs_paths'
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
    'helpdesk_aging','software_seats','traps_summary','dataguard_acl_summary','smarttime_top_users',
    'port_traffic','deploy_msi_status','usb_temp_history','deferred_deploys','agent_online_summary',
    'syslog_summary','netflow_summary','file_scan_summary','hd_approvals_pending','script_runs_summary',
    'compliance_acks','whistleblower_inbox','startup_items','registry_inventory',
    'screenshot_summary','hd_broadcasts','hd_chat_summary','mobile_mdm_summary',
    'agent_rollouts','check_failures','msi_catalog','offline_scans',
    'remote_sessions','im_messages','map_devices_by_group',
    'asset_attributes','asset_types_catalog','hd_custom_fields','winget_commands',
    'trap_oid_detail','after_hours_apps','software_patterns','ad_group_members',
    'network_sites_summary','license_keys',
    'print_cost_summary','productivity_rules','mobile_mdm_commands',
    'quiet_hours_rules','map_context_tools','local_policy_apply','alert_rules_catalog',
    'remote_file_transfers','hd_broadcast_gaps','hd_time_log','hd_category_backlog',
    'hd_substitutions','asset_by_type','mobile_barcode_scans','system_errors_summary',
    'commands_ops_summary','bandwidth_by_process','alert_action_log','ad_sync_health',
    'dataguard_device_policy','mib_oid_catalog','audit_log_export'
  ));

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

DROP TABLE IF EXISTS inventory_winget_packages;
