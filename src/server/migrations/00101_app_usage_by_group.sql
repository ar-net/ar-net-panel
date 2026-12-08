-- +goose Up
-- App usage grouped by functional category (Document editing, Web Browsing, …).

ALTER TABLE report_jobs DROP CONSTRAINT IF EXISTS report_jobs_kind_check;
ALTER TABLE report_jobs ADD CONSTRAINT report_jobs_kind_check
  CHECK (kind IN (
    'patch_compliance','backup_rpo','network_uptime','license_compliance','agent_outdated',
    'security_summary','inventory_changes','usb_events','visited_websites','app_usage',
    'app_usage_by_group',
    'work_time','print_audit','email_headers','productivity_summary','usb_file_audit',
    'alerts_summary','helpdesk_sla','inventory_snapshot','block_violations','bandwidth_summary',
    'asset_relations','asset_ops','login_audit','network_map_uptime','exe_inventory',
    'snmp_oid_status','mobile_inventory_audit','port_map_summary','helpdesk_aging','software_seats',
    'traps_summary','dataguard_acl_summary','smarttime_top_users','port_traffic','deploy_msi_status',
    'usb_temp_history','deferred_deploys','agent_online_summary','syslog_summary','netflow_summary',
    'file_scan_summary','hd_approvals_pending','script_runs_summary','compliance_acks','whistleblower_inbox',
    'startup_items','registry_inventory','screenshot_summary','hd_broadcasts','hd_chat_summary',
    'mobile_mdm_summary','agent_rollouts','check_failures','msi_catalog','offline_scans',
    'remote_sessions','im_messages','map_devices_by_group','asset_attributes','asset_types_catalog',
    'hd_custom_fields','winget_commands','trap_oid_detail','after_hours_apps','software_patterns',
    'ad_group_members','network_sites_summary','license_keys','print_cost_summary','productivity_rules',
    'mobile_mdm_commands','quiet_hours_rules','map_context_tools','local_policy_apply','alert_rules_catalog',
    'remote_file_transfers','hd_broadcast_gaps','hd_time_log','hd_category_backlog','hd_substitutions',
    'asset_by_type','mobile_barcode_scans','system_errors_summary','commands_ops_summary','bandwidth_by_process',
    'alert_action_log','ad_sync_health','dataguard_device_policy','mib_oid_catalog','audit_log_export',
    'winget_inventory','dataguard_ntfs_paths','business_hours_config','winget_upgrades_due','smtp_server_status',
    'trap_oid_labeled','productivity_by_day','work_time_by_day','app_usage_top','website_top',
    'idle_time_summary','print_by_user','screenshot_by_user','email_volume_summary','block_violations_by_day',
    'after_hours_www','devices_by_site','checks_by_kind','alerts_open_aging','snmp_interface_summary',
    'netflow_top_talkers','discovery_hosts_summary','map_uptime_by_device','agents_by_version','software_install_delta',
    'hardware_summary','patch_missing_by_kb','license_overuse','winget_source_summary','asset_relations_count',
    'usb_events_by_day','usb_file_ops_summary','dataguard_acl_principals','device_policy_principals','login_failures_summary',
    'alert_rules_fire_rate','notify_channel_health','hd_tickets_by_status','hd_sla_breaches','hd_agent_workload'
  ));

-- +goose Down
ALTER TABLE report_jobs DROP CONSTRAINT IF EXISTS report_jobs_kind_check;
ALTER TABLE report_jobs ADD CONSTRAINT report_jobs_kind_check
  CHECK (kind IN (
    'patch_compliance','backup_rpo','network_uptime','license_compliance','agent_outdated',
    'security_summary','inventory_changes','usb_events','visited_websites','app_usage',
    'work_time','print_audit','email_headers','productivity_summary','usb_file_audit',
    'alerts_summary','helpdesk_sla','inventory_snapshot','block_violations','bandwidth_summary',
    'asset_relations','asset_ops','login_audit','network_map_uptime','exe_inventory',
    'snmp_oid_status','mobile_inventory_audit','port_map_summary','helpdesk_aging','software_seats',
    'traps_summary','dataguard_acl_summary','smarttime_top_users','port_traffic','deploy_msi_status',
    'usb_temp_history','deferred_deploys','agent_online_summary','syslog_summary','netflow_summary',
    'file_scan_summary','hd_approvals_pending','script_runs_summary','compliance_acks','whistleblower_inbox',
    'startup_items','registry_inventory','screenshot_summary','hd_broadcasts','hd_chat_summary',
    'mobile_mdm_summary','agent_rollouts','check_failures','msi_catalog','offline_scans',
    'remote_sessions','im_messages','map_devices_by_group','asset_attributes','asset_types_catalog',
    'hd_custom_fields','winget_commands','trap_oid_detail','after_hours_apps','software_patterns',
    'ad_group_members','network_sites_summary','license_keys','print_cost_summary','productivity_rules',
    'mobile_mdm_commands','quiet_hours_rules','map_context_tools','local_policy_apply','alert_rules_catalog',
    'remote_file_transfers','hd_broadcast_gaps','hd_time_log','hd_category_backlog','hd_substitutions',
    'asset_by_type','mobile_barcode_scans','system_errors_summary','commands_ops_summary','bandwidth_by_process',
    'alert_action_log','ad_sync_health','dataguard_device_policy','mib_oid_catalog','audit_log_export',
    'winget_inventory','dataguard_ntfs_paths','business_hours_config','winget_upgrades_due','smtp_server_status',
    'trap_oid_labeled','productivity_by_day','work_time_by_day','app_usage_top','website_top',
    'idle_time_summary','print_by_user','screenshot_by_user','email_volume_summary','block_violations_by_day',
    'after_hours_www','devices_by_site','checks_by_kind','alerts_open_aging','snmp_interface_summary',
    'netflow_top_talkers','discovery_hosts_summary','map_uptime_by_device','agents_by_version','software_install_delta',
    'hardware_summary','patch_missing_by_kb','license_overuse','winget_source_summary','asset_relations_count',
    'usb_events_by_day','usb_file_ops_summary','dataguard_acl_principals','device_policy_principals','login_failures_summary',
    'alert_rules_fire_rate','notify_channel_health','hd_tickets_by_status','hd_sla_breaches','hd_agent_workload'
  ));
