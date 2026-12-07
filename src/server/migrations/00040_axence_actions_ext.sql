-- +goose Up
-- Axence: service start/stop/pause + Windows Event Log write; seed software patterns.

ALTER TABLE commands DROP CONSTRAINT IF EXISTS commands_type_check;
ALTER TABLE commands ADD CONSTRAINT commands_type_check CHECK (type = ANY (ARRAY[
  'wu_scan'::text, 'wu_install'::text, 'collect_inventory'::text, 'collect_events'::text,
  'self_update'::text, 'network_probe'::text, 'network_check_run'::text, 'remote_desktop'::text,
  'set_local_password'::text, 'deploy_msi'::text, 'collect_activity'::text,
  'snmp_poll_interfaces'::text, 'restart_service'::text, 'run_command'::text,
  'run_script'::text, 'reboot_host'::text, 'shutdown_host'::text, 'wake_on_lan'::text,
  'file_scan'::text, 'hd_message'::text,
  'service_control'::text, 'write_event_log'::text
]));

INSERT INTO software_patterns (tenant_id, name, publisher_regex, product_regex, category)
SELECT NULL, v.name, v.pub, v.prod, v.cat
FROM (VALUES
  ('Microsoft Office', '(?i)microsoft', '(?i)office|microsoft 365|visio|project', 'productivity'),
  ('Adobe Acrobat', '(?i)adobe', '(?i)acrobat|reader', 'productivity'),
  ('Google Chrome', '(?i)google', '(?i)chrome', 'browser'),
  ('Mozilla Firefox', '(?i)mozilla', '(?i)firefox', 'browser'),
  ('7-Zip', '(?i)igor pavlov|7-zip', '(?i)7-zip', 'utility'),
  ('VLC', '(?i)videolan', '(?i)vlc', 'multimedia'),
  ('TeamViewer', '(?i)teamviewer', '(?i)teamviewer', 'remote'),
  ('AnyDesk', '(?i)anydesk', '(?i)anydesk', 'remote')
) AS v(name, pub, prod, cat)
WHERE NOT EXISTS (
  SELECT 1 FROM software_patterns sp WHERE sp.tenant_id IS NULL AND sp.name = v.name
);

-- +goose Down
ALTER TABLE commands DROP CONSTRAINT IF EXISTS commands_type_check;
ALTER TABLE commands ADD CONSTRAINT commands_type_check CHECK (type = ANY (ARRAY[
  'wu_scan'::text, 'wu_install'::text, 'collect_inventory'::text, 'collect_events'::text,
  'self_update'::text, 'network_probe'::text, 'network_check_run'::text, 'remote_desktop'::text,
  'set_local_password'::text, 'deploy_msi'::text, 'collect_activity'::text,
  'snmp_poll_interfaces'::text, 'restart_service'::text, 'run_command'::text,
  'run_script'::text, 'reboot_host'::text, 'shutdown_host'::text, 'wake_on_lan'::text,
  'file_scan'::text, 'hd_message'::text
]));
