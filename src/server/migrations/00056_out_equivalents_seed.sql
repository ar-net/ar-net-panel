-- +goose Up
-- Product-equivalent seed data for former Out items: LGPO templates + sample SMIv2 MIB tree.

INSERT INTO local_policy_templates (tenant_id, name, description, payload)
SELECT NULL, v.name, v.description, v.payload::jsonb
FROM (VALUES
  (
    'arnet-pac-local-proxy',
    'Point WinINET PAC at local Ar-Net HTTP proxy (127.0.0.1:3128). Pair with activity_policy pac_enabled.',
    '{"proxy_auto_config_url":"http://127.0.0.1:3128/proxy.pac","gpupdate":true}'
  ),
  (
    'arnet-usb-deny-write',
    'Local RemovableStorage Deny_Write (registry/LGPO style — not DC GPO write).',
    '{"deny_write_removable":true,"gpupdate":true}'
  ),
  (
    'arnet-doh-off',
    'Disable Chrome/Edge Secure DNS (DoH) via HKLM policy registry entries.',
    '{"gpupdate":true,"registry":[{"hive":"HKLM","path":"SOFTWARE\\Policies\\Google\\Chrome","name":"DnsOverHttpsMode","type":"string","value":"off"},{"hive":"HKLM","path":"SOFTWARE\\Policies\\Microsoft\\Edge","name":"DnsOverHttpsMode","type":"string","value":"off"}]}'
  )
) AS v(name, description, payload)
WHERE NOT EXISTS (
  SELECT 1 FROM local_policy_templates t
  WHERE t.tenant_id IS NULL AND lower(t.name) = lower(v.name)
);

-- Sample IF-MIB subset for MIB Browser (global tenant_id NULL) when table allows NULL tenant.
INSERT INTO network_mibs (tenant_id, name, source_filename, oid_tree)
SELECT NULL, 'IF-MIB (sample)', 'IF-MIB.sample.json',
  '[{"name":"mib-2","oid":"1.3.6.1.2.1","children":[{"name":"interfaces","oid":"1.3.6.1.2.1.2","children":[{"name":"ifNumber","oid":"1.3.6.1.2.1.2.1"},{"name":"ifTable","oid":"1.3.6.1.2.1.2.2","children":[{"name":"ifEntry","oid":"1.3.6.1.2.1.2.2.1","children":[{"name":"ifIndex","oid":"1.3.6.1.2.1.2.2.1.1"},{"name":"ifDescr","oid":"1.3.6.1.2.1.2.2.1.2"},{"name":"ifType","oid":"1.3.6.1.2.1.2.2.1.3"},{"name":"ifInOctets","oid":"1.3.6.1.2.1.2.2.1.10"},{"name":"ifOutOctets","oid":"1.3.6.1.2.1.2.2.1.16"}]}]}]}]}]'::jsonb
WHERE NOT EXISTS (
  SELECT 1 FROM network_mibs WHERE tenant_id IS NULL AND name = 'IF-MIB (sample)'
);

-- +goose Down
DELETE FROM network_mibs WHERE tenant_id IS NULL AND name = 'IF-MIB (sample)';
DELETE FROM local_policy_templates
 WHERE tenant_id IS NULL
   AND name IN ('arnet-pac-local-proxy', 'arnet-usb-deny-write', 'arnet-doh-off');
