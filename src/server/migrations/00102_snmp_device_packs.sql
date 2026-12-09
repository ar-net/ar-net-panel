-- +goose Up
-- Global SNMP device packs: richer printer toner (Printer-MIB multi-slot) + switch IF-MIB,
-- and ifOperStatus on interface counter samples.

ALTER TABLE snmp_oid_profiles DROP CONSTRAINT IF EXISTS snmp_oid_profiles_device_class_check;
ALTER TABLE snmp_oid_profiles ADD CONSTRAINT snmp_oid_profiles_device_class_check
  CHECK (device_class IN ('printer','ups','environment','generic','switch','firewall','host'));

-- Enrich existing printer profile (multi-cartridge CMYK slots 1–4 + hr status).
UPDATE snmp_oid_profiles SET
  description = 'Printer-MIB: status + toner/supply levels (slots 1–4, typically CMYK)',
  oids = '[
    {"name":"sysDescr","oid":"1.3.6.1.2.1.1.1.0","unit":"","kind":"string"},
    {"name":"sysName","oid":"1.3.6.1.2.1.1.5.0","unit":"","kind":"string"},
    {"name":"hrDeviceStatus","oid":"1.3.6.1.2.1.25.3.2.1.5.1","unit":"enum","kind":"gauge"},
    {"name":"hrPrinterStatus","oid":"1.3.6.1.2.1.25.3.5.1.1.1","unit":"enum","kind":"gauge"},
    {"name":"toner1_descr","oid":"1.3.6.1.2.1.43.11.1.1.6.1.1","unit":"","kind":"string"},
    {"name":"toner1_level","oid":"1.3.6.1.2.1.43.11.1.1.9.1.1","unit":"","kind":"gauge"},
    {"name":"toner1_max","oid":"1.3.6.1.2.1.43.11.1.1.8.1.1","unit":"","kind":"gauge"},
    {"name":"toner2_descr","oid":"1.3.6.1.2.1.43.11.1.1.6.1.2","unit":"","kind":"string"},
    {"name":"toner2_level","oid":"1.3.6.1.2.1.43.11.1.1.9.1.2","unit":"","kind":"gauge"},
    {"name":"toner2_max","oid":"1.3.6.1.2.1.43.11.1.1.8.1.2","unit":"","kind":"gauge"},
    {"name":"toner3_descr","oid":"1.3.6.1.2.1.43.11.1.1.6.1.3","unit":"","kind":"string"},
    {"name":"toner3_level","oid":"1.3.6.1.2.1.43.11.1.1.9.1.3","unit":"","kind":"gauge"},
    {"name":"toner3_max","oid":"1.3.6.1.2.1.43.11.1.1.8.1.3","unit":"","kind":"gauge"},
    {"name":"toner4_descr","oid":"1.3.6.1.2.1.43.11.1.1.6.1.4","unit":"","kind":"string"},
    {"name":"toner4_level","oid":"1.3.6.1.2.1.43.11.1.1.9.1.4","unit":"","kind":"gauge"},
    {"name":"toner4_max","oid":"1.3.6.1.2.1.43.11.1.1.8.1.4","unit":"","kind":"gauge"}
  ]'::jsonb
WHERE lower(name) = lower('Printer toner (Printer-MIB)');

INSERT INTO snmp_oid_profiles (name, device_class, description, oids)
SELECT v.name, v.device_class, v.description, v.oids::jsonb
FROM (VALUES
  ('Switch IF-MIB (ports overview)', 'switch',
   'IF-MIB inventory: sysDescr/sysName/ifNumber + sample ifOperStatus (full port map via snmp_poll_interfaces)',
   '[{"name":"sysDescr","oid":"1.3.6.1.2.1.1.1.0","unit":"","kind":"string"},{"name":"sysName","oid":"1.3.6.1.2.1.1.5.0","unit":"","kind":"string"},{"name":"sysUpTime","oid":"1.3.6.1.2.1.1.3.0","unit":"timeticks","kind":"counter"},{"name":"ifNumber","oid":"1.3.6.1.2.1.2.1.0","unit":"","kind":"gauge"},{"name":"ifOperStatus.1","oid":"1.3.6.1.2.1.2.2.1.8.1","unit":"enum","kind":"gauge"},{"name":"ifOperStatus.2","oid":"1.3.6.1.2.1.2.2.1.8.2","unit":"enum","kind":"gauge"},{"name":"ifSpeed.1","oid":"1.3.6.1.2.1.2.2.1.5.1","unit":"bps","kind":"gauge"},{"name":"ifDescr.1","oid":"1.3.6.1.2.1.2.2.1.2.1","unit":"","kind":"string"}]'),
  ('Firewall / router IF-MIB', 'firewall',
   'Light IF-MIB for firewalls/routers (sys + ifNumber); traffic via snmp_poll_interfaces',
   '[{"name":"sysDescr","oid":"1.3.6.1.2.1.1.1.0","unit":"","kind":"string"},{"name":"sysName","oid":"1.3.6.1.2.1.1.5.0","unit":"","kind":"string"},{"name":"ifNumber","oid":"1.3.6.1.2.1.2.1.0","unit":"","kind":"gauge"},{"name":"ifOperStatus.1","oid":"1.3.6.1.2.1.2.2.1.8.1","unit":"enum","kind":"gauge"}]')
) AS v(name, device_class, description, oids)
WHERE NOT EXISTS (SELECT 1 FROM snmp_oid_profiles WHERE lower(name)=lower(v.name));

ALTER TABLE snmp_interface_counters
  ADD COLUMN IF NOT EXISTS if_oper_status integer;

COMMENT ON COLUMN snmp_interface_counters.if_oper_status IS 'IF-MIB ifOperStatus: 1=up 2=down 3=testing 4=unknown 5=dormant 6=notPresent 7=lowerLayerDown';

-- +goose Down
ALTER TABLE snmp_interface_counters DROP COLUMN IF EXISTS if_oper_status;
DELETE FROM snmp_oid_profiles WHERE lower(name) IN (
  lower('Switch IF-MIB (ports overview)'),
  lower('Firewall / router IF-MIB')
);
ALTER TABLE snmp_oid_profiles DROP CONSTRAINT IF EXISTS snmp_oid_profiles_device_class_check;
ALTER TABLE snmp_oid_profiles ADD CONSTRAINT snmp_oid_profiles_device_class_check
  CHECK (device_class IN ('printer','ups','environment','generic'));
