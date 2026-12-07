-- +goose Up
-- Default HelpDesk templates (global tenant_id NULL): categories, SLA, custom fields.
-- List APIs include NULL-tenant rows so Atlas clients see them immediately.

INSERT INTO hd_ticket_categories (tenant_id, name, description)
SELECT NULL, v.name, v.description
FROM (VALUES
  ('Incydent', 'Awaria / przerwanie pracy — szybka reakcja'),
  ('Wniosek', 'Prośba o zmianę, dostęp, sprzęt lub usługę'),
  ('Pytanie', 'Konsultacja / how-to bez zmiany konfiguracji'),
  ('Dostęp / konta', 'Logowanie, uprawnienia, AD, MFA, VPN'),
  ('Sprzęt', 'Laptop, drukarka, monitor, peryferia'),
  ('Sieć', 'LAN/Wi‑Fi, VPN, DNS, firewall, mapa sieci'),
  ('Oprogramowanie', 'Instalacja, licencje, aktualizacje, błędy aplikacji'),
  ('Poczta', 'Exchange / Microsoft 365 / IMAP / spam'),
  ('Backup', 'Kopie zapasowe, przywracanie, RPO'),
  ('Bezpieczeństwo', 'Malware, phishing, DataGuard / USB, polityki')
) AS v(name, description)
WHERE NOT EXISTS (
  SELECT 1 FROM hd_ticket_categories c
  WHERE c.tenant_id IS NULL AND lower(c.name) = lower(v.name)
);

INSERT INTO hd_sla_policies (tenant_id, name, priority, respond_minutes, resolve_minutes, business_hours)
SELECT NULL, v.name, v.priority, v.respond_minutes, v.resolve_minutes,
       '{"days":[1,2,3,4,5],"start_min":480,"end_min":1020}'::jsonb
FROM (VALUES
  ('Krytyczny 15m/4h', 'critical', 15, 240),
  ('Wysoki 1h/8h', 'high', 60, 480),
  ('Standard 4h/2d', 'normal', 240, 960),
  ('Niski 1d/5d', 'low', 480, 2400)
) AS v(name, priority, respond_minutes, resolve_minutes)
WHERE NOT EXISTS (
  SELECT 1 FROM hd_sla_policies p
  WHERE p.tenant_id IS NULL AND lower(p.name) = lower(v.name)
);

INSERT INTO hd_ticket_field_defs (tenant_id, field_key, label, field_type, options, required, sort_order)
SELECT NULL, v.field_key, v.label, v.field_type, v.options::jsonb, v.required, v.sort_order
FROM (VALUES
  ('phone', 'Telefon kontaktowy', 'text', '[]', false, 10),
  ('location', 'Lokalizacja / oddział', 'text', '[]', false, 20),
  ('impact', 'Wpływ', 'select', '["Jeden użytkownik","Zespół","Cała firma"]', true, 30),
  ('urgency', 'Pilność', 'select', '["Niska","Średnia","Wysoka","Krytyczna"]', true, 40),
  ('asset_tag', 'Nr inwentarzowy', 'text', '[]', false, 50),
  ('preferred_contact', 'Preferowany kontakt', 'select', '["E-mail","Telefon","Chat / IM","Teams"]', false, 60),
  ('remote_ok', 'Zgoda na zdalny dostęp', 'bool', '[]', false, 70),
  ('due_wish', 'Oczekiwany termin', 'date', '[]', false, 80),
  ('workstation', 'Nazwa stacji / hosta', 'text', '[]', false, 90),
  ('change_window', 'Okno zmian (jeśli wniosek)', 'text', '[]', false, 100)
) AS v(field_key, label, field_type, options, required, sort_order)
WHERE NOT EXISTS (
  SELECT 1 FROM hd_ticket_field_defs d
  WHERE d.tenant_id IS NULL AND lower(d.field_key) = lower(v.field_key)
);

-- Copy globals onto existing tenants that have zero of each (idempotent).
INSERT INTO hd_ticket_categories (tenant_id, name, description)
SELECT t.id, g.name, g.description
FROM tenants t
CROSS JOIN hd_ticket_categories g
WHERE g.tenant_id IS NULL
  AND NOT EXISTS (SELECT 1 FROM hd_ticket_categories x WHERE x.tenant_id = t.id);

INSERT INTO hd_sla_policies (tenant_id, name, priority, respond_minutes, resolve_minutes, business_hours)
SELECT t.id, g.name, g.priority, g.respond_minutes, g.resolve_minutes, g.business_hours
FROM tenants t
CROSS JOIN hd_sla_policies g
WHERE g.tenant_id IS NULL
  AND NOT EXISTS (SELECT 1 FROM hd_sla_policies x WHERE x.tenant_id = t.id);

INSERT INTO hd_ticket_field_defs (tenant_id, field_key, label, field_type, options, required, sort_order, enabled)
SELECT t.id, g.field_key, g.label, g.field_type, g.options, g.required, g.sort_order, g.enabled
FROM tenants t
CROSS JOIN hd_ticket_field_defs g
WHERE g.tenant_id IS NULL
  AND NOT EXISTS (SELECT 1 FROM hd_ticket_field_defs x WHERE x.tenant_id = t.id);

-- +goose Down
DELETE FROM hd_ticket_field_defs
 WHERE field_key IN ('phone','location','impact','urgency','asset_tag','preferred_contact','remote_ok','due_wish','workstation','change_window')
   AND (
     tenant_id IS NULL
     OR created_at > now() - interval '1 day'
   );
DELETE FROM hd_sla_policies
 WHERE name IN ('Krytyczny 15m/4h','Wysoki 1h/8h','Standard 4h/2d','Niski 1d/5d')
   AND (
     tenant_id IS NULL
     OR created_at > now() - interval '1 day'
   );
DELETE FROM hd_ticket_categories
 WHERE name IN ('Incydent','Wniosek','Pytanie','Dostęp / konta','Sprzęt','Sieć','Oprogramowanie','Poczta','Backup','Bezpieczeństwo')
   AND (
     tenant_id IS NULL
     OR created_at > now() - interval '1 day'
   );
