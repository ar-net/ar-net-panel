-- +goose Up
-- Wave E: light Regulacje — notices + acknowledgements.

CREATE TABLE IF NOT EXISTS compliance_notices (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  tenant_id uuid REFERENCES tenants(id) ON DELETE CASCADE,
  code text NOT NULL,
  title text NOT NULL,
  body_md text NOT NULL DEFAULT '',
  category text NOT NULL DEFAULT 'rodo' CHECK (category IN ('rodo','monitoring','nis2','other')),
  required bool NOT NULL DEFAULT true,
  enabled bool NOT NULL DEFAULT true,
  UNIQUE (tenant_id, code)
);
-- Global seed rows use tenant_id NULL; unique partial index for globals:
CREATE UNIQUE INDEX IF NOT EXISTS compliance_notices_global_code
  ON compliance_notices(code) WHERE tenant_id IS NULL;

CREATE TABLE IF NOT EXISTS compliance_acks (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  created_at timestamptz NOT NULL DEFAULT now(),
  notice_id uuid NOT NULL REFERENCES compliance_notices(id) ON DELETE CASCADE,
  user_id uuid REFERENCES users(id) ON DELETE SET NULL,
  agent_id uuid REFERENCES agents(id) ON DELETE SET NULL,
  actor_label text NOT NULL DEFAULT '',
  UNIQUE (notice_id, user_id)
);
CREATE INDEX IF NOT EXISTS compliance_acks_notice ON compliance_acks(notice_id);

INSERT INTO compliance_notices (tenant_id, code, title, body_md, category, required)
SELECT NULL, v.code, v.title, v.body_md, v.category, v.required
FROM (VALUES
  ('monitoring-notice', 'Zawiadomienie o monitorowaniu',
   E'Ar-Net Control Panel może rejestrować aktywność stacji roboczych (aplikacje, strony, wydruki, czas pracy) wyłącznie w zakresie uzgodnionym z administratorem systemu i zgodnie z obowiązującymi przepisami.\n\nPracownik powinien zostać poinformowany o zakresie monitoringu przed jego włączeniem.',
   'monitoring', true),
  ('rodo-notice', 'Informacja RODO / ochrona danych',
   E'Dane osobowe przetwarzane w panelu (konta, logi, telemetria) podlegają zasadom minimalizacji i kontroli dostępu (MFA, RBAC, audyt).\n\nSzczegóły mapowania NIS2/ISO: dokumentacja ZGODNOSC.md w repozytorium produktu.',
   'rodo', true),
  ('nis2-checklist', 'Checklist NIS2 / ciągłość',
   E'- [ ] MFA włączone dla wszystkich operatorów\n- [ ] Allowlist IP skonfigurowana\n- [ ] Kopie zapasowe panelu i RPO Nakivo sprawdzone\n- [ ] Okno serwisowe Windows Update zdefiniowane\n- [ ] Audyt działań admina przeglądany okresowo',
   'nis2', false)
) AS v(code, title, body_md, category, required)
WHERE NOT EXISTS (
  SELECT 1 FROM compliance_notices c WHERE c.tenant_id IS NULL AND c.code = v.code
);

-- +goose Down
DROP TABLE IF EXISTS compliance_acks;
DROP TABLE IF EXISTS compliance_notices;
