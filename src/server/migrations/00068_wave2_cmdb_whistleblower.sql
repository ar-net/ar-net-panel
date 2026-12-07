-- +goose Up
-- Wave 2: ticket↔asset, asset relations, whistleblower, alert quiet hours, report kinds.

ALTER TABLE assets
  ADD COLUMN IF NOT EXISTS owner_user_id uuid REFERENCES users(id) ON DELETE SET NULL;
CREATE INDEX IF NOT EXISTS assets_owner_user ON assets(owner_user_id) WHERE owner_user_id IS NOT NULL;

CREATE TABLE IF NOT EXISTS hd_ticket_assets (
  ticket_id uuid NOT NULL REFERENCES hd_tickets(id) ON DELETE CASCADE,
  asset_id uuid NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
  linked_at timestamptz NOT NULL DEFAULT now(),
  linked_by uuid REFERENCES users(id) ON DELETE SET NULL,
  note text NOT NULL DEFAULT '',
  PRIMARY KEY (ticket_id, asset_id)
);
CREATE INDEX IF NOT EXISTS hd_ticket_assets_asset ON hd_ticket_assets(asset_id);

CREATE TABLE IF NOT EXISTS asset_relations (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid REFERENCES tenants(id) ON DELETE CASCADE,
  from_asset_id uuid NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
  relation_type text NOT NULL CHECK (relation_type IN (
    'depends_on','contains','connected_to','backed_up_by','licensed_by','owned_by_user','located_in','other'
  )),
  to_asset_id uuid REFERENCES assets(id) ON DELETE CASCADE,
  to_user_id uuid REFERENCES users(id) ON DELETE SET NULL,
  to_license_id uuid REFERENCES software_licenses(id) ON DELETE SET NULL,
  label text NOT NULL DEFAULT '',
  meta jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_at timestamptz NOT NULL DEFAULT now(),
  created_by uuid REFERENCES users(id) ON DELETE SET NULL,
  CONSTRAINT asset_relations_target_chk CHECK (
    to_asset_id IS NOT NULL OR to_user_id IS NOT NULL OR to_license_id IS NOT NULL
  )
);
CREATE INDEX IF NOT EXISTS asset_relations_from ON asset_relations(from_asset_id);
CREATE INDEX IF NOT EXISTS asset_relations_tenant ON asset_relations(tenant_id);
CREATE INDEX IF NOT EXISTS asset_relations_to_asset ON asset_relations(to_asset_id) WHERE to_asset_id IS NOT NULL;

CREATE TABLE IF NOT EXISTS whistleblower_policies (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid REFERENCES tenants(id) ON DELETE CASCADE,
  title text NOT NULL DEFAULT 'Polityka zgłoszeń naruszeń',
  body_md text NOT NULL DEFAULT '',
  public_slug text NOT NULL DEFAULT 'default',
  enabled boolean NOT NULL DEFAULT true,
  require_ack boolean NOT NULL DEFAULT false,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, public_slug)
);
CREATE UNIQUE INDEX IF NOT EXISTS whistleblower_policies_global_slug
  ON whistleblower_policies(public_slug) WHERE tenant_id IS NULL;

CREATE TABLE IF NOT EXISTS whistleblower_reports (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid REFERENCES tenants(id) ON DELETE SET NULL,
  policy_id uuid REFERENCES whistleblower_policies(id) ON DELETE SET NULL,
  subject text NOT NULL,
  body text NOT NULL DEFAULT '',
  category text NOT NULL DEFAULT 'other',
  contact_email text NOT NULL DEFAULT '',
  status text NOT NULL DEFAULT 'new' CHECK (status IN ('new','reviewing','closed')),
  meta jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS whistleblower_reports_tenant ON whistleblower_reports(tenant_id, status, created_at DESC);

ALTER TABLE alert_rules
  ADD COLUMN IF NOT EXISTS quiet_hours jsonb NOT NULL DEFAULT '{}'::jsonb;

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

INSERT INTO whistleblower_policies (tenant_id, title, body_md, public_slug, enabled)
SELECT NULL,
  'Polityka zgłoszeń naruszeń (whistleblower)',
  E'# Zgłoszenia naruszeń\n\nMożesz anonimowo zgłosić naruszenie prawa, procedur wewnętrznych lub zagrożenie bezpieczeństwa informacji.\n\n- Zgłoszenia są rozpatrywane w poufności.\n- Podanie danych kontaktowych jest opcjonalne.\n- Retaliacja wobec zgłaszającego jest zabroniona.\n\nSkorzystaj z formularza publicznego na stronie `/sygnalista`.',
  'default', true
WHERE NOT EXISTS (
  SELECT 1 FROM whistleblower_policies p WHERE p.tenant_id IS NULL AND p.public_slug = 'default'
);

INSERT INTO compliance_notices (tenant_id, code, title, body_md, category, required)
SELECT NULL, 'whistleblower-policy', 'Polityka sygnalisty / zgłoszeń naruszeń',
  E'Organizacja utrzymuje kanał zgłoszeń naruszeń (strona publiczna `/sygnalista`).\n\nOperatorzy zapoznają się z polityką i potwierdzają ACK. Treść polityki można edytować w module Regulacje / Whistleblower.',
  'other', false
WHERE NOT EXISTS (
  SELECT 1 FROM compliance_notices c WHERE c.tenant_id IS NULL AND c.code = 'whistleblower-policy'
);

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
    'block_violations','bandwidth_summary'
  ));
ALTER TABLE alert_rules DROP COLUMN IF EXISTS quiet_hours;
DROP TABLE IF EXISTS whistleblower_reports;
DROP TABLE IF EXISTS whistleblower_policies;
DROP TABLE IF EXISTS asset_relations;
DROP TABLE IF EXISTS hd_ticket_assets;
ALTER TABLE assets DROP COLUMN IF EXISTS owner_user_id;
DELETE FROM compliance_notices WHERE tenant_id IS NULL AND code = 'whistleblower-policy';
