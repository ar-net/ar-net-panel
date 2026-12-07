-- +goose Up
-- Package 3 Phase 3–4: alert delay/repeat/on_end, HTML templates, OAuth2 SMTP, USB per-SID class ACL.

ALTER TABLE alert_rules
  ADD COLUMN IF NOT EXISTS delay_sec int NOT NULL DEFAULT 0,
  ADD COLUMN IF NOT EXISTS repeat_every_min int NOT NULL DEFAULT 0,
  ADD COLUMN IF NOT EXISTS on_end boolean NOT NULL DEFAULT false,
  ADD COLUMN IF NOT EXISTS email_subject_tpl text NOT NULL DEFAULT '',
  ADD COLUMN IF NOT EXISTS email_body_html text NOT NULL DEFAULT '';

CREATE TABLE IF NOT EXISTS alert_rule_fire_state (
  rule_id uuid NOT NULL REFERENCES alert_rules(id) ON DELETE CASCADE,
  fingerprint text NOT NULL DEFAULT '',
  tenant_id uuid REFERENCES tenants(id) ON DELETE CASCADE,
  first_seen_at timestamptz NOT NULL DEFAULT now(),
  last_seen_at timestamptz NOT NULL DEFAULT now(),
  pending_until timestamptz,
  last_fired_at timestamptz,
  active boolean NOT NULL DEFAULT true,
  details jsonb NOT NULL DEFAULT '{}'::jsonb,
  PRIMARY KEY (rule_id, fingerprint)
);
CREATE INDEX IF NOT EXISTS alert_rule_fire_state_pending
  ON alert_rule_fire_state (pending_until)
  WHERE pending_until IS NOT NULL AND active;

ALTER TABLE server_smtp_settings
  ADD COLUMN IF NOT EXISTS auth_mode text NOT NULL DEFAULT 'password'
    CHECK (auth_mode IN ('password','oauth2')),
  ADD COLUMN IF NOT EXISTS oauth_tenant text NOT NULL DEFAULT '',
  ADD COLUMN IF NOT EXISTS oauth_client_id text NOT NULL DEFAULT '',
  ADD COLUMN IF NOT EXISTS oauth_client_secret_enc bytea,
  ADD COLUMN IF NOT EXISTS oauth_refresh_token_enc bytea,
  ADD COLUMN IF NOT EXISTS oauth_access_token_enc bytea,
  ADD COLUMN IF NOT EXISTS oauth_access_expires_at timestamptz;

CREATE TABLE IF NOT EXISTS dataguard_device_policy_principals (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  policy_id uuid REFERENCES dataguard_device_policies(id) ON DELETE CASCADE,
  principal text NOT NULL,
  principal_sid text NOT NULL DEFAULT '',
  block_bluetooth boolean NOT NULL DEFAULT false,
  block_serial boolean NOT NULL DEFAULT false,
  block_irda boolean NOT NULL DEFAULT false,
  block_1394 boolean NOT NULL DEFAULT false,
  block_imaging boolean NOT NULL DEFAULT false,
  block_wpd boolean NOT NULL DEFAULT false,
  block_cd_dvd boolean NOT NULL DEFAULT false,
  deny_write_removable boolean NOT NULL DEFAULT false,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, principal)
);
CREATE INDEX IF NOT EXISTS dg_device_policy_principals_tenant
  ON dataguard_device_policy_principals(tenant_id);

-- +goose Down
DROP TABLE IF EXISTS dataguard_device_policy_principals;
ALTER TABLE server_smtp_settings
  DROP COLUMN IF EXISTS auth_mode,
  DROP COLUMN IF EXISTS oauth_tenant,
  DROP COLUMN IF EXISTS oauth_client_id,
  DROP COLUMN IF EXISTS oauth_client_secret_enc,
  DROP COLUMN IF EXISTS oauth_refresh_token_enc,
  DROP COLUMN IF EXISTS oauth_access_token_enc,
  DROP COLUMN IF EXISTS oauth_access_expires_at;
DROP TABLE IF EXISTS alert_rule_fire_state;
ALTER TABLE alert_rules
  DROP COLUMN IF EXISTS delay_sec,
  DROP COLUMN IF EXISTS repeat_every_min,
  DROP COLUMN IF EXISTS on_end,
  DROP COLUMN IF EXISTS email_subject_tpl,
  DROP COLUMN IF EXISTS email_body_html;
