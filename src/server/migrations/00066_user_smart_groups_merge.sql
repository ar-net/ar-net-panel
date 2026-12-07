-- +goose Up
-- Wave C: smart groups for Users + identity merge aliases.

CREATE TABLE IF NOT EXISTS user_smart_groups (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  name text NOT NULL,
  description text NOT NULL DEFAULT '',
  rules_jsonb jsonb NOT NULL DEFAULT '{}'::jsonb,
  UNIQUE (tenant_id, name)
);
CREATE INDEX IF NOT EXISTS user_smart_groups_tenant ON user_smart_groups(tenant_id);

CREATE TABLE IF NOT EXISTS activity_user_identities (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  canonical text NOT NULL,
  display_name text NOT NULL DEFAULT '',
  notes text NOT NULL DEFAULT '',
  UNIQUE (tenant_id, canonical)
);
CREATE INDEX IF NOT EXISTS activity_user_identities_tenant ON activity_user_identities(tenant_id);

CREATE TABLE IF NOT EXISTS activity_user_aliases (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  created_at timestamptz NOT NULL DEFAULT now(),
  identity_id uuid NOT NULL REFERENCES activity_user_identities(id) ON DELETE CASCADE,
  alias text NOT NULL,
  UNIQUE (identity_id, alias)
);
CREATE INDEX IF NOT EXISTS activity_user_aliases_alias ON activity_user_aliases(alias);

-- +goose Down
DROP TABLE IF EXISTS activity_user_aliases;
DROP TABLE IF EXISTS activity_user_identities;
DROP TABLE IF EXISTS user_smart_groups;
