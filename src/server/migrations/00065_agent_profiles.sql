-- +goose Up
-- Wave B: named agent profiles + bindings (activity / dataguard / UI overrides).

CREATE TABLE IF NOT EXISTS agent_profiles (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  name text NOT NULL,
  description text NOT NULL DEFAULT '',
  is_default boolean NOT NULL DEFAULT false,
  payload jsonb NOT NULL DEFAULT '{}'::jsonb,
  UNIQUE (tenant_id, name)
);
CREATE INDEX IF NOT EXISTS agent_profiles_tenant ON agent_profiles(tenant_id);

CREATE UNIQUE INDEX IF NOT EXISTS agent_profiles_one_default
  ON agent_profiles(tenant_id) WHERE is_default = true;

CREATE TABLE IF NOT EXISTS agent_profile_bindings (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  created_at timestamptz NOT NULL DEFAULT now(),
  profile_id uuid NOT NULL REFERENCES agent_profiles(id) ON DELETE CASCADE,
  agent_id uuid REFERENCES agents(id) ON DELETE CASCADE,
  branch_id uuid REFERENCES branches(id) ON DELETE CASCADE,
  ad_group_id uuid REFERENCES ad_groups(id) ON DELETE CASCADE,
  CHECK (
    (agent_id IS NOT NULL AND branch_id IS NULL AND ad_group_id IS NULL) OR
    (agent_id IS NULL AND branch_id IS NOT NULL AND ad_group_id IS NULL) OR
    (agent_id IS NULL AND branch_id IS NULL AND ad_group_id IS NOT NULL)
  )
);
CREATE INDEX IF NOT EXISTS agent_profile_bindings_profile ON agent_profile_bindings(profile_id);
CREATE UNIQUE INDEX IF NOT EXISTS agent_profile_bindings_agent ON agent_profile_bindings(agent_id) WHERE agent_id IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS agent_profile_bindings_branch ON agent_profile_bindings(branch_id) WHERE branch_id IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS agent_profile_bindings_ad ON agent_profile_bindings(ad_group_id) WHERE ad_group_id IS NOT NULL;

-- +goose Down
DROP TABLE IF EXISTS agent_profile_bindings;
DROP TABLE IF EXISTS agent_profiles;
