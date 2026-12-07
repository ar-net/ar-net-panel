-- +goose Up
ALTER TABLE activity_policies
  ADD COLUMN IF NOT EXISTS pac_enabled boolean NOT NULL DEFAULT false,
  ADD COLUMN IF NOT EXISTS mitm_enabled boolean NOT NULL DEFAULT false,
  ADD COLUMN IF NOT EXISTS web_deny_default boolean NOT NULL DEFAULT false,
  ADD COLUMN IF NOT EXISTS web_allow_list jsonb NOT NULL DEFAULT '[]'::jsonb;

ALTER TABLE activity_branch_policies
  ADD COLUMN IF NOT EXISTS pac_enabled boolean NOT NULL DEFAULT false,
  ADD COLUMN IF NOT EXISTS mitm_enabled boolean NOT NULL DEFAULT false,
  ADD COLUMN IF NOT EXISTS web_deny_default boolean NOT NULL DEFAULT false,
  ADD COLUMN IF NOT EXISTS web_allow_list jsonb NOT NULL DEFAULT '[]'::jsonb;

-- +goose Down
ALTER TABLE activity_branch_policies
  DROP COLUMN IF EXISTS web_allow_list,
  DROP COLUMN IF EXISTS web_deny_default,
  DROP COLUMN IF EXISTS mitm_enabled,
  DROP COLUMN IF EXISTS pac_enabled;

ALTER TABLE activity_policies
  DROP COLUMN IF EXISTS web_allow_list,
  DROP COLUMN IF EXISTS web_deny_default,
  DROP COLUMN IF EXISTS mitm_enabled,
  DROP COLUMN IF EXISTS pac_enabled;