-- +goose Up
-- Foreground tab enrichment (UI Automation) — opt-in via activity_policies.uia_active_tab_enabled (default false).

ALTER TABLE activity_policies
  ADD COLUMN IF NOT EXISTS uia_active_tab_enabled boolean NOT NULL DEFAULT false;

ALTER TABLE activity_branch_policies
  ADD COLUMN IF NOT EXISTS uia_active_tab_enabled boolean NOT NULL DEFAULT false;

ALTER TABLE agents
  ADD COLUMN IF NOT EXISTS active_url text NOT NULL DEFAULT '',
  ADD COLUMN IF NOT EXISTS active_title text NOT NULL DEFAULT '',
  ADD COLUMN IF NOT EXISTS active_tab_at timestamptz;

ALTER TABLE activity_websites
  ADD COLUMN IF NOT EXISTS active_url text NOT NULL DEFAULT '',
  ADD COLUMN IF NOT EXISTS active_title text NOT NULL DEFAULT '';

ALTER TABLE activity_website_pages
  ADD COLUMN IF NOT EXISTS active_url text NOT NULL DEFAULT '',
  ADD COLUMN IF NOT EXISTS active_title text NOT NULL DEFAULT '';

-- +goose Down
ALTER TABLE activity_website_pages
  DROP COLUMN IF EXISTS active_title,
  DROP COLUMN IF EXISTS active_url;

ALTER TABLE activity_websites
  DROP COLUMN IF EXISTS active_title,
  DROP COLUMN IF EXISTS active_url;

ALTER TABLE agents
  DROP COLUMN IF EXISTS active_tab_at,
  DROP COLUMN IF EXISTS active_title,
  DROP COLUMN IF EXISTS active_url;

ALTER TABLE activity_branch_policies
  DROP COLUMN IF EXISTS uia_active_tab_enabled;

ALTER TABLE activity_policies
  DROP COLUMN IF EXISTS uia_active_tab_enabled;