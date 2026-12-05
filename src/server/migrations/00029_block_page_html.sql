-- +goose Up
-- Axence-style blocked-website landing page (HTML served locally by the agent).

ALTER TABLE activity_policies
  ADD COLUMN IF NOT EXISTS block_page_html text NOT NULL DEFAULT '';

ALTER TABLE activity_branch_policies
  ADD COLUMN IF NOT EXISTS block_page_html text NOT NULL DEFAULT '';

-- +goose Down
ALTER TABLE activity_branch_policies DROP COLUMN IF EXISTS block_page_html;
ALTER TABLE activity_policies DROP COLUMN IF EXISTS block_page_html;
