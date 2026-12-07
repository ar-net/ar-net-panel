-- +goose Up
-- WWW light: last page title/URL per host (Chromium History / Ar-Net SmartTime partial).
ALTER TABLE activity_websites ADD COLUMN IF NOT EXISTS last_title text NOT NULL DEFAULT '';
ALTER TABLE activity_websites ADD COLUMN IF NOT EXISTS last_url text NOT NULL DEFAULT '';

-- +goose Down
ALTER TABLE activity_websites DROP COLUMN IF EXISTS last_url;
ALTER TABLE activity_websites DROP COLUMN IF EXISTS last_title;
