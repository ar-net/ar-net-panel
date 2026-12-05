-- +goose Up
ALTER TABLE software_licenses
  ADD COLUMN IF NOT EXISTS license_key text NOT NULL DEFAULT '';

-- +goose Down
ALTER TABLE software_licenses DROP COLUMN IF EXISTS license_key;
