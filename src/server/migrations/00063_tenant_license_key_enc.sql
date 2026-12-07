-- +goose Up
ALTER TABLE tenant_licenses
  ADD COLUMN IF NOT EXISTS license_key_enc bytea;

COMMENT ON COLUMN tenant_licenses.license_key_enc IS 'Sealed product key for admin reveal (TOTP); hash remains for enroll.';

-- +goose Down
ALTER TABLE tenant_licenses DROP COLUMN IF EXISTS license_key_enc;
