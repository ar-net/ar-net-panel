-- +goose Up
-- DataGuard ACL / USB policies: optional AD group targeting (panel maps, not GPO).

ALTER TABLE dataguard_acls
  ADD COLUMN IF NOT EXISTS ad_group_id uuid REFERENCES ad_groups(id) ON DELETE SET NULL;

ALTER TABLE usb_policies
  ADD COLUMN IF NOT EXISTS ad_group_id uuid REFERENCES ad_groups(id) ON DELETE SET NULL;

CREATE INDEX IF NOT EXISTS dataguard_acls_ad_group_idx
  ON dataguard_acls(ad_group_id) WHERE ad_group_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS usb_policies_ad_group_idx
  ON usb_policies(ad_group_id) WHERE ad_group_id IS NOT NULL;

-- +goose Down
DROP INDEX IF EXISTS usb_policies_ad_group_idx;
DROP INDEX IF EXISTS dataguard_acls_ad_group_idx;
ALTER TABLE usb_policies DROP COLUMN IF EXISTS ad_group_id;
ALTER TABLE dataguard_acls DROP COLUMN IF EXISTS ad_group_id;