-- +goose Up
ALTER TABLE activity_policies
  ADD COLUMN IF NOT EXISTS tcpip_filter_enabled boolean NOT NULL DEFAULT true;

ALTER TABLE activity_branch_policies
  ADD COLUMN IF NOT EXISTS tcpip_filter_enabled boolean NOT NULL DEFAULT true;

-- +goose Down
ALTER TABLE activity_branch_policies DROP COLUMN IF EXISTS tcpip_filter_enabled;
ALTER TABLE activity_policies DROP COLUMN IF EXISTS tcpip_filter_enabled;
