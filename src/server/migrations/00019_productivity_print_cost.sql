-- +goose Up
-- Daily productivity digest support + print cost estimate on activity policies.

ALTER TABLE activity_policies
  ADD COLUMN IF NOT EXISTS print_cost_per_page numeric(10,4) NOT NULL DEFAULT 0.05,
  ADD COLUMN IF NOT EXISTS productivity_digest boolean NOT NULL DEFAULT false;

ALTER TABLE activity_branch_policies
  ADD COLUMN IF NOT EXISTS print_cost_per_page numeric(10,4) NOT NULL DEFAULT 0.05,
  ADD COLUMN IF NOT EXISTS productivity_digest boolean NOT NULL DEFAULT false;

CREATE TABLE IF NOT EXISTS productivity_digest_state (
  tenant_id uuid PRIMARY KEY REFERENCES tenants(id) ON DELETE CASCADE,
  last_sent_at timestamptz
);

-- +goose Down
DROP TABLE IF EXISTS productivity_digest_state;
ALTER TABLE activity_branch_policies
  DROP COLUMN IF EXISTS print_cost_per_page,
  DROP COLUMN IF EXISTS productivity_digest;
ALTER TABLE activity_policies
  DROP COLUMN IF EXISTS print_cost_per_page,
  DROP COLUMN IF EXISTS productivity_digest;
