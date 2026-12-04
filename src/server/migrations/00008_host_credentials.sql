-- +goose Up
-- Operator-managed Windows account passwords (AES-GCM via master key). Never harvested from the OS.

CREATE TABLE IF NOT EXISTS host_credentials (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  agent_id uuid NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
  account text NOT NULL,
  username text NOT NULL,
  domain text NOT NULL DEFAULT '',
  secret_enc bytea NOT NULL,
  updated_by uuid REFERENCES users(id) ON DELETE SET NULL,
  updated_at timestamptz NOT NULL DEFAULT now(),
  last_pushed_at timestamptz,
  last_push_status text NOT NULL DEFAULT '',
  UNIQUE (agent_id, account)
);
CREATE INDEX IF NOT EXISTS host_credentials_agent_idx ON host_credentials (agent_id);

ALTER TABLE commands DROP CONSTRAINT IF EXISTS commands_type_check;
ALTER TABLE commands ADD CONSTRAINT commands_type_check
  CHECK (type IN ('wu_scan','wu_install','collect_inventory','collect_events','self_update','network_probe','remote_desktop','set_local_password'));

-- +goose Down
ALTER TABLE commands DROP CONSTRAINT IF EXISTS commands_type_check;
ALTER TABLE commands ADD CONSTRAINT commands_type_check
  CHECK (type IN ('wu_scan','wu_install','collect_inventory','collect_events','self_update','network_probe','remote_desktop'));
DROP TABLE IF EXISTS host_credentials;
