-- +goose Up
-- Remote desktop sessions (browser ↔ agent screen share / control), Axence-like.

CREATE TABLE IF NOT EXISTS remote_sessions (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  agent_id uuid NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
  started_by uuid REFERENCES users(id) ON DELETE SET NULL,
  view_only boolean NOT NULL DEFAULT false,
  status text NOT NULL DEFAULT 'pending'
    CHECK (status IN ('pending','active','ended','failed','expired')),
  token_hash text NOT NULL,
  command_id uuid REFERENCES commands(id) ON DELETE SET NULL,
  width int NOT NULL DEFAULT 0,
  height int NOT NULL DEFAULT 0,
  last_frame_at timestamptz,
  error text NOT NULL DEFAULT '',
  created_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL,
  ended_at timestamptz
);
CREATE INDEX IF NOT EXISTS remote_sessions_agent_idx ON remote_sessions (agent_id, status);
CREATE INDEX IF NOT EXISTS remote_sessions_expires_idx ON remote_sessions (expires_at) WHERE status IN ('pending','active');

ALTER TABLE commands DROP CONSTRAINT IF EXISTS commands_type_check;
ALTER TABLE commands ADD CONSTRAINT commands_type_check
  CHECK (type IN ('wu_scan','wu_install','collect_inventory','collect_events','self_update','network_probe','remote_desktop'));

-- +goose Down
ALTER TABLE commands DROP CONSTRAINT IF EXISTS commands_type_check;
ALTER TABLE commands ADD CONSTRAINT commands_type_check
  CHECK (type IN ('wu_scan','wu_install','collect_inventory','collect_events','self_update','network_probe'));
DROP TABLE IF EXISTS remote_sessions;
