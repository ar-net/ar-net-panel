-- +goose Up
-- Light MDM: enrollment tokens for mobile assistants + queued lock/wipe commands.

CREATE TABLE IF NOT EXISTS mobile_enrollment_tokens (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  created_at timestamptz NOT NULL DEFAULT now(),
  tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  token_hash bytea NOT NULL UNIQUE,
  description text NOT NULL DEFAULT '',
  expires_at timestamptz NOT NULL,
  used_at timestamptz,
  used_by_device_id uuid REFERENCES mobile_devices(id) ON DELETE SET NULL,
  revoked_at timestamptz,
  created_by uuid REFERENCES users(id)
);

CREATE TABLE IF NOT EXISTS mobile_device_commands (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  device_id uuid NOT NULL REFERENCES mobile_devices(id) ON DELETE CASCADE,
  tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  kind text NOT NULL CHECK (kind IN ('lock', 'wipe', 'unlock')),
  status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'acked', 'done', 'failed', 'cancelled')),
  message text NOT NULL DEFAULT '',
  created_at timestamptz NOT NULL DEFAULT now(),
  created_by uuid REFERENCES users(id),
  acked_at timestamptz,
  completed_at timestamptz,
  result_message text NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS mobile_device_commands_device_pending
  ON mobile_device_commands (device_id)
  WHERE status = 'pending';

-- +goose Down
DROP TABLE IF EXISTS mobile_device_commands;
DROP TABLE IF EXISTS mobile_enrollment_tokens;