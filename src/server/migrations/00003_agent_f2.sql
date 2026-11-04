-- +goose Up
-- F2: enrollment, PKI (agent client certificates), heartbeat, inventory, command queue, telemetry batches.
ALTER TABLE agents
  ADD COLUMN enrolled_at timestamptz,
  ADD COLUMN revoked_at timestamptz,
  ADD COLUMN revoke_reason text NOT NULL DEFAULT '',
  ADD COLUMN cert_fingerprint text,
  ADD COLUMN uptime_sec bigint NOT NULL DEFAULT 0,
  ADD COLUMN modules_status jsonb NOT NULL DEFAULT '{}'::jsonb,
  ADD COLUMN enrollment_token_id uuid REFERENCES enrollment_tokens(id);

-- Every client certificate ever issued (enroll + renew). Authentication = SHA-256 fingerprint lookup.
CREATE TABLE agent_certs (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  created_at timestamptz NOT NULL DEFAULT now(),
  agent_id uuid NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
  serial text NOT NULL UNIQUE,
  fingerprint_sha256 text NOT NULL UNIQUE,
  not_before timestamptz NOT NULL,
  not_after timestamptz NOT NULL,
  revoked_at timestamptz,
  superseded_at timestamptz,
  reason text NOT NULL DEFAULT ''
);
CREATE INDEX agent_certs_agent ON agent_certs(agent_id);

CREATE TABLE agent_inventory (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  agent_id uuid NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
  collected_at timestamptz NOT NULL DEFAULT now(),
  data jsonb NOT NULL DEFAULT '{}'::jsonb
);
CREATE INDEX agent_inventory_agent_time ON agent_inventory(agent_id, collected_at DESC);

CREATE TABLE commands (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  created_at timestamptz NOT NULL DEFAULT now(),
  agent_id uuid NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
  type text NOT NULL CHECK (type IN ('wu_scan','wu_install','collect_inventory','collect_events')),
  payload jsonb NOT NULL DEFAULT '{}'::jsonb,
  nonce text NOT NULL UNIQUE,
  signature bytea,
  not_before timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL,
  status text NOT NULL DEFAULT 'queued' CHECK (status IN ('queued','delivered','running','succeeded','failed','expired','cancelled')),
  requested_by uuid REFERENCES users(id),
  approved_by uuid REFERENCES users(id),
  delivered_at timestamptz,
  finished_at timestamptz,
  result jsonb NOT NULL DEFAULT '{}'::jsonb
);
CREATE INDEX commands_agent_status ON commands(agent_id, status);

CREATE TABLE system_errors (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  created_at timestamptz NOT NULL DEFAULT now(),
  agent_id uuid NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
  log_name text NOT NULL DEFAULT '',
  provider text NOT NULL DEFAULT '',
  event_id int NOT NULL DEFAULT 0,
  level text NOT NULL DEFAULT '',
  message text NOT NULL DEFAULT '',
  time_created timestamptz NOT NULL
);
CREATE INDEX system_errors_agent_time ON system_errors(agent_id, time_created);

-- Idempotent telemetry ingest: (agent_id, batch_id) processed once.
CREATE TABLE telemetry_batches (
  agent_id uuid NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
  batch_id text NOT NULL,
  received_at timestamptz NOT NULL DEFAULT now(),
  counts jsonb NOT NULL DEFAULT '{}'::jsonb,
  PRIMARY KEY (agent_id, batch_id)
);

-- +goose Down
DROP TABLE IF EXISTS telemetry_batches, system_errors, commands, agent_inventory, agent_certs;
ALTER TABLE agents DROP COLUMN IF EXISTS enrollment_token_id, DROP COLUMN IF EXISTS modules_status, DROP COLUMN IF EXISTS uptime_sec,
  DROP COLUMN IF EXISTS cert_fingerprint, DROP COLUMN IF EXISTS revoke_reason, DROP COLUMN IF EXISTS revoked_at, DROP COLUMN IF EXISTS enrolled_at;
