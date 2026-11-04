-- +goose Up
CREATE TABLE enrollment_tokens (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  created_at timestamptz NOT NULL DEFAULT now(),
  tenant_id uuid NOT NULL REFERENCES tenants(id),
  token_hash bytea NOT NULL UNIQUE,
  description text NOT NULL DEFAULT '',
  expires_at timestamptz NOT NULL,
  used_at timestamptz,
  used_by_agent_id uuid REFERENCES agents(id),
  revoked_at timestamptz,
  created_by uuid REFERENCES users(id)
);

CREATE TABLE nakivo_connections (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  created_at timestamptz NOT NULL DEFAULT now(),
  tenant_id uuid NOT NULL UNIQUE REFERENCES tenants(id),
  base_url text NOT NULL,
  username text NOT NULL,
  secret_enc bytea,
  tls_fingerprint text NOT NULL DEFAULT '',
  last_poll_at timestamptz,
  last_error text NOT NULL DEFAULT '',
  updated_at timestamptz NOT NULL DEFAULT now(),
  updated_by uuid REFERENCES users(id)
);

CREATE TABLE update_plans (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  created_at timestamptz NOT NULL DEFAULT now(),
  mode text NOT NULL CHECK (mode IN ('scan','dry_run','install')),
  agent_ids uuid[] NOT NULL,
  kb_filter text NOT NULL DEFAULT '',
  window_start time NOT NULL DEFAULT '20:00',
  window_end time NOT NULL DEFAULT '02:00',
  window_date date NOT NULL,
  allow_reboot boolean NOT NULL DEFAULT false,
  status text NOT NULL DEFAULT 'pending_confirm' CHECK (status IN ('pending_confirm','scheduled','running','succeeded','failed','cancelled')),
  requested_by uuid NOT NULL REFERENCES users(id),
  confirmed_by uuid REFERENCES users(id),
  confirmed_at timestamptz,
  note text NOT NULL DEFAULT ''
);

CREATE TABLE restore_plans (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  created_at timestamptz NOT NULL DEFAULT now(),
  job_id uuid NOT NULL REFERENCES backup_jobs(id),
  recovery_point_ref text NOT NULL,
  target jsonb NOT NULL DEFAULT '{}'::jsonb,
  window_date date NOT NULL,
  window_start time NOT NULL DEFAULT '20:00',
  window_end time NOT NULL DEFAULT '02:00',
  justification text NOT NULL,
  status text NOT NULL DEFAULT 'pending_approval' CHECK (status IN ('pending_approval','approved','running','succeeded','failed','rejected','cancelled')),
  requested_by uuid NOT NULL REFERENCES users(id),
  approved_by_1 uuid REFERENCES users(id),
  approved_by_2 uuid REFERENCES users(id),
  rejected_by uuid REFERENCES users(id),
  external_task_id text,
  result jsonb NOT NULL DEFAULT '{}'::jsonb
);

CREATE TABLE agent_releases (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  created_at timestamptz NOT NULL DEFAULT now(),
  version text NOT NULL UNIQUE,
  channel text NOT NULL DEFAULT 'stable' CHECK (channel IN ('stable','canary')),
  sha256 text NOT NULL DEFAULT '',
  size bigint NOT NULL DEFAULT 0,
  status text NOT NULL DEFAULT 'draft' CHECK (status IN ('draft','published','withdrawn')),
  released_at timestamptz,
  notes text NOT NULL DEFAULT ''
);

INSERT INTO tenant_agent_policy (tenant_id) SELECT id FROM tenants WHERE slug='default' ON CONFLICT DO NOTHING;

-- +goose Down
DROP TABLE IF EXISTS agent_releases, restore_plans, update_plans, nakivo_connections, enrollment_tokens;
