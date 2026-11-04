-- +goose Up
-- +goose StatementBegin
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'arnet_app') THEN
    CREATE ROLE arnet_app NOLOGIN;
  END IF;
END
$$;
-- +goose StatementEnd

CREATE TYPE user_role AS ENUM ('admin', 'operator', 'readonly');
CREATE TYPE allow_scope AS ENUM ('panel', 'agent');
CREATE TYPE actor_type AS ENUM ('user', 'agent', 'system');
CREATE TYPE audit_result AS ENUM ('ok', 'denied', 'error');

CREATE TABLE tenants (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  created_at timestamptz NOT NULL DEFAULT now(),
  name text NOT NULL,
  slug text NOT NULL UNIQUE,
  maintenance_window_start time NOT NULL DEFAULT '20:00',
  maintenance_window_end time NOT NULL DEFAULT '02:00',
  timezone text NOT NULL DEFAULT 'Europe/Warsaw'
);

CREATE TABLE users (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  created_at timestamptz NOT NULL DEFAULT now(),
  email text NOT NULL UNIQUE,
  display_name text NOT NULL DEFAULT '',
  password_hash text NOT NULL,
  role user_role NOT NULL DEFAULT 'readonly',
  totp_secret_enc bytea,
  totp_enabled boolean NOT NULL DEFAULT false,
  totp_last_step bigint NOT NULL DEFAULT 0,
  must_change_password boolean NOT NULL DEFAULT true,
  failed_attempts int NOT NULL DEFAULT 0,
  locked_until timestamptz,
  last_login_at timestamptz,
  disabled boolean NOT NULL DEFAULT false,
  CONSTRAINT users_email_lower CHECK (email = lower(email))
);

CREATE TABLE user_recovery_codes (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  created_at timestamptz NOT NULL DEFAULT now(),
  user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  code_hash bytea NOT NULL,
  used_at timestamptz
);
CREATE INDEX user_recovery_codes_user ON user_recovery_codes(user_id);

CREATE TABLE sessions (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  created_at timestamptz NOT NULL DEFAULT now(),
  user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  token_hash bytea NOT NULL UNIQUE,
  csrf_token text NOT NULL,
  ip inet,
  user_agent text NOT NULL DEFAULT '',
  expires_at timestamptz NOT NULL,
  last_seen_at timestamptz NOT NULL DEFAULT now(),
  mfa_verified boolean NOT NULL DEFAULT false
);
CREATE INDEX sessions_user ON sessions(user_id);

CREATE TABLE ip_allowlist (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  created_at timestamptz NOT NULL DEFAULT now(),
  scope allow_scope NOT NULL,
  cidr cidr NOT NULL,
  tenant_id uuid REFERENCES tenants(id),
  description text NOT NULL DEFAULT '',
  created_by uuid REFERENCES users(id),
  enabled boolean NOT NULL DEFAULT true,
  UNIQUE (scope, cidr)
);

CREATE TABLE audit_log (
  seq bigserial PRIMARY KEY,
  id uuid NOT NULL DEFAULT gen_random_uuid(),
  ts timestamptz NOT NULL,
  actor_type actor_type NOT NULL,
  actor_id text NOT NULL DEFAULT '',
  ip inet,
  action text NOT NULL,
  object_type text NOT NULL DEFAULT '',
  object_id text NOT NULL DEFAULT '',
  result audit_result NOT NULL,
  details jsonb NOT NULL DEFAULT '{}'::jsonb,
  prev_hash bytea NOT NULL,
  hash bytea NOT NULL UNIQUE
);
CREATE INDEX audit_log_ts ON audit_log(ts);

-- +goose StatementBegin
CREATE FUNCTION audit_log_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'audit_log is append-only (% blocked)', TG_OP;
END;
$$;
-- +goose StatementEnd
CREATE TRIGGER audit_log_no_update_delete BEFORE UPDATE OR DELETE ON audit_log
  FOR EACH ROW EXECUTE FUNCTION audit_log_immutable();
CREATE TRIGGER audit_log_no_truncate BEFORE TRUNCATE ON audit_log
  FOR EACH STATEMENT EXECUTE FUNCTION audit_log_immutable();

-- F2+ scaffolding (tables exist so the dashboard can query real, empty data).
CREATE TYPE agent_status AS ENUM ('pending', 'active', 'offline', 'revoked');
CREATE TABLE agents (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  created_at timestamptz NOT NULL DEFAULT now(),
  tenant_id uuid REFERENCES tenants(id),
  hostname text NOT NULL,
  machine_guid text NOT NULL DEFAULT '',
  os_version text NOT NULL DEFAULT '',
  agent_version text NOT NULL DEFAULT '',
  cert_serial text,
  cert_not_after timestamptz,
  status agent_status NOT NULL DEFAULT 'pending',
  last_heartbeat_at timestamptz,
  last_ip inet
);

CREATE TABLE security_events (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  created_at timestamptz NOT NULL DEFAULT now(),
  agent_id uuid NOT NULL REFERENCES agents(id),
  event_id int NOT NULL,
  time_created timestamptz NOT NULL,
  account text NOT NULL DEFAULT '',
  source_ip inet,
  logon_type int,
  raw jsonb NOT NULL DEFAULT '{}'::jsonb,
  severity text NOT NULL DEFAULT 'info'
);
CREATE INDEX security_events_agent_time ON security_events(agent_id, time_created);
CREATE INDEX security_events_event_time ON security_events(event_id, time_created);

CREATE TYPE alert_status AS ENUM ('open', 'ack', 'closed');
CREATE TABLE alerts (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  created_at timestamptz NOT NULL DEFAULT now(),
  tenant_id uuid REFERENCES tenants(id),
  agent_id uuid REFERENCES agents(id),
  kind text NOT NULL,
  severity text NOT NULL,
  title text NOT NULL,
  details jsonb NOT NULL DEFAULT '{}'::jsonb,
  status alert_status NOT NULL DEFAULT 'open',
  ack_by uuid REFERENCES users(id),
  closed_at timestamptz
);

CREATE TABLE patch_status (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  created_at timestamptz NOT NULL DEFAULT now(),
  agent_id uuid NOT NULL REFERENCES agents(id),
  kb text NOT NULL,
  title text NOT NULL DEFAULT '',
  classification text NOT NULL DEFAULT '',
  severity text NOT NULL DEFAULT '',
  installed boolean NOT NULL DEFAULT false,
  reboot_required boolean NOT NULL DEFAULT false,
  detected_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE backup_jobs (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  created_at timestamptz NOT NULL DEFAULT now(),
  connection_id uuid,
  external_id text NOT NULL,
  name text NOT NULL,
  type text NOT NULL DEFAULT '',
  rpo_minutes int NOT NULL DEFAULT 1440,
  last_run_at timestamptz,
  last_success_at timestamptz,
  last_status text NOT NULL DEFAULT '',
  raw jsonb NOT NULL DEFAULT '{}'::jsonb
);

CREATE TABLE tenant_agent_policy (
  tenant_id uuid PRIMARY KEY REFERENCES tenants(id),
  created_at timestamptz NOT NULL DEFAULT now(),
  min_agent_version text NOT NULL DEFAULT '0.0.0',
  channel text NOT NULL DEFAULT 'stable',
  auto_update boolean NOT NULL DEFAULT false
);

INSERT INTO tenants (name, slug) VALUES ('Domyślny', 'default');

-- +goose Down
DROP TABLE IF EXISTS tenant_agent_policy, backup_jobs, patch_status, alerts, security_events, agents,
  audit_log, ip_allowlist, sessions, user_recovery_codes, users, tenants CASCADE;
DROP FUNCTION IF EXISTS audit_log_immutable();
DROP TYPE IF EXISTS alert_status, agent_status, audit_result, actor_type, allow_scope, user_role;
