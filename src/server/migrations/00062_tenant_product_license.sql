-- +goose Up
-- Product license per tenant (Axence-style): multi-seat key binds agents to a client.

CREATE TABLE IF NOT EXISTS tenant_licenses (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  tenant_id uuid NOT NULL UNIQUE REFERENCES tenants(id) ON DELETE CASCADE,
  license_key_hash bytea NOT NULL UNIQUE,
  license_key_suffix text NOT NULL DEFAULT '',
  issued_to_name text NOT NULL DEFAULT '',
  issued_to_email text NOT NULL DEFAULT '',
  organization text NOT NULL DEFAULT '',
  agent_seats int NOT NULL DEFAULT 0 CHECK (agent_seats >= 0),
  modules text[] NOT NULL DEFAULT ARRAY['network','inventory','users','helpdesk','dataguard']::text[],
  support_until date,
  relay_quota_bytes bigint NOT NULL DEFAULT 0 CHECK (relay_quota_bytes >= 0),
  status text NOT NULL DEFAULT 'active' CHECK (status IN ('active','suspended','expired')),
  notes text NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS tenant_licenses_status_idx ON tenant_licenses(status);

ALTER TABLE agents
  ADD COLUMN IF NOT EXISTS license_id uuid REFERENCES tenant_licenses(id) ON DELETE SET NULL;

CREATE INDEX IF NOT EXISTS agents_license_id_idx ON agents(license_id) WHERE license_id IS NOT NULL;

COMMENT ON TABLE tenant_licenses IS 'One product license key per tenant; agent seats pool (Axence-like).';
COMMENT ON COLUMN tenant_licenses.agent_seats IS '0 = unlimited seats.';
COMMENT ON COLUMN tenant_licenses.license_key_suffix IS 'Last segment for masked UI display.';

-- Bootstrap: create a license for every tenant that has none (random key, seats = max(60, active agents)).
-- Keys are generated at API layer on first access; here only ensure column presence.

-- +goose Down
ALTER TABLE agents DROP COLUMN IF EXISTS license_id;
DROP TABLE IF EXISTS tenant_licenses;
