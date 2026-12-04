-- +goose NO TRANSACTION
-- +goose Up
-- Client portal: tenants managed by MSP admin, branches (oddziały) per tenant,
-- users optionally scoped to a tenant (and optionally one branch).

ALTER TYPE user_role ADD VALUE IF NOT EXISTS 'client';

CREATE TABLE IF NOT EXISTS branches (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  created_at timestamptz NOT NULL DEFAULT now(),
  tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  name text NOT NULL,
  code text NOT NULL DEFAULT '',
  city text NOT NULL DEFAULT '',
  address text NOT NULL DEFAULT '',
  enabled boolean NOT NULL DEFAULT true,
  UNIQUE (tenant_id, name)
);
CREATE INDEX IF NOT EXISTS branches_tenant ON branches(tenant_id);

ALTER TABLE users
  ADD COLUMN IF NOT EXISTS tenant_id uuid REFERENCES tenants(id) ON DELETE CASCADE,
  ADD COLUMN IF NOT EXISTS branch_id uuid REFERENCES branches(id) ON DELETE SET NULL;

CREATE INDEX IF NOT EXISTS users_tenant ON users(tenant_id);

ALTER TABLE agents
  ADD COLUMN IF NOT EXISTS branch_id uuid REFERENCES branches(id) ON DELETE SET NULL;

ALTER TABLE network_sites
  ADD COLUMN IF NOT EXISTS branch_id uuid REFERENCES branches(id) ON DELETE SET NULL;

ALTER TABLE backup_jobs
  ADD COLUMN IF NOT EXISTS tenant_id uuid REFERENCES tenants(id) ON DELETE CASCADE;

UPDATE backup_jobs bj SET tenant_id = nc.tenant_id
FROM nakivo_connections nc
WHERE bj.connection_id = nc.id AND bj.tenant_id IS NULL;

UPDATE backup_jobs SET tenant_id = (SELECT id FROM tenants WHERE slug='default' LIMIT 1)
WHERE tenant_id IS NULL;

-- +goose Down
ALTER TABLE backup_jobs DROP COLUMN IF EXISTS tenant_id;
ALTER TABLE network_sites DROP COLUMN IF EXISTS branch_id;
ALTER TABLE agents DROP COLUMN IF EXISTS branch_id;
ALTER TABLE users DROP COLUMN IF EXISTS branch_id;
ALTER TABLE users DROP COLUMN IF EXISTS tenant_id;
DROP TABLE IF EXISTS branches;
-- ENUM value 'client' cannot be removed safely in PostgreSQL.
