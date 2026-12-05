-- +goose Up
-- Kiosk self-service catalog — operator flags packages available for client/self-service deploy.
-- Packages are stored as files in /opt/arnet/downloads; this table tracks catalog metadata.

CREATE TABLE IF NOT EXISTS msi_catalog (
    id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    created_at   timestamptz NOT NULL DEFAULT now(),
    updated_at   timestamptz NOT NULL DEFAULT now(),
    tenant_id    uuid REFERENCES tenants(id) ON DELETE CASCADE,
    pkg_name     text NOT NULL,
    display_name text NOT NULL DEFAULT '',
    description  text NOT NULL DEFAULT '',
    version      text NOT NULL DEFAULT '',
    default_args text NOT NULL DEFAULT '',
    enabled      boolean NOT NULL DEFAULT true,
    created_by   uuid REFERENCES users(id),
    UNIQUE (tenant_id, pkg_name)
);

-- +goose Down
DROP TABLE IF EXISTS msi_catalog;
