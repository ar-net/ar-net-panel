-- +goose Up
-- Wave A: user/smart network maps + membership (Axence-style).

CREATE TABLE IF NOT EXISTS network_maps (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  branch_id uuid REFERENCES branches(id) ON DELETE SET NULL,
  name text NOT NULL,
  kind text NOT NULL DEFAULT 'user' CHECK (kind IN ('user','smart')),
  visibility text NOT NULL DEFAULT 'private' CHECK (visibility IN ('private','public')),
  filter_jsonb jsonb NOT NULL DEFAULT '{}'::jsonb,
  layout_jsonb jsonb NOT NULL DEFAULT '{}'::jsonb,
  description text NOT NULL DEFAULT '',
  UNIQUE (tenant_id, name)
);
CREATE INDEX IF NOT EXISTS network_maps_tenant ON network_maps(tenant_id, kind, visibility);

CREATE TABLE IF NOT EXISTS network_map_members (
  map_id uuid NOT NULL REFERENCES network_maps(id) ON DELETE CASCADE,
  device_id uuid NOT NULL REFERENCES network_devices(id) ON DELETE CASCADE,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (map_id, device_id)
);
CREATE INDEX IF NOT EXISTS network_map_members_device ON network_map_members(device_id);

-- +goose Down
DROP TABLE IF EXISTS network_map_members;
DROP TABLE IF EXISTS network_maps;
