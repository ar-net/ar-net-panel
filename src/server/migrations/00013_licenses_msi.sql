-- +goose Up
CREATE TABLE IF NOT EXISTS software_licenses (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  created_at timestamptz NOT NULL DEFAULT now(),
  tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  name text NOT NULL,
  product_pattern text NOT NULL DEFAULT '',
  seats int NOT NULL DEFAULT 0 CHECK (seats >= 0),
  notes text NOT NULL DEFAULT '',
  enabled boolean NOT NULL DEFAULT true
);
CREATE INDEX IF NOT EXISTS software_licenses_tenant ON software_licenses(tenant_id);

ALTER TABLE commands DROP CONSTRAINT IF EXISTS commands_type_check;
ALTER TABLE commands ADD CONSTRAINT commands_type_check
  CHECK (type IN (
    'wu_scan','wu_install','collect_inventory','collect_events','self_update',
    'network_probe','network_check_run','remote_desktop','set_local_password','deploy_msi'
  ));

-- +goose Down
ALTER TABLE commands DROP CONSTRAINT IF EXISTS commands_type_check;
ALTER TABLE commands ADD CONSTRAINT commands_type_check
  CHECK (type IN (
    'wu_scan','wu_install','collect_inventory','collect_events','self_update',
    'network_probe','network_check_run','remote_desktop','set_local_password'
  ));
DROP TABLE IF EXISTS software_licenses;
