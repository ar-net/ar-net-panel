-- +goose Up
-- Atlas→map→host alert rule scoping (inherit children of map/site).

ALTER TABLE alert_rules
  ADD COLUMN IF NOT EXISTS network_map_id uuid REFERENCES network_maps(id) ON DELETE CASCADE,
  ADD COLUMN IF NOT EXISTS site_id uuid REFERENCES network_sites(id) ON DELETE CASCADE,
  ADD COLUMN IF NOT EXISTS device_id uuid REFERENCES network_devices(id) ON DELETE CASCADE,
  ADD COLUMN IF NOT EXISTS inherit_children boolean NOT NULL DEFAULT true;

CREATE INDEX IF NOT EXISTS alert_rules_map ON alert_rules(network_map_id) WHERE network_map_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS alert_rules_site ON alert_rules(site_id) WHERE site_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS alert_rules_device ON alert_rules(device_id) WHERE device_id IS NOT NULL;

-- +goose Down
DROP INDEX IF EXISTS alert_rules_device;
DROP INDEX IF EXISTS alert_rules_site;
DROP INDEX IF EXISTS alert_rules_map;
ALTER TABLE alert_rules
  DROP COLUMN IF EXISTS inherit_children,
  DROP COLUMN IF EXISTS device_id,
  DROP COLUMN IF EXISTS site_id,
  DROP COLUMN IF EXISTS network_map_id;
