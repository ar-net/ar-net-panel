-- +goose Up
ALTER TABLE commands DROP CONSTRAINT IF EXISTS commands_type_check;
ALTER TABLE commands ADD CONSTRAINT commands_type_check
  CHECK (type IN (
    'wu_scan','wu_install','collect_inventory','collect_events','self_update',
    'network_probe','network_check_run','remote_desktop','set_local_password'
  ));

-- +goose Down
ALTER TABLE commands DROP CONSTRAINT IF EXISTS commands_type_check;
ALTER TABLE commands ADD CONSTRAINT commands_type_check
  CHECK (type IN (
    'wu_scan','wu_install','collect_inventory','collect_events','self_update',
    'network_probe','remote_desktop','set_local_password'
  ));
