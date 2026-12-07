-- +goose Up
-- Align notification_channels.kind with API/notify (email) while keeping legacy smtp.

ALTER TABLE notification_channels DROP CONSTRAINT IF EXISTS notification_channels_kind_check;
ALTER TABLE notification_channels ADD CONSTRAINT notification_channels_kind_check
  CHECK (kind IN ('email', 'smtp', 'webhook', 'teams', 'slack', 'sms_gateway', 'snmp_trap'));

UPDATE notification_channels SET kind = 'email' WHERE kind = 'smtp';

-- +goose Down
UPDATE notification_channels SET kind = 'smtp' WHERE kind = 'email';
ALTER TABLE notification_channels DROP CONSTRAINT IF EXISTS notification_channels_kind_check;
ALTER TABLE notification_channels ADD CONSTRAINT notification_channels_kind_check
  CHECK (kind IN ('smtp', 'webhook', 'teams', 'slack', 'sms_gateway', 'snmp_trap'));
