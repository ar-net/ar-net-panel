-- +goose Up
-- Ensure existing notification channels also receive productivity digest and scheduled reports.
INSERT INTO notification_subscriptions (channel_id, event_type)
SELECT c.id, e.event_type
FROM notification_channels c
CROSS JOIN (VALUES ('productivity_daily'), ('report_ready')) AS e(event_type)
ON CONFLICT DO NOTHING;

-- +goose Down
DELETE FROM notification_subscriptions WHERE event_type IN ('productivity_daily', 'report_ready');
