-- +goose Up
-- Stop e-mail noise for host unavailable / agent offline / check down.
-- Panel alerts and non-email channels are unchanged; operators can re-enable
-- rules + e-mail subscriptions in #/powiadomienia.

UPDATE alert_rules
SET enabled = false
WHERE event_type IN ('agent_offline', 'check_down', 'network_down');

DELETE FROM notification_subscriptions s
USING notification_channels c
WHERE s.channel_id = c.id
  AND s.event_type IN ('agent_offline', 'check_down', 'network_down')
  AND c.kind IN ('email', 'smtp');

-- +goose Down
UPDATE alert_rules
SET enabled = true
WHERE event_type IN ('agent_offline', 'check_down', 'network_down');
-- E-mail subscriptions are not restored (opt-in again via UI).
