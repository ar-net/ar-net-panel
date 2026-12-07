-- +goose Up
-- Wave F/G additions: extend alert_rules with extra action types in constraint,
-- add help_desk_mail_inboxes poll columns (idempotent ALTER statements),
-- add snmp_trap + sms_gateway kinds to notification_channels check,
-- and misc cleanup for 0.12.0 compatibility.

-- Ensure notification_channels allows the new kind values used by sms_gateway/snmp_trap.
-- Must be one goose statement (nested $$ / $q$ otherwise splits on ';').
-- +goose StatementBegin
DO $$
BEGIN
  IF EXISTS (
    SELECT 1 FROM pg_constraint
    WHERE conname = 'notification_channels_kind_check'
      AND conrelid = 'notification_channels'::regclass
  ) THEN
    ALTER TABLE notification_channels
      DROP CONSTRAINT IF EXISTS notification_channels_kind_check;
  END IF;
END
$$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint
    WHERE conname = 'notification_channels_kind_check'
      AND conrelid = 'notification_channels'::regclass
  ) THEN
    ALTER TABLE notification_channels
      ADD CONSTRAINT notification_channels_kind_check
        CHECK (kind IN ('smtp','webhook','teams','slack','sms_gateway','snmp_trap'));
  END IF;
END
$$;
-- +goose StatementEnd

-- Index to speed up desktop_notify polling by agents (agent_notify_queue).
CREATE INDEX IF NOT EXISTS agent_notify_queue_agent_pending ON agent_notify_queue(agent_id, delivered, created_at DESC);

-- Agent version tracking column (bump to 0.12.0 schema).
ALTER TABLE agents ADD COLUMN IF NOT EXISTS dataguard_policy_applied_at timestamptz;
ALTER TABLE agents ADD COLUMN IF NOT EXISTS file_scan_last_at timestamptz;

-- +goose Down
DROP INDEX IF EXISTS agent_notify_queue_agent_pending;
