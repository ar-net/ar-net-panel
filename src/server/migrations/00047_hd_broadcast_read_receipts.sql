-- +goose Up
-- Read/delivery receipts for HelpDesk agent broadcasts (komunikaty).

ALTER TABLE hd_broadcast_acks
  ADD COLUMN IF NOT EXISTS windows_account text;

COMMENT ON COLUMN hd_broadcast_acks.ack_at IS 'Read/ack timestamp (read_at semantics for panel UI).';

CREATE TABLE IF NOT EXISTS hd_broadcast_deliveries (
  broadcast_id uuid NOT NULL REFERENCES hd_broadcasts(id) ON DELETE CASCADE,
  agent_id uuid NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
  delivered_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (broadcast_id, agent_id)
);

CREATE INDEX IF NOT EXISTS hd_broadcast_deliveries_broadcast_idx
  ON hd_broadcast_deliveries(broadcast_id);

-- +goose Down
DROP INDEX IF EXISTS hd_broadcast_deliveries_broadcast_idx;
DROP TABLE IF EXISTS hd_broadcast_deliveries;
ALTER TABLE hd_broadcast_acks DROP COLUMN IF EXISTS windows_account;