-- +goose Up
ALTER TABLE agents ADD COLUMN IF NOT EXISTS live_net_bps real;
ALTER TABLE agent_live_metrics ADD COLUMN IF NOT EXISTS net_bps real;

-- +goose Down
ALTER TABLE agent_live_metrics DROP COLUMN IF EXISTS net_bps;
ALTER TABLE agents DROP COLUMN IF EXISTS live_net_bps;
