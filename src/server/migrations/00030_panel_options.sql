-- +goose Up
-- Axence-style global Options (Main → Options) for the MSP console.

CREATE TABLE IF NOT EXISTS panel_options (
  id smallint PRIMARY KEY DEFAULT 1 CHECK (id = 1),
  updated_at timestamptz NOT NULL DEFAULT now(),
  updated_by uuid REFERENCES users(id) ON DELETE SET NULL,
  data jsonb NOT NULL DEFAULT '{}'::jsonb
);

INSERT INTO panel_options (id, data) VALUES (1, '{}'::jsonb)
ON CONFLICT (id) DO NOTHING;

-- +goose Down
DROP TABLE IF EXISTS panel_options;
