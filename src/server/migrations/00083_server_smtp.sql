-- +goose Up
-- Global server SMTP (nVision Main → Options → Actions → Email parity).

CREATE TABLE IF NOT EXISTS server_smtp_settings (
  id int PRIMARY KEY DEFAULT 1 CHECK (id = 1),
  enabled boolean NOT NULL DEFAULT false,
  host text NOT NULL DEFAULT '',
  port int NOT NULL DEFAULT 587,
  username text NOT NULL DEFAULT '',
  password_enc bytea,
  from_addr text NOT NULL DEFAULT '',
  from_name text NOT NULL DEFAULT 'Ar-Net Control Panel',
  default_to jsonb NOT NULL DEFAULT '[]'::jsonb,
  tls boolean NOT NULL DEFAULT true,
  default_channel_id uuid REFERENCES notification_channels(id) ON DELETE SET NULL,
  updated_at timestamptz NOT NULL DEFAULT now(),
  updated_by uuid REFERENCES users(id) ON DELETE SET NULL
);

INSERT INTO server_smtp_settings (id) VALUES (1)
ON CONFLICT (id) DO NOTHING;

-- +goose Down
DROP TABLE IF EXISTS server_smtp_settings;
