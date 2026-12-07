-- +goose Up
-- Wave A/B/D additions: syslog events, ticket categories/attachments, SNMP v3 credentials,
-- inventory startup items, file scan policy, service-change tracking, device policy flags.

-- Syslog receiver events (Wave A).
CREATE TABLE IF NOT EXISTS syslog_events (
  id bigserial PRIMARY KEY,
  tenant_id uuid REFERENCES tenants(id) ON DELETE SET NULL,
  site_id uuid REFERENCES network_sites(id) ON DELETE SET NULL,
  source_ip inet,
  facility int NOT NULL DEFAULT 1,
  severity int NOT NULL DEFAULT 6,
  hostname text NOT NULL DEFAULT '',
  app_name text NOT NULL DEFAULT '',
  msg_id text NOT NULL DEFAULT '',
  message text NOT NULL DEFAULT '',
  received_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS syslog_events_tenant_time ON syslog_events(tenant_id, received_at DESC);
CREATE INDEX IF NOT EXISTS syslog_events_time ON syslog_events(received_at DESC);

-- SNMP v3 credential sets (Wave A).
CREATE TABLE IF NOT EXISTS snmp_v3_credentials (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid REFERENCES tenants(id) ON DELETE CASCADE,
  name text NOT NULL,
  username text NOT NULL DEFAULT '',
  auth_protocol text NOT NULL DEFAULT 'SHA' CHECK (auth_protocol IN ('MD5','SHA','SHA224','SHA256','SHA384','SHA512','')),
  auth_passphrase_enc bytea,
  priv_protocol text NOT NULL DEFAULT 'AES' CHECK (priv_protocol IN ('DES','AES','AES192','AES256','')),
  priv_passphrase_enc bytea,
  security_level text NOT NULL DEFAULT 'authPriv' CHECK (security_level IN ('noAuthNoPriv','authNoPriv','authPriv')),
  created_at timestamptz NOT NULL DEFAULT now()
);

-- HelpDesk ticket categories (Wave D).
CREATE TABLE IF NOT EXISTS hd_ticket_categories (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid REFERENCES tenants(id) ON DELETE CASCADE,
  name text NOT NULL,
  description text NOT NULL DEFAULT '',
  created_at timestamptz NOT NULL DEFAULT now()
);

-- Staff assignment to ticket categories (Wave D).
CREATE TABLE IF NOT EXISTS hd_category_staff (
  category_id uuid NOT NULL REFERENCES hd_ticket_categories(id) ON DELETE CASCADE,
  user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  PRIMARY KEY (category_id, user_id)
);

-- Add category_id to tickets if not present.
ALTER TABLE hd_tickets ADD COLUMN IF NOT EXISTS category_id uuid REFERENCES hd_ticket_categories(id) ON DELETE SET NULL;

-- HelpDesk ticket file attachments (Wave D).
CREATE TABLE IF NOT EXISTS hd_ticket_attachments (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  ticket_id uuid NOT NULL REFERENCES hd_tickets(id) ON DELETE CASCADE,
  event_id bigint REFERENCES hd_ticket_events(id) ON DELETE SET NULL,
  filename text NOT NULL,
  content_type text NOT NULL DEFAULT 'application/octet-stream',
  size_bytes bigint NOT NULL DEFAULT 0,
  storage_path text NOT NULL,
  uploaded_by uuid REFERENCES users(id) ON DELETE SET NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);

-- Inventory: startup programs and scheduled tasks (Wave B).
CREATE TABLE IF NOT EXISTS inventory_startup_items (
  id bigserial PRIMARY KEY,
  agent_id uuid NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
  tenant_id uuid REFERENCES tenants(id) ON DELETE SET NULL,
  kind text NOT NULL DEFAULT 'run' CHECK (kind IN ('run','run_once','run_service','task','login_item')),
  name text NOT NULL DEFAULT '',
  command text NOT NULL DEFAULT '',
  location text NOT NULL DEFAULT '',
  user_context text NOT NULL DEFAULT '',
  enabled boolean NOT NULL DEFAULT true,
  collected_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS inventory_startup_agent ON inventory_startup_items(agent_id);

-- File scan policy (Wave B) — per-tenant scan configuration.
CREATE TABLE IF NOT EXISTS file_scan_policies (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid REFERENCES tenants(id) ON DELETE CASCADE,
  name text NOT NULL DEFAULT 'default',
  enabled boolean NOT NULL DEFAULT false,
  scan_user_profiles boolean NOT NULL DEFAULT true,
  scan_program_files boolean NOT NULL DEFAULT false,
  extra_paths text[] NOT NULL DEFAULT '{}',
  include_extensions text[] NOT NULL DEFAULT '{mp3,mp4,avi,mkv,zip,rar,7z,tar,gz}',
  max_file_size_mb int NOT NULL DEFAULT 100,
  max_results int NOT NULL DEFAULT 2000,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, name)
);

-- Service snapshot diff tracking for service-change alerts (Wave A).
CREATE TABLE IF NOT EXISTS agent_service_snapshots (
  agent_id uuid NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
  snapshot jsonb NOT NULL DEFAULT '[]'::jsonb,
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (agent_id)
);

-- Extended DataGuard device class policy flags (Wave C).
CREATE TABLE IF NOT EXISTS dataguard_device_policies (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  branch_id uuid REFERENCES branches(id) ON DELETE CASCADE,
  block_bluetooth boolean NOT NULL DEFAULT false,
  block_serial boolean NOT NULL DEFAULT false,
  block_irda boolean NOT NULL DEFAULT false,
  block_1394 boolean NOT NULL DEFAULT false,
  block_imaging boolean NOT NULL DEFAULT false,
  block_wpd boolean NOT NULL DEFAULT false,
  block_cd_dvd boolean NOT NULL DEFAULT false,
  ad_group_id uuid REFERENCES ad_groups(id) ON DELETE SET NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);

-- +goose Down
DROP TABLE IF EXISTS dataguard_device_policies;
DROP TABLE IF EXISTS agent_service_snapshots;
DROP TABLE IF EXISTS file_scan_policies;
DROP TABLE IF EXISTS inventory_startup_items;
DROP TABLE IF EXISTS hd_ticket_attachments;
DROP TABLE IF EXISTS hd_category_staff;
DROP TABLE IF EXISTS hd_ticket_categories;
DROP TABLE IF EXISTS snmp_v3_credentials;
DROP TABLE IF EXISTS syslog_events;
