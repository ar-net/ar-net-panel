-- +goose Up
-- HelpDesk, Assets, AD sync, Network deep (traps/netflow/mib), mobile registry.

CREATE TABLE IF NOT EXISTS hd_sla_policies (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid REFERENCES tenants(id) ON DELETE CASCADE,
  name text NOT NULL,
  priority text NOT NULL DEFAULT 'normal',
  respond_minutes int NOT NULL DEFAULT 60,
  resolve_minutes int NOT NULL DEFAULT 480,
  business_hours jsonb NOT NULL DEFAULT '{"days":[1,2,3,4,5],"start_min":480,"end_min":1020}'::jsonb,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS hd_tickets (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid REFERENCES tenants(id) ON DELETE SET NULL,
  branch_id uuid REFERENCES branches(id) ON DELETE SET NULL,
  number serial,
  subject text NOT NULL,
  body text NOT NULL DEFAULT '',
  status text NOT NULL DEFAULT 'open' CHECK (status IN ('open','pending','on_hold','resolved','closed')),
  priority text NOT NULL DEFAULT 'normal' CHECK (priority IN ('low','normal','high','critical')),
  source text NOT NULL DEFAULT 'portal' CHECK (source IN ('email','portal','phone','agent','chat')),
  requester_user_id uuid REFERENCES users(id) ON DELETE SET NULL,
  requester_email text NOT NULL DEFAULT '',
  assignee_user_id uuid REFERENCES users(id) ON DELETE SET NULL,
  agent_id uuid REFERENCES agents(id) ON DELETE SET NULL,
  sla_policy_id uuid REFERENCES hd_sla_policies(id) ON DELETE SET NULL,
  respond_due_at timestamptz,
  resolve_due_at timestamptz,
  first_response_at timestamptz,
  resolved_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS hd_tickets_tenant_status ON hd_tickets(tenant_id, status, created_at DESC);

CREATE TABLE IF NOT EXISTS hd_ticket_events (
  id bigserial PRIMARY KEY,
  ticket_id uuid NOT NULL REFERENCES hd_tickets(id) ON DELETE CASCADE,
  author_user_id uuid REFERENCES users(id) ON DELETE SET NULL,
  kind text NOT NULL DEFAULT 'comment',
  body text NOT NULL DEFAULT '',
  time_spent_min int NOT NULL DEFAULT 0,
  meta jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS hd_kb_articles (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid REFERENCES tenants(id) ON DELETE CASCADE,
  title text NOT NULL,
  body_md text NOT NULL DEFAULT '',
  tags text[] NOT NULL DEFAULT '{}',
  published boolean NOT NULL DEFAULT false,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS hd_chat_threads (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid REFERENCES tenants(id) ON DELETE CASCADE,
  ticket_id uuid REFERENCES hd_tickets(id) ON DELETE SET NULL,
  agent_id uuid REFERENCES agents(id) ON DELETE SET NULL,
  subject text NOT NULL DEFAULT '',
  status text NOT NULL DEFAULT 'open',
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS hd_chat_messages (
  id bigserial PRIMARY KEY,
  thread_id uuid NOT NULL REFERENCES hd_chat_threads(id) ON DELETE CASCADE,
  author_role text NOT NULL DEFAULT 'user',
  author_user_id uuid REFERENCES users(id) ON DELETE SET NULL,
  body text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS hd_broadcasts (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid REFERENCES tenants(id) ON DELETE CASCADE,
  message text NOT NULL,
  require_ack boolean NOT NULL DEFAULT true,
  schedule_at timestamptz,
  target jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_by uuid REFERENCES users(id) ON DELETE SET NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS hd_broadcast_acks (
  broadcast_id uuid NOT NULL REFERENCES hd_broadcasts(id) ON DELETE CASCADE,
  agent_id uuid NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
  ack_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (broadcast_id, agent_id)
);

CREATE TABLE IF NOT EXISTS hd_mail_inboxes (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid REFERENCES tenants(id) ON DELETE CASCADE,
  name text NOT NULL,
  host text NOT NULL,
  port int NOT NULL DEFAULT 993,
  username text NOT NULL,
  secret_enc bytea,
  use_tls boolean NOT NULL DEFAULT true,
  enabled boolean NOT NULL DEFAULT true,
  last_error text NOT NULL DEFAULT '',
  last_poll_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS assets (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid REFERENCES tenants(id) ON DELETE CASCADE,
  branch_id uuid REFERENCES branches(id) ON DELETE SET NULL,
  agent_id uuid REFERENCES agents(id) ON DELETE SET NULL,
  tag text NOT NULL DEFAULT '',
  name text NOT NULL,
  serial text NOT NULL DEFAULT '',
  owner text NOT NULL DEFAULT '',
  location text NOT NULL DEFAULT '',
  category text NOT NULL DEFAULT '',
  notes text NOT NULL DEFAULT '',
  meta jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS assets_tenant ON assets(tenant_id, tag);

CREATE TABLE IF NOT EXISTS asset_attachments (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  asset_id uuid NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
  filename text NOT NULL,
  content_type text NOT NULL DEFAULT 'application/octet-stream',
  size_bytes bigint NOT NULL DEFAULT 0,
  storage_path text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS software_patterns (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid REFERENCES tenants(id) ON DELETE CASCADE,
  name text NOT NULL,
  publisher_regex text NOT NULL DEFAULT '',
  product_regex text NOT NULL DEFAULT '',
  category text NOT NULL DEFAULT '',
  license_id uuid,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS ad_connectors (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  name text NOT NULL,
  host text NOT NULL,
  port int NOT NULL DEFAULT 636,
  use_tls boolean NOT NULL DEFAULT true,
  bind_dn text NOT NULL DEFAULT '',
  secret_enc bytea,
  base_dn text NOT NULL DEFAULT '',
  enabled boolean NOT NULL DEFAULT true,
  last_sync_at timestamptz,
  last_error text NOT NULL DEFAULT '',
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS ad_users (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  connector_id uuid NOT NULL REFERENCES ad_connectors(id) ON DELETE CASCADE,
  tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  object_guid text NOT NULL,
  sam text NOT NULL DEFAULT '',
  upn text NOT NULL DEFAULT '',
  display_name text NOT NULL DEFAULT '',
  dn text NOT NULL DEFAULT '',
  enabled boolean NOT NULL DEFAULT true,
  raw jsonb NOT NULL DEFAULT '{}'::jsonb,
  UNIQUE (connector_id, object_guid)
);

CREATE TABLE IF NOT EXISTS ad_groups (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  connector_id uuid NOT NULL REFERENCES ad_connectors(id) ON DELETE CASCADE,
  tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  object_guid text NOT NULL,
  name text NOT NULL DEFAULT '',
  dn text NOT NULL DEFAULT '',
  UNIQUE (connector_id, object_guid)
);

CREATE TABLE IF NOT EXISTS ad_group_members (
  group_id uuid NOT NULL REFERENCES ad_groups(id) ON DELETE CASCADE,
  user_id uuid NOT NULL REFERENCES ad_users(id) ON DELETE CASCADE,
  PRIMARY KEY (group_id, user_id)
);

CREATE TABLE IF NOT EXISTS dataguard_acls (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  branch_id uuid REFERENCES branches(id) ON DELETE CASCADE,
  principal_type text NOT NULL DEFAULT 'sid' CHECK (principal_type IN ('sid','user','group','ad_group')),
  principal text NOT NULL,
  can_read boolean NOT NULL DEFAULT true,
  can_write boolean NOT NULL DEFAULT false,
  can_execute boolean NOT NULL DEFAULT false,
  scope text NOT NULL DEFAULT 'removable' CHECK (scope IN ('removable','shares','all')),
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS network_trap_events (
  id bigserial PRIMARY KEY,
  tenant_id uuid REFERENCES tenants(id) ON DELETE SET NULL,
  site_id uuid,
  source_ip inet,
  protocol text NOT NULL DEFAULT 'snmp_trap',
  oid text NOT NULL DEFAULT '',
  payload jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS network_trap_events_time ON network_trap_events(created_at DESC);

CREATE TABLE IF NOT EXISTS network_netflow_agg (
  id bigserial PRIMARY KEY,
  tenant_id uuid REFERENCES tenants(id) ON DELETE SET NULL,
  site_id uuid,
  day date NOT NULL,
  src_ip inet,
  dst_ip inet,
  proto int NOT NULL DEFAULT 0,
  bytes_in bigint NOT NULL DEFAULT 0,
  bytes_out bigint NOT NULL DEFAULT 0,
  flows bigint NOT NULL DEFAULT 0,
  UNIQUE (tenant_id, site_id, day, src_ip, dst_ip, proto)
);

CREATE TABLE IF NOT EXISTS network_mibs (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid REFERENCES tenants(id) ON DELETE CASCADE,
  name text NOT NULL,
  source_filename text NOT NULL DEFAULT '',
  oid_tree jsonb NOT NULL DEFAULT '[]'::jsonb,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS network_port_maps (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  device_id uuid,
  if_index int NOT NULL DEFAULT 0,
  if_name text NOT NULL DEFAULT '',
  peer_device_id uuid,
  peer_if_name text NOT NULL DEFAULT '',
  notes text NOT NULL DEFAULT '',
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS mobile_devices (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid REFERENCES tenants(id) ON DELETE CASCADE,
  device_id text NOT NULL,
  platform text NOT NULL DEFAULT 'android',
  model text NOT NULL DEFAULT '',
  os_version text NOT NULL DEFAULT '',
  agent_version text NOT NULL DEFAULT '',
  last_seen_at timestamptz,
  meta jsonb NOT NULL DEFAULT '{}'::jsonb,
  UNIQUE (tenant_id, device_id)
);

CREATE TABLE IF NOT EXISTS file_scan_results (
  id bigserial PRIMARY KEY,
  agent_id uuid NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
  tenant_id uuid REFERENCES tenants(id) ON DELETE SET NULL,
  path text NOT NULL,
  kind text NOT NULL DEFAULT 'file',
  size_bytes bigint NOT NULL DEFAULT 0,
  scanned_at timestamptz NOT NULL DEFAULT now()
);

-- +goose Down
DROP TABLE IF EXISTS file_scan_results;
DROP TABLE IF EXISTS mobile_devices;
DROP TABLE IF EXISTS network_port_maps;
DROP TABLE IF EXISTS network_mibs;
DROP TABLE IF EXISTS network_netflow_agg;
DROP TABLE IF EXISTS network_trap_events;
DROP TABLE IF EXISTS dataguard_acls;
DROP TABLE IF EXISTS ad_group_members;
DROP TABLE IF EXISTS ad_groups;
DROP TABLE IF EXISTS ad_users;
DROP TABLE IF EXISTS ad_connectors;
DROP TABLE IF EXISTS software_patterns;
DROP TABLE IF EXISTS asset_attachments;
DROP TABLE IF EXISTS assets;
DROP TABLE IF EXISTS hd_mail_inboxes;
DROP TABLE IF EXISTS hd_broadcast_acks;
DROP TABLE IF EXISTS hd_broadcasts;
DROP TABLE IF EXISTS hd_chat_messages;
DROP TABLE IF EXISTS hd_chat_threads;
DROP TABLE IF EXISTS hd_kb_articles;
DROP TABLE IF EXISTS hd_ticket_events;
DROP TABLE IF EXISTS hd_tickets;
DROP TABLE IF EXISTS hd_sla_policies;
