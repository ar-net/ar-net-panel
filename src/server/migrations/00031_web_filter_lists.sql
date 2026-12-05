-- +goose Up
-- Axence-style static / dynamic WWW filter lists (Users → Blokady).

CREATE TABLE IF NOT EXISTS activity_web_filter_lists (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  branch_id uuid REFERENCES branches(id) ON DELETE CASCADE,
  name text NOT NULL,
  list_type text NOT NULL CHECK (list_type IN ('static', 'dynamic')),
  action text NOT NULL DEFAULT 'block' CHECK (action IN ('block', 'allow')),
  enabled boolean NOT NULL DEFAULT true,
  -- Static: one domain/IP per line; * wildcards allowed (Axence parity).
  patterns_text text NOT NULL DEFAULT '',
  -- Dynamic: external .txt URL; server caches parsed patterns.
  external_url text NOT NULL DEFAULT '',
  last_fetched_at timestamptz,
  last_fetch_status text NOT NULL DEFAULT '',
  last_fetch_error text NOT NULL DEFAULT '',
  etag text NOT NULL DEFAULT '',
  content_hash text NOT NULL DEFAULT '',
  cached_patterns text NOT NULL DEFAULT '',
  pattern_count int NOT NULL DEFAULT 0,
  -- Optional time window (Europe/Warsaw); when disabled, always active.
  schedule_enabled boolean NOT NULL DEFAULT false,
  -- ISO weekdays 1=Mon .. 7=Sun, comma-separated.
  schedule_days text NOT NULL DEFAULT '1,2,3,4,5,6,7',
  schedule_start_min int NOT NULL DEFAULT 0 CHECK (schedule_start_min BETWEEN 0 AND 1439),
  schedule_end_min int NOT NULL DEFAULT 1440 CHECK (schedule_end_min BETWEEN 1 AND 1440),
  CONSTRAINT activity_web_filter_lists_name_len CHECK (char_length(name) BETWEEN 1 AND 200),
  CONSTRAINT activity_web_filter_lists_dynamic_url CHECK (
    list_type <> 'dynamic' OR char_length(trim(external_url)) > 0
  )
);
CREATE INDEX IF NOT EXISTS activity_web_filter_lists_tenant
  ON activity_web_filter_lists(tenant_id);
CREATE INDEX IF NOT EXISTS activity_web_filter_lists_dynamic
  ON activity_web_filter_lists(list_type) WHERE list_type = 'dynamic' AND enabled;

-- +goose Down
DROP TABLE IF EXISTS activity_web_filter_lists;
