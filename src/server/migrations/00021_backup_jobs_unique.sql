-- +goose Up
-- Deduplicate backup_jobs before unique (keep newest row per connection+external_id).
DELETE FROM backup_jobs a
USING backup_jobs b
WHERE a.connection_id IS NOT NULL
  AND a.connection_id = b.connection_id
  AND a.external_id = b.external_id
  AND a.created_at < b.created_at;

CREATE UNIQUE INDEX IF NOT EXISTS backup_jobs_connection_external_uidx
  ON backup_jobs (connection_id, external_id)
  WHERE connection_id IS NOT NULL;

-- +goose Down
DROP INDEX IF EXISTS backup_jobs_connection_external_uidx;
