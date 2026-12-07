-- +goose Up
ALTER TABLE deploy_deferred
  ADD COLUMN IF NOT EXISTS task_name text NOT NULL DEFAULT '';

-- +goose Down
ALTER TABLE deploy_deferred DROP COLUMN IF EXISTS task_name;
