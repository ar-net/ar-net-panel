-- +goose Up
ALTER TABLE hd_ticket_approvals
  ADD COLUMN IF NOT EXISTS step_order int NOT NULL DEFAULT 1;

CREATE INDEX IF NOT EXISTS hd_ticket_approvals_ticket_step
  ON hd_ticket_approvals(ticket_id, step_order);

-- +goose Down
DROP INDEX IF EXISTS hd_ticket_approvals_ticket_step;
ALTER TABLE hd_ticket_approvals DROP COLUMN IF EXISTS step_order;
