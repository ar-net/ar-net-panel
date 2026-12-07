-- +goose Up
-- HelpDesk watchers + optional approval assignee.

CREATE TABLE IF NOT EXISTS hd_ticket_watchers (
  ticket_id uuid NOT NULL REFERENCES hd_tickets(id) ON DELETE CASCADE,
  user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (ticket_id, user_id)
);
CREATE INDEX IF NOT EXISTS hd_ticket_watchers_user ON hd_ticket_watchers(user_id);

ALTER TABLE hd_ticket_approvals
  ADD COLUMN IF NOT EXISTS approver_user_id uuid REFERENCES users(id) ON DELETE SET NULL;

-- +goose Down
ALTER TABLE hd_ticket_approvals DROP COLUMN IF EXISTS approver_user_id;
DROP TABLE IF EXISTS hd_ticket_watchers;
