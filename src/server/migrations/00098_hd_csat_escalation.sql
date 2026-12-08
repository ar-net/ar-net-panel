-- +goose Up
-- HelpDesk CSAT (post-resolve rating) + SLA auto-escalation markers.

ALTER TABLE hd_tickets
  ADD COLUMN IF NOT EXISTS csat_score smallint
    CHECK (csat_score IS NULL OR (csat_score >= 1 AND csat_score <= 5)),
  ADD COLUMN IF NOT EXISTS csat_comment text NOT NULL DEFAULT '',
  ADD COLUMN IF NOT EXISTS csat_at timestamptz,
  ADD COLUMN IF NOT EXISTS csat_by uuid REFERENCES users(id) ON DELETE SET NULL,
  ADD COLUMN IF NOT EXISTS escalation_level int NOT NULL DEFAULT 0
    CHECK (escalation_level >= 0 AND escalation_level <= 2),
  ADD COLUMN IF NOT EXISTS escalated_at timestamptz;

CREATE INDEX IF NOT EXISTS hd_tickets_csat ON hd_tickets(tenant_id, csat_score)
  WHERE csat_score IS NOT NULL;
CREATE INDEX IF NOT EXISTS hd_tickets_escalation
  ON hd_tickets(resolve_due_at)
  WHERE status NOT IN ('resolved','closed') AND escalation_level < 2;

ALTER TABLE hd_sla_policies
  ADD COLUMN IF NOT EXISTS auto_escalate boolean NOT NULL DEFAULT true;

-- +goose Down
ALTER TABLE hd_sla_policies DROP COLUMN IF EXISTS auto_escalate;
DROP INDEX IF EXISTS hd_tickets_escalation;
DROP INDEX IF EXISTS hd_tickets_csat;
ALTER TABLE hd_tickets
  DROP COLUMN IF EXISTS csat_score,
  DROP COLUMN IF EXISTS csat_comment,
  DROP COLUMN IF EXISTS csat_at,
  DROP COLUMN IF EXISTS csat_by,
  DROP COLUMN IF EXISTS escalation_level,
  DROP COLUMN IF EXISTS escalated_at;
