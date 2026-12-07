package api

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

type slaDueExec interface {
	Exec(context.Context, string, ...any) (pgconn.CommandTag, error)
	QueryRow(context.Context, string, ...any) pgx.Row
}

// applySLADueDates sets respond_due_at and resolve_due_at from the SLA policy
// using business-hours minutes (not wall-clock) when business_hours is set.
func applySLADueDates(ctx context.Context, db slaDueExec, ticketID, slaPolicyID string, createdAt time.Time) error {
	slaPolicyID = strings.TrimSpace(slaPolicyID)
	if slaPolicyID == "" || !reUUID.MatchString(slaPolicyID) {
		return nil
	}
	var respondMin, resolveMin int
	var bizRaw []byte
	err := db.QueryRow(ctx, `
		SELECT respond_minutes, resolve_minutes, COALESCE(business_hours, '{}'::jsonb)
		FROM hd_sla_policies WHERE id=$1::uuid`,
		slaPolicyID).Scan(&respondMin, &resolveMin, &bizRaw)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	}
	if respondMin <= 0 {
		respondMin = 60
	}
	if resolveMin <= 0 {
		resolveMin = 480
	}
	bh := NormalizeBusinessHours(json.RawMessage(bizRaw))
	respondDue := AddWorkingMinutes(createdAt, respondMin, bh)
	resolveDue := AddWorkingMinutes(createdAt, resolveMin, bh)
	_, err = db.Exec(ctx, `
		UPDATE hd_tickets SET respond_due_at=$2, resolve_due_at=$3, updated_at=now()
		WHERE id=$1::uuid`, ticketID, respondDue, resolveDue)
	return err
}