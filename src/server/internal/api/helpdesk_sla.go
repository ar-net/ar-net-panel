package api

import (
	"context"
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

// applySLADueDates sets respond_due_at and resolve_due_at from the SLA policy (calendar minutes from createdAt).
func applySLADueDates(ctx context.Context, db slaDueExec, ticketID, slaPolicyID string, createdAt time.Time) error {
	slaPolicyID = strings.TrimSpace(slaPolicyID)
	if slaPolicyID == "" || !reUUID.MatchString(slaPolicyID) {
		return nil
	}
	var respondMin, resolveMin int
	err := db.QueryRow(ctx, `
		SELECT respond_minutes, resolve_minutes FROM hd_sla_policies WHERE id=$1::uuid`,
		slaPolicyID).Scan(&respondMin, &resolveMin)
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
	respondDue := createdAt.Add(time.Duration(respondMin) * time.Minute)
	resolveDue := createdAt.Add(time.Duration(resolveMin) * time.Minute)
	_, err = db.Exec(ctx, `
		UPDATE hd_tickets SET respond_due_at=$2, resolve_due_at=$3, updated_at=now()
		WHERE id=$1::uuid`, ticketID, respondDue, resolveDue)
	return err
}