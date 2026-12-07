package api

import (
	"context"
	"strings"

	"github.com/jackc/pgx/v5"
)

// clampHDTimeSpentMin bounds operator time logging (0..24h).
func clampHDTimeSpentMin(mins int) int {
	if mins < 0 {
		return 0
	}
	if mins > 24*60 {
		return 24 * 60
	}
	return mins
}

// agentBelongsToTicketTenant verifies agent_id is visible for the ticket tenant scope.
func agentBelongsToTicketTenant(ctx context.Context, tx pgx.Tx, agentID, ticketTenantID string) (bool, error) {
	agentID = strings.TrimSpace(agentID)
	if agentID == "" || !reUUID.MatchString(agentID) {
		return false, nil
	}
	var ok bool
	err := tx.QueryRow(ctx, `
		SELECT true FROM agents a
		WHERE a.id=$1::uuid
		  AND ($2='' OR a.tenant_id=$2::uuid)`, agentID, strings.TrimSpace(ticketTenantID)).Scan(&ok)
	if err != nil {
		if err == pgx.ErrNoRows {
			return false, nil
		}
		return false, err
	}
	return ok, nil
}
