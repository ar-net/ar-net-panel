package store

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/ar-net/ar-net-panel/server/internal/auth"
	"github.com/ar-net/ar-net-panel/server/internal/cmdsign"
)

// EnqueueCommand inserts a signed agent command.
// The signature covers the exact jsonb bytes PostgreSQL stores (payload::text after insert),
// so agents can verify against the payload field returned by GET /agent/v1/commands.
func EnqueueCommand(ctx context.Context, tx pgx.Tx, signer *cmdsign.Signer, agentID, typ string, payload any, ttl time.Duration, requestedBy, approvedBy *string) (cmdID string, err error) {
	if ttl <= 0 {
		ttl = 2 * time.Hour
	}
	var raw []byte
	switch p := payload.(type) {
	case nil:
		raw = []byte("{}")
	case json.RawMessage:
		raw = p
	case []byte:
		raw = p
	default:
		raw, err = json.Marshal(p)
		if err != nil {
			return "", err
		}
	}
	nonce := auth.RandomToken(24)
	var req any
	var appr any
	if requestedBy != nil {
		req = *requestedBy
	}
	if approvedBy != nil {
		appr = *approvedBy
	}
	var notBefore, expiresAt time.Time
	var stored []byte
	err = tx.QueryRow(ctx, `INSERT INTO commands (agent_id, type, payload, nonce, expires_at, requested_by, approved_by)
		VALUES ($1,$2,$3::jsonb,$4, now()+$5::interval, $6::uuid, $7::uuid)
		RETURNING id::text, not_before, expires_at, payload`,
		agentID, typ, raw, nonce, fmt.Sprintf("%d seconds", int(ttl.Seconds())), req, appr).Scan(&cmdID, &notBefore, &expiresAt, &stored)
	if err != nil {
		return "", err
	}
	// Whole-second UTC — matches agent canonical timestamps (yyyy-MM-ddTHH:mm:ssZ).
	notBefore = notBefore.UTC().Truncate(time.Second)
	expiresAt = expiresAt.UTC().Truncate(time.Second)
	if _, err := tx.Exec(ctx, `UPDATE commands SET not_before=$2, expires_at=$3 WHERE id=$1::uuid`, cmdID, notBefore, expiresAt); err != nil {
		return "", err
	}
	if signer != nil {
		sig, err := signer.Sign(cmdID, typ, agentID, notBefore, expiresAt, nonce, stored)
		if err != nil {
			return "", err
		}
		if _, err := tx.Exec(ctx, `UPDATE commands SET signature=$2 WHERE id=$1::uuid`, cmdID, sig); err != nil {
			return "", err
		}
	}
	return cmdID, nil
}
