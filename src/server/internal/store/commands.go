package store

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/ar-net/ar-net-panel/server/internal/auth"
	"github.com/ar-net/ar-net-panel/server/internal/cmdsign"
)

// wirePayload returns the payload bytes as they appear on the agent wire.
// encoding/json's Encoder compactifies json.RawMessage (drops PG jsonb spaces),
// so signatures must cover the compact form — not payload::text from PostgreSQL.
func wirePayload(stored []byte) ([]byte, error) {
	if len(stored) == 0 {
		return []byte("{}"), nil
	}
	var buf bytes.Buffer
	if err := json.Compact(&buf, stored); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// EnqueueCommand inserts a signed agent command ready to deliver immediately.
func EnqueueCommand(ctx context.Context, tx pgx.Tx, signer *cmdsign.Signer, agentID, typ string, payload any, ttl time.Duration, requestedBy, approvedBy *string) (cmdID string, err error) {
	return EnqueueCommandAt(ctx, tx, signer, agentID, typ, payload, time.Time{}, ttl, requestedBy, approvedBy)
}

// EnqueueCommandAt inserts a signed agent command. When notBefore is non-zero, the agent
// will not see the command until that time (install window / scheduled WU).
// The signature covers the compact JSON payload that GET /agent/v1/commands emits
// (json.Encoder compactifies RawMessage), not the spaced jsonb text PG stores.
func EnqueueCommandAt(ctx context.Context, tx pgx.Tx, signer *cmdsign.Signer, agentID, typ string, payload any, notBefore time.Time, ttl time.Duration, requestedBy, approvedBy *string) (cmdID string, err error) {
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
	var nb, expiresAt time.Time
	var stored []byte
	err = tx.QueryRow(ctx, `INSERT INTO commands (agent_id, type, payload, nonce, expires_at, requested_by, approved_by)
		VALUES ($1,$2,$3::jsonb,$4, now()+$5::interval, $6::uuid, $7::uuid)
		RETURNING id::text, not_before, expires_at, payload`,
		agentID, typ, raw, nonce, fmt.Sprintf("%d seconds", int(ttl.Seconds())), req, appr).Scan(&cmdID, &nb, &expiresAt, &stored)
	if err != nil {
		return "", err
	}
	// Whole-second UTC — matches agent canonical timestamps (yyyy-MM-ddTHH:mm:ssZ).
	if !notBefore.IsZero() {
		nb = notBefore.UTC().Truncate(time.Second)
		if expiresAt.Before(nb.Add(ttl)) {
			expiresAt = nb.Add(ttl).UTC().Truncate(time.Second)
		}
	} else {
		nb = nb.UTC().Truncate(time.Second)
	}
	expiresAt = expiresAt.UTC().Truncate(time.Second)
	if _, err := tx.Exec(ctx, `UPDATE commands SET not_before=$2, expires_at=$3 WHERE id=$1::uuid`, cmdID, nb, expiresAt); err != nil {
		return "", err
	}
	if signer != nil {
		toSign, err := wirePayload(stored)
		if err != nil {
			return "", fmt.Errorf("command payload compact: %w", err)
		}
		sig, err := signer.Sign(cmdID, typ, agentID, nb, expiresAt, nonce, toSign)
		if err != nil {
			return "", err
		}
		if _, err := tx.Exec(ctx, `UPDATE commands SET signature=$2 WHERE id=$1::uuid`, cmdID, sig); err != nil {
			return "", err
		}
	}
	return cmdID, nil
}
