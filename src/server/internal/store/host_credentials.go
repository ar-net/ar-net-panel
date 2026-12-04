package store

import (
	"context"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// HostCredentialMeta is vault metadata without the secret.
type HostCredentialMeta struct {
	Account        string     `json:"account"`
	Username       string     `json:"username"`
	Domain         string     `json:"domain"`
	UpdatedAt      time.Time  `json:"updated_at"`
	LastPushedAt   *time.Time `json:"last_pushed_at,omitempty"`
	LastPushStatus string     `json:"last_push_status,omitempty"`
}

func normalizeAccount(account string) string {
	return strings.ToLower(strings.TrimSpace(account))
}

// UpsertHostCredential stores encrypted password bytes for an agent account.
func (s *Store) UpsertHostCredential(ctx context.Context, tx pgx.Tx, agentID, account, username, domain string, secretEnc []byte, updatedBy string) error {
	account = normalizeAccount(account)
	username = strings.TrimSpace(username)
	domain = strings.TrimSpace(domain)
	if account == "" || username == "" || len(secretEnc) == 0 {
		return ErrInvalid
	}
	_, err := tx.Exec(ctx, `
		INSERT INTO host_credentials (agent_id, account, username, domain, secret_enc, updated_by, updated_at)
		VALUES ($1::uuid, $2, $3, $4, $5, $6::uuid, now())
		ON CONFLICT (agent_id, account) DO UPDATE SET
			username=EXCLUDED.username, domain=EXCLUDED.domain, secret_enc=EXCLUDED.secret_enc,
			updated_by=EXCLUDED.updated_by, updated_at=now(), last_push_status=''`,
		agentID, account, username, domain, secretEnc, updatedBy)
	return err
}

// GetHostCredentialEnc returns ciphertext for decrypt.
func (s *Store) GetHostCredentialEnc(ctx context.Context, agentID, account string) (username string, secretEnc []byte, err error) {
	account = normalizeAccount(account)
	err = s.DB.QueryRow(ctx, `SELECT username, secret_enc FROM host_credentials WHERE agent_id=$1::uuid AND account=$2`,
		agentID, account).Scan(&username, &secretEnc)
	if err == pgx.ErrNoRows {
		return "", nil, ErrNotFound
	}
	return username, secretEnc, err
}

// ListHostCredentialAccounts returns which accounts have a vaulted password for agents in scope.
func (s *Store) ListHostCredentialAccounts(ctx context.Context, tenantID, branchID string) (map[string]map[string]HostCredentialMeta, error) {
	q := `SELECT c.agent_id::text, c.account, c.username, c.domain, c.updated_at, c.last_pushed_at, c.last_push_status
		FROM host_credentials c
		JOIN agents g ON g.id=c.agent_id
		WHERE g.status <> 'revoked'`
	var args []any
	if tenantID != "" {
		args = append(args, tenantID)
		q += ` AND g.tenant_id=$1::uuid`
	}
	if branchID != "" {
		args = append(args, branchID)
		if tenantID != "" {
			q += ` AND g.branch_id=$2::uuid`
		} else {
			q += ` AND g.branch_id=$1::uuid`
		}
	}
	rows, err := s.DB.Query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]map[string]HostCredentialMeta{}
	for rows.Next() {
		var agentID string
		var m HostCredentialMeta
		if err := rows.Scan(&agentID, &m.Account, &m.Username, &m.Domain, &m.UpdatedAt, &m.LastPushedAt, &m.LastPushStatus); err != nil {
			return nil, err
		}
		if out[agentID] == nil {
			out[agentID] = map[string]HostCredentialMeta{}
		}
		out[agentID][m.Account] = m
	}
	return out, rows.Err()
}

// MarkHostCredentialPush updates last push result after agent applies the password.
func (s *Store) MarkHostCredentialPush(ctx context.Context, tx pgx.Tx, agentID, account, status string) error {
	_, err := tx.Exec(ctx, `UPDATE host_credentials SET last_pushed_at=now(), last_push_status=$3
		WHERE agent_id=$1::uuid AND account=$2`, agentID, normalizeAccount(account), status)
	return err
}

// RedactCommandPassword removes password from command payload JSON after processing.
func (s *Store) RedactCommandPassword(ctx context.Context, tx pgx.Tx, cmdID string) error {
	_, err := tx.Exec(ctx, `UPDATE commands SET payload = payload - 'password' WHERE id=$1::uuid`, cmdID)
	return err
}
