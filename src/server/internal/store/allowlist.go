package store

import (
	"context"
	"net/netip"
	"time"

	"github.com/jackc/pgx/v5"
)

// AllowEntry is one CIDR rule.
type AllowEntry struct {
	ID          string    `json:"id"`
	Scope       string    `json:"scope"`
	CIDR        string    `json:"cidr"`
	Description string    `json:"description"`
	Enabled     bool      `json:"enabled"`
	CreatedBy   string    `json:"created_by"`
	CreatedAt   time.Time `json:"created_at"`
}

// AllowPrefixes returns enabled prefixes for a scope.
func (s *Store) AllowPrefixes(ctx context.Context, scope string) ([]netip.Prefix, error) {
	rows, err := s.DB.Query(ctx, `SELECT cidr::text FROM ip_allowlist WHERE scope=$1::allow_scope AND enabled`, scope)
	if err != nil {
		return nil, err
	}
	ss, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, err
	}
	return prefixesFromStrings(ss)
}

// ListAllow lists all rules.
func (s *Store) ListAllow(ctx context.Context) ([]AllowEntry, error) {
	rows, err := s.DB.Query(ctx, `SELECT a.id::text, a.scope::text, a.cidr::text, a.description, a.enabled, COALESCE(u.email,'system'), a.created_at
		FROM ip_allowlist a LEFT JOIN users u ON u.id=a.created_by ORDER BY a.scope, a.created_at`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AllowEntry{}
	for rows.Next() {
		var e AllowEntry
		if err := rows.Scan(&e.ID, &e.Scope, &e.CIDR, &e.Description, &e.Enabled, &e.CreatedBy, &e.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// AddAllowTx inserts a rule. createdBy may be empty (system).
func AddAllowTx(ctx context.Context, tx pgx.Tx, scope string, p netip.Prefix, desc, createdBy string) (string, error) {
	var by any
	if createdBy != "" {
		by = createdBy
	}
	var id string
	err := tx.QueryRow(ctx, `INSERT INTO ip_allowlist (scope, cidr, description, created_by) VALUES ($1::allow_scope,$2::cidr,$3,$4)
		ON CONFLICT (scope, cidr) DO UPDATE SET enabled=true, description=EXCLUDED.description RETURNING id::text`,
		scope, p.String(), desc, by).Scan(&id)
	return id, err
}

// GetAllowTx fetches one rule for update.
func GetAllowTx(ctx context.Context, tx pgx.Tx, id string) (*AllowEntry, error) {
	var e AllowEntry
	err := tx.QueryRow(ctx, `SELECT id::text, scope::text, cidr::text, description, enabled FROM ip_allowlist WHERE id=$1 FOR UPDATE`, id).
		Scan(&e.ID, &e.Scope, &e.CIDR, &e.Description, &e.Enabled)
	if err == pgx.ErrNoRows {
		return nil, ErrNotFound
	}
	return &e, err
}

// DeleteAllowTx deletes a rule.
func DeleteAllowTx(ctx context.Context, tx pgx.Tx, id string) error {
	_, err := tx.Exec(ctx, `DELETE FROM ip_allowlist WHERE id=$1`, id)
	return err
}

// AllowPrefixesTx returns enabled prefixes for scope inside tx.
func AllowPrefixesTx(ctx context.Context, tx pgx.Tx, scope string) ([]netip.Prefix, error) {
	rows, err := tx.Query(ctx, `SELECT cidr::text FROM ip_allowlist WHERE scope=$1::allow_scope AND enabled`, scope)
	if err != nil {
		return nil, err
	}
	ss, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, err
	}
	return prefixesFromStrings(ss)
}

// CountAllow counts rules for scope.
func (s *Store) CountAllow(ctx context.Context, scope string) (int, error) {
	var n int
	err := s.DB.QueryRow(ctx, `SELECT count(*) FROM ip_allowlist WHERE scope=$1::allow_scope`, scope).Scan(&n)
	return n, err
}
