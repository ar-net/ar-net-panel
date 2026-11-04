// Package store contains PostgreSQL access (pgx) and migrations.
package store

import (
	"context"
	"database/sql"
	"fmt"
	"net/netip"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"

	"github.com/ar-net/ar-net-panel/server/migrations"
)

// Connect opens a pool. password (optional) overrides the DSN password.
func Connect(ctx context.Context, dsn, password string) (*pgxpool.Pool, error) {
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, fmt.Errorf("store: bad DSN: %w", err)
	}
	if password != "" {
		cfg.ConnConfig.Password = password
	}
	cfg.MaxConns = 20
	cfg.ConnConfig.RuntimeParams["application_name"] = "arnet-server"
	cfg.ConnConfig.RuntimeParams["timezone"] = "UTC"
	var pool *pgxpool.Pool
	deadline := time.Now().Add(60 * time.Second)
	for {
		pool, err = pgxpool.NewWithConfig(ctx, cfg)
		if err == nil {
			if err = pool.Ping(ctx); err == nil {
				return pool, nil
			}
			pool.Close()
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("store: database unreachable: %w", err)
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(2 * time.Second):
		}
	}
}

// Migrate runs goose migrations with the owner (DDL) connection and re-applies grants
// for the application role (DML only; audit_log is INSERT/SELECT only).
func Migrate(ctx context.Context, dsn, password string) ([]string, error) {
	pool, err := Connect(ctx, dsn, password)
	if err != nil {
		return nil, err
	}
	defer pool.Close()
	db := stdlib.OpenDBFromPool(pool)
	defer db.Close()
	p, err := goose.NewProvider(goose.DialectPostgres, db, migrations.FS)
	if err != nil {
		return nil, err
	}
	res, err := p.Up(ctx)
	if err != nil {
		return nil, fmt.Errorf("migrate: %w", err)
	}
	var applied []string
	for _, r := range res {
		applied = append(applied, r.Source.Path)
	}
	if err := applyGrants(ctx, db); err != nil {
		return applied, err
	}
	return applied, nil
}

func applyGrants(ctx context.Context, db *sql.DB) error {
	stmts := []string{
		`GRANT USAGE ON SCHEMA public TO arnet_app`,
		`GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO arnet_app`,
		`GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO arnet_app`,
		`REVOKE UPDATE, DELETE, TRUNCATE ON audit_log FROM arnet_app`,
		`REVOKE ALL ON goose_db_version FROM arnet_app`,
		`GRANT SELECT ON goose_db_version TO arnet_app`,
	}
	for _, s := range stmts {
		if _, err := db.ExecContext(ctx, s); err != nil {
			return fmt.Errorf("grants (%s): %w", s, err)
		}
	}
	return nil
}

// Store wraps the pool.
type Store struct{ DB *pgxpool.Pool }

// SchemaVersion returns the current goose version.
func (s *Store) SchemaVersion(ctx context.Context) (int64, error) {
	var v int64
	err := s.DB.QueryRow(ctx, `SELECT COALESCE(MAX(version_id),0) FROM goose_db_version WHERE is_applied`).Scan(&v)
	return v, err
}

func prefixesFromStrings(ss []string) ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(ss))
	for _, s := range ss {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, nil
}
