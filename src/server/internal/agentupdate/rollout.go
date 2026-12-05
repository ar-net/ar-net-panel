// Package agentupdate implements signed agent OTA rollouts: canary → staged → full,
// fail-threshold pause, and rollback to the previous published version (n-1).
package agentupdate

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ar-net/ar-net-panel/server/internal/agentpkg"
	"github.com/ar-net/ar-net-panel/server/internal/cmdsign"
	"github.com/ar-net/ar-net-panel/server/internal/store"
)

// StagePercent maps rollout stages to default audience size.
func StagePercent(stage string) int {
	switch stage {
	case "canary":
		return 5
	case "staged":
		return 25
	case "full":
		return 100
	default:
		return 5
	}
}

// CreateRollout inserts a pending rollout for a published release.
func CreateRollout(ctx context.Context, db *pgxpool.Pool, releaseID, stage string, percent int, agentIDs []string, failThreshold int, note, userID string) (string, error) {
	if percent <= 0 {
		percent = StagePercent(stage)
	}
	if failThreshold <= 0 {
		failThreshold = 20
	}
	var id, prev string
	err := pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error {
		var ver, status string
		if err := tx.QueryRow(ctx, `SELECT version, status FROM agent_releases WHERE id=$1::uuid`, releaseID).Scan(&ver, &status); err != nil {
			return err
		}
		if status != "published" {
			return fmt.Errorf("release not published")
		}
		_ = tx.QueryRow(ctx, `SELECT COALESCE(version,'') FROM agent_releases WHERE status='published' AND version<>$1 ORDER BY released_at DESC NULLS LAST, created_at DESC LIMIT 1`, ver).Scan(&prev)
		if agentIDs == nil {
			agentIDs = []string{}
		}
		return tx.QueryRow(ctx, `INSERT INTO agent_rollouts (release_id, stage, target_percent, agent_ids, fail_threshold_percent, previous_version, note, created_by)
			VALUES ($1::uuid,$2,$3,COALESCE($4::uuid[], '{}'::uuid[]),$5,$6,$7,$8::uuid) RETURNING id::text`,
			releaseID, stage, percent, agentIDs, failThreshold, prev, note, nullUUID(userID)).Scan(&id)
	})
	return id, err
}

func nullUUID(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// StartRollout queues signed self_update commands for the selected agents.
func StartRollout(ctx context.Context, db *pgxpool.Pool, signer *cmdsign.Signer, distDir, rolloutID, userID string) error {
	pkg, err := agentpkg.Latest(distDir)
	if err != nil || pkg == nil {
		return fmt.Errorf("no agent package in dist dir")
	}
	if err := agentpkg.EnsureSHA256(pkg); err != nil {
		return fmt.Errorf("package sha256: %w", err)
	}
	sig, err := agentpkg.Signature(pkg.Path)
	if err != nil {
		return fmt.Errorf("package signature: %w", err)
	}
	return pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error {
		var stage string
		var percent int
		var releaseID string
		var agentFilter []string
		var status string
		if err := tx.QueryRow(ctx, `SELECT stage, target_percent, release_id::text, agent_ids::text[], status FROM agent_rollouts WHERE id=$1::uuid FOR UPDATE`, rolloutID).
			Scan(&stage, &percent, &releaseID, &agentFilter, &status); err != nil {
			return err
		}
		if status != "pending" && status != "paused" {
			return fmt.Errorf("rollout status %s", status)
		}
		rows, err := tx.Query(ctx, `
			SELECT id::text, COALESCE(agent_version,'') FROM agents
			WHERE status<>'revoked'
			  AND ($1::uuid[] = '{}' OR id = ANY($1::uuid[]))
			ORDER BY last_heartbeat_at DESC NULLS LAST
			LIMIT 5000`, agentFilter)
		if err != nil {
			return err
		}
		type ag struct{ id, ver string }
		var all []ag
		all, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (ag, error) {
			var a ag
			return a, row.Scan(&a.id, &a.ver)
		})
		if err != nil {
			return err
		}
		n := len(all) * percent / 100
		if n < 1 && len(all) > 0 {
			n = 1
		}
		if n > len(all) {
			n = len(all)
		}
		uid := userID
		for i := 0; i < n; i++ {
			a := all[i]
			if !agentpkg.SupportsSignedUpdates(a.ver) {
				if _, err := tx.Exec(ctx, `INSERT INTO agent_rollout_results (rollout_id, agent_id, status, from_version, to_version, log_tail)
					VALUES ($1::uuid,$2::uuid,'skipped',$3,$4,$5)
					ON CONFLICT (rollout_id, agent_id) DO UPDATE SET status='skipped', updated_at=now()`,
					rolloutID, a.id, a.ver, pkg.Version, "agent too old for signed OTA"); err != nil {
					return err
				}
				continue
			}
			payload := map[string]any{
				"target_version":    pkg.Version,
				"package_name":      pkg.Name,
				"sha256":            pkg.SHA256,
				"package_signature": sig,
				"size":              pkg.Size,
				"download_path":     "/agent/v1/package/download",
				"force":             false,
				"rollout_id":        rolloutID,
			}
			cmdID, err := store.EnqueueCommand(ctx, tx, signer, a.id, "self_update", payload, 6*time.Hour, &uid, &uid)
			if err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `INSERT INTO agent_rollout_results (rollout_id, agent_id, command_id, status, from_version, to_version)
				VALUES ($1::uuid,$2::uuid,$3::uuid,'queued',$4,$5)
				ON CONFLICT (rollout_id, agent_id) DO UPDATE SET command_id=$3::uuid, status='queued', updated_at=now()`,
				rolloutID, a.id, cmdID, a.ver, pkg.Version); err != nil {
				return err
			}
		}
		_, err = tx.Exec(ctx, `UPDATE agent_rollouts SET status='running', started_at=COALESCE(started_at, now()) WHERE id=$1::uuid`, rolloutID)
		return err
	})
}

// EvaluateFailThreshold pauses a running rollout when failures exceed the threshold.
func EvaluateFailThreshold(ctx context.Context, db *pgxpool.Pool, rolloutID string) (paused bool, err error) {
	var failTh, total, failed int
	err = db.QueryRow(ctx, `
		SELECT r.fail_threshold_percent,
			(SELECT count(*) FROM agent_rollout_results x WHERE x.rollout_id=r.id AND x.status IN ('queued','succeeded','failed','rolled_back')),
			(SELECT count(*) FROM agent_rollout_results x WHERE x.rollout_id=r.id AND x.status='failed')
		FROM agent_rollouts r WHERE r.id=$1::uuid AND r.status='running'`, rolloutID).Scan(&failTh, &total, &failed)
	if err != nil {
		return false, err
	}
	if total == 0 {
		return false, nil
	}
	if failed*100/total >= failTh {
		_, err = db.Exec(ctx, `UPDATE agent_rollouts SET status='paused' WHERE id=$1::uuid AND status='running'`, rolloutID)
		return true, err
	}
	return false, nil
}

// Rollback queues self_update to previous_version for agents that succeeded on this rollout.
func Rollback(ctx context.Context, db *pgxpool.Pool, signer *cmdsign.Signer, distDir, rolloutID, userID string) error {
	return pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error {
		var prev string
		if err := tx.QueryRow(ctx, `SELECT previous_version FROM agent_rollouts WHERE id=$1::uuid FOR UPDATE`, rolloutID).Scan(&prev); err != nil {
			return err
		}
		if prev == "" {
			return fmt.Errorf("no previous version to roll back to")
		}
		pkg, err := agentpkg.FindVersion(distDir, prev)
		if err != nil || pkg == nil {
			return fmt.Errorf("previous package %s not on disk", prev)
		}
		if err := agentpkg.EnsureSHA256(pkg); err != nil {
			return err
		}
		sig, err := agentpkg.Signature(pkg.Path)
		if err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT agent_id::text FROM agent_rollout_results WHERE rollout_id=$1::uuid AND status IN ('succeeded','queued','failed')`, rolloutID)
		if err != nil {
			return err
		}
		ids, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (string, error) {
			var id string
			return id, row.Scan(&id)
		})
		if err != nil {
			return err
		}
		uid := userID
		for _, id := range ids {
			payload := map[string]any{
				"target_version":    pkg.Version,
				"package_name":      pkg.Name,
				"sha256":            pkg.SHA256,
				"package_signature": sig,
				"size":              pkg.Size,
				"download_path":     "/agent/v1/package/download",
				"force":             true,
				"rollout_id":        rolloutID,
				"rollback":          true,
			}
			cmdID, err := store.EnqueueCommand(ctx, tx, signer, id, "self_update", payload, 6*time.Hour, &uid, &uid)
			if err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `UPDATE agent_rollout_results SET status='rolled_back', command_id=$3::uuid, to_version=$4, updated_at=now()
				WHERE rollout_id=$1::uuid AND agent_id=$2::uuid`, rolloutID, id, cmdID, pkg.Version); err != nil {
				return err
			}
		}
		_, err = tx.Exec(ctx, `UPDATE agent_rollouts SET status='rolled_back', finished_at=now() WHERE id=$1::uuid`, rolloutID)
		return err
	})
}
