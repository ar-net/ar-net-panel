package agentapi

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// ApplyNetworkCheckResults updates check rows, inserts results/alerts/status history.
func ApplyNetworkCheckResults(ctx context.Context, db *pgxpool.Pool, results []map[string]any) error {
	if len(results) == 0 {
		return nil
	}
	return pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error {
		return applyNetworkCheckResultsTx(ctx, tx, results)
	})
}

func applyNetworkCheckResultsTx(ctx context.Context, tx pgx.Tx, results []map[string]any) error {
	for _, m := range results {
		checkID, _ := m["check_id"].(string)
		if checkID == "" {
			continue
		}
		if skip, _ := m["skip"].(bool); skip {
			msg, _ := m["message"].(string)
			if msg == "" {
				msg = "skipped"
			}
			det, _ := json.Marshal(m)
			_, _ = tx.Exec(ctx, `
				UPDATE network_checks SET last_run_at=now(), last_message=$2 WHERE id=$1::uuid`,
				checkID, cleanText(msg, 500))
			_, _ = tx.Exec(ctx, `INSERT INTO network_check_results (check_id, ok, latency_ms, message, details)
				VALUES ($1::uuid, true, NULL, $2, $3::jsonb)`, checkID, cleanText(msg, 500), det)
			continue
		}
		okProbe, _ := m["ok"].(bool)
		msg, _ := m["message"].(string)
		var lat *float64
		if v, ok := m["latency_ms"].(float64); ok {
			lat = &v
		}
		var loss *float64
		if v, ok := m["packet_loss_pct"].(float64); ok {
			loss = &v
		}
		var thr *float64
		var failTh int
		var deviceID, siteID, kind, name, ip string
		err := tx.QueryRow(ctx, `
			SELECT c.threshold_ms, c.fail_threshold, c.device_id::text, d.site_id::text, c.kind, c.name, host(d.ip)
			FROM network_checks c JOIN network_devices d ON d.id=c.device_id
			WHERE c.id=$1::uuid`, checkID).Scan(&thr, &failTh, &deviceID, &siteID, &kind, &name, &ip)
		if err != nil {
			continue
		}
		if okProbe && thr != nil && lat != nil && *lat > *thr {
			okProbe = false
			msg = fmt.Sprintf("latency %.0fms > threshold %.0fms", *lat, *thr)
			m["message"] = msg
			m["slow"] = true
		}
		det, _ := json.Marshal(m)
		if _, err := tx.Exec(ctx, `INSERT INTO network_check_results (check_id, ok, latency_ms, message, details)
			VALUES ($1::uuid,$2,$3,$4,$5::jsonb)`, checkID, okProbe, lat, cleanText(msg, 500), det); err != nil {
			return err
		}
		var consec int
		if okProbe {
			consec = 0
		} else {
			_ = tx.QueryRow(ctx, `SELECT consecutive_fails FROM network_checks WHERE id=$1::uuid`, checkID).Scan(&consec)
			consec++
		}
		if _, err := tx.Exec(ctx, `
			UPDATE network_checks SET last_run_at=now(), last_ok=$2, last_latency_ms=$3,
				last_message=$4, consecutive_fails=$5, last_packet_loss_pct=$6 WHERE id=$1::uuid`,
			checkID, okProbe, lat, cleanText(msg, 500), consec, loss); err != nil {
			return err
		}

		title := checkAlertTitle(name, kind, ip)
		if !okProbe && consec >= failTh {
			sev := "warning"
			if consec >= failTh+2 {
				sev = "critical"
			}
			_, _ = tx.Exec(ctx, `
				INSERT INTO network_alerts (site_id, device_id, check_id, severity, title, details)
				SELECT $1::uuid, $2::uuid, $3::uuid, $4, $5, $6::jsonb
				WHERE NOT EXISTS (
					SELECT 1 FROM network_alerts
					WHERE check_id=$3::uuid AND status='open' AND title=$5
				)`, siteID, deviceID, checkID, sev, title, det)
			if kind == "icmp" {
				var prev string
				_ = tx.QueryRow(ctx, `SELECT status FROM network_devices WHERE id=$1::uuid`, deviceID).Scan(&prev)
				_, _ = tx.Exec(ctx, `UPDATE network_devices SET status='down', last_seen_at=now() WHERE id=$1::uuid`, deviceID)
				if prev != "down" {
					_, _ = tx.Exec(ctx, `INSERT INTO network_device_status_history (device_id, status, source, details)
						VALUES ($1::uuid,'down','check',$2::jsonb)`, deviceID, det)
				}
			}
		} else if okProbe {
			_, _ = tx.Exec(ctx, `UPDATE network_alerts SET status='closed', closed_at=now()
				WHERE check_id=$1::uuid AND status='open'`, checkID)
			if kind == "icmp" {
				var prev string
				_ = tx.QueryRow(ctx, `SELECT status FROM network_devices WHERE id=$1::uuid`, deviceID).Scan(&prev)
				_, _ = tx.Exec(ctx, `UPDATE network_devices SET status='up', last_seen_at=now() WHERE id=$1::uuid`, deviceID)
				if prev != "up" {
					_, _ = tx.Exec(ctx, `INSERT INTO network_device_status_history (device_id, status, source, details)
						VALUES ($1::uuid,'up','check',$2::jsonb)`, deviceID, det)
				}
			} else {
				_, _ = tx.Exec(ctx, `UPDATE network_devices SET last_seen_at=now() WHERE id=$1::uuid AND status <> 'down'`, deviceID)
			}
			if sys, _ := m["sysdescr"].(string); sys != "" {
				_, _ = tx.Exec(ctx, `UPDATE network_devices SET snmp_sysdescr=$2 WHERE id=$1::uuid AND $2 <> ''`, deviceID, cleanText(sys, 500))
			}
		}
	}
	return nil
}

func checkAlertTitle(name, kind, ip string) string {
	label := name
	if label == "" {
		label = kind
	}
	return fmt.Sprintf("Check down: %s (%s)", label, ip)
}
