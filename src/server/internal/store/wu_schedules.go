package store

import (
	"context"
	"log/slog"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/ar-net/ar-net-panel/server/internal/cmdsign"
)

// RunUpdateSchedules once: enqueue wu_scan/wu_install for enabled schedules whose cron
// matches the current Europe/Warsaw minute and that have not run in the last 50 minutes.
func (s *Store) RunUpdateSchedules(ctx context.Context, signer *cmdsign.Signer) (int, error) {
	loc, err := time.LoadLocation("Europe/Warsaw")
	if err != nil {
		loc = time.FixedZone("CET", 3600)
	}
	now := time.Now().In(loc)
	rows, err := s.DB.Query(ctx, `
		SELECT id::text, cron_expr, mode, kb_filter, agent_ids::text[], allow_reboot, window_start::text, window_end::text, last_run_at
		FROM update_schedules WHERE enabled = true`)
	if err != nil {
		return 0, err
	}
	defer rows.Close()

	queued := 0
	for rows.Next() {
		var id, cron, mode, filter, ws, we string
		var agents []string
		var reboot bool
		var last *time.Time
		if err := rows.Scan(&id, &cron, &mode, &filter, &agents, &reboot, &ws, &we, &last); err != nil {
			return queued, err
		}
		if !cronMatches(cron, now) {
			continue
		}
		if last != nil && now.Sub(last.In(loc)) < 50*time.Minute {
			continue
		}
		if !inDailyWindow(now, ws, we) {
			continue
		}
		agentIDs := agents
		if len(agentIDs) == 0 {
			agentIDs, err = s.activeAgentIDs(ctx)
			if err != nil {
				return queued, err
			}
		}
		cmdType := "wu_scan"
		if mode == "install" {
			cmdType = "wu_install"
		}
		err := pgx.BeginFunc(ctx, s.DB, func(tx pgx.Tx) error {
			for _, agentID := range agentIDs {
				payload := map[string]any{"schedule_id": id, "kb_filter": filter, "allow_reboot": reboot, "mode": mode}
				if _, err := EnqueueCommand(ctx, tx, signer, agentID, cmdType, payload, 6*time.Hour, nil, nil); err != nil {
					return err
				}
				queued++
			}
			_, err := tx.Exec(ctx, `UPDATE update_schedules SET last_run_at=now() WHERE id=$1::uuid`, id)
			return err
		})
		if err != nil {
			slog.Error("update schedule run", "id", id, "err", err)
			continue
		}
		slog.Info("update schedule dispatched", "id", id, "mode", mode, "agents", len(agentIDs))
	}
	return queued, rows.Err()
}

func (s *Store) activeAgentIDs(ctx context.Context) ([]string, error) {
	rows, err := s.DB.Query(ctx, `SELECT id::text FROM agents WHERE status='active'`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// cronMatches supports 5-field cron: minute hour day-of-month month day-of-week.
// Fields may be *, N, N-M, */N, or comma lists. DOW: 0/7 = Sunday.
func cronMatches(expr string, t time.Time) bool {
	parts := strings.Fields(expr)
	if len(parts) != 5 {
		return false
	}
	dow := int(t.Weekday()) // 0=Sunday
	vals := []int{t.Minute(), t.Hour(), t.Day(), int(t.Month()), dow}
	for i, field := range parts {
		if !cronFieldMatch(field, vals[i], cronFieldMax(i)) {
			return false
		}
	}
	return true
}

func cronFieldMax(i int) int {
	switch i {
	case 0:
		return 59
	case 1:
		return 23
	case 2:
		return 31
	case 3:
		return 12
	default:
		return 7
	}
}

func cronFieldMatch(field string, value, max int) bool {
	_ = max
	return cronFieldMatchAny(field, value)
}

func cronFieldMatchAny(field string, value int) bool {
	for _, part := range strings.Split(field, ",") {
		part = strings.TrimSpace(part)
		if part == "*" {
			return true
		}
		if strings.HasPrefix(part, "*/") {
			step, err := strconv.Atoi(part[2:])
			if err != nil || step <= 0 {
				continue
			}
			if value%step == 0 {
				return true
			}
			continue
		}
		if strings.Contains(part, "-") {
			ab := strings.SplitN(part, "-", 2)
			a, ea := strconv.Atoi(ab[0])
			b, eb := strconv.Atoi(ab[1])
			if ea != nil || eb != nil {
				continue
			}
			if value >= a && value <= b {
				return true
			}
			continue
		}
		n, err := strconv.Atoi(part)
		if err != nil {
			continue
		}
		if n == 7 {
			n = 0
		}
		if n == value {
			return true
		}
	}
	return false
}

func inDailyWindow(now time.Time, start, end string) bool {
	start = strings.TrimSpace(start)
	end = strings.TrimSpace(end)
	if start == "" || end == "" {
		return true
	}
	mins := now.Hour()*60 + now.Minute()
	sm := parseHHMM(start)
	em := parseHHMM(end)
	if sm < 0 || em < 0 {
		return true
	}
	if sm == em {
		return true
	}
	if sm < em {
		return mins >= sm && mins < em
	}
	// crosses midnight
	return mins >= sm || mins < em
}

func parseHHMM(s string) int {
	parts := strings.Split(s, ":")
	if len(parts) < 2 {
		return -1
	}
	h, eh := strconv.Atoi(parts[0])
	m, em := strconv.Atoi(parts[1])
	if eh != nil || em != nil {
		return -1
	}
	return h*60 + m
}
