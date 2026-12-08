package api

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"

	"github.com/ar-net/ar-net-panel/server/internal/audit"
	"github.com/ar-net/ar-net-panel/server/internal/notify"
	"github.com/ar-net/ar-net-panel/server/internal/store"
)

var hdPriorityRank = map[string]int{"low": 0, "normal": 1, "high": 2, "critical": 3}
var hdPriorityNext = []string{"low", "normal", "high", "critical"}

func bumpHDPriority(cur string) string {
	r := hdPriorityRank[cur]
	if r < 0 {
		r = 1
	}
	if r >= len(hdPriorityNext)-1 {
		return "critical"
	}
	return hdPriorityNext[r+1]
}

// handleHDTicketCSAT records a 1–5 satisfaction score on a resolved/closed ticket.
func (s *Server) handleHDTicketCSAT(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if !reUUID.MatchString(id) {
		writeErr(w, 404, "not_found", "Nie znaleziono zgłoszenia.")
		return
	}
	var req struct {
		Score   int    `json:"score"`
		Comment string `json:"comment"`
	}
	if !decode(w, r, &req) {
		return
	}
	if req.Score < 1 || req.Score > 5 {
		writeErr(w, 400, "bad_score", "Ocena CSAT musi być w zakresie 1–5.")
		return
	}
	comment := cleanText(req.Comment, 1000)
	tid, _ := requestScope(r)
	u := current(r).User
	uid := u.ID
	clientUser := isClientUser(u)

	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		var status, requesterID string
		var existingScore *int16
		if e := tx.QueryRow(r.Context(), `
			SELECT status, COALESCE(requester_user_id::text,''), csat_score
			FROM hd_tickets
			WHERE id=$1::uuid AND ($2='' OR tenant_id=$2::uuid)`, id, tid).Scan(&status, &requesterID, &existingScore); e != nil {
			if errors.Is(e, pgx.ErrNoRows) {
				return audit.Entry{}, store.ErrNotFound
			}
			return audit.Entry{}, e
		}
		if status != "resolved" && status != "closed" {
			return audit.Entry{}, userErr{400, "not_resolved", "CSAT dostępny dopiero po rozwiązaniu lub zamknięciu zgłoszenia."}
		}
		if clientUser && (requesterID == "" || requesterID != uid) {
			return audit.Entry{}, userErr{403, "forbidden", "Możesz ocenić tylko własne zgłoszenia."}
		}
		if existingScore != nil {
			return audit.Entry{}, userErr{409, "already_rated", "To zgłoszenie ma już ocenę CSAT."}
		}
		if _, e := tx.Exec(r.Context(), `
			UPDATE hd_tickets
			SET csat_score=$2, csat_comment=$3, csat_at=now(), csat_by=$4::uuid, updated_at=now()
			WHERE id=$1::uuid`, id, req.Score, comment, uid); e != nil {
			return audit.Entry{}, e
		}
		note := fmt.Sprintf("CSAT %d/5", req.Score)
		if comment != "" {
			note += ": " + comment
		}
		_, _ = tx.Exec(r.Context(), `
			INSERT INTO hd_ticket_events (ticket_id, author_user_id, kind, body)
			VALUES ($1::uuid, $2::uuid, 'system', $3)`, id, uid, note)
		return audit.Entry{
			Action: "helpdesk.ticket.csat", ObjectType: "hd_ticket", ObjectID: id,
			Details: map[string]any{"score": req.Score},
		}, nil
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "score": req.Score})
}

// handleHDTicketEscalate manually bumps priority one step (operator).
func (s *Server) handleHDTicketEscalate(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if !reUUID.MatchString(id) {
		writeErr(w, 404, "not_found", "Nie znaleziono zgłoszenia.")
		return
	}
	tid, _ := requestScope(r)
	uid := current(r).User.ID
	var newPrio string
	var level int
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		var status, prio string
		var curLevel int
		if e := tx.QueryRow(r.Context(), `
			SELECT status, priority, escalation_level FROM hd_tickets
			WHERE id=$1::uuid AND ($2='' OR tenant_id=$2::uuid)`, id, tid).Scan(&status, &prio, &curLevel); e != nil {
			if errors.Is(e, pgx.ErrNoRows) {
				return audit.Entry{}, store.ErrNotFound
			}
			return audit.Entry{}, e
		}
		if status == "resolved" || status == "closed" {
			return audit.Entry{}, userErr{400, "closed", "Nie można eskalować zamkniętego zgłoszenia."}
		}
		newPrio = bumpHDPriority(prio)
		level = curLevel
		if level < 2 {
			level++
		}
		if _, e := tx.Exec(r.Context(), `
			UPDATE hd_tickets
			SET priority=$2, escalation_level=$3, escalated_at=now(), updated_at=now()
			WHERE id=$1::uuid`, id, newPrio, level); e != nil {
			return audit.Entry{}, e
		}
		note := fmt.Sprintf("Ręczna eskalacja: priorytet %s → %s (poziom %d)", prio, newPrio, level)
		_, _ = tx.Exec(r.Context(), `
			INSERT INTO hd_ticket_events (ticket_id, author_user_id, kind, body)
			VALUES ($1::uuid, $2::uuid, 'system', $3)`, id, uid, note)
		return audit.Entry{
			Action: "helpdesk.ticket.escalate", ObjectType: "hd_ticket", ObjectID: id,
			Details: map[string]any{"from": prio, "to": newPrio, "level": level},
		}, nil
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "priority": newPrio, "escalation_level": level})
}

// RunHelpdeskEscalation bumps priority on SLA-breached open tickets (levels 1=respond, 2=resolve).
func (s *Server) RunHelpdeskEscalation(ctx context.Context) int {
	rows, err := s.Store.DB.Query(ctx, `
		SELECT t.id::text, t.number::int, t.priority, t.escalation_level,
		       COALESCE(t.tenant_id::text,''), t.subject,
		       CASE
		         WHEN t.respond_due_at IS NOT NULL AND t.respond_due_at < now() AND t.escalation_level < 1 THEN 1
		         WHEN t.resolve_due_at IS NOT NULL AND t.resolve_due_at < now() AND t.escalation_level < 2 THEN 2
		         ELSE 0
		       END AS target_level
		FROM hd_tickets t
		LEFT JOIN hd_sla_policies sla ON sla.id = t.sla_policy_id
		WHERE t.status NOT IN ('resolved','closed')
		  AND COALESCE(sla.auto_escalate, true)
		  AND (
		    (t.respond_due_at IS NOT NULL AND t.respond_due_at < now() AND t.escalation_level < 1)
		    OR (t.resolve_due_at IS NOT NULL AND t.resolve_due_at < now() AND t.escalation_level < 2)
		  )
		ORDER BY t.resolve_due_at NULLS LAST
		LIMIT 100`)
	if err != nil {
		slog.Warn("hd escalation query", "err", err)
		return 0
	}
	defer rows.Close()

	type item struct {
		id, prio, ten, subject string
		num, level, target     int
	}
	var batch []item
	for rows.Next() {
		var it item
		if err := rows.Scan(&it.id, &it.num, &it.prio, &it.level, &it.ten, &it.subject, &it.target); err != nil {
			continue
		}
		if it.target > 0 {
			batch = append(batch, it)
		}
	}

	n := 0
	for _, it := range batch {
		newPrio := bumpHDPriority(it.prio)
		reason := "respond_due"
		if it.target >= 2 {
			reason = "resolve_due"
		}
		tag, err := s.Store.DB.Exec(ctx, `
			UPDATE hd_tickets
			SET priority=$2, escalation_level=$3, escalated_at=now(), updated_at=now()
			WHERE id=$1::uuid AND escalation_level < $3`, it.id, newPrio, it.target)
		if err != nil || tag.RowsAffected() == 0 {
			continue
		}
		note := fmt.Sprintf("Auto-eskalacja SLA (%s): priorytet %s → %s (poziom %d)", reason, it.prio, newPrio, it.target)
		_, _ = s.Store.DB.Exec(ctx, `
			INSERT INTO hd_ticket_events (ticket_id, kind, body)
			VALUES ($1::uuid, 'system', $2)`, it.id, note)
		s.fireNotify(notify.Event{
			Type:     "hd_sla_escalation",
			Severity: "warning",
			Title:    fmt.Sprintf("HD #%d eskalacja SLA", it.num),
			TenantID: it.ten,
			Details: map[string]any{
				"ticket_id": it.id, "number": it.num, "subject": it.subject,
				"from_priority": it.prio, "to_priority": newPrio,
				"level": it.target, "reason": reason, "message": note,
			},
			At: time.Now().UTC(),
		})
		n++
	}
	return n
}
