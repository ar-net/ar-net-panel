package api

import (
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"

	"github.com/ar-net/ar-net-panel/server/internal/audit"
	"github.com/ar-net/ar-net-panel/server/internal/store"
)

func (s *Server) ticketInScope(tx pgx.Tx, r *http.Request, ticketID, tid string) error {
	var ok bool
	if e := tx.QueryRow(r.Context(), `
		SELECT true FROM hd_tickets WHERE id=$1::uuid AND ($2='' OR tenant_id=$2::uuid)`,
		ticketID, tid).Scan(&ok); e != nil || !ok {
		return store.ErrNotFound
	}
	return nil
}

// handleHDTicketWatchersList lists users watching a ticket.
func (s *Server) handleHDTicketWatchersList(w http.ResponseWriter, r *http.Request) {
	ticketID := chi.URLParam(r, "id")
	if !reUUID.MatchString(ticketID) {
		writeErr(w, 404, "not_found", "Nie znaleziono.")
		return
	}
	tid, _ := requestScope(r)
	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT w.user_id::text, COALESCE(u.email,''), w.created_at
		FROM hd_ticket_watchers w
		JOIN hd_tickets t ON t.id=w.ticket_id
		LEFT JOIN users u ON u.id=w.user_id
		WHERE w.ticket_id=$1::uuid AND ($2='' OR t.tenant_id=$2::uuid)
		ORDER BY w.created_at`, ticketID, tid)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()
	var list []map[string]any
	for rows.Next() {
		var uid, email string
		var created time.Time
		if err := rows.Scan(&uid, &email, &created); err != nil {
			s.internalErr(w, r, err)
			return
		}
		list = append(list, map[string]any{
			"user_id": uid, "email": email, "created_at": created,
		})
	}
	writeJSON(w, 200, map[string]any{"watchers": nz(list)})
}

// handleHDTicketWatcherAdd adds a watcher (defaults to current user).
func (s *Server) handleHDTicketWatcherAdd(w http.ResponseWriter, r *http.Request) {
	ticketID := chi.URLParam(r, "id")
	if !reUUID.MatchString(ticketID) {
		writeErr(w, 404, "not_found", "Nie znaleziono.")
		return
	}
	var req struct {
		UserID   string `json:"user_id"`
		TOTPCode string `json:"totp_code"`
	}
	_ = decode(w, r, &req)
	tid, _ := requestScope(r)
	uid := strings.TrimSpace(req.UserID)
	if uid == "" {
		uid = current(r).User.ID
	}
	if !reUUID.MatchString(uid) {
		writeErr(w, 400, "bad_user", "Nieprawidłowy użytkownik.")
		return
	}
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		if e := s.ticketInScope(tx, r, ticketID, tid); e != nil {
			return audit.Entry{}, e
		}
		_, e := tx.Exec(r.Context(), `
			INSERT INTO hd_ticket_watchers (ticket_id, user_id)
			VALUES ($1::uuid, $2::uuid)
			ON CONFLICT DO NOTHING`, ticketID, uid)
		return audit.Entry{
			Action: "helpdesk.watcher_add", ObjectType: "hd_ticket", ObjectID: ticketID,
			Details: map[string]any{"user_id": uid},
		}, e
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "user_id": uid})
}

// handleHDTicketWatcherRemove removes a watcher.
func (s *Server) handleHDTicketWatcherRemove(w http.ResponseWriter, r *http.Request) {
	ticketID := chi.URLParam(r, "id")
	userID := chi.URLParam(r, "userID")
	if !reUUID.MatchString(ticketID) || !reUUID.MatchString(userID) {
		writeErr(w, 404, "not_found", "Nie znaleziono.")
		return
	}
	tid, _ := requestScope(r)
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		if e := s.ticketInScope(tx, r, ticketID, tid); e != nil {
			return audit.Entry{}, e
		}
		tag, e := tx.Exec(r.Context(), `
			DELETE FROM hd_ticket_watchers WHERE ticket_id=$1::uuid AND user_id=$2::uuid`, ticketID, userID)
		if e != nil {
			return audit.Entry{}, e
		}
		if tag.RowsAffected() == 0 {
			return audit.Entry{}, store.ErrNotFound
		}
		return audit.Entry{
			Action: "helpdesk.watcher_remove", ObjectType: "hd_ticket", ObjectID: ticketID,
			Details: map[string]any{"user_id": userID},
		}, nil
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}
