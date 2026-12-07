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

// handleHDMailInboxList lists HelpDesk IMAP inbox configs (secrets never returned).
func (s *Server) handleHDMailInboxList(w http.ResponseWriter, r *http.Request) {
	tid, _ := requestScope(r)
	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT id::text, COALESCE(tenant_id::text,''), name, host, port, username, use_tls, enabled,
		       poll_interval_sec,
		       COALESCE(default_category_id::text,''), COALESCE(default_sla_policy_id::text,''),
		       last_error, last_poll_at, created_at
		FROM hd_mail_inboxes
		WHERE ($1='' OR tenant_id=$1::uuid)
		ORDER BY name`, tid)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()
	var list []map[string]any
	for rows.Next() {
		var id, ten, name, host, user, defCat, defSLA string
		var port, pollSec int
		var useTLS, enabled bool
		var lastErr string
		var lastPoll *time.Time
		var created time.Time
		if rows.Scan(&id, &ten, &name, &host, &port, &user, &useTLS, &enabled, &pollSec, &defCat, &defSLA, &lastErr, &lastPoll, &created) != nil {
			continue
		}
		list = append(list, map[string]any{
			"id": id, "tenant_id": ten, "name": name, "host": host, "port": port,
			"username": user, "use_tls": useTLS, "enabled": enabled,
			"poll_interval_sec": pollSec,
			"default_category_id": defCat, "default_sla_policy_id": defSLA,
			"last_error": lastErr, "last_poll_at": lastPoll, "created_at": created,
			"has_secret": true,
		})
	}
	writeJSON(w, 200, map[string]any{"inboxes": nz(list)})
}

// handleHDMailInboxCreate registers an IMAP mailbox for mail→ticket (HelpDesk).
func (s *Server) handleHDMailInboxCreate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TenantID string `json:"tenant_id"`
		Name     string `json:"name"`
		Host     string `json:"host"`
		Port     int    `json:"port"`
		Username string `json:"username"`
		Secret   string `json:"secret"`
		UseTLS   *bool  `json:"use_tls"`
		TOTPCode string `json:"totp_code"`
	}
	if !decode(w, r, &req) || !s.reauth(w, r, req.TOTPCode) {
		return
	}
	tid, _ := requestScope(r)
	if tid == "" {
		tid = strings.TrimSpace(req.TenantID)
	}
	if tid == "" {
		writeErr(w, 400, "tenant_required", "Wybierz klienta.")
		return
	}
	name := cleanText(req.Name, 120)
	host := cleanText(req.Host, 255)
	user := cleanText(req.Username, 255)
	if name == "" || host == "" || user == "" {
		writeErr(w, 400, "bad_request", "Wymagane: name, host, username.")
		return
	}
	port := req.Port
	if port <= 0 {
		port = 993
	}
	useTLS := true
	if req.UseTLS != nil {
		useTLS = *req.UseTLS
	}
	secret := []byte(strings.TrimSpace(req.Secret))
	var id string
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		e := tx.QueryRow(r.Context(), `
			INSERT INTO hd_mail_inboxes (tenant_id, name, host, port, username, secret_enc, use_tls)
			VALUES ($1::uuid,$2,$3,$4,$5,$6,$7) RETURNING id::text`,
			tid, name, host, port, user, secret, useTLS).Scan(&id)
		return audit.Entry{
			Action: "helpdesk.mail_inbox.create", ObjectType: "hd_mail_inbox", ObjectID: id,
			Details: map[string]any{"tenant_id": tid, "host": host},
		}, e
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 201, map[string]any{"id": id})
}

// handleHDMailIngest creates a ticket from an inbound e-mail payload (webhook / manual / future IMAP worker).
func (s *Server) handleHDMailIngest(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TenantID       string `json:"tenant_id"`
		InboxID        string `json:"inbox_id"`
		From           string `json:"from"`
		Subject        string `json:"subject"`
		Body           string `json:"body"`
		Priority       string `json:"priority"`
		SLAPolicyID    string `json:"sla_policy_id"`
		CategoryID     string `json:"category_id"`
		TOTPCode       string `json:"totp_code"`
		SkipTOTP       bool   `json:"-"` // reserved for internal worker
	}
	if !decode(w, r, &req) {
		return
	}
	// Operators ingest manually with TOTP; internal callers could bypass later.
	if !s.reauth(w, r, req.TOTPCode) {
		return
	}
	tid, _ := requestScope(r)
	if tid == "" {
		tid = strings.TrimSpace(req.TenantID)
	}
	subject := cleanText(req.Subject, 255)
	if subject == "" {
		subject = "(bez tematu)"
	}
	body := trunc(strings.TrimSpace(req.Body), 10000)
	from := strings.ToLower(strings.TrimSpace(req.From))
	prio := strings.TrimSpace(req.Priority)
	if prio == "" {
		prio = "normal"
	}
	uid := current(r).User.ID
	slaID := strings.TrimSpace(req.SLAPolicyID)
	catID := strings.TrimSpace(req.CategoryID)
	if req.InboxID != "" && reUUID.MatchString(req.InboxID) {
		var defCat, defSLA *string
		_ = s.Store.DB.QueryRow(r.Context(), `
			SELECT default_category_id::text, default_sla_policy_id::text
			FROM hd_mail_inboxes WHERE id=$1::uuid`, req.InboxID).Scan(&defCat, &defSLA)
		if catID == "" && defCat != nil {
			catID = strings.TrimSpace(*defCat)
		}
		if slaID == "" && defSLA != nil {
			slaID = strings.TrimSpace(*defSLA)
		}
	}
	var id string
	createdAt := s.now()
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		var tenPtr *string
		if tid != "" {
			tenPtr = &tid
		}
		var slaPtr, catPtr *string
		if slaID != "" {
			slaPtr = &slaID
		}
		if catID != "" {
			catPtr = &catID
		}
		e := tx.QueryRow(r.Context(), `
			INSERT INTO hd_tickets (tenant_id, subject, body, priority, requester_email, source, requester_user_id, sla_policy_id, category_id)
			VALUES ($1,$2,$3,$4,$5,'email',$6,$7,$8) RETURNING id::text`,
			tenPtr, subject, body, prio, from, uid, slaPtr, catPtr).Scan(&id)
		if e == nil && slaID != "" {
			e = applySLADueDates(r.Context(), tx, id, slaID, createdAt)
		}
		if e == nil && req.InboxID != "" && reUUID.MatchString(req.InboxID) {
			_, _ = tx.Exec(r.Context(), `UPDATE hd_mail_inboxes SET last_poll_at=now(), last_error='' WHERE id=$1::uuid`, req.InboxID)
		}
		return audit.Entry{
			Action: "helpdesk.mail_ingest", ObjectType: "hd_ticket", ObjectID: id,
			Details: map[string]any{"from": from, "subject": subject, "tenant_id": tid},
		}, e
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 201, map[string]any{"id": id, "source": "email"})
}

// handleHDMailInboxPatch updates IMAP inbox settings (optional secret rotate).
func (s *Server) handleHDMailInboxPatch(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if !reUUID.MatchString(id) {
		writeErr(w, 404, "not_found", "Nie znaleziono skrzynki.")
		return
	}
	var req struct {
		Name               *string `json:"name"`
		Host               *string `json:"host"`
		Port               *int    `json:"port"`
		Username           *string `json:"username"`
		Secret             *string `json:"secret"`
		UseTLS             *bool   `json:"use_tls"`
		Enabled            *bool   `json:"enabled"`
		PollIntervalSec    *int    `json:"poll_interval_sec"`
		DefaultCategoryID  *string `json:"default_category_id"`
		DefaultSLAPolicyID *string `json:"default_sla_policy_id"`
		TOTPCode           string  `json:"totp_code"`
	}
	if !decode(w, r, &req) || !s.reauth(w, r, req.TOTPCode) {
		return
	}
	tid, _ := requestScope(r)
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		var ok bool
		if e := tx.QueryRow(r.Context(), `
			SELECT true FROM hd_mail_inboxes
			WHERE id=$1::uuid AND ($2='' OR tenant_id=$2::uuid)`, id, tid).Scan(&ok); e != nil || !ok {
			return audit.Entry{}, store.ErrNotFound
		}
		if req.Name != nil {
			name := cleanText(*req.Name, 120)
			if name == "" {
				return audit.Entry{}, userErr{400, "bad_name", "Nazwa nie może być pusta."}
			}
			if _, e := tx.Exec(r.Context(), `UPDATE hd_mail_inboxes SET name=$2 WHERE id=$1::uuid`, id, name); e != nil {
				return audit.Entry{}, e
			}
		}
		if req.Host != nil {
			host := cleanText(*req.Host, 255)
			if host == "" {
				return audit.Entry{}, userErr{400, "bad_host", "Host nie może być pusty."}
			}
			if _, e := tx.Exec(r.Context(), `UPDATE hd_mail_inboxes SET host=$2 WHERE id=$1::uuid`, id, host); e != nil {
				return audit.Entry{}, e
			}
		}
		if req.Port != nil {
			port := *req.Port
			if port <= 0 || port > 65535 {
				return audit.Entry{}, userErr{400, "bad_port", "Port IMAP: 1–65535."}
			}
			if _, e := tx.Exec(r.Context(), `UPDATE hd_mail_inboxes SET port=$2 WHERE id=$1::uuid`, id, port); e != nil {
				return audit.Entry{}, e
			}
		}
		if req.Username != nil {
			user := cleanText(*req.Username, 255)
			if user == "" {
				return audit.Entry{}, userErr{400, "bad_user", "Login nie może być pusty."}
			}
			if _, e := tx.Exec(r.Context(), `UPDATE hd_mail_inboxes SET username=$2 WHERE id=$1::uuid`, id, user); e != nil {
				return audit.Entry{}, e
			}
		}
		if req.Secret != nil {
			sec := strings.TrimSpace(*req.Secret)
			if sec == "" {
				return audit.Entry{}, userErr{400, "bad_secret", "Hasło nie może być puste (pozostaw pole bez zmian, aby nie rotować)."}
			}
			if _, e := tx.Exec(r.Context(), `UPDATE hd_mail_inboxes SET secret_enc=$2 WHERE id=$1::uuid`, id, []byte(sec)); e != nil {
				return audit.Entry{}, e
			}
		}
		if req.UseTLS != nil {
			if _, e := tx.Exec(r.Context(), `UPDATE hd_mail_inboxes SET use_tls=$2 WHERE id=$1::uuid`, id, *req.UseTLS); e != nil {
				return audit.Entry{}, e
			}
		}
		if req.Enabled != nil {
			if _, e := tx.Exec(r.Context(), `UPDATE hd_mail_inboxes SET enabled=$2 WHERE id=$1::uuid`, id, *req.Enabled); e != nil {
				return audit.Entry{}, e
			}
		}
		if req.PollIntervalSec != nil {
			sec := *req.PollIntervalSec
			if sec < 60 {
				sec = 60
			}
			if sec > 3600 {
				sec = 3600
			}
			if _, e := tx.Exec(r.Context(), `UPDATE hd_mail_inboxes SET poll_interval_sec=$2 WHERE id=$1::uuid`, id, sec); e != nil {
				return audit.Entry{}, e
			}
		}
		if req.DefaultCategoryID != nil {
			raw := strings.TrimSpace(*req.DefaultCategoryID)
			if raw == "" {
				if _, e := tx.Exec(r.Context(), `UPDATE hd_mail_inboxes SET default_category_id=NULL WHERE id=$1::uuid`, id); e != nil {
					return audit.Entry{}, e
				}
			} else if !reUUID.MatchString(raw) {
				return audit.Entry{}, userErr{400, "bad_category", "Nieprawidłowa kategoria domyślna."}
			} else if _, e := tx.Exec(r.Context(), `UPDATE hd_mail_inboxes SET default_category_id=$2::uuid WHERE id=$1::uuid`, id, raw); e != nil {
				return audit.Entry{}, e
			}
		}
		if req.DefaultSLAPolicyID != nil {
			raw := strings.TrimSpace(*req.DefaultSLAPolicyID)
			if raw == "" {
				if _, e := tx.Exec(r.Context(), `UPDATE hd_mail_inboxes SET default_sla_policy_id=NULL WHERE id=$1::uuid`, id); e != nil {
					return audit.Entry{}, e
				}
			} else if !reUUID.MatchString(raw) {
				return audit.Entry{}, userErr{400, "bad_sla", "Nieprawidłowa polityka SLA domyślna."}
			} else if _, e := tx.Exec(r.Context(), `UPDATE hd_mail_inboxes SET default_sla_policy_id=$2::uuid WHERE id=$1::uuid`, id, raw); e != nil {
				return audit.Entry{}, e
			}
		}
		return audit.Entry{
			Action: "helpdesk.mail_inbox.patch", ObjectType: "hd_mail_inbox", ObjectID: id,
			Details: map[string]any{"rotated_secret": req.Secret != nil},
		}, nil
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "id": id})
}

// handleHDMailInboxDelete removes an inbox config.
func (s *Server) handleHDMailInboxDelete(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if !reUUID.MatchString(id) {
		writeErr(w, 404, "not_found", "Nie znaleziono skrzynki.")
		return
	}
	var req struct {
		TOTPCode string `json:"totp_code"`
	}
	if r.Body != nil {
		_ = decode(w, r, &req)
	}
	if !s.reauth(w, r, req.TOTPCode) {
		return
	}
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		_, e := tx.Exec(r.Context(), `DELETE FROM hd_mail_inboxes WHERE id=$1::uuid`, id)
		return audit.Entry{Action: "helpdesk.mail_inbox.delete", ObjectType: "hd_mail_inbox", ObjectID: id}, e
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"deleted": id})
}
