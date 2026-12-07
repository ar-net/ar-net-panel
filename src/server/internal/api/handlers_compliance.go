package api

import (
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"
	"github.com/ar-net/ar-net-panel/server/internal/audit"
	"github.com/ar-net/ar-net-panel/server/internal/reports"
)

func (s *Server) handleComplianceNoticesList(w http.ResponseWriter, r *http.Request) {
	tid, _ := requestScope(r)
	u := current(r).User
	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT n.id::text, COALESCE(n.tenant_id::text,''), n.code, n.title, n.body_md, n.category,
		       n.required, n.enabled, n.created_at,
		       EXISTS(
		         SELECT 1 FROM compliance_acks a
		         WHERE a.notice_id=n.id AND a.user_id=$2::uuid
		       ) AS acked
		FROM compliance_notices n
		WHERE n.enabled AND (n.tenant_id IS NULL OR ($1<>'' AND n.tenant_id=$1::uuid))
		ORDER BY n.category, n.title`, tid, u.ID)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()
	var list []map[string]any
	for rows.Next() {
		var id, tenant, code, title, body, cat string
		var required, enabled, acked bool
		var created time.Time
		if err := rows.Scan(&id, &tenant, &code, &title, &body, &cat, &required, &enabled, &created, &acked); err != nil {
			s.internalErr(w, r, err)
			return
		}
		list = append(list, map[string]any{
			"id": id, "tenant_id": tenant, "code": code, "title": title, "body_md": body,
			"category": cat, "required": required, "enabled": enabled, "created_at": created, "acked": acked,
		})
	}
	if list == nil {
		list = []map[string]any{}
	}
	writeJSON(w, 200, map[string]any{"notices": list})
}

func (s *Server) handleComplianceNoticeGet(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if !reUUID.MatchString(id) {
		writeErr(w, 404, "not_found", "Nie znaleziono.")
		return
	}
	u := current(r).User
	var tenant, code, title, body, cat string
	var required, enabled, acked bool
	var created time.Time
	err := s.Store.DB.QueryRow(r.Context(), `
		SELECT COALESCE(tenant_id::text,''), code, title, body_md, category, required, enabled, created_at,
		       EXISTS(SELECT 1 FROM compliance_acks a WHERE a.notice_id=$1::uuid AND a.user_id=$2::uuid)
		FROM compliance_notices WHERE id=$1::uuid`, id, u.ID).
		Scan(&tenant, &code, &title, &body, &cat, &required, &enabled, &created, &acked)
	if err != nil {
		writeErr(w, 404, "not_found", "Nie znaleziono.")
		return
	}
	writeJSON(w, 200, map[string]any{
		"id": id, "tenant_id": tenant, "code": code, "title": title, "body_md": body,
		"category": cat, "required": required, "enabled": enabled, "created_at": created, "acked": acked,
	})
}

func (s *Server) handleComplianceAck(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if !reUUID.MatchString(id) {
		writeErr(w, 404, "not_found", "Nie znaleziono.")
		return
	}
	var req struct {
		TOTPCode string `json:"totp_code"`
	}
	_ = decode(w, r, &req)
	if !s.reauth(w, r, req.TOTPCode) {
		return
	}
	u := current(r).User
	label := u.Email
	if u.DisplayName != "" {
		label = u.DisplayName + " <" + u.Email + ">"
	}
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		_, err := tx.Exec(r.Context(), `
			INSERT INTO compliance_acks (notice_id, user_id, actor_label)
			VALUES ($1::uuid, $2::uuid, $3)
			ON CONFLICT (notice_id, user_id) DO UPDATE SET created_at=now(), actor_label=EXCLUDED.actor_label`,
			id, u.ID, label)
		return audit.Entry{Action: "compliance.ack", ObjectType: "compliance_notice", ObjectID: id}, err
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "acked": true})
}

func (s *Server) handleCompliancePDF(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if !reUUID.MatchString(id) {
		writeErr(w, 404, "not_found", "Nie znaleziono.")
		return
	}
	var title, body, cat string
	err := s.Store.DB.QueryRow(r.Context(), `
		SELECT title, body_md, category FROM compliance_notices WHERE id=$1::uuid`, id).Scan(&title, &body, &cat)
	if err != nil {
		writeErr(w, 404, "not_found", "Nie znaleziono.")
		return
	}
	acks, _ := s.Store.DB.Query(r.Context(), `
		SELECT actor_label, created_at FROM compliance_acks WHERE notice_id=$1::uuid ORDER BY created_at DESC LIMIT 50`, id)
	rows := [][]string{{"Pole", "Wartość"}, {"Tytuł", title}, {"Kategoria", cat}}
	for _, line := range strings.Split(body, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		rows = append(rows, []string{"Treść", line})
	}
	if acks != nil {
		defer acks.Close()
		for acks.Next() {
			var label string
			var at time.Time
			if acks.Scan(&label, &at) == nil {
				rows = append(rows, []string{"ACK", label + " @ " + at.Format(time.RFC3339)})
			}
		}
	}
	path, err := reports.WriteTempPDF(title, rows)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer func() { _ = os.Remove(path) }()
	w.Header().Set("Content-Type", "application/pdf")
	w.Header().Set("Content-Disposition", `attachment; filename="regulacja-`+id+`.pdf"`)
	http.ServeFile(w, r, path)
}
