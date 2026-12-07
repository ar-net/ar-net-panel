package api

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"

	"github.com/ar-net/ar-net-panel/server/internal/audit"
	"github.com/ar-net/ar-net-panel/server/internal/store"
)

// ---------- KB categories ----------

func (s *Server) handleHDKBCategoryList(w http.ResponseWriter, r *http.Request) {
	tid, _ := requestScope(r)
	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT id::text, COALESCE(tenant_id::text,''), slug, name, sort_order,
		       (SELECT COUNT(*) FROM hd_kb_articles a WHERE a.category_id=c.id) AS article_count
		FROM hd_kb_categories c
		WHERE ($1='' OR tenant_id IS NULL OR tenant_id=$1::uuid)
		ORDER BY CASE WHEN tenant_id IS NULL THEN 1 ELSE 0 END, sort_order, name`, tid)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()
	var list []map[string]any
	for rows.Next() {
		var id, ten, slug, name string
		var sortOrder, count int
		if err := rows.Scan(&id, &ten, &slug, &name, &sortOrder, &count); err != nil {
			s.internalErr(w, r, err)
			return
		}
		list = append(list, map[string]any{
			"id": id, "tenant_id": ten, "slug": slug, "name": name,
			"sort_order": sortOrder, "article_count": count,
		})
	}
	writeJSON(w, 200, map[string]any{"categories": nz(list)})
}

func (s *Server) handleHDKBCategoryCreate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TenantID  string `json:"tenant_id"`
		Slug      string `json:"slug"`
		Name      string `json:"name"`
		SortOrder int    `json:"sort_order"`
	}
	if !decode(w, r, &req) {
		return
	}
	tid, _ := requestScope(r)
	if tid == "" {
		tid = strings.TrimSpace(req.TenantID)
	}
	name := cleanText(req.Name, 120)
	slug := strings.ToLower(strings.TrimSpace(req.Slug))
	if slug == "" {
		slug = slugifyASCII(name)
	}
	if name == "" || slug == "" {
		writeErr(w, 400, "bad_name", "Nazwa i slug kategorii są wymagane.")
		return
	}
	var id string
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		var ten any
		if tid != "" {
			ten = tid
		}
		e := tx.QueryRow(r.Context(), `
			INSERT INTO hd_kb_categories (tenant_id, slug, name, sort_order)
			VALUES ($1, $2, $3, $4) RETURNING id::text`, ten, slug, name, req.SortOrder).Scan(&id)
		return audit.Entry{Action: "helpdesk.kb_category.create", ObjectType: "hd_kb_category", ObjectID: id,
			Details: map[string]any{"slug": slug, "name": name}}, e
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 201, map[string]any{"id": id})
}

func slugifyASCII(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		} else if r == ' ' || r == '-' || r == '_' {
			b.WriteByte('-')
		}
	}
	out := strings.Trim(b.String(), "-")
	if out == "" {
		out = "cat"
	}
	return trunc(out, 60)
}

// ---------- Public KB ratings ----------

func (s *Server) handleHDPublicKBRate(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if !reUUID.MatchString(id) {
		writeErr(w, 404, "not_found", "Nie znaleziono artykułu.")
		return
	}
	var req struct {
		Helpful  bool   `json:"helpful"`
		VoterKey string `json:"voter_key"`
	}
	if !decode(w, r, &req) {
		return
	}
	voter := strings.TrimSpace(req.VoterKey)
	if voter == "" || len(voter) > 80 {
		sum := sha256.Sum256([]byte(r.RemoteAddr + "|" + r.UserAgent()))
		voter = hex.EncodeToString(sum[:16])
	} else {
		voter = trunc(voter, 80)
	}
	var published bool
	_ = s.Store.DB.QueryRow(r.Context(), `
		SELECT published FROM hd_kb_articles WHERE id=$1::uuid`, id).Scan(&published)
	if !published {
		writeErr(w, 404, "not_found", "Nie znaleziono artykułu.")
		return
	}
	_, err := s.Store.DB.Exec(r.Context(), `
		INSERT INTO hd_kb_ratings (article_id, voter_key, helpful)
		VALUES ($1::uuid, $2, $3)
		ON CONFLICT (article_id, voter_key) DO UPDATE SET helpful=EXCLUDED.helpful, created_at=now()`,
		id, voter, req.Helpful)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	yes, no := s.kbRatingCounts(r, id)
	writeJSON(w, 200, map[string]any{"ok": true, "helpful_yes": yes, "helpful_no": no})
}

func (s *Server) kbRatingCounts(r *http.Request, articleID string) (int, int) {
	var yes, no int
	_ = s.Store.DB.QueryRow(r.Context(), `
		SELECT COUNT(*) FILTER (WHERE helpful), COUNT(*) FILTER (WHERE NOT helpful)
		FROM hd_kb_ratings WHERE article_id=$1::uuid`, articleID).Scan(&yes, &no)
	return yes, no
}

func (s *Server) handleHDPublicKBCategories(w http.ResponseWriter, r *http.Request) {
	tid := strings.TrimSpace(r.URL.Query().Get("tenant_id"))
	if tid != "" && !reUUID.MatchString(tid) {
		writeErr(w, 400, "bad_tenant", "Nieprawidłowy identyfikator klienta.")
		return
	}
	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT c.id::text, c.slug, c.name, c.sort_order,
		       (SELECT COUNT(*) FROM hd_kb_articles a
		         WHERE a.category_id=c.id AND a.published
		           AND ($1='' OR a.tenant_id IS NULL OR a.tenant_id=$1::uuid)) AS article_count
		FROM hd_kb_categories c
		WHERE ($1='' OR c.tenant_id IS NULL OR c.tenant_id=$1::uuid)
		ORDER BY c.sort_order, c.name`, tid)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()
	var list []map[string]any
	for rows.Next() {
		var id, slug, name string
		var sortOrder, count int
		if err := rows.Scan(&id, &slug, &name, &sortOrder, &count); err != nil {
			s.internalErr(w, r, err)
			return
		}
		if count == 0 {
			continue
		}
		list = append(list, map[string]any{
			"id": id, "slug": slug, "name": name, "sort_order": sortOrder, "article_count": count,
		})
	}
	writeJSON(w, 200, map[string]any{"categories": nz(list)})
}

// ---------- Approval workflow templates ----------

func (s *Server) handleHDApprovalWorkflowList(w http.ResponseWriter, r *http.Request) {
	tid, _ := requestScope(r)
	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT w.id::text, COALESCE(w.tenant_id::text,''), w.name, w.description, w.enabled, w.created_at
		FROM hd_approval_workflows w
		WHERE w.enabled AND ($1='' OR w.tenant_id IS NULL OR w.tenant_id=$1::uuid)
		ORDER BY CASE WHEN w.tenant_id IS NULL THEN 1 ELSE 0 END, w.name`, tid)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()
	var list []map[string]any
	for rows.Next() {
		var id, ten, name, desc string
		var enabled bool
		var created time.Time
		if err := rows.Scan(&id, &ten, &name, &desc, &enabled, &created); err != nil {
			s.internalErr(w, r, err)
			return
		}
		steps, _ := s.loadWorkflowSteps(r, id)
		list = append(list, map[string]any{
			"id": id, "tenant_id": ten, "name": name, "description": desc,
			"enabled": enabled, "created_at": created, "steps": steps,
		})
	}
	writeJSON(w, 200, map[string]any{"workflows": nz(list)})
}

func (s *Server) loadWorkflowSteps(r *http.Request, workflowID string) ([]map[string]any, error) {
	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT s.id::text, s.step_order, s.name, COALESCE(s.approver_user_id::text,''),
		       COALESCE(u.email,''), s.note_template
		FROM hd_approval_workflow_steps s
		LEFT JOIN users u ON u.id=s.approver_user_id
		WHERE s.workflow_id=$1::uuid
		ORDER BY s.step_order`, workflowID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var steps []map[string]any
	for rows.Next() {
		var id, name, approver, email, note string
		var order int
		if err := rows.Scan(&id, &order, &name, &approver, &email, &note); err != nil {
			return nil, err
		}
		steps = append(steps, map[string]any{
			"id": id, "step_order": order, "name": name,
			"approver_user_id": approver, "approver_email": email, "note_template": note,
		})
	}
	return nzMaps(steps), nil
}

func nzMaps(in []map[string]any) []map[string]any {
	if in == nil {
		return []map[string]any{}
	}
	return in
}

func (s *Server) handleHDApprovalWorkflowCreate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TenantID    string `json:"tenant_id"`
		Name        string `json:"name"`
		Description string `json:"description"`
		Steps       []struct {
			Name           string `json:"name"`
			ApproverUserID string `json:"approver_user_id"`
			NoteTemplate   string `json:"note_template"`
		} `json:"steps"`
	}
	if !decode(w, r, &req) {
		return
	}
	tid, _ := requestScope(r)
	if tid == "" {
		tid = strings.TrimSpace(req.TenantID)
	}
	name := cleanText(req.Name, 120)
	if name == "" {
		writeErr(w, 400, "bad_name", "Nazwa ścieżki jest wymagana.")
		return
	}
	if len(req.Steps) == 0 {
		writeErr(w, 400, "bad_steps", "Dodaj co najmniej jeden krok.")
		return
	}
	if len(req.Steps) > 10 {
		writeErr(w, 400, "too_many", "Maks. 10 kroków.")
		return
	}
	var id string
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		var ten any
		if tid != "" {
			ten = tid
		}
		e := tx.QueryRow(r.Context(), `
			INSERT INTO hd_approval_workflows (tenant_id, name, description)
			VALUES ($1, $2, $3) RETURNING id::text`, ten, name, trunc(req.Description, 500)).Scan(&id)
		if e != nil {
			return audit.Entry{}, e
		}
		for i, st := range req.Steps {
			stepName := cleanText(st.Name, 120)
			if stepName == "" {
				stepName = "Krok " + itoa(i+1)
			}
			approver := strings.TrimSpace(st.ApproverUserID)
			if approver != "" && !reUUID.MatchString(approver) {
				return audit.Entry{}, userErr{400, "bad_approver", "Nieprawidłowy approver w kroku " + itoa(i+1)}
			}
			if _, e := tx.Exec(r.Context(), `
				INSERT INTO hd_approval_workflow_steps (workflow_id, step_order, name, approver_user_id, note_template)
				VALUES ($1::uuid, $2, $3, NULLIF($4,'')::uuid, $5)`,
				id, i+1, stepName, approver, trunc(st.NoteTemplate, 500)); e != nil {
				return audit.Entry{}, e
			}
		}
		return audit.Entry{Action: "helpdesk.approval_workflow.create", ObjectType: "hd_approval_workflow", ObjectID: id,
			Details: map[string]any{"name": name, "steps": len(req.Steps)}}, nil
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 201, map[string]any{"id": id})
}

func (s *Server) handleHDTicketApplyWorkflow(w http.ResponseWriter, r *http.Request) {
	ticketID := chi.URLParam(r, "id")
	if !reUUID.MatchString(ticketID) {
		writeErr(w, 404, "not_found", "Nie znaleziono zgłoszenia.")
		return
	}
	var req struct {
		WorkflowID string `json:"workflow_id"`
		TOTPCode   string `json:"totp_code"`
	}
	if !decode(w, r, &req) {
		return
	}
	wfID := strings.TrimSpace(req.WorkflowID)
	if !reUUID.MatchString(wfID) {
		writeErr(w, 400, "bad_workflow", "Wybierz ścieżkę zatwierdzeń.")
		return
	}
	tid, _ := requestScope(r)
	uid := current(r).User.ID
	var created []string
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		var ok bool
		if e := tx.QueryRow(r.Context(), `
			SELECT true FROM hd_tickets WHERE id=$1::uuid AND ($2='' OR tenant_id=$2::uuid)`, ticketID, tid).Scan(&ok); e != nil || !ok {
			return audit.Entry{}, store.ErrNotFound
		}
		var wfOK bool
		if e := tx.QueryRow(r.Context(), `
			SELECT true FROM hd_approval_workflows
			WHERE id=$1::uuid AND enabled AND ($2='' OR tenant_id IS NULL OR tenant_id=$2::uuid)`, wfID, tid).Scan(&wfOK); e != nil || !wfOK {
			return audit.Entry{}, userErr{404, "not_found", "Nie znaleziono ścieżki zatwierdzeń."}
		}
		rows, e := tx.Query(r.Context(), `
			SELECT step_order, name, COALESCE(approver_user_id::text,''), note_template
			FROM hd_approval_workflow_steps WHERE workflow_id=$1::uuid ORDER BY step_order`, wfID)
		if e != nil {
			return audit.Entry{}, e
		}
		type step struct {
			order              int
			name, approver, note string
		}
		var steps []step
		for rows.Next() {
			var st step
			if rows.Scan(&st.order, &st.name, &st.approver, &st.note) != nil {
				continue
			}
			steps = append(steps, st)
		}
		rows.Close()
		if len(steps) == 0 {
			return audit.Entry{}, userErr{400, "bad_steps", "Ścieżka nie ma kroków."}
		}
		var maxStep int
		_ = tx.QueryRow(r.Context(), `
			SELECT COALESCE(MAX(step_order), 0) FROM hd_ticket_approvals WHERE ticket_id=$1::uuid`, ticketID).Scan(&maxStep)
		_, _ = tx.Exec(r.Context(), `UPDATE hd_tickets SET requires_approval=true, updated_at=now() WHERE id=$1::uuid`, ticketID)
		for i, st := range steps {
			stepOrder := maxStep + i + 1
			note := st.note
			if note == "" {
				note = st.name
			}
			var aid string
			e := tx.QueryRow(r.Context(), `
				INSERT INTO hd_ticket_approvals (ticket_id, status, requested_by, note, approver_user_id, step_order)
				VALUES ($1::uuid, 'pending', $2::uuid, $3, NULLIF($4,'')::uuid, $5) RETURNING id::text`,
				ticketID, uid, trunc(note, 2000), st.approver, stepOrder).Scan(&aid)
			if e != nil {
				return audit.Entry{}, e
			}
			created = append(created, aid)
		}
		_, _ = tx.Exec(r.Context(), `
			INSERT INTO hd_ticket_events (ticket_id, author_user_id, kind, body)
			VALUES ($1::uuid, $2::uuid, 'approval_requested', $3)`, ticketID, uid,
			trunc("Zastosowano ścieżkę: "+itoa(len(steps))+" krok(ów)", 500))
		return audit.Entry{Action: "helpdesk.approval_workflow_apply", ObjectType: "hd_ticket", ObjectID: ticketID,
			Details: map[string]any{"workflow_id": wfID, "steps": len(created)}}, nil
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 201, map[string]any{"ok": true, "approval_ids": created, "count": len(created)})
}
