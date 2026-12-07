package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"

	"github.com/ar-net/ar-net-panel/server/internal/audit"
	"github.com/ar-net/ar-net-panel/server/internal/store"
)

// ---------- Ticket custom fields ----------

func (s *Server) handleHDTicketFieldsList(w http.ResponseWriter, r *http.Request) {
	tid, _ := requestScope(r)
	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT id::text, COALESCE(tenant_id::text,''), field_key, label, field_type,
		       options, required, sort_order, enabled, created_at
		FROM hd_ticket_field_defs
		WHERE enabled AND ($1='' OR tenant_id IS NULL OR tenant_id=$1::uuid)
		ORDER BY sort_order, label`, tid)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()
	var list []map[string]any
	for rows.Next() {
		var id, ten, key, label, ftype string
		var opts []byte
		var reqd, enabled bool
		var sort int
		var created time.Time
		if err := rows.Scan(&id, &ten, &key, &label, &ftype, &opts, &reqd, &sort, &enabled, &created); err != nil {
			s.internalErr(w, r, err)
			return
		}
		var options any = []any{}
		_ = json.Unmarshal(opts, &options)
		list = append(list, map[string]any{
			"id": id, "tenant_id": ten, "field_key": key, "label": label, "field_type": ftype,
			"options": options, "required": reqd, "sort_order": sort, "enabled": enabled, "created_at": created,
		})
	}
	writeJSON(w, 200, map[string]any{"fields": nz(list)})
}

func (s *Server) handleHDTicketFieldCreate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		FieldKey  string   `json:"field_key"`
		Label     string   `json:"label"`
		FieldType string   `json:"field_type"`
		Options   []string `json:"options"`
		Required  bool     `json:"required"`
		SortOrder int      `json:"sort_order"`
		TOTPCode  string   `json:"totp_code"`
	}
	if !decode(w, r, &req) || !s.reauth(w, r, req.TOTPCode) {
		return
	}
	key := strings.ToLower(strings.TrimSpace(req.FieldKey))
	label := strings.TrimSpace(req.Label)
	if key == "" || label == "" {
		writeErr(w, 400, "bad_field", "field_key and label required")
		return
	}
	ftype := strings.ToLower(strings.TrimSpace(req.FieldType))
	if ftype == "" {
		ftype = "text"
	}
	switch ftype {
	case "text", "number", "select", "bool", "date":
	default:
		writeErr(w, 400, "bad_type", "field_type: text|number|select|bool|date")
		return
	}
	if req.SortOrder == 0 {
		req.SortOrder = 100
	}
	if req.Options == nil {
		req.Options = []string{}
	}
	opts, _ := json.Marshal(req.Options)
	tid, _ := requestScope(r)
	var id string
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		e := tx.QueryRow(r.Context(), `
			INSERT INTO hd_ticket_field_defs (tenant_id, field_key, label, field_type, options, required, sort_order)
			VALUES (NULLIF($1,'')::uuid, $2, $3, $4, $5::jsonb, $6, $7) RETURNING id::text`,
			tid, key, label, ftype, opts, req.Required, req.SortOrder).Scan(&id)
		return audit.Entry{Action: "helpdesk.field_create", ObjectType: "hd_ticket_field", ObjectID: id,
			Details: map[string]any{"field_key": key}}, e
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 201, map[string]any{"ok": true, "id": id})
}

func (s *Server) handleHDTicketFieldValuesGet(w http.ResponseWriter, r *http.Request) {
	ticketID := chi.URLParam(r, "id")
	if !reUUID.MatchString(ticketID) {
		writeErr(w, 404, "not_found", "Nie znaleziono.")
		return
	}
	tid, _ := requestScope(r)
	var ok bool
	_ = s.Store.DB.QueryRow(r.Context(), `
		SELECT true FROM hd_tickets WHERE id=$1::uuid AND ($2='' OR tenant_id=$2::uuid)`, ticketID, tid).Scan(&ok)
	if !ok {
		writeErr(w, 404, "not_found", "Nie znaleziono.")
		return
	}
	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT d.id::text, d.field_key, d.label, d.field_type, d.required, d.options, COALESCE(v.value_text,'')
		FROM hd_ticket_field_defs d
		LEFT JOIN hd_ticket_field_values v ON v.field_id=d.id AND v.ticket_id=$1::uuid
		WHERE d.enabled AND ($2='' OR d.tenant_id IS NULL OR d.tenant_id=$2::uuid)
		ORDER BY d.sort_order, d.label`, ticketID, tid)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()
	var list []map[string]any
	for rows.Next() {
		var id, key, label, ftype, val string
		var opts []byte
		var reqd bool
		if err := rows.Scan(&id, &key, &label, &ftype, &reqd, &opts, &val); err != nil {
			s.internalErr(w, r, err)
			return
		}
		var options any = []any{}
		_ = json.Unmarshal(opts, &options)
		list = append(list, map[string]any{
			"field_id": id, "field_key": key, "label": label, "field_type": ftype,
			"required": reqd, "options": options, "value": val,
		})
	}
	writeJSON(w, 200, map[string]any{"values": nz(list)})
}

func (s *Server) handleHDTicketFieldValuesPut(w http.ResponseWriter, r *http.Request) {
	ticketID := chi.URLParam(r, "id")
	if !reUUID.MatchString(ticketID) {
		writeErr(w, 404, "not_found", "Nie znaleziono.")
		return
	}
	var req struct {
		Values map[string]string `json:"values"` // field_id -> value
		TOTPCode string          `json:"totp_code"`
	}
	if !decode(w, r, &req) {
		return
	}
	tid, _ := requestScope(r)
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		var ok bool
		if e := tx.QueryRow(r.Context(), `
			SELECT true FROM hd_tickets WHERE id=$1::uuid AND ($2='' OR tenant_id=$2::uuid)`, ticketID, tid).Scan(&ok); e != nil || !ok {
			return audit.Entry{}, store.ErrNotFound
		}
		for fid, val := range req.Values {
			if !reUUID.MatchString(fid) {
				continue
			}
			if _, e := tx.Exec(r.Context(), `
				INSERT INTO hd_ticket_field_values (ticket_id, field_id, value_text, updated_at)
				VALUES ($1::uuid, $2::uuid, $3, now())
				ON CONFLICT (ticket_id, field_id) DO UPDATE SET value_text=$3, updated_at=now()`,
				ticketID, fid, trunc(val, 4000)); e != nil {
				return audit.Entry{}, e
			}
		}
		return audit.Entry{Action: "helpdesk.ticket_fields", ObjectType: "hd_ticket", ObjectID: ticketID}, nil
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// ---------- Ticket approvals ----------

func (s *Server) handleHDTicketApprovalsList(w http.ResponseWriter, r *http.Request) {
	ticketID := chi.URLParam(r, "id")
	if !reUUID.MatchString(ticketID) {
		writeErr(w, 404, "not_found", "Nie znaleziono.")
		return
	}
	tid, _ := requestScope(r)
	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT a.id::text, a.status, COALESCE(a.note,''), a.created_at, a.decided_at,
		       COALESCE(ru.email,''), COALESCE(du.email,''),
		       COALESCE(a.approver_user_id::text,''), COALESCE(au.email,''),
		       COALESCE(a.step_order, 1)
		FROM hd_ticket_approvals a
		JOIN hd_tickets t ON t.id=a.ticket_id
		LEFT JOIN users ru ON ru.id=a.requested_by
		LEFT JOIN users du ON du.id=a.decided_by
		LEFT JOIN users au ON au.id=a.approver_user_id
		WHERE a.ticket_id=$1::uuid AND ($2='' OR t.tenant_id=$2::uuid)
		ORDER BY a.step_order ASC, a.created_at ASC`, ticketID, tid)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()
	var list []map[string]any
	for rows.Next() {
		var id, status, note, reqEmail, decEmail, approverID, approverEmail string
		var created time.Time
		var decided *time.Time
		var step int
		if err := rows.Scan(&id, &status, &note, &created, &decided, &reqEmail, &decEmail, &approverID, &approverEmail, &step); err != nil {
			s.internalErr(w, r, err)
			return
		}
		list = append(list, map[string]any{
			"id": id, "status": status, "note": note, "created_at": created, "decided_at": decided,
			"requested_by_email": reqEmail, "decided_by_email": decEmail,
			"approver_user_id": approverID, "approver_email": approverEmail,
			"step_order": step,
		})
	}
	writeJSON(w, 200, map[string]any{"approvals": nz(list)})
}

func (s *Server) handleHDTicketApprovalRequest(w http.ResponseWriter, r *http.Request) {
	ticketID := chi.URLParam(r, "id")
	if !reUUID.MatchString(ticketID) {
		writeErr(w, 404, "not_found", "Nie znaleziono.")
		return
	}
	var req struct {
		Note           string `json:"note"`
		ApproverUserID string `json:"approver_user_id"`
		TOTPCode       string `json:"totp_code"`
	}
	_ = decode(w, r, &req)
	tid, _ := requestScope(r)
	uid := current(r).User.ID
	approver := strings.TrimSpace(req.ApproverUserID)
	if approver != "" && !reUUID.MatchString(approver) {
		writeErr(w, 400, "bad_approver", "Nieprawidłowy identyfikator zatwierdzającego.")
		return
	}
	var id string
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		var ok bool
		if e := tx.QueryRow(r.Context(), `
			SELECT true FROM hd_tickets WHERE id=$1::uuid AND ($2='' OR tenant_id=$2::uuid)`, ticketID, tid).Scan(&ok); e != nil || !ok {
			return audit.Entry{}, store.ErrNotFound
		}
		_, _ = tx.Exec(r.Context(), `UPDATE hd_tickets SET requires_approval=true, updated_at=now() WHERE id=$1::uuid`, ticketID)
		var maxStep int
		_ = tx.QueryRow(r.Context(), `
			SELECT COALESCE(MAX(step_order), 0) FROM hd_ticket_approvals WHERE ticket_id=$1::uuid`, ticketID).Scan(&maxStep)
		step := nextHDApprovalStep(maxStep)
		e := tx.QueryRow(r.Context(), `
			INSERT INTO hd_ticket_approvals (ticket_id, status, requested_by, note, approver_user_id, step_order)
			VALUES ($1::uuid, 'pending', $2::uuid, $3, NULLIF($4,'')::uuid, $5) RETURNING id::text`,
			ticketID, uid, trunc(req.Note, 2000), approver, step).Scan(&id)
		_, _ = tx.Exec(r.Context(), `
			INSERT INTO hd_ticket_events (ticket_id, author_user_id, kind, body)
			VALUES ($1::uuid, $2::uuid, 'approval_requested', $3)`, ticketID, uid,
			trunc("step "+itoa(step)+": "+req.Note, 2000))
		return audit.Entry{Action: "helpdesk.approval_request", ObjectType: "hd_ticket_approval", ObjectID: id,
			Details: map[string]any{"approver_user_id": approver, "step_order": step}}, e
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 201, map[string]any{"ok": true, "id": id})
}

func (s *Server) handleHDTicketApprovalDecide(w http.ResponseWriter, r *http.Request) {
	ticketID := chi.URLParam(r, "id")
	approvalID := chi.URLParam(r, "approvalID")
	if !reUUID.MatchString(ticketID) || !reUUID.MatchString(approvalID) {
		writeErr(w, 404, "not_found", "Nie znaleziono.")
		return
	}
	var req struct {
		Decision string `json:"decision"` // approved | rejected
		Note     string `json:"note"`
		TOTPCode string `json:"totp_code"`
	}
	if !decode(w, r, &req) || !s.reauth(w, r, req.TOTPCode) {
		return
	}
	dec := strings.ToLower(strings.TrimSpace(req.Decision))
	if dec != "approved" && dec != "rejected" {
		writeErr(w, 400, "bad_decision", "decision: approved|rejected")
		return
	}
	tid, _ := requestScope(r)
	uid := current(r).User.ID
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		var step int
		var curStatus string
		if e := tx.QueryRow(r.Context(), `
			SELECT COALESCE(a.step_order,1), a.status
			FROM hd_ticket_approvals a
			JOIN hd_tickets t ON t.id=a.ticket_id
			WHERE a.id=$1::uuid AND a.ticket_id=$2::uuid AND ($3='' OR t.tenant_id=$3::uuid)`,
			approvalID, ticketID, tid).Scan(&step, &curStatus); e != nil {
			return audit.Entry{}, store.ErrNotFound
		}
		if curStatus != "pending" {
			return audit.Entry{}, userErr{404, "not_found", "Brak oczekującego zatwierdzenia."}
		}
		erows, e := tx.Query(r.Context(), `
			SELECT COALESCE(step_order,1), status FROM hd_ticket_approvals
			WHERE ticket_id=$1::uuid AND COALESCE(step_order,1) < $2`, ticketID, step)
		if e != nil {
			return audit.Entry{}, e
		}
		var earlier []struct {
			Step   int
			Status string
		}
		for erows.Next() {
			var st int
			var status string
			if erows.Scan(&st, &status) != nil {
				continue
			}
			earlier = append(earlier, struct {
				Step   int
				Status string
			}{st, status})
		}
		erows.Close()
		if hdApprovalStepBlocked(step, earlier) {
			return audit.Entry{}, userErr{409, "step_blocked", "Najpierw zamknij wcześniejsze kroki zatwierdzenia."}
		}
		tag, e := tx.Exec(r.Context(), `
			UPDATE hd_ticket_approvals a SET status=$3, decided_by=$4::uuid, decided_at=now(),
				note=CASE WHEN $5='' THEN a.note ELSE $5 END
			FROM hd_tickets t
			WHERE a.id=$1::uuid AND a.ticket_id=$2::uuid AND a.status='pending'
			  AND t.id=a.ticket_id AND ($6='' OR t.tenant_id=$6::uuid)`,
			approvalID, ticketID, dec, uid, trunc(req.Note, 2000), tid)
		if e != nil {
			return audit.Entry{}, e
		}
		if tag.RowsAffected() == 0 {
			return audit.Entry{}, userErr{404, "not_found", "Brak oczekującego zatwierdzenia."}
		}
		var pendingLeft int
		_ = tx.QueryRow(r.Context(), `
			SELECT COUNT(*) FROM hd_ticket_approvals WHERE ticket_id=$1::uuid AND status='pending'`, ticketID).Scan(&pendingLeft)
		if pendingLeft == 0 {
			_, _ = tx.Exec(r.Context(), `UPDATE hd_tickets SET requires_approval=false, updated_at=now() WHERE id=$1::uuid`, ticketID)
		}
		_, _ = tx.Exec(r.Context(), `
			INSERT INTO hd_ticket_events (ticket_id, author_user_id, kind, body)
			VALUES ($1::uuid, $2::uuid, $3, $4)`, ticketID, uid, "approval_"+dec, trunc(req.Note, 2000))
		return audit.Entry{Action: "helpdesk.approval_" + dec, ObjectType: "hd_ticket_approval", ObjectID: approvalID,
			Details: map[string]any{"step_order": step}}, nil
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "status": dec})
}

// ---------- Substitutions ----------

func (s *Server) handleHDSubstitutionsList(w http.ResponseWriter, r *http.Request) {
	tid, _ := requestScope(r)
	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT s.id::text, COALESCE(s.tenant_id::text,''), s.user_id::text, u.email,
		       s.substitute_user_id::text, su.email, s.starts_at, s.ends_at, s.created_at
		FROM hd_ticket_substitutions s
		JOIN users u ON u.id=s.user_id
		JOIN users su ON su.id=s.substitute_user_id
		WHERE ($1='' OR s.tenant_id IS NULL OR s.tenant_id=$1::uuid)
		ORDER BY s.starts_at DESC LIMIT 100`, tid)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()
	var list []map[string]any
	for rows.Next() {
		var id, ten, uid, email, sid, semail string
		var starts, created time.Time
		var ends *time.Time
		if err := rows.Scan(&id, &ten, &uid, &email, &sid, &semail, &starts, &ends, &created); err != nil {
			s.internalErr(w, r, err)
			return
		}
		list = append(list, map[string]any{
			"id": id, "tenant_id": ten, "user_id": uid, "user_email": email,
			"substitute_user_id": sid, "substitute_email": semail,
			"starts_at": starts, "ends_at": ends, "created_at": created,
		})
	}
	writeJSON(w, 200, map[string]any{"substitutions": nz(list)})
}

func (s *Server) handleHDSubstitutionCreate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		UserID            string `json:"user_id"`
		SubstituteUserID  string `json:"substitute_user_id"`
		StartsAt          string `json:"starts_at"`
		EndsAt            string `json:"ends_at"`
		TOTPCode          string `json:"totp_code"`
	}
	if !decode(w, r, &req) || !s.reauth(w, r, req.TOTPCode) {
		return
	}
	if !reUUID.MatchString(req.UserID) || !reUUID.MatchString(req.SubstituteUserID) {
		writeErr(w, 400, "bad_user", "user_id and substitute_user_id required")
		return
	}
	tid, _ := requestScope(r)
	var id string
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		e := tx.QueryRow(r.Context(), `
			INSERT INTO hd_ticket_substitutions (tenant_id, user_id, substitute_user_id, starts_at, ends_at)
			VALUES (NULLIF($1,'')::uuid, $2::uuid, $3::uuid,
			        COALESCE(NULLIF($4,'')::timestamptz, now()),
			        NULLIF($5,'')::timestamptz)
			RETURNING id::text`, tid, req.UserID, req.SubstituteUserID, req.StartsAt, req.EndsAt).Scan(&id)
		return audit.Entry{Action: "helpdesk.substitution_create", ObjectType: "hd_ticket_substitution", ObjectID: id}, e
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 201, map[string]any{"ok": true, "id": id})
}

func (s *Server) handleHDSubstitutionDelete(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if !reUUID.MatchString(id) {
		writeErr(w, 404, "not_found", "Nie znaleziono.")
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
	tid, _ := requestScope(r)
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		tag, e := tx.Exec(r.Context(), `
			DELETE FROM hd_ticket_substitutions
			WHERE id=$1::uuid AND ($2='' OR tenant_id IS NULL OR tenant_id=$2::uuid)`, id, tid)
		if e != nil {
			return audit.Entry{}, e
		}
		if tag.RowsAffected() == 0 {
			return audit.Entry{}, store.ErrNotFound
		}
		return audit.Entry{Action: "helpdesk.substitution_delete", ObjectType: "hd_ticket_substitution", ObjectID: id}, nil
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "deleted": id})
}

// ---------- AD business cards ----------

func (s *Server) handleADUsersBusinessCards(w http.ResponseWriter, r *http.Request) {
	tid, _ := requestScope(r)
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT id::text, sam, upn, display_name,
		       COALESCE(mail,''), COALESCE(telephone,''), COALESCE(mobile,''),
		       COALESCE(title,''), COALESCE(department,''),
		       COALESCE(manager_name,''), COALESCE(manager_dn,''), enabled
		FROM ad_users
		WHERE ($1='' OR tenant_id=$1::uuid)
		  AND ($2='' OR sam ILIKE '%'||$2||'%' OR display_name ILIKE '%'||$2||'%'
		       OR mail ILIKE '%'||$2||'%' OR upn ILIKE '%'||$2||'%')
		ORDER BY display_name, sam
		LIMIT 200`, tid, q)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()
	var list []map[string]any
	for rows.Next() {
		var id, sam, upn, name, mail, tel, mobile, title, dept, mgr, mgrDN string
		var enabled bool
		if err := rows.Scan(&id, &sam, &upn, &name, &mail, &tel, &mobile, &title, &dept, &mgr, &mgrDN, &enabled); err != nil {
			s.internalErr(w, r, err)
			return
		}
		list = append(list, map[string]any{
			"id": id, "sam": sam, "upn": upn, "display_name": name,
			"mail": mail, "telephone": tel, "mobile": mobile,
			"title": title, "department": dept,
			"manager_name": mgr, "manager_dn": mgrDN, "enabled": enabled,
		})
	}
	writeJSON(w, 200, map[string]any{"users": nz(list)})
}

// ---------- Registry ops ----------

func (s *Server) handleAgentRegistryRead(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Hive     string `json:"hive"`
		Path     string `json:"path"`
		Name     string `json:"name"`
		TOTPCode string `json:"totp_code"`
	}
	if !decode(w, r, &req) || !s.reauth(w, r, req.TOTPCode) {
		return
	}
	id := chi.URLParam(r, "id")
	if !reUUID.MatchString(id) || !s.agentInScope(w, r, id) {
		return
	}
	if s.CmdSigner == nil {
		writeErr(w, 503, "no_signer", "Brak klucza podpisu komend.")
		return
	}
	path := strings.TrimSpace(req.Path)
	if path == "" {
		writeErr(w, 400, "bad_path", "path required")
		return
	}
	uid := current(r).User.ID
	payload := map[string]any{"hive": req.Hive, "path": path, "name": strings.TrimSpace(req.Name)}
	var cmdID string
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		cid, e := store.EnqueueCommand(r.Context(), tx, s.CmdSigner, id, "registry_read", payload, 2*time.Hour, &uid, &uid)
		cmdID = cid
		return audit.Entry{Action: "agent.registry_read", ObjectType: "agent", ObjectID: id,
			Details: map[string]any{"command_id": cid, "path": path}}, e
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "command_id": cmdID})
}

func (s *Server) handleAgentRegistryWrite(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Hive     string `json:"hive"`
		Path     string `json:"path"`
		Name     string `json:"name"`
		Value    string `json:"value"`
		Kind     string `json:"kind"`
		TOTPCode string `json:"totp_code"`
	}
	if !decode(w, r, &req) || !s.reauth(w, r, req.TOTPCode) {
		return
	}
	id := chi.URLParam(r, "id")
	if !reUUID.MatchString(id) || !s.agentInScope(w, r, id) {
		return
	}
	if s.CmdSigner == nil {
		writeErr(w, 503, "no_signer", "Brak klucza podpisu komend.")
		return
	}
	path := strings.TrimSpace(req.Path)
	name := strings.TrimSpace(req.Name)
	if path == "" || name == "" {
		writeErr(w, 400, "bad_path", "path and name required")
		return
	}
	uid := current(r).User.ID
	payload := map[string]any{
		"hive": req.Hive, "path": path, "name": name,
		"value": req.Value, "kind": req.Kind,
	}
	var cmdID string
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		cid, e := store.EnqueueCommand(r.Context(), tx, s.CmdSigner, id, "registry_write", payload, 2*time.Hour, &uid, &uid)
		cmdID = cid
		return audit.Entry{Action: "agent.registry_write", ObjectType: "agent", ObjectID: id,
			Details: map[string]any{"command_id": cid, "path": path, "name": name}}, e
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "command_id": cmdID})
}
