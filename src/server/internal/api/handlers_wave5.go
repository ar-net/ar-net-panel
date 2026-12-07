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

// ---------- Map context tools ----------

func (s *Server) handleMapToolsList(w http.ResponseWriter, r *http.Request) {
	tid, _ := requestScope(r)
	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT id::text, COALESCE(tenant_id::text,''), name, tool_kind, url_template,
		       script_slug, builtin_action, sort_order, enabled, created_at
		FROM map_context_tools
		WHERE enabled AND ($1='' OR tenant_id IS NULL OR tenant_id=$1::uuid)
		ORDER BY sort_order, name`, tid)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()
	var list []map[string]any
	for rows.Next() {
		var id, tenantID, name, kind, urlT, slug, builtin string
		var sort int
		var enabled bool
		var created time.Time
		if err := rows.Scan(&id, &tenantID, &name, &kind, &urlT, &slug, &builtin, &sort, &enabled, &created); err != nil {
			s.internalErr(w, r, err)
			return
		}
		list = append(list, map[string]any{
			"id": id, "tenant_id": tenantID, "name": name, "tool_kind": kind,
			"url_template": urlT, "script_slug": slug, "builtin_action": builtin,
			"sort_order": sort, "enabled": enabled, "created_at": created,
		})
	}
	writeJSON(w, 200, map[string]any{"tools": nz(list)})
}

func (s *Server) handleMapToolCreate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name          string `json:"name"`
		ToolKind      string `json:"tool_kind"`
		URLTemplate   string `json:"url_template"`
		ScriptSlug    string `json:"script_slug"`
		BuiltinAction string `json:"builtin_action"`
		SortOrder     int    `json:"sort_order"`
		TOTPCode      string `json:"totp_code"`
	}
	if !decode(w, r, &req) || !s.reauth(w, r, req.TOTPCode) {
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		writeErr(w, 400, "bad_name", "name required")
		return
	}
	kind := strings.ToLower(strings.TrimSpace(req.ToolKind))
	if kind == "" {
		kind = "url"
	}
	switch kind {
	case "url", "script", "builtin":
	default:
		writeErr(w, 400, "bad_kind", "tool_kind: url|script|builtin")
		return
	}
	if req.SortOrder == 0 {
		req.SortOrder = 100
	}
	tid, _ := requestScope(r)
	var id string
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		e := tx.QueryRow(r.Context(), `
			INSERT INTO map_context_tools (tenant_id, name, tool_kind, url_template, script_slug, builtin_action, sort_order)
			VALUES (NULLIF($1,'')::uuid, $2, $3, $4, $5, $6, $7) RETURNING id::text`,
			tid, name, kind, req.URLTemplate, req.ScriptSlug, req.BuiltinAction, req.SortOrder).Scan(&id)
		return audit.Entry{Action: "map_tool.create", ObjectType: "map_context_tool", ObjectID: id,
			Details: map[string]any{"name": name, "tool_kind": kind}}, e
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "id": id})
}

func (s *Server) handleMapToolDelete(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if !reUUID.MatchString(id) {
		writeErr(w, 404, "not_found", "Nie znaleziono narzędzia.")
		return
	}
	var req struct {
		TOTPCode string `json:"totp_code"`
	}
	_ = decode(w, r, &req)
	if !s.reauth(w, r, req.TOTPCode) {
		return
	}
	tid, _ := requestScope(r)
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		tag, e := tx.Exec(r.Context(), `
			DELETE FROM map_context_tools WHERE id=$1::uuid AND ($2='' OR tenant_id IS NULL OR tenant_id=$2::uuid)`, id, tid)
		if e != nil {
			return audit.Entry{}, e
		}
		if tag.RowsAffected() == 0 {
			return audit.Entry{}, userErr{404, "not_found", "Nie znaleziono narzędzia."}
		}
		return audit.Entry{Action: "map_tool.delete", ObjectType: "map_context_tool", ObjectID: id}, nil
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// ---------- Report spaces ----------

func (s *Server) handleReportSpacesList(w http.ResponseWriter, r *http.Request) {
	tid, _ := requestScope(r)
	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT id::text, COALESCE(tenant_id::text,''), name, description, created_at
		FROM report_spaces
		WHERE ($1='' OR tenant_id IS NULL OR tenant_id=$1::uuid)
		ORDER BY name`, tid)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()
	var list []map[string]any
	for rows.Next() {
		var id, tenantID, name, desc string
		var created time.Time
		if err := rows.Scan(&id, &tenantID, &name, &desc, &created); err != nil {
			s.internalErr(w, r, err)
			return
		}
		list = append(list, map[string]any{
			"id": id, "tenant_id": tenantID, "name": name, "description": desc, "created_at": created,
		})
	}
	writeJSON(w, 200, map[string]any{"spaces": nz(list)})
}

func (s *Server) handleReportSpaceCreate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name        string `json:"name"`
		Description string `json:"description"`
		TOTPCode    string `json:"totp_code"`
	}
	if !decode(w, r, &req) || !s.reauth(w, r, req.TOTPCode) {
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		writeErr(w, 400, "bad_name", "name required")
		return
	}
	tid, _ := requestScope(r)
	var id string
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		e := tx.QueryRow(r.Context(), `
			INSERT INTO report_spaces (tenant_id, name, description)
			VALUES (NULLIF($1,'')::uuid, $2, $3) RETURNING id::text`,
			tid, name, strings.TrimSpace(req.Description)).Scan(&id)
		return audit.Entry{Action: "report_space.create", ObjectType: "report_space", ObjectID: id,
			Details: map[string]any{"name": name}}, e
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "id": id})
}

func (s *Server) handleReportSpaceDelete(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if !reUUID.MatchString(id) {
		writeErr(w, 404, "not_found", "Nie znaleziono przestrzeni.")
		return
	}
	var req struct {
		TOTPCode string `json:"totp_code"`
	}
	_ = decode(w, r, &req)
	if !s.reauth(w, r, req.TOTPCode) {
		return
	}
	tid, _ := requestScope(r)
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		tag, e := tx.Exec(r.Context(), `
			DELETE FROM report_spaces WHERE id=$1::uuid AND ($2='' OR tenant_id IS NULL OR tenant_id=$2::uuid)`, id, tid)
		if e != nil {
			return audit.Entry{}, e
		}
		if tag.RowsAffected() == 0 {
			return audit.Entry{}, userErr{404, "not_found", "Nie znaleziono przestrzeni."}
		}
		return audit.Entry{Action: "report_space.delete", ObjectType: "report_space", ObjectID: id}, nil
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// ---------- Process manager (HelpDesk) ----------

func (s *Server) handleAgentProcessList(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Max          int    `json:"max"`
		NameContains string `json:"name_contains"`
		TOTPCode     string `json:"totp_code"`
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
	payload := map[string]any{}
	if req.Max > 0 {
		payload["max"] = req.Max
	}
	if strings.TrimSpace(req.NameContains) != "" {
		payload["name_contains"] = strings.TrimSpace(req.NameContains)
	}
	uid := current(r).User.ID
	var cmdID string
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		cid, e := store.EnqueueCommand(r.Context(), tx, s.CmdSigner, id, "process_list", payload, 2*time.Hour, &uid, &uid)
		cmdID = cid
		return audit.Entry{Action: "agent.process_list", ObjectType: "agent", ObjectID: id,
			Details: map[string]any{"command_id": cid}}, e
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "command_id": cmdID, "type": "process_list"})
}

func (s *Server) handleAgentProcessKill(w http.ResponseWriter, r *http.Request) {
	var req struct {
		PID      int    `json:"pid"`
		TOTPCode string `json:"totp_code"`
	}
	if !decode(w, r, &req) || !s.reauth(w, r, req.TOTPCode) {
		return
	}
	if req.PID <= 0 {
		writeErr(w, 400, "bad_pid", "pid required")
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
	uid := current(r).User.ID
	var cmdID string
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		cid, e := store.EnqueueCommand(r.Context(), tx, s.CmdSigner, id, "process_kill", map[string]any{"pid": req.PID}, 2*time.Hour, &uid, &uid)
		cmdID = cid
		return audit.Entry{Action: "agent.process_kill", ObjectType: "agent", ObjectID: id,
			Details: map[string]any{"command_id": cid, "pid": req.PID}}, e
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "command_id": cmdID, "type": "process_kill"})
}
