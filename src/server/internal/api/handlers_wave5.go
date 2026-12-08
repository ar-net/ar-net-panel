package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"

	"github.com/ar-net/ar-net-panel/server/internal/audit"
	"github.com/ar-net/ar-net-panel/server/internal/reports"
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

// defaultReportSpaces seeds category folders on the Raporty hub.
var defaultReportSpaces = []struct {
	Name, Desc string
	Kinds      []string
}{
	{"Activity / SmartTime", "WWW, aplikacje, czas pracy, produktywność, logowania",
		[]string{"visited_websites", "productivity_summary", "work_time", "app_usage", "app_usage_by_group", "login_audit", "print_audit"}},
	{"Sieć", "Uptime, mapy, alerty i checki sieciowe",
		[]string{"network_uptime", "network_map_uptime", "alerts_summary", "check_failures", "snmp_oid_status"}},
	{"Security / DataGuard", "USB, logowania, audyt i status SMTP",
		[]string{"usb_events", "usb_file_audit", "security_summary", "login_failures_summary", "audit_log_export"}},
	{"Inventory / CMDB", "Sprzęt, patchy, oprogramowanie, agenci",
		[]string{"hardware_summary", "patch_compliance", "inventory_snapshot", "agents_by_version", "winget_upgrades_due"}},
	{"HelpDesk / Ops", "SLA, sesje zdalne, backup, status agentów",
		[]string{"helpdesk_sla", "agent_online_summary", "backup_rpo", "remote_sessions", "file_scan_summary"}},
}

// handleReportEnsureDefaults creates the five category spaces (if missing) and
// fills the current user's favorites with core templates linked to those spaces.
func (s *Server) handleReportEnsureDefaults(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TOTPCode string `json:"totp_code"`
	}
	_ = decode(w, r, &req)
	// Favorites are user-owned; spaces need operator+. Soft reauth when TOTP provided.
	if strings.TrimSpace(req.TOTPCode) != "" && !s.reauth(w, r, req.TOTPCode) {
		return
	}
	tid, _ := requestScope(r)
	uid := current(r).User.ID
	now := time.Now().In(func() *time.Location {
		if loc, err := time.LoadLocation("Europe/Warsaw"); err == nil {
			return loc
		}
		return time.FixedZone("CET", 3600)
	}())
	from := now.AddDate(0, -1, 0).Format("2006-01-02")
	to := now.Format("2006-01-02")
	defaultParams, _ := json.Marshal(map[string]any{
		"from": from, "to": to, "format": "pdf",
	})

	spaceIDs := map[string]string{}
	spacesCreated, favsCreated := 0, 0
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		for _, sp := range defaultReportSpaces {
			var id string
			e := tx.QueryRow(r.Context(), `
				SELECT id::text FROM report_spaces
				WHERE lower(name)=lower($1)
				  AND COALESCE(tenant_id,'00000000-0000-0000-0000-000000000000'::uuid)
				      = COALESCE(NULLIF($2,'')::uuid,'00000000-0000-0000-0000-000000000000'::uuid)`,
				sp.Name, tid).Scan(&id)
			if e == pgx.ErrNoRows {
				e = tx.QueryRow(r.Context(), `
					INSERT INTO report_spaces (tenant_id, name, description)
					VALUES (NULLIF($1,'')::uuid, $2, $3) RETURNING id::text`,
					tid, sp.Name, sp.Desc).Scan(&id)
				if e != nil {
					return audit.Entry{}, e
				}
				spacesCreated++
			} else if e != nil {
				return audit.Entry{}, e
			}
			spaceIDs[sp.Name] = id

			for _, kind := range sp.Kinds {
				if !reports.ValidKind(kind) {
					continue
				}
				label := reports.KindTitle(kind)
				var existing string
				_ = tx.QueryRow(r.Context(), `
					SELECT id::text FROM report_favorites
					WHERE user_id=$1::uuid AND kind=$2
					  AND COALESCE(tenant_id,'00000000-0000-0000-0000-000000000000'::uuid)
					      = COALESCE(NULLIF($3,'')::uuid,'00000000-0000-0000-0000-000000000000'::uuid)`,
					uid, kind, tid).Scan(&existing)
				if existing != "" {
					_, _ = tx.Exec(r.Context(), `
						UPDATE report_favorites SET space_id=$2::uuid, label=$3, params=$4::jsonb
						WHERE id=$1::uuid`, existing, id, label, defaultParams)
					continue
				}
				if _, e := tx.Exec(r.Context(), `
					INSERT INTO report_favorites (user_id, tenant_id, kind, label, params, space_id)
					VALUES ($1::uuid, NULLIF($2,'')::uuid, $3, $4, $5::jsonb, $6::uuid)`,
					uid, tid, kind, label, defaultParams, id); e != nil {
					return audit.Entry{}, e
				}
				favsCreated++
			}
		}
		return audit.Entry{Action: "reports.ensure_defaults", ObjectType: "report_space", ObjectID: uid,
			Details: map[string]any{"spaces_created": spacesCreated, "favorites_created": favsCreated}}, nil
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{
		"ok": true, "spaces_created": spacesCreated, "favorites_created": favsCreated,
		"spaces": spaceIDs, "params": map[string]any{"from": from, "to": to, "format": "pdf"},
	})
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
