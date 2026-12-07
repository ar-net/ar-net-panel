package api

import (
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/ar-net/ar-net-panel/server/internal/audit"
	"github.com/ar-net/ar-net-panel/server/internal/store"
)

// handleScriptLibraryList returns Ar-Net built-in scripts plus tenant custom library.
func (s *Server) handleScriptLibraryList(w http.ResponseWriter, r *http.Request) {
	tid, _ := requestScope(r)
	out := make([]map[string]any, 0, len(BuiltinScriptLibrary)+8)
	for _, b := range BuiltinScriptLibrary {
		out = append(out, map[string]any{
			"slug": b.Slug, "name": b.Name, "description": b.Description,
			"engine": b.Engine, "body": b.Body, "builtin": true, "tenant_id": "",
		})
	}
	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT id::text, COALESCE(tenant_id::text,''), slug, name, description, engine, body, builtin, enabled
		FROM script_library
		WHERE enabled AND (tenant_id IS NULL OR ($1<>'' AND tenant_id=$1::uuid))
		ORDER BY name`, tid)
	if err == nil {
		defer rows.Close()
		for rows.Next() {
			var id, ten, slug, name, desc, eng, body string
			var builtin, enabled bool
			if rows.Scan(&id, &ten, &slug, &name, &desc, &eng, &body, &builtin, &enabled) != nil {
				continue
			}
			out = append(out, map[string]any{
				"id": id, "tenant_id": ten, "slug": slug, "name": name, "description": desc,
				"engine": eng, "body": body, "builtin": builtin, "enabled": enabled,
			})
		}
	}
	writeJSON(w, 200, map[string]any{"scripts": nz(out), "builtin_catalog": true})
}

// handleScriptLibraryCreate stores a custom script for the current SaaS tenant.
func (s *Server) handleScriptLibraryCreate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TenantID    string `json:"tenant_id"`
		Slug        string `json:"slug"`
		Name        string `json:"name"`
		Description string `json:"description"`
		Engine      string `json:"engine"`
		Body        string `json:"body"`
		TotpCode    string `json:"totp_code"`
	}
	if !decode(w, r, &req) {
		return
	}
	if !s.reauth(w, r, req.TotpCode) {
		return
	}
	tid, _ := requestScope(r)
	if tid == "" {
		tid = strings.TrimSpace(req.TenantID)
	}
	if tid == "" {
		writeErr(w, 400, "tenant_required", "Wybierz klienta (SaaS).")
		return
	}
	slug := strings.ToLower(strings.TrimSpace(req.Slug))
	name := strings.TrimSpace(req.Name)
	body := strings.TrimSpace(req.Body)
	eng := strings.ToLower(strings.TrimSpace(req.Engine))
	if eng == "" {
		eng = "powershell"
	}
	if slug == "" || name == "" || body == "" {
		writeErr(w, 400, "bad_request", "Wymagane: slug, name, body.")
		return
	}
	if eng != "cmd" && eng != "powershell" {
		writeErr(w, 400, "bad_engine", "engine: cmd|powershell.")
		return
	}
	var id string
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		e := tx.QueryRow(r.Context(), `
			INSERT INTO script_library (tenant_id, slug, name, description, engine, body, builtin)
			VALUES ($1::uuid,$2,$3,$4,$5,$6,false) RETURNING id::text`,
			tid, slug, name, strings.TrimSpace(req.Description), eng, body).Scan(&id)
		return audit.Entry{
			Action: "script_library.create", ObjectType: "script_library", ObjectID: id,
			Details: map[string]any{"tenant_id": tid, "slug": slug, "engine": eng},
		}, e
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 201, map[string]any{"id": id, "slug": slug})
}

// handleScriptRun enqueues a signed run_script command on one or more agents.
func (s *Server) handleScriptRun(w http.ResponseWriter, r *http.Request) {
	if s.CmdSigner == nil {
		writeErr(w, 503, "no_signer", "Brak klucza podpisu komend.")
		return
	}
	var req struct {
		AgentID    string   `json:"agent_id"`
		AgentIDs   []string `json:"agent_ids"`
		Slug       string   `json:"slug"`
		Engine     string   `json:"engine"`
		Body       string   `json:"body"`
		TimeoutSec int      `json:"timeout_sec"`
		TicketID   string   `json:"ticket_id"`
		TotpCode   string   `json:"totp_code"`
	}
	if !decode(w, r, &req) {
		return
	}
	if !s.reauth(w, r, req.TotpCode) {
		return
	}
	agentIDs := make([]string, 0, len(req.AgentIDs)+1)
	seen := map[string]bool{}
	add := func(id string) {
		id = strings.TrimSpace(id)
		if id == "" || !reUUID.MatchString(id) || seen[id] {
			return
		}
		seen[id] = true
		agentIDs = append(agentIDs, id)
	}
	add(req.AgentID)
	for _, id := range req.AgentIDs {
		add(id)
	}
	if len(agentIDs) == 0 {
		writeErr(w, 400, "bad_request", "agent_id lub agent_ids wymagane.")
		return
	}
	if len(agentIDs) > 50 {
		writeErr(w, 400, "too_many", "Maks. 50 hostów na jedno uruchomienie.")
		return
	}
	// Resolve tenant from Atlas/header first; if MSP has no Atlas context, inherit from agents
	// so Computers → Skrypty → Uruchom works without a separate client pick.
	tid, _ := requestScope(r)
	u := current(r)
	agentTenants := make([]string, 0, len(agentIDs))
	for _, agentID := range agentIDs {
		var agentTenant string
		_ = s.Store.DB.QueryRow(r.Context(), `SELECT COALESCE(tenant_id::text,'') FROM agents WHERE id=$1::uuid AND status<>'revoked'`, agentID).Scan(&agentTenant)
		if agentTenant == "" {
			writeErr(w, 404, "not_found", "Nie znaleziono agenta: "+agentID)
			return
		}
		agentTenants = append(agentTenants, agentTenant)
		if tid != "" && tid != agentTenant {
			writeErr(w, 403, "tenant_mismatch", "Agent nie należy do wybranego klienta.")
			return
		}
		if u.User.Role == "client" && u.User.TenantID != "" && agentTenant != u.User.TenantID {
			writeErr(w, 403, "forbidden", "Agent poza Twoim klientem.")
			return
		}
	}
	if tid == "" {
		tid = agentTenants[0]
		for _, at := range agentTenants[1:] {
			if at != tid {
				writeErr(w, 400, "tenant_required", "Hosty z różnych klientów — wybierz jednego klienta w Atlas albo uruchom osobno.")
				return
			}
		}
	}

	eng := strings.ToLower(strings.TrimSpace(req.Engine))
	body := strings.TrimSpace(req.Body)
	slug := strings.TrimSpace(req.Slug)
	if body == "" && slug != "" {
		for _, b := range BuiltinScriptLibrary {
			if b.Slug == slug {
				eng, body = b.Engine, b.Body
				break
			}
		}
		if body == "" {
			var ten any
			if tid != "" {
				ten = tid
			}
			_ = s.Store.DB.QueryRow(r.Context(), `
				SELECT engine, body FROM script_library
				WHERE slug=$1 AND enabled AND (tenant_id IS NULL OR tenant_id=$2::uuid)
				ORDER BY CASE WHEN tenant_id IS NULL THEN 1 ELSE 0 END LIMIT 1`, slug, ten).Scan(&eng, &body)
		}
	}
	if eng == "" {
		eng = "cmd"
	}
	if body == "" {
		writeErr(w, 400, "bad_request", "Podaj slug biblioteki lub body skryptu.")
		return
	}
	body = strings.ReplaceAll(body, "%PANEL_HOST%", "192.168.2.9")
	timeout := req.TimeoutSec
	if timeout <= 0 {
		timeout = 120
	}
	uid := u.User.ID
	batchID := ""
	var ticketID any
	if reUUID.MatchString(strings.TrimSpace(req.TicketID)) {
		ticketID = req.TicketID
	}
	results := make([]map[string]any, 0, len(agentIDs))
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		if len(agentIDs) > 1 || ticketID != nil {
			e := tx.QueryRow(r.Context(), `
				INSERT INTO script_run_batches (tenant_id, slug, engine, body_hash, ticket_id, created_by)
				VALUES (NULLIF($1,'')::uuid,$2,$3,$4,$5::uuid,$6::uuid) RETURNING id::text`,
				tid, slug, eng, scriptBodyHash(body), ticketID, uid).Scan(&batchID)
			if e != nil {
				return audit.Entry{}, e
			}
		}
		for _, agentID := range agentIDs {
			payload := map[string]any{
				"engine": eng, "script": body, "slug": slug, "timeout_sec": timeout, "allow_shell": true,
			}
			if batchID != "" {
				payload["batch_id"] = batchID
			}
			if ticketID != nil {
				payload["ticket_id"] = req.TicketID
			}
			cmdID, e := store.EnqueueCommand(r.Context(), tx, s.CmdSigner, agentID, "run_script", payload, 2*time.Hour, &uid, &uid)
			if e != nil {
				return audit.Entry{}, e
			}
			results = append(results, map[string]any{"agent_id": agentID, "command_id": cmdID})
		}
		if ticketID != nil {
			label := slug
			if label == "" {
				label = eng
			}
			note := "Uruchomiono skrypt " + label + " na " + itoa(len(agentIDs)) + " host(ów)"
			if batchID != "" {
				note += " · batch " + batchID
			}
			if _, e := tx.Exec(r.Context(), `
				INSERT INTO hd_ticket_events (ticket_id, author_user_id, kind, body)
				VALUES ($1::uuid, $2::uuid, 'system', $3)`, ticketID, uid, note); e != nil {
				return audit.Entry{}, e
			}
		}
		return audit.Entry{
			Action: "script.run", ObjectType: "script_run_batch", ObjectID: batchID,
			Details: map[string]any{"slug": slug, "engine": eng, "agents": len(agentIDs), "batch_id": batchID, "ticket_id": req.TicketID},
		}, nil
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	out := map[string]any{"engine": eng, "slug": slug, "runs": results, "count": len(results)}
	if batchID != "" {
		out["batch_id"] = batchID
	}
	if len(results) == 1 {
		out["command_id"] = results[0]["command_id"]
		out["agent_id"] = results[0]["agent_id"]
	}
	writeJSON(w, 200, out)
}
