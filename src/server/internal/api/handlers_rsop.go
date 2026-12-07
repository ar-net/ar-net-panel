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

// handleADRsopList returns the latest RSoP snapshot per agent in the current scope.
func (s *Server) handleADRsopList(w http.ResponseWriter, r *http.Request) {
	tid, bid := requestScope(r)
	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT a.id::text, a.hostname, a.status, a.last_heartbeat_at,
		       r.collected_at, COALESCE(r.summary, '{}'::jsonb), COALESCE(r.log_excerpt, '')
		FROM agents a
		LEFT JOIN agent_rsop r ON r.agent_id = a.id
		WHERE a.status <> 'revoked'
		  AND ($1 = '' OR a.tenant_id = $1::uuid)
		  AND ($2 = '' OR a.branch_id = $2::uuid)
		ORDER BY a.hostname`, tid, bid)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()
	var list []map[string]any
	for rows.Next() {
		var id, host, status string
		var hb *time.Time
		var collected *time.Time
		var summary json.RawMessage
		var excerpt string
		if rows.Scan(&id, &host, &status, &hb, &collected, &summary, &excerpt) != nil {
			continue
		}
		var sum map[string]any
		_ = json.Unmarshal(summary, &sum)
		list = append(list, map[string]any{
			"agent_id":       id,
			"hostname":       host,
			"status":         status,
			"last_heartbeat": hb,
			"collected_at":   collected,
			"summary":        nzMap(sum),
			"log_excerpt":    excerpt,
			"computer_gpos":  rsopGpoCount(sum, "computer"),
			"user_gpos":      rsopGpoCount(sum, "user"),
		})
	}
	writeJSON(w, 200, map[string]any{"agents": nz(list)})
}

func rsopGpoCount(sum map[string]any, section string) int {
	if sum == nil {
		return 0
	}
	block, ok := sum[section].(map[string]any)
	if !ok {
		return 0
	}
	if c, ok := block["count"].(float64); ok {
		return int(c)
	}
	if g, ok := block["gpos"].([]any); ok {
		return len(g)
	}
	return 0
}

func nzMap(m map[string]any) map[string]any {
	if m == nil {
		return map[string]any{}
	}
	return m
}

// handleAgentRsopCollect enqueues collect_gpresult for one agent.
func (s *Server) handleAgentRsopCollect(w http.ResponseWriter, r *http.Request) {
	if s.CmdSigner == nil {
		writeErr(w, 503, "no_signer", "Brak klucza podpisu komend.")
		return
	}
	var req struct {
		TOTPCode string `json:"totp_code"`
		Scope    string `json:"scope"`
		UseXML   *bool  `json:"use_xml"`
	}
	if !decode(w, r, &req) || !s.reauth(w, r, req.TOTPCode) {
		return
	}
	id := chi.URLParam(r, "id")
	if !reUUID.MatchString(id) || !s.agentInScope(w, r, id) {
		return
	}
	payload := map[string]any{"scope": strings.TrimSpace(req.Scope)}
	if payload["scope"] == "" {
		payload["scope"] = "both"
	}
	if req.UseXML != nil {
		payload["use_xml"] = *req.UseXML
	}
	uid := current(r).User.ID
	var cmdID string
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		cid, e := store.EnqueueCommand(r.Context(), tx, s.CmdSigner, id, "collect_gpresult", payload, 30*time.Minute, &uid, &uid)
		cmdID = cid
		return audit.Entry{Action: "agent.collect_gpresult", ObjectType: "agent", ObjectID: id, Details: payload}, e
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"command_id": cmdID, "ok": true, "type": "collect_gpresult"})
}

// handleAgentLocalPolicyApply enqueues apply_local_policy (inline payload or template_id).
func (s *Server) handleAgentLocalPolicyApply(w http.ResponseWriter, r *http.Request) {
	if s.CmdSigner == nil {
		writeErr(w, 503, "no_signer", "Brak klucza podpisu komend.")
		return
	}
	var req struct {
		TOTPCode   string         `json:"totp_code"`
		TemplateID string         `json:"template_id"`
		Payload    map[string]any `json:"payload"`
	}
	if !decode(w, r, &req) || !s.reauth(w, r, req.TOTPCode) {
		return
	}
	id := chi.URLParam(r, "id")
	if !reUUID.MatchString(id) || !s.agentInScope(w, r, id) {
		return
	}
	payload := req.Payload
	if payload == nil {
		payload = map[string]any{}
	}
	tplID := strings.TrimSpace(req.TemplateID)
	if tplID != "" {
		if !reUUID.MatchString(tplID) {
			writeErr(w, 400, "bad_request", "Nieprawidłowy template_id.")
			return
		}
		var raw json.RawMessage
		tid, _ := requestScope(r)
		err := s.Store.DB.QueryRow(r.Context(), `
			SELECT payload FROM local_policy_templates
			WHERE id=$1::uuid AND (tenant_id IS NULL OR tenant_id=$2::uuid OR $2 = '')`,
			tplID, tid).Scan(&raw)
		if err != nil {
			writeErr(w, 404, "not_found", "Nie znaleziono szablonu polityki lokalnej.")
			return
		}
		var tpl map[string]any
		_ = json.Unmarshal(raw, &tpl)
		for k, v := range tpl {
			if _, exists := payload[k]; !exists {
				payload[k] = v
			}
		}
		payload["template_id"] = tplID
	}
	if len(payload) == 0 {
		writeErr(w, 400, "bad_request", "Podaj payload lub template_id.")
		return
	}
	uid := current(r).User.ID
	var cmdID string
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		cid, e := store.EnqueueCommand(r.Context(), tx, s.CmdSigner, id, "apply_local_policy", payload, 2*time.Hour, &uid, &uid)
		cmdID = cid
		return audit.Entry{Action: "agent.apply_local_policy", ObjectType: "agent", ObjectID: id, Details: map[string]any{"command_id": cid}}, e
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"command_id": cmdID, "ok": true, "type": "apply_local_policy"})
}

// handleLocalPolicyTemplateList returns global + tenant templates.
func (s *Server) handleLocalPolicyTemplateList(w http.ResponseWriter, r *http.Request) {
	tid, _ := requestScope(r)
	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT id::text, tenant_id::text, name, description, payload, updated_at
		FROM local_policy_templates
		WHERE tenant_id IS NULL OR tenant_id = NULLIF($1,'')::uuid
		ORDER BY name`, tid)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()
	var list []map[string]any
	for rows.Next() {
		var id, name, desc string
		var tenantID *string
		var payload json.RawMessage
		var updated time.Time
		if rows.Scan(&id, &tenantID, &name, &desc, &payload, &updated) != nil {
			continue
		}
		var pl map[string]any
		_ = json.Unmarshal(payload, &pl)
		list = append(list, map[string]any{
			"id": id, "tenant_id": tenantID, "name": name, "description": desc,
			"payload": pl, "updated_at": updated,
		})
	}
	writeJSON(w, 200, map[string]any{"templates": nz(list)})
}

// handleLocalPolicyTemplateCreate stores a tenant-scoped template (admin).
func (s *Server) handleLocalPolicyTemplateCreate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name        string         `json:"name"`
		Description string         `json:"description"`
		Payload     map[string]any `json:"payload"`
		TOTPCode    string         `json:"totp_code"`
	}
	if !decode(w, r, &req) || !s.reauth(w, r, req.TOTPCode) {
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" || req.Payload == nil {
		writeErr(w, 400, "bad_request", "Wymagane: name, payload.")
		return
	}
	tid, _ := requestScope(r)
	if tid == "" {
		writeErr(w, 400, "bad_request", "Szablon tenanta wymaga kontekstu klienta.")
		return
	}
	raw, _ := json.Marshal(req.Payload)
	var id string
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		e := tx.QueryRow(r.Context(), `
			INSERT INTO local_policy_templates (tenant_id, name, description, payload)
			VALUES ($1::uuid, $2, $3, $4::jsonb)
			RETURNING id::text`, tid, name, cleanText(req.Description, 500), raw).Scan(&id)
		return audit.Entry{Action: "ad.local_policy_template", ObjectType: "local_policy_template", ObjectID: id,
			Details: map[string]any{"name": name}}, e
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "id": id})
}