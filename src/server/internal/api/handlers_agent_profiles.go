package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"
	"github.com/ar-net/ar-net-panel/server/internal/audit"
)

func (s *Server) handleAgentProfilesList(w http.ResponseWriter, r *http.Request) {
	tid, _ := requestScope(r)
	if q := strings.TrimSpace(r.URL.Query().Get("tenant_id")); q != "" && reUUID.MatchString(q) {
		tid = q
	}
	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT p.id::text, p.tenant_id::text, p.name, p.description, p.is_default, p.payload, p.created_at, p.updated_at,
		       COALESCE((SELECT COUNT(*) FROM agent_profile_bindings b WHERE b.profile_id=p.id),0)::int
		FROM agent_profiles p
		WHERE ($1='' OR p.tenant_id=$1::uuid)
		ORDER BY p.is_default DESC, p.name`, tid)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()
	var list []map[string]any
	for rows.Next() {
		var id, tenant, name, desc string
		var isDef bool
		var payload []byte
		var created, updated time.Time
		var bindings int
		if err := rows.Scan(&id, &tenant, &name, &desc, &isDef, &payload, &created, &updated, &bindings); err != nil {
			s.internalErr(w, r, err)
			return
		}
		list = append(list, map[string]any{
			"id": id, "tenant_id": tenant, "name": name, "description": desc,
			"is_default": isDef, "payload": json.RawMessage(payload),
			"created_at": created, "updated_at": updated, "bindings": bindings,
		})
	}
	if list == nil {
		list = []map[string]any{}
	}
	writeJSON(w, 200, map[string]any{"profiles": list})
}

func (s *Server) handleAgentProfileGet(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if !reUUID.MatchString(id) {
		writeErr(w, 404, "not_found", "Nie znaleziono profilu.")
		return
	}
	var tenant, name, desc string
	var isDef bool
	var payload []byte
	var created, updated time.Time
	err := s.Store.DB.QueryRow(r.Context(), `
		SELECT tenant_id::text, name, description, is_default, payload, created_at, updated_at
		FROM agent_profiles WHERE id=$1::uuid`, id).Scan(&tenant, &name, &desc, &isDef, &payload, &created, &updated)
	if err != nil {
		writeErr(w, 404, "not_found", "Nie znaleziono profilu.")
		return
	}
	brows, err := s.Store.DB.Query(r.Context(), `
		SELECT id::text, COALESCE(agent_id::text,''), COALESCE(branch_id::text,''), COALESCE(ad_group_id::text,''), created_at
		FROM agent_profile_bindings WHERE profile_id=$1::uuid ORDER BY created_at`, id)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer brows.Close()
	var bindings []map[string]any
	for brows.Next() {
		var bid, agentID, branchID, adID string
		var at time.Time
		if err := brows.Scan(&bid, &agentID, &branchID, &adID, &at); err != nil {
			s.internalErr(w, r, err)
			return
		}
		bindings = append(bindings, map[string]any{
			"id": bid, "agent_id": agentID, "branch_id": branchID, "ad_group_id": adID, "created_at": at,
		})
	}
	if bindings == nil {
		bindings = []map[string]any{}
	}
	writeJSON(w, 200, map[string]any{
		"id": id, "tenant_id": tenant, "name": name, "description": desc,
		"is_default": isDef, "payload": json.RawMessage(payload),
		"created_at": created, "updated_at": updated, "bindings": bindings,
	})
}

func (s *Server) handleAgentProfileCreate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TenantID    string          `json:"tenant_id"`
		Name        string          `json:"name"`
		Description string          `json:"description"`
		IsDefault   bool            `json:"is_default"`
		Payload     json.RawMessage `json:"payload"`
		TOTPCode    string          `json:"totp_code"`
	}
	if !decode(w, r, &req) {
		return
	}
	if !s.reauth(w, r, req.TOTPCode) {
		return
	}
	tid, _ := requestScope(r)
	if tid == "" {
		tid = strings.TrimSpace(req.TenantID)
	}
	if !reUUID.MatchString(tid) {
		writeErr(w, 400, "tenant_required", "Wybierz klienta.")
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		writeErr(w, 400, "bad_name", "Podaj nazwę profilu.")
		return
	}
	payload := []byte("{}")
	if len(req.Payload) > 0 {
		payload = req.Payload
	}
	var id string
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		if req.IsDefault {
			if _, err := tx.Exec(r.Context(), `UPDATE agent_profiles SET is_default=false WHERE tenant_id=$1::uuid`, tid); err != nil {
				return audit.Entry{}, err
			}
		}
		if err := tx.QueryRow(r.Context(), `
			INSERT INTO agent_profiles (tenant_id, name, description, is_default, payload)
			VALUES ($1::uuid, $2, $3, $4, $5::jsonb) RETURNING id::text`,
			tid, name, strings.TrimSpace(req.Description), req.IsDefault, payload).Scan(&id); err != nil {
			return audit.Entry{}, err
		}
		return audit.Entry{Action: "agent_profile.create", ObjectType: "agent_profile", ObjectID: id,
			Details: map[string]any{"name": name}}, nil
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 201, map[string]any{"id": id, "name": name})
}

func (s *Server) handleAgentProfileUpdate(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if !reUUID.MatchString(id) {
		writeErr(w, 404, "not_found", "Nie znaleziono profilu.")
		return
	}
	var req struct {
		Name        *string          `json:"name"`
		Description *string          `json:"description"`
		IsDefault   *bool            `json:"is_default"`
		Payload     *json.RawMessage `json:"payload"`
		TOTPCode    string           `json:"totp_code"`
	}
	if !decode(w, r, &req) {
		return
	}
	if !s.reauth(w, r, req.TOTPCode) {
		return
	}
	var tenant string
	if err := s.Store.DB.QueryRow(r.Context(), `SELECT tenant_id::text FROM agent_profiles WHERE id=$1::uuid`, id).Scan(&tenant); err != nil {
		writeErr(w, 404, "not_found", "Nie znaleziono profilu.")
		return
	}
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		if req.IsDefault != nil && *req.IsDefault {
			if _, err := tx.Exec(r.Context(), `UPDATE agent_profiles SET is_default=false WHERE tenant_id=$1::uuid`, tenant); err != nil {
				return audit.Entry{}, err
			}
		}
		if req.Name != nil {
			if _, err := tx.Exec(r.Context(), `UPDATE agent_profiles SET name=$2, updated_at=now() WHERE id=$1::uuid`, id, strings.TrimSpace(*req.Name)); err != nil {
				return audit.Entry{}, err
			}
		}
		if req.Description != nil {
			if _, err := tx.Exec(r.Context(), `UPDATE agent_profiles SET description=$2, updated_at=now() WHERE id=$1::uuid`, id, *req.Description); err != nil {
				return audit.Entry{}, err
			}
		}
		if req.IsDefault != nil {
			if _, err := tx.Exec(r.Context(), `UPDATE agent_profiles SET is_default=$2, updated_at=now() WHERE id=$1::uuid`, id, *req.IsDefault); err != nil {
				return audit.Entry{}, err
			}
		}
		if req.Payload != nil {
			if _, err := tx.Exec(r.Context(), `UPDATE agent_profiles SET payload=$2::jsonb, updated_at=now() WHERE id=$1::uuid`, id, []byte(*req.Payload)); err != nil {
				return audit.Entry{}, err
			}
		}
		return audit.Entry{Action: "agent_profile.update", ObjectType: "agent_profile", ObjectID: id}, nil
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "id": id})
}

func (s *Server) handleAgentProfileDelete(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if !reUUID.MatchString(id) {
		writeErr(w, 404, "not_found", "Nie znaleziono profilu.")
		return
	}
	var req struct {
		TOTPCode string `json:"totp_code"`
	}
	_ = decode(w, r, &req)
	if !s.reauth(w, r, req.TOTPCode) {
		return
	}
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		tag, err := tx.Exec(r.Context(), `DELETE FROM agent_profiles WHERE id=$1::uuid`, id)
		if err != nil {
			return audit.Entry{}, err
		}
		if tag.RowsAffected() == 0 {
			return audit.Entry{}, userErr{status: 404, code: "not_found", msg: "Nie znaleziono profilu."}
		}
		return audit.Entry{Action: "agent_profile.delete", ObjectType: "agent_profile", ObjectID: id}, nil
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) handleAgentProfileBind(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if !reUUID.MatchString(id) {
		writeErr(w, 404, "not_found", "Nie znaleziono profilu.")
		return
	}
	var req struct {
		AgentID   string `json:"agent_id"`
		BranchID  string `json:"branch_id"`
		ADGroupID string `json:"ad_group_id"`
		TOTPCode  string `json:"totp_code"`
	}
	if !decode(w, r, &req) {
		return
	}
	if !s.reauth(w, r, req.TOTPCode) {
		return
	}
	n := 0
	if reUUID.MatchString(req.AgentID) {
		n++
	}
	if reUUID.MatchString(req.BranchID) {
		n++
	}
	if reUUID.MatchString(req.ADGroupID) {
		n++
	}
	if n != 1 {
		writeErr(w, 400, "bad_binding", "Podaj dokładnie jedno: agent_id, branch_id lub ad_group_id.")
		return
	}
	var agent, branch, ad any
	if reUUID.MatchString(req.AgentID) {
		agent = req.AgentID
	}
	if reUUID.MatchString(req.BranchID) {
		branch = req.BranchID
	}
	if reUUID.MatchString(req.ADGroupID) {
		ad = req.ADGroupID
	}
	var bid string
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		if err := tx.QueryRow(r.Context(), `
			INSERT INTO agent_profile_bindings (profile_id, agent_id, branch_id, ad_group_id)
			VALUES ($1::uuid, $2, $3, $4) RETURNING id::text`, id, agent, branch, ad).Scan(&bid); err != nil {
			return audit.Entry{}, err
		}
		return audit.Entry{Action: "agent_profile.bind", ObjectType: "agent_profile", ObjectID: id,
			Details: map[string]any{"binding_id": bid}}, nil
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 201, map[string]any{"id": bid})
}

func (s *Server) handleAgentProfileUnbind(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	bid := chi.URLParam(r, "bid")
	if !reUUID.MatchString(id) || !reUUID.MatchString(bid) {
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
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		_, err := tx.Exec(r.Context(), `DELETE FROM agent_profile_bindings WHERE id=$1::uuid AND profile_id=$2::uuid`, bid, id)
		return audit.Entry{Action: "agent_profile.unbind", ObjectType: "agent_profile", ObjectID: id,
			Details: map[string]any{"binding_id": bid}}, err
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// resolveAgentProfilePayload returns profile payload for an agent (binding > branch > default).
func (s *Server) resolveAgentProfilePayload(r *http.Request, tenantID, agentID, branchID string) json.RawMessage {
	var payload []byte
	err := s.Store.DB.QueryRow(r.Context(), `
		SELECT p.payload FROM agent_profile_bindings b
		JOIN agent_profiles p ON p.id=b.profile_id
		WHERE b.agent_id=$1::uuid LIMIT 1`, agentID).Scan(&payload)
	if err == nil && len(payload) > 0 {
		return payload
	}
	if reUUID.MatchString(branchID) {
		err = s.Store.DB.QueryRow(r.Context(), `
			SELECT p.payload FROM agent_profile_bindings b
			JOIN agent_profiles p ON p.id=b.profile_id
			WHERE b.branch_id=$1::uuid LIMIT 1`, branchID).Scan(&payload)
		if err == nil && len(payload) > 0 {
			return payload
		}
	}
	if reUUID.MatchString(tenantID) {
		err = s.Store.DB.QueryRow(r.Context(), `
			SELECT payload FROM agent_profiles WHERE tenant_id=$1::uuid AND is_default LIMIT 1`, tenantID).Scan(&payload)
		if err == nil && len(payload) > 0 {
			return payload
		}
	}
	return nil
}
