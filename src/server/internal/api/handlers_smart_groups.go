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

func (s *Server) handleSmartGroupsList(w http.ResponseWriter, r *http.Request) {
	tid, _ := requestScope(r)
	if q := strings.TrimSpace(r.URL.Query().Get("tenant_id")); reUUID.MatchString(q) {
		tid = q
	}
	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT id::text, tenant_id::text, name, description, rules_jsonb, created_at, updated_at
		FROM user_smart_groups
		WHERE ($1='' OR tenant_id=$1::uuid)
		ORDER BY name`, tid)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()
	var list []map[string]any
	for rows.Next() {
		var id, tenant, name, desc string
		var rules []byte
		var created, updated time.Time
		if err := rows.Scan(&id, &tenant, &name, &desc, &rules, &created, &updated); err != nil {
			s.internalErr(w, r, err)
			return
		}
		list = append(list, map[string]any{
			"id": id, "tenant_id": tenant, "name": name, "description": desc,
			"rules": json.RawMessage(rules), "created_at": created, "updated_at": updated,
		})
	}
	if list == nil {
		list = []map[string]any{}
	}
	writeJSON(w, 200, map[string]any{"groups": list})
}

func (s *Server) handleSmartGroupCreate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TenantID    string          `json:"tenant_id"`
		Name        string          `json:"name"`
		Description string          `json:"description"`
		Rules       json.RawMessage `json:"rules"`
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
		writeErr(w, 400, "bad_name", "Podaj nazwę grupy.")
		return
	}
	rules := []byte("{}")
	if len(req.Rules) > 0 {
		rules = req.Rules
	}
	var id string
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		if err := tx.QueryRow(r.Context(), `
			INSERT INTO user_smart_groups (tenant_id, name, description, rules_jsonb)
			VALUES ($1::uuid, $2, $3, $4::jsonb) RETURNING id::text`,
			tid, name, strings.TrimSpace(req.Description), rules).Scan(&id); err != nil {
			return audit.Entry{}, err
		}
		return audit.Entry{Action: "smart_group.create", ObjectType: "user_smart_group", ObjectID: id}, nil
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 201, map[string]any{"id": id, "name": name})
}

func (s *Server) handleSmartGroupUpdate(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if !reUUID.MatchString(id) {
		writeErr(w, 404, "not_found", "Nie znaleziono grupy.")
		return
	}
	var req struct {
		Name        *string          `json:"name"`
		Description *string          `json:"description"`
		Rules       *json.RawMessage `json:"rules"`
		TOTPCode    string           `json:"totp_code"`
	}
	if !decode(w, r, &req) {
		return
	}
	if !s.reauth(w, r, req.TOTPCode) {
		return
	}
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		if req.Name != nil {
			if _, err := tx.Exec(r.Context(), `UPDATE user_smart_groups SET name=$2, updated_at=now() WHERE id=$1::uuid`, id, strings.TrimSpace(*req.Name)); err != nil {
				return audit.Entry{}, err
			}
		}
		if req.Description != nil {
			if _, err := tx.Exec(r.Context(), `UPDATE user_smart_groups SET description=$2, updated_at=now() WHERE id=$1::uuid`, id, *req.Description); err != nil {
				return audit.Entry{}, err
			}
		}
		if req.Rules != nil {
			if _, err := tx.Exec(r.Context(), `UPDATE user_smart_groups SET rules_jsonb=$2::jsonb, updated_at=now() WHERE id=$1::uuid`, id, []byte(*req.Rules)); err != nil {
				return audit.Entry{}, err
			}
		}
		return audit.Entry{Action: "smart_group.update", ObjectType: "user_smart_group", ObjectID: id}, nil
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) handleSmartGroupDelete(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if !reUUID.MatchString(id) {
		writeErr(w, 404, "not_found", "Nie znaleziono grupy.")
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
		_, err := tx.Exec(r.Context(), `DELETE FROM user_smart_groups WHERE id=$1::uuid`, id)
		return audit.Entry{Action: "smart_group.delete", ObjectType: "user_smart_group", ObjectID: id}, err
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) handleSmartGroupMembers(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if !reUUID.MatchString(id) {
		writeErr(w, 404, "not_found", "Nie znaleziono grupy.")
		return
	}
	var tenant string
	var rulesRaw []byte
	if err := s.Store.DB.QueryRow(r.Context(), `
		SELECT tenant_id::text, rules_jsonb FROM user_smart_groups WHERE id=$1::uuid`, id).Scan(&tenant, &rulesRaw); err != nil {
		writeErr(w, 404, "not_found", "Nie znaleziono grupy.")
		return
	}
	var rules struct {
		Domain   string `json:"domain"`
		HasAgent *bool  `json:"has_agent"`
		ADGroup  string `json:"ad_group"`
		LastSeen string `json:"last_seen"`
	}
	_ = json.Unmarshal(rulesRaw, &rules)

	view, err := s.Store.ListHostUsersView(r.Context(), tenant, "")
	if err != nil {
		writeJSON(w, 200, map[string]any{"members": []any{}, "note": "Brak danych użytkowników hosta."})
		return
	}
	var members []map[string]any
	for _, u := range view.Users {
		account := u.Account
		if u.Domain != "" {
			account = u.Domain + "\\" + u.Account
		}
		if rules.Domain != "" && !strings.EqualFold(u.Domain, rules.Domain) &&
			!strings.HasPrefix(strings.ToUpper(account), strings.ToUpper(rules.Domain)+"\\") {
			continue
		}
		hasAgent := u.AgentID != ""
		if rules.HasAgent != nil && *rules.HasAgent != hasAgent {
			continue
		}
		members = append(members, map[string]any{
			"windows_account": account, "display_name": u.Name,
			"agent_id": u.AgentID, "hostname": u.Hostname, "is_admin": u.IsAdmin,
			"logged_on": u.LoggedOn, "has_agent": hasAgent,
		})
		if len(members) >= 500 {
			break
		}
	}
	if members == nil {
		members = []map[string]any{}
	}
	writeJSON(w, 200, map[string]any{"members": members, "rules": json.RawMessage(rulesRaw)})
}

func (s *Server) handleActivityUsersMerge(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TenantID  string   `json:"tenant_id"`
		Canonical string   `json:"canonical"`
		Aliases   []string `json:"aliases"`
		Display   string   `json:"display_name"`
		TOTPCode  string   `json:"totp_code"`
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
	canon := strings.TrimSpace(req.Canonical)
	if canon == "" {
		writeErr(w, 400, "bad_canonical", "Podaj kanoniczną tożsamość (DOMENA\\user).")
		return
	}
	var id string
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		if err := tx.QueryRow(r.Context(), `
			INSERT INTO activity_user_identities (tenant_id, canonical, display_name)
			VALUES ($1::uuid, $2, $3)
			ON CONFLICT (tenant_id, canonical) DO UPDATE SET display_name=EXCLUDED.display_name, updated_at=now()
			RETURNING id::text`, tid, canon, strings.TrimSpace(req.Display)).Scan(&id); err != nil {
			return audit.Entry{}, err
		}
		for _, a := range req.Aliases {
			a = strings.TrimSpace(a)
			if a == "" || strings.EqualFold(a, canon) {
				continue
			}
			_, _ = tx.Exec(r.Context(), `
				INSERT INTO activity_user_aliases (identity_id, alias) VALUES ($1::uuid, $2)
				ON CONFLICT DO NOTHING`, id, a)
		}
		return audit.Entry{Action: "activity_user.merge", ObjectType: "activity_user_identity", ObjectID: id,
			Details: map[string]any{"canonical": canon, "aliases": len(req.Aliases)}}, nil
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"id": id, "canonical": canon})
}

func (s *Server) handleActivityIdentitiesList(w http.ResponseWriter, r *http.Request) {
	tid, _ := requestScope(r)
	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT i.id::text, i.canonical, i.display_name,
		       COALESCE(array_agg(a.alias) FILTER (WHERE a.alias IS NOT NULL), '{}')
		FROM activity_user_identities i
		LEFT JOIN activity_user_aliases a ON a.identity_id=i.id
		WHERE ($1='' OR i.tenant_id=$1::uuid)
		GROUP BY i.id
		ORDER BY i.canonical LIMIT 500`, tid)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()
	var list []map[string]any
	for rows.Next() {
		var id, canon, display string
		var aliases []string
		if err := rows.Scan(&id, &canon, &display, &aliases); err != nil {
			s.internalErr(w, r, err)
			return
		}
		list = append(list, map[string]any{"id": id, "canonical": canon, "display_name": display, "aliases": aliases})
	}
	if list == nil {
		list = []map[string]any{}
	}
	writeJSON(w, 200, map[string]any{"identities": list})
}
