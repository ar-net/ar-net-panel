package api

import (
	"encoding/json"
	"net/http"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/ar-net/ar-net-panel/server/internal/audit"
)

type smartMapDefault struct {
	Key         string
	Name        string
	Description string
	Filter      map[string]any
}

func defaultSmartMaps() []smartMapDefault {
	return []smartMapDefault{
		{Key: "connected_agents", Name: "Podłączone agenty", Description: "Agenty online pogrupowane według OS",
			Filter: map[string]any{"source": "connected_agents", "group_by": "os", "include_agents": true}},
		{Key: "missing_agent", Name: "Brak agenta", Description: "Urządzenia sieciowe bez powiązanego agenta",
			Filter: map[string]any{"source": "missing_agent", "group_by": "device_type"}},
		{Key: "importance", Name: "Ważne", Description: "Urządzenia critical/important",
			Filter: map[string]any{"source": "importance", "group_by": "importance"}},
		{Key: "bitlocker_off", Name: "BitLocker wyłączony", Description: "Hosty z BitLocker off (inventory)",
			Filter: map[string]any{"source": "bitlocker_off", "group_by": "bitlocker"}},
		{Key: "bitlocker_on", Name: "BitLocker włączony", Description: "Hosty z BitLocker on (inventory)",
			Filter: map[string]any{"source": "bitlocker_on", "group_by": "bitlocker"}},
	}
}

func smartMapSourceKey(filter []byte) string {
	var f map[string]any
	_ = json.Unmarshal(filter, &f)
	if f == nil {
		return ""
	}
	src, _ := f["source"].(string)
	return strings.ToLower(strings.TrimSpace(src))
}

// handleNetworkSmartMapsEnsure creates any missing default smart maps for the tenant.
func (s *Server) handleNetworkSmartMapsEnsure(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TenantID string `json:"tenant_id"`
		TOTPCode string `json:"totp_code"`
	}
	if !decode(w, r, &req) || !s.reauth(w, r, req.TOTPCode) {
		return
	}
	tid, _ := requestScope(r)
	if tid == "" {
		tid = strings.TrimSpace(req.TenantID)
	}
	if !reUUID.MatchString(tid) {
		writeErr(w, 400, "tenant_required", "Wybierz klienta (kontekst Atlas).")
		return
	}

	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT filter_jsonb FROM network_maps
		WHERE tenant_id=$1::uuid AND kind='smart'`, tid)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()
	have := map[string]bool{}
	for rows.Next() {
		var raw []byte
		if rows.Scan(&raw) != nil {
			continue
		}
		src := smartMapSourceKey(raw)
		if src != "" {
			have[src] = true
		}
		// Alias: agents ≈ connected_agents coverage for "connected" preset.
		if src == "agents" {
			have["connected_agents"] = true
		}
	}

	var created []map[string]any
	var skipped []string
	err = s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		for _, d := range defaultSmartMaps() {
			if have[d.Key] {
				skipped = append(skipped, d.Key)
				continue
			}
			raw, _ := json.Marshal(d.Filter)
			var id string
			if err := tx.QueryRow(r.Context(), `
				INSERT INTO network_maps (tenant_id, name, kind, visibility, description, filter_jsonb)
				VALUES ($1::uuid,$2,'smart','private',$3,$4::jsonb)
				RETURNING id::text`, tid, d.Name, d.Description, raw).Scan(&id); err != nil {
				return audit.Entry{}, err
			}
			created = append(created, map[string]any{"id": id, "key": d.Key, "name": d.Name})
			have[d.Key] = true
		}
		return audit.Entry{Action: "network.smart_maps_ensure", ObjectType: "tenant", ObjectID: tid,
			Details: map[string]any{"created": len(created), "skipped": skipped}}, nil
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	if created == nil {
		created = []map[string]any{}
	}
	if skipped == nil {
		skipped = []string{}
	}
	writeJSON(w, 200, map[string]any{
		"ok": true, "tenant_id": tid, "created": created, "skipped": skipped,
		"created_count": len(created),
	})
}
