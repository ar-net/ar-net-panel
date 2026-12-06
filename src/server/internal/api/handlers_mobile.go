package api

// handlers_mobile.go — Mobile Device Management (MDM) stub.
// Table: mobile_devices (migration 00038).
// In the current release this is a lightweight registry: mobile agents POST
// their heartbeat here, and the panel shows a simple device list.

import (
	"net/http"
	"strings"
	"time"

	"encoding/json"
)

// handleMobileDeviceList returns all registered mobile devices scoped to the
// current tenant.
func (s *Server) handleMobileDeviceList(w http.ResponseWriter, r *http.Request) {
	tid, _ := requestScope(r)
	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT m.id::text, COALESCE(m.tenant_id::text,''), t.name,
		       m.device_id, m.platform, m.model, m.os_version,
		       m.agent_version, m.last_seen_at, m.meta
		FROM mobile_devices m
		LEFT JOIN tenants t ON t.id=m.tenant_id
		WHERE ($1='' OR m.tenant_id=$1::uuid)
		ORDER BY m.last_seen_at DESC NULLS LAST`, tid)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()
	var list []map[string]any
	for rows.Next() {
		var id, tenantID, tenant, deviceID, platform, model, osVer, agentVer string
		var lastSeen *time.Time
		var meta []byte
		if err := rows.Scan(&id, &tenantID, &tenant, &deviceID, &platform,
			&model, &osVer, &agentVer, &lastSeen, &meta); err != nil {
			s.internalErr(w, r, err)
			return
		}
		var metaObj any = map[string]any{}
		_ = json.Unmarshal(meta, &metaObj)
		list = append(list, map[string]any{
			"id": id, "tenant_id": tenantID, "tenant": tenant,
			"device_id": deviceID, "platform": platform, "model": model,
			"os_version": osVer, "agent_version": agentVer,
			"last_seen_at": lastSeen, "meta": metaObj,
		})
	}
	if list == nil {
		list = []map[string]any{}
	}
	writeJSON(w, 200, map[string]any{"devices": list})
}

// handleMobileDeviceRegister registers or updates a mobile device heartbeat.
// Body: { tenant_id, device_id, platform, model, os_version, agent_version, meta }
func (s *Server) handleMobileDeviceRegister(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TenantID     string         `json:"tenant_id"`
		DeviceID     string         `json:"device_id"`
		Platform     string         `json:"platform"`
		Model        string         `json:"model"`
		OsVersion    string         `json:"os_version"`
		AgentVersion string         `json:"agent_version"`
		Meta         map[string]any `json:"meta"`
	}
	if !decode(w, r, &req) {
		return
	}

	deviceID := strings.TrimSpace(req.DeviceID)
	if deviceID == "" {
		writeErr(w, 400, "device_id_required", "device_id jest wymagane.")
		return
	}
	tid, _ := requestScope(r)
	tenantID := req.TenantID
	if tid != "" {
		tenantID = tid
	}
	platform := req.Platform
	if platform == "" {
		platform = "android"
	}
	meta, _ := json.Marshal(req.Meta)
	if meta == nil {
		meta = []byte("{}")
	}

	var id string
	err := s.Store.DB.QueryRow(r.Context(), `
		INSERT INTO mobile_devices (tenant_id, device_id, platform, model, os_version, agent_version, last_seen_at, meta)
		VALUES (NULLIF($1,'')::uuid, $2, $3, $4, $5, $6, now(), $7::jsonb)
		ON CONFLICT (tenant_id, device_id) DO UPDATE
		  SET platform=EXCLUDED.platform, model=EXCLUDED.model,
		      os_version=EXCLUDED.os_version, agent_version=EXCLUDED.agent_version,
		      last_seen_at=now(), meta=EXCLUDED.meta
		RETURNING id::text`,
		tenantID, deviceID, platform,
		cleanText(req.Model, 120), cleanText(req.OsVersion, 60),
		cleanText(req.AgentVersion, 30), meta,
	).Scan(&id)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"id": id, "registered": true})
}
