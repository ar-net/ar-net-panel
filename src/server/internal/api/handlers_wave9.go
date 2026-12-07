package api

// handlers_wave9.go — Wave 9: mobile audit sessions + port-map host correlation.

import (
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/ar-net/ar-net-panel/server/internal/audit"
	"github.com/ar-net/ar-net-panel/server/internal/auth"
)

func (s *Server) handleMobileInventoryAuditsList(w http.ResponseWriter, r *http.Request) {
	tid, _ := requestScope(r)
	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT a.id::text, a.tenant_id::text, a.label, a.notes, a.created_at,
		       COALESCE(a.created_by::text,''),
		       (SELECT COUNT(*) FROM mobile_inventory_scans s
		         WHERE s.tenant_id=a.tenant_id AND s.audit_label=a.label)::int
		FROM mobile_inventory_audits a
		WHERE ($1='' OR a.tenant_id=$1::uuid)
		ORDER BY a.created_at DESC LIMIT 200`, tid)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()
	var list []map[string]any
	for rows.Next() {
		var id, ten, label, notes, by string
		var created time.Time
		var count int
		if err := rows.Scan(&id, &ten, &label, &notes, &created, &by, &count); err != nil {
			s.internalErr(w, r, err)
			return
		}
		list = append(list, map[string]any{
			"id": id, "tenant_id": ten, "label": label, "notes": notes,
			"created_at": created, "created_by": by, "scan_count": count,
		})
	}
	writeJSON(w, 200, map[string]any{"audits": nz(list)})
}

func (s *Server) handleMobileInventoryAuditCreate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TenantID string `json:"tenant_id"`
		Label    string `json:"label"`
		Notes    string `json:"notes"`
		TOTPCode string `json:"totp_code"`
	}
	if !decode(w, r, &req) || !s.reauth(w, r, req.TOTPCode) {
		return
	}
	label := strings.ToLower(strings.TrimSpace(req.Label))
	if label == "" {
		writeErr(w, 400, "label_required", "label jest wymagane.")
		return
	}
	tid, _ := requestScope(r)
	if tid == "" {
		tid = strings.TrimSpace(req.TenantID)
	}
	if tid == "" {
		writeErr(w, 400, "tenant_required", "Wybierz klienta.")
		return
	}
	uid := current(r).User.ID
	var id string
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		e := tx.QueryRow(r.Context(), `
			INSERT INTO mobile_inventory_audits (tenant_id, label, notes, created_by)
			VALUES ($1::uuid, $2, $3, $4::uuid)
			ON CONFLICT (tenant_id, label) DO UPDATE
			  SET notes=EXCLUDED.notes
			RETURNING id::text`, tid, cleanText(label, 120), cleanText(req.Notes, 500), uid).Scan(&id)
		return audit.Entry{Action: "inventory.mobile_audit_create", ObjectType: "mobile_inventory_audit", ObjectID: id,
			Details: map[string]any{"label": label}}, e
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 201, map[string]any{"ok": true, "id": id, "label": label})
}

// handleNetworkPortMapCorrelate suggests / applies peer links from agents ↔ devices by hostname/IP.
func (s *Server) handleNetworkPortMapCorrelate(w http.ResponseWriter, r *http.Request) {
	tid, bid := requestScope(r)
	apply := strings.EqualFold(r.URL.Query().Get("apply"), "1") || strings.EqualFold(r.URL.Query().Get("apply"), "true")
	if apply && r.Method != http.MethodPost {
		writeErr(w, 405, "method", "POST ?apply=1 to write suggestions.")
		return
	}

	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT d.id::text, COALESCE(NULLIF(d.hostname,''),''), host(d.ip),
		       a.id::text, COALESCE(a.hostname,''), COALESCE(host(a.last_ip),'')
		FROM network_devices d
		JOIN network_sites s ON s.id=d.site_id
		JOIN agents a ON a.status='active' AND a.tenant_id = s.tenant_id
		  AND (
		    (NULLIF(d.hostname,'') IS NOT NULL AND lower(a.hostname)=lower(d.hostname))
		    OR (a.last_ip IS NOT NULL AND host(a.last_ip)=host(d.ip))
		  )
		WHERE ($1='' OR s.tenant_id=$1::uuid)
		  AND ($2='' OR s.branch_id=$2::uuid)
		ORDER BY d.hostname, a.hostname
		LIMIT 2000`, tid, bid)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()

	type sug struct {
		DeviceID, DeviceName, DeviceIP, AgentID, AgentHost, AgentIP, Reason string
	}
	var suggestions []sug
	seen := map[string]struct{}{}
	for rows.Next() {
		var did, dhost, dip, aid, ahost, aip string
		if rows.Scan(&did, &dhost, &dip, &aid, &ahost, &aip) != nil {
			continue
		}
		key := did + "|" + aid
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		reason := "hostname"
		if dip != "" && dip == aip {
			reason = "ip"
			if dhost != "" && strings.EqualFold(dhost, ahost) {
				reason = "hostname+ip"
			}
		}
		suggestions = append(suggestions, sug{
			DeviceID: did, DeviceName: dhost, DeviceIP: dip,
			AgentID: aid, AgentHost: ahost, AgentIP: aip, Reason: reason,
		})
	}

	appliedDevices, appliedPorts := 0, 0
	if apply {
		c := current(r)
		if c == nil || c.User == nil || !auth.HasRole(c.User.Role, auth.RoleOperator) {
			writeErr(w, 403, "forbidden", "Wymagana rola operator.")
			return
		}
		for _, sgg := range suggestions {
			tag, err := s.Store.DB.Exec(r.Context(), `
				UPDATE network_devices
				SET meta = COALESCE(meta,'{}'::jsonb) || jsonb_build_object(
				      'linked_agent_id', $2::text,
				      'linked_agent_hostname', $3::text,
				      'linked_reason', $4::text,
				      'linked_at', now()::text
				    ),
				    hostname = CASE WHEN hostname = '' OR hostname IS NULL THEN $3 ELSE hostname END
				WHERE id = $1::uuid`, sgg.DeviceID, sgg.AgentID, sgg.AgentHost, sgg.Reason)
			if err == nil {
				appliedDevices += int(tag.RowsAffected())
			}
			// Fill empty peer on ports whose notes mention this host/IP.
			ptag, err := s.Store.DB.Exec(r.Context(), `
				UPDATE network_port_maps p
				SET peer_device_id = $1::uuid,
				    notes = CASE
				      WHEN notes IS NULL OR notes = '' THEN 'auto-corr: ' || $2
				      WHEN notes LIKE '%auto-corr:%' THEN notes
				      ELSE notes || ' · auto-corr: ' || $2
				    END,
				    updated_at = now()
				WHERE p.peer_device_id IS NULL
				  AND (
				    ($2 <> '' AND p.notes ILIKE '%' || $2 || '%')
				    OR ($3 <> '' AND p.notes ILIKE '%' || $3 || '%')
				  )`, sgg.DeviceID, sgg.AgentHost, sgg.AgentIP)
			if err == nil {
				appliedPorts += int(ptag.RowsAffected())
			}
		}
	}

	out := make([]map[string]any, 0, len(suggestions))
	for _, sgg := range suggestions {
		out = append(out, map[string]any{
			"device_id": sgg.DeviceID, "device_name": sgg.DeviceName, "device_ip": sgg.DeviceIP,
			"agent_id": sgg.AgentID, "agent_hostname": sgg.AgentHost, "agent_ip": sgg.AgentIP,
			"reason": sgg.Reason,
		})
	}
	writeJSON(w, 200, map[string]any{
		"suggestions": nz(out), "count": len(out),
		"applied_devices": appliedDevices, "applied_ports": appliedPorts,
	})
}
