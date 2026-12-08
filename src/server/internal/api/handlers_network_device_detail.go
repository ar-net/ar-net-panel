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

// handleNetworkDeviceGet returns one network device with display enrichment + optional agent summary.
func (s *Server) handleNetworkDeviceGet(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if !reUUID.MatchString(id) {
		writeErr(w, 404, "not_found", "Nie znaleziono urządzenia.")
		return
	}
	if !s.deviceInScope(w, r, id) {
		return
	}
	var siteID, ip, mac, host, vendor, dtype, status, snmp string
	var lastSeen, firstSeen *time.Time
	var meta json.RawMessage
	var siteName string
	err := s.Store.DB.QueryRow(r.Context(), `
		SELECT d.id::text, d.site_id::text, host(d.ip), COALESCE(d.mac::text,''), d.hostname, d.vendor,
		       d.device_type, d.status, d.last_seen_at, d.first_seen_at, COALESCE(d.snmp_sysdescr,''),
		       COALESCE(d.meta,'{}'::jsonb), s.name
		FROM network_devices d JOIN network_sites s ON s.id=d.site_id
		WHERE d.id=$1::uuid`, id).Scan(
		&id, &siteID, &ip, &mac, &host, &vendor, &dtype, &status, &lastSeen, &firstSeen, &snmp, &meta, &siteName)
	if err == pgx.ErrNoRows {
		writeErr(w, 404, "not_found", "Nie znaleziono urządzenia.")
		return
	}
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	dev := map[string]any{
		"id": id, "site_id": siteID, "site_name": siteName,
		"ip": ip, "mac": mac, "hostname": host, "vendor": vendor,
		"device_type": dtype, "status": status,
		"last_seen_at": lastSeen, "first_seen_at": firstSeen,
		"snmp_sysdescr": snmp, "meta": json.RawMessage(meta),
		"node_kind": "device",
	}
	list := []map[string]any{dev}
	s.enrichDeviceDisplay(r, list)
	s.attachCheckSummaries(r, list)
	out := list[0]

	// Optional linked agent metrics (live gauges for properties page).
	if aid, _ := out["agent_id"].(string); aid != "" {
		if detail, err := s.Store.GetAgentDetail(r.Context(), aid); err == nil && detail != nil {
			online := detail.Status == "active" && detail.LastHeartbeat != nil &&
				time.Since(*detail.LastHeartbeat) < 3*time.Minute
			agent := map[string]any{
				"id": aid, "hostname": detail.Hostname, "os": detail.OS, "status": detail.Status,
				"agent_version": detail.AgentVersion, "online": online,
				"last_heartbeat": detail.LastHeartbeat, "uptime_sec": detail.UptimeSec,
				"last_ip": detail.LastIP,
			}
			if detail.LiveCpuPct != nil {
				agent["live_cpu_pct"] = *detail.LiveCpuPct
			}
			if detail.LiveMemPct != nil {
				agent["live_mem_pct"] = *detail.LiveMemPct
			}
			if detail.LiveDiskPct != nil {
				agent["live_disk_pct"] = *detail.LiveDiskPct
			}
			if detail.LiveNetBps != nil {
				agent["live_net_bps"] = *detail.LiveNetBps
			}
			if detail.Inventory != nil {
				agent["inventory"] = detail.Inventory
			}
			out["agent"] = agent
			if os, _ := out["agent_os"].(string); os == "" && detail.OS != "" {
				out["agent_os"] = detail.OS
			}
		}
	}
	writeJSON(w, 200, out)
}

// handleNetworkDevicePatch updates hostname / type / vendor / meta notes on a device.
func (s *Server) handleNetworkDevicePatch(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if !reUUID.MatchString(id) {
		writeErr(w, 404, "not_found", "Nie znaleziono urządzenia.")
		return
	}
	if !s.deviceInScope(w, r, id) {
		return
	}
	var req struct {
		Hostname    *string         `json:"hostname"`
		DeviceType  *string         `json:"device_type"`
		Vendor      *string         `json:"vendor"`
		Notes       *string         `json:"notes"`
		Info1       *string         `json:"info1"`
		Info2       *string         `json:"info2"`
		Monitor     *bool           `json:"monitor_enabled"`
		Importance  *string         `json:"importance"`
		Meta        json.RawMessage `json:"meta"`
		TOTPCode    string          `json:"totp_code"`
	}
	if !decode(w, r, &req) {
		return
	}
	if !s.reauth(w, r, req.TOTPCode) {
		return
	}
	allowedTypes := map[string]bool{
		"unknown": true, "host": true, "server": true, "router": true, "switch": true,
		"printer": true, "nas": true, "firewall": true, "ap": true, "camera": true,
	}
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		var curHost, curType, curVendor string
		var curMeta []byte
		if err := tx.QueryRow(r.Context(), `
			SELECT hostname, device_type, vendor, COALESCE(meta,'{}'::jsonb)
			FROM network_devices WHERE id=$1::uuid`, id).Scan(&curHost, &curType, &curVendor, &curMeta); err != nil {
			if err == pgx.ErrNoRows {
				return audit.Entry{}, userErr{404, "not_found", "Nie znaleziono urządzenia."}
			}
			return audit.Entry{}, err
		}
		host, dtype, vendor := curHost, curType, curVendor
		if req.Hostname != nil {
			host = cleanText(*req.Hostname, 253)
		}
		if req.DeviceType != nil {
			t := strings.ToLower(strings.TrimSpace(*req.DeviceType))
			if !allowedTypes[t] {
				return audit.Entry{}, userErr{400, "bad_type", "Nieobsługiwany typ urządzenia."}
			}
			dtype = t
		}
		if req.Vendor != nil {
			vendor = cleanText(*req.Vendor, 120)
		}
		metaObj := map[string]any{}
		_ = json.Unmarshal(curMeta, &metaObj)
		if metaObj == nil {
			metaObj = map[string]any{}
		}
		if req.Notes != nil {
			metaObj["notes"] = cleanText(*req.Notes, 4000)
		}
		if req.Info1 != nil {
			metaObj["info1"] = cleanText(*req.Info1, 200)
		}
		if req.Info2 != nil {
			metaObj["info2"] = cleanText(*req.Info2, 200)
		}
		if req.Monitor != nil {
			metaObj["monitor_enabled"] = *req.Monitor
		}
		if req.Importance != nil {
			imp := strings.ToLower(strings.TrimSpace(*req.Importance))
			allowedImp := map[string]bool{"critical": true, "important": true, "normal": true, "low": true}
			if !allowedImp[imp] {
				return audit.Entry{}, userErr{400, "bad_importance", "Ważność: critical|important|normal|low"}
			}
			metaObj["importance"] = imp
		}
		if len(req.Meta) > 2 {
			extra := map[string]any{}
			if json.Unmarshal(req.Meta, &extra) == nil {
				for k, v := range extra {
					metaObj[k] = v
				}
			}
		}
		metaBytes, _ := json.Marshal(metaObj)
		if _, err := tx.Exec(r.Context(), `
			UPDATE network_devices
			SET hostname=$2, device_type=$3, vendor=$4, meta=$5::jsonb
			WHERE id=$1::uuid`, id, host, dtype, vendor, string(metaBytes)); err != nil {
			return audit.Entry{}, err
		}
		return audit.Entry{
			Action: "network.device_patch", ObjectType: "network_device", ObjectID: id,
			Details: map[string]any{"hostname": host, "device_type": dtype, "vendor": vendor},
		}, nil
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "id": id})
}
