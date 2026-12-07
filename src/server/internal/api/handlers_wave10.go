package api

// handlers_wave10.go — Wave 10 helpers: port traffic rates + SNMP trap → alert rules.

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/ar-net/ar-net-panel/server/internal/notify"
)

type portTrafficSample struct {
	InOctets  int64
	OutOctets int64
	At        time.Time
	IfSpeed   *int64
	IfName    string
}

// attachPortTrafficRates enriches port_map rows with latest SNMP counter rates (bps).
func (s *Server) attachPortTrafficRates(ctx context.Context, list []map[string]any) {
	if len(list) == 0 {
		return
	}
	deviceIDs := map[string]struct{}{}
	for _, row := range list {
		if id, _ := row["device_id"].(string); id != "" {
			deviceIDs[id] = struct{}{}
		}
	}
	for did := range deviceIDs {
		rows, err := s.Store.DB.Query(ctx, `
			SELECT if_index, COALESCE(if_name,''), if_speed, in_octets, out_octets, sampled_at
			FROM (
			  SELECT if_index, if_name, if_speed, in_octets, out_octets, sampled_at,
			         row_number() OVER (PARTITION BY if_index ORDER BY sampled_at DESC) AS rn
			  FROM snmp_interface_counters
			  WHERE device_id=$1::uuid AND sampled_at > now() - interval '6 hours'
			) t WHERE rn <= 2
			ORDER BY if_index, sampled_at ASC`, did)
		if err != nil {
			continue
		}
		byIF := map[int][]portTrafficSample{}
		for rows.Next() {
			var idx int
			var name string
			var speed *int64
			var inO, outO int64
			var at time.Time
			if rows.Scan(&idx, &name, &speed, &inO, &outO, &at) != nil {
				continue
			}
			byIF[idx] = append(byIF[idx], portTrafficSample{
				InOctets: inO, OutOctets: outO, At: at, IfSpeed: speed, IfName: name,
			})
		}
		rows.Close()

		rates := map[int]map[string]any{}
		for idx, samples := range byIF {
			if len(samples) == 0 {
				continue
			}
			last := samples[len(samples)-1]
			entry := map[string]any{
				"sampled_at": last.At, "in_octets": last.InOctets, "out_octets": last.OutOctets,
			}
			if last.IfSpeed != nil {
				entry["if_speed"] = *last.IfSpeed
			}
			if len(samples) >= 2 {
				prev := samples[len(samples)-2]
				sec := last.At.Sub(prev.At).Seconds()
				if sec > 0 {
					din := float64(last.InOctets-prev.InOctets) * 8 / sec
					dout := float64(last.OutOctets-prev.OutOctets) * 8 / sec
					if din < 0 {
						din = 0
					}
					if dout < 0 {
						dout = 0
					}
					entry["in_bps"] = din
					entry["out_bps"] = dout
					entry["in_mbps"] = din / 1e6
					entry["out_mbps"] = dout / 1e6
				}
			}
			rates[idx] = entry
		}

		for _, row := range list {
			rid, _ := row["device_id"].(string)
			if rid != did {
				continue
			}
			idx, _ := row["if_index"].(int)
			if tr, ok := rates[idx]; ok {
				row["traffic"] = tr
			}
		}
	}
}

// matchSNMPTrapAlerts fires alert_rules with event_type=snmp_trap (OID prefix filtered in dispatch).
func (s *Server) matchSNMPTrapAlerts(ctx context.Context, tenantID, sourceIP, oid string, payload map[string]any) {
	oid = strings.TrimSpace(oid)
	title := "SNMP trap"
	if oid != "" {
		title = "SNMP trap " + oid
	}
	det := map[string]any{"oid": oid, "source_ip": sourceIP}
	if payload != nil {
		det["payload"] = payload
	}
	if s.Notify != nil {
		s.Notify.Send(ctx, notify.Event{
			Type: "snmp_trap", Severity: "warning", Title: title, TenantID: tenantID,
			Details: det, At: time.Now().UTC(),
		})
	}
	s.dispatchAlertRules(ctx, "snmp_trap", tenantID, "warning", title, det)
}

// handleNetworkPortMapTraffic returns latest traffic for mapped ports (optional device_id).
func (s *Server) handleNetworkPortMapTraffic(w http.ResponseWriter, r *http.Request) {
	deviceID := strings.TrimSpace(r.URL.Query().Get("device_id"))
	tid, bid := requestScope(r)
	q := `
		SELECT p.id::text, COALESCE(p.device_id::text,''), p.if_index, COALESCE(p.if_name,''),
		       COALESCE(NULLIF(d.hostname,''), host(d.ip), '')
		FROM network_port_maps p
		JOIN network_devices d ON d.id=p.device_id
		JOIN network_sites s ON s.id=d.site_id
		WHERE ($1='' OR s.tenant_id=$1::uuid)
		  AND ($2='' OR s.branch_id=$2::uuid)
		  AND ($3='' OR p.device_id=$3::uuid)
		ORDER BY d.hostname, p.if_index
		LIMIT 2000`
	rows, err := s.Store.DB.Query(r.Context(), q, tid, bid, deviceID)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()
	var list []map[string]any
	for rows.Next() {
		var id, did, ifName, dname string
		var idx int
		if rows.Scan(&id, &did, &idx, &ifName, &dname) != nil {
			continue
		}
		list = append(list, map[string]any{
			"id": id, "device_id": did, "if_index": idx, "if_name": ifName, "device_name": dname,
		})
	}
	s.attachPortTrafficRates(r.Context(), list)
	writeJSON(w, 200, map[string]any{"ports": nz(list), "count": len(list)})
}

