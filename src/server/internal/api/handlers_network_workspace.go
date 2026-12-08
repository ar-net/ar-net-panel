package api

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
)

// handleNetworkSiteWorkspace returns aggregate packs for a site selection
// (Agents / Hardware / History / Security) — nVision-style workspace tabs.
func (s *Server) handleNetworkSiteWorkspace(w http.ResponseWriter, r *http.Request) {
	siteID := chi.URLParam(r, "id")
	if !reUUID.MatchString(siteID) {
		writeErr(w, 404, "not_found", "Nie znaleziono lokalizacji.")
		return
	}
	if !s.requireSite(w, r, siteID) {
		return
	}
	var name string
	var cidrs []string
	var tenantID, branchID string
	err := s.Store.DB.QueryRow(r.Context(), `
		SELECT name, cidrs, COALESCE(tenant_id::text,''), COALESCE(branch_id::text,'')
		FROM network_sites WHERE id=$1::uuid`, siteID).Scan(&name, &cidrs, &tenantID, &branchID)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}

	// Devices on this site.
	drows, err := s.Store.DB.Query(r.Context(), `
		SELECT d.id::text, host(d.ip), COALESCE(d.hostname,''), d.device_type, d.status,
		       d.last_seen_at, COALESCE(d.meta->>'linked_agent_id','')
		FROM network_devices d WHERE d.site_id=$1::uuid
		ORDER BY d.ip LIMIT 4000`, siteID)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer drows.Close()
	var devices []map[string]any
	linkedAgents := map[string]struct{}{}
	for drows.Next() {
		var id, ip, host, dtype, status, linked string
		var last *time.Time
		if err := drows.Scan(&id, &ip, &host, &dtype, &status, &last, &linked); err != nil {
			s.internalErr(w, r, err)
			return
		}
		devices = append(devices, map[string]any{
			"id": id, "ip": ip, "hostname": host, "device_type": dtype, "status": status,
			"last_seen_at": last, "agent_id": linked,
		})
		if reUUID.MatchString(linked) {
			linkedAgents[linked] = struct{}{}
		}
	}
	if devices == nil {
		devices = []map[string]any{}
	}

	agents, aerr := s.Store.ListAgents(r.Context(), tenantID, branchID)
	if aerr != nil {
		s.internalErr(w, r, aerr)
		return
	}
	cidrNets := parseSiteCIDRs(cidrs)
	var siteAgents []map[string]any
	agentIDs := []string{}
	for _, a := range agents {
		if a.Status == "revoked" {
			continue
		}
		_, linked := linkedAgents[a.ID]
		inCIDR := ipInCIDRs(a.LastIP, cidrNets)
		if !linked && !inCIDR {
			continue
		}
		node := map[string]any{
			"id": a.ID, "hostname": a.Hostname, "ip": a.LastIP, "os": a.OS,
			"agent_version": a.AgentVersion, "status": a.Status, "online": a.Online,
			"client": a.Client, "branch": a.Branch,
			"match": map[string]any{"linked_device": linked, "in_cidr": inCIDR},
		}
		siteAgents = append(siteAgents, node)
		agentIDs = append(agentIDs, a.ID)
	}
	if siteAgents == nil {
		siteAgents = []map[string]any{}
	}

	invByAgent := map[string][]byte{}
	if len(agentIDs) > 0 {
		if irows, ierr := s.Store.DB.Query(r.Context(), `
			SELECT DISTINCT ON (ai.agent_id) ai.agent_id::text, COALESCE(ai.data, '{}'::jsonb)
			FROM agent_inventory ai
			WHERE ai.agent_id = ANY($1::uuid[])
			ORDER BY ai.agent_id, ai.collected_at DESC`, agentIDs); ierr == nil {
			defer irows.Close()
			for irows.Next() {
				var aid string
				var raw []byte
				if irows.Scan(&aid, &raw) == nil {
					invByAgent[aid] = raw
				}
			}
		}
	}

	var hardware []map[string]any
	var securityBL []map[string]any
	var securityFW []map[string]any
	for _, a := range siteAgents {
		aid, _ := a["id"].(string)
		host, _ := a["hostname"].(string)
		raw := invByAgent[aid]
		hw := map[string]any{"agent_id": aid, "hostname": host, "cpu": "—", "ram_gb": nil, "disk_gb": nil}
		if len(raw) > 0 {
			var inv map[string]any
			_ = json.Unmarshal(raw, &inv)
			if sys, ok := inv["system"].(map[string]any); ok {
				if v := strings.TrimSpace(fmt.Sprint(sys["cpu"])); v != "" && v != "<nil>" {
					hw["cpu"] = v
				}
				if v := strings.TrimSpace(fmt.Sprint(sys["processor"])); hw["cpu"] == "—" && v != "" && v != "<nil>" {
					hw["cpu"] = v
				}
			}
			if mem, ok := inv["memory"].(map[string]any); ok {
				hw["ram_gb"] = coalesceNum(mem["total_gb"], mem["total_gb"])
			}
			if disks, ok := inv["disks"].([]any); ok && len(disks) > 0 {
				if d0, ok := disks[0].(map[string]any); ok {
					hw["disk_gb"] = coalesceNum(d0["size_gb"], d0["total_gb"])
				}
			}
			hasData, anyOn, anyOff := inventoryBitLockerFlags(raw)
			bl := "brak danych"
			if hasData {
				switch {
				case anyOff && anyOn:
					bl = "częściowo"
				case anyOff:
					bl = "wyłączony"
				case anyOn:
					bl = "włączony"
				}
			}
			securityBL = append(securityBL, map[string]any{"agent_id": aid, "hostname": host, "bitlocker": bl})
			if sec, _ := inv["security"].(map[string]any); sec != nil {
				if fw, _ := sec["firewall"].(map[string]any); fw != nil {
					en := fw["enabled"]
					securityFW = append(securityFW, map[string]any{"agent_id": aid, "hostname": host, "firewall": en})
				}
			}
		} else {
			securityBL = append(securityBL, map[string]any{"agent_id": aid, "hostname": host, "bitlocker": "brak danych"})
		}
		hardware = append(hardware, hw)
	}
	if hardware == nil {
		hardware = []map[string]any{}
	}
	if securityBL == nil {
		securityBL = []map[string]any{}
	}
	if securityFW == nil {
		securityFW = []map[string]any{}
	}

	// Recent check results for site devices.
	var history []map[string]any
	hrows, herr := s.Store.DB.Query(r.Context(), `
		SELECT r.observed_at, c.kind, COALESCE(c.name,''), host(d.ip), COALESCE(d.hostname,''),
		       r.ok, COALESCE(r.latency_ms,0), COALESCE(r.message,'')
		FROM network_check_results r
		JOIN network_checks c ON c.id = r.check_id
		JOIN network_devices d ON d.id = c.device_id
		WHERE d.site_id=$1::uuid AND r.observed_at > now() - interval '7 days'
		ORDER BY r.observed_at DESC
		LIMIT 200`, siteID)
	if herr == nil {
		defer hrows.Close()
		for hrows.Next() {
			var at time.Time
			var kind, cname, ip, host, msg string
			var ok bool
			var lat float64
			if hrows.Scan(&at, &kind, &cname, &ip, &host, &ok, &lat, &msg) != nil {
				continue
			}
			history = append(history, map[string]any{
				"observed_at": at, "kind": kind, "check": cname, "ip": ip, "hostname": host,
				"ok": ok, "latency_ms": lat, "message": msg,
			})
		}
	}
	if history == nil {
		history = []map[string]any{}
	}

	var alerts []map[string]any
	arows, aerr2 := s.Store.DB.Query(r.Context(), `
		SELECT id::text, created_at, severity, title, status
		FROM network_alerts WHERE site_id=$1::uuid
		ORDER BY created_at DESC LIMIT 100`, siteID)
	if aerr2 == nil {
		defer arows.Close()
		for arows.Next() {
			var id, sev, title, st string
			var created time.Time
			if arows.Scan(&id, &created, &sev, &title, &st) != nil {
				continue
			}
			alerts = append(alerts, map[string]any{
				"id": id, "created_at": created, "severity": sev, "title": title, "status": st,
			})
		}
	}
	if alerts == nil {
		alerts = []map[string]any{}
	}

	writeJSON(w, 200, map[string]any{
		"site": map[string]any{
			"id": siteID, "name": name, "cidrs": cidrs,
			"tenant_id": tenantID, "branch_id": branchID,
		},
		"devices": devices,
		"agents":  siteAgents,
		"hardware": hardware,
		"history": history,
		"security": map[string]any{
			"bitlocker": securityBL,
			"firewall":  securityFW,
			"alerts":    alerts,
		},
		"counts": map[string]any{
			"devices": len(devices), "agents": len(siteAgents),
			"history": len(history), "alerts": len(alerts),
		},
	})
}

func parseSiteCIDRs(cidrs []string) []*net.IPNet {
	var out []*net.IPNet
	for _, c := range cidrs {
		_, n, err := net.ParseCIDR(strings.TrimSpace(c))
		if err == nil && n != nil {
			out = append(out, n)
		}
	}
	return out
}

func ipInCIDRs(ipStr string, nets []*net.IPNet) bool {
	ip := net.ParseIP(strings.TrimSpace(ipStr))
	if ip == nil || len(nets) == 0 {
		return false
	}
	for _, n := range nets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

func coalesceNum(vals ...any) any {
	for _, v := range vals {
		if v == nil {
			continue
		}
		switch t := v.(type) {
		case float64:
			return t
		case int:
			return float64(t)
		case json.Number:
			f, err := t.Float64()
			if err == nil {
				return f
			}
		default:
			s := strings.TrimSpace(fmt.Sprint(v))
			if s == "" || s == "<nil>" {
				continue
			}
			var f float64
			if _, err := fmt.Sscanf(s, "%f", &f); err == nil {
				return f
			}
		}
	}
	return nil
}
