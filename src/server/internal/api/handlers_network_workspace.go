package api

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"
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
	deviceIDs := []string{}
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
		deviceIDs = append(deviceIDs, id)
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
	agentIDs := []string{}
	var siteAgents []map[string]any
	for _, a := range agents {
		if a.Status == "revoked" {
			continue
		}
		_, linked := linkedAgents[a.ID]
		inCIDR := ipInCIDRs(a.LastIP, cidrNets)
		if !linked && !inCIDR {
			continue
		}
		siteAgents = append(siteAgents, map[string]any{
			"id": a.ID, "hostname": a.Hostname, "ip": a.LastIP, "os": a.OS,
			"agent_version": a.AgentVersion, "status": a.Status, "online": a.Online,
			"client": a.Client, "branch": a.Branch,
			"match": map[string]any{"linked_device": linked, "in_cidr": inCIDR},
		})
		agentIDs = append(agentIDs, a.ID)
	}
	pack, err := s.buildWorkspacePack(r.Context(), deviceIDs, agentIDs, siteAgents, siteID)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{
		"site": map[string]any{
			"id": siteID, "name": name, "cidrs": cidrs,
			"tenant_id": tenantID, "branch_id": branchID,
		},
		"devices":  devices,
		"agents":   pack.Agents,
		"hardware": pack.Hardware,
		"history":  pack.History,
		"security": pack.Security,
		"counts": map[string]any{
			"devices": len(devices), "agents": len(pack.Agents),
			"history": len(pack.History), "alerts": pack.AlertCount,
		},
	})
}

// handleNetworkMapWorkspace returns the same Agenty/Sprzęt/Historia/Bezpieczeństwo packs
// scoped to a user/smart map selection.
func (s *Server) handleNetworkMapWorkspace(w http.ResponseWriter, r *http.Request) {
	mapID := chi.URLParam(r, "id")
	if !reUUID.MatchString(mapID) {
		writeErr(w, 404, "not_found", "Nie znaleziono mapy.")
		return
	}
	tid, bid := requestScope(r)
	var name, kind, owner, branch string
	var filter []byte
	err := s.Store.DB.QueryRow(r.Context(), `
		SELECT m.name, m.kind, m.tenant_id::text, COALESCE(m.branch_id::text,''), m.filter_jsonb
		FROM network_maps m
		WHERE m.id=$1::uuid AND ($2='' OR m.tenant_id=$2::uuid)
		  AND ($3='' OR m.branch_id IS NULL OR m.branch_id=$3::uuid)`, mapID, tid, bid).
		Scan(&name, &kind, &owner, &branch, &filter)
	if err == pgx.ErrNoRows {
		writeErr(w, 404, "not_found", "Nie znaleziono mapy.")
		return
	}
	if err != nil {
		s.internalErr(w, r, err)
		return
	}

	var filt map[string]any
	_ = json.Unmarshal(filter, &filt)
	if filt == nil {
		filt = map[string]any{}
	}
	source, _ := filt["source"].(string)
	source = strings.ToLower(strings.TrimSpace(source))
	appMatch, _ := filt["app_match"].(string)
	if appMatch == "" {
		if v, ok := filt["software"].(string); ok {
			appMatch = strings.TrimSpace(v)
		}
	}

	deviceIDs, devices, err := s.mapWorkspaceDevices(r.Context(), mapID, owner, branch, kind, source)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	agentRows, agentIDs, err := s.mapWorkspaceAgents(r.Context(), owner, branch, kind, source, appMatch, devices)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	pack, err := s.buildWorkspacePack(r.Context(), deviceIDs, agentIDs, agentRows, "")
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{
		"map": map[string]any{
			"id": mapID, "name": name, "kind": kind, "source": source,
			"tenant_id": owner, "branch_id": branch,
		},
		"devices":  devices,
		"agents":   pack.Agents,
		"hardware": pack.Hardware,
		"history":  pack.History,
		"security": pack.Security,
		"counts": map[string]any{
			"devices": len(devices), "agents": len(pack.Agents),
			"history": len(pack.History), "alerts": pack.AlertCount,
		},
	})
}

func (s *Server) mapWorkspaceDevices(ctx context.Context, mapID, owner, branch, kind, source string) ([]string, []map[string]any, error) {
	var q string
	var args []any
	switch {
	case kind == "smart" && (source == "missing_agent" || source == "no_agent"):
		q = `
			SELECT d.id::text, host(d.ip), COALESCE(d.hostname,''), d.device_type, d.status,
			       d.last_seen_at, COALESCE(d.meta->>'linked_agent_id','')
			FROM network_devices d
			JOIN network_sites ns ON ns.id = d.site_id
			WHERE ($1='' OR ns.tenant_id=$1::uuid)
			  AND ($2='' OR ns.branch_id=$2::uuid OR ns.branch_id IS NULL)
			ORDER BY d.ip LIMIT 4000`
		args = []any{owner, branch}
	case kind == "smart" && (source == "importance" || source == "critical_important" || source == "wazne"):
		q = `
			SELECT d.id::text, host(d.ip), COALESCE(d.hostname,''), d.device_type, d.status,
			       d.last_seen_at, COALESCE(d.meta->>'linked_agent_id','')
			FROM network_devices d
			JOIN network_sites ns ON ns.id = d.site_id
			WHERE ($1='' OR ns.tenant_id=$1::uuid)
			  AND ($2='' OR ns.branch_id=$2::uuid OR ns.branch_id IS NULL)
			  AND lower(COALESCE(d.meta->>'importance','')) IN ('critical','important')
			ORDER BY d.ip LIMIT 4000`
		args = []any{owner, branch}
	default:
		q = `
			SELECT d.id::text, host(d.ip), COALESCE(d.hostname,''), d.device_type, d.status,
			       d.last_seen_at, COALESCE(d.meta->>'linked_agent_id','')
			FROM network_map_members mm
			JOIN network_devices d ON d.id = mm.device_id
			WHERE mm.map_id=$1::uuid
			ORDER BY d.ip LIMIT 4000`
		args = []any{mapID}
	}
	rows, err := s.Store.DB.Query(ctx, q, args...)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	var devices []map[string]any
	var ids []string
	for rows.Next() {
		var id, ip, host, dtype, status, linked string
		var last *time.Time
		if err := rows.Scan(&id, &ip, &host, &dtype, &status, &last, &linked); err != nil {
			return nil, nil, err
		}
		ids = append(ids, id)
		devices = append(devices, map[string]any{
			"id": id, "ip": ip, "hostname": host, "device_type": dtype, "status": status,
			"last_seen_at": last, "agent_id": linked,
		})
	}
	if devices == nil {
		devices = []map[string]any{}
	}
	return ids, devices, nil
}

func (s *Server) mapWorkspaceAgents(ctx context.Context, owner, branch, kind, source, appMatch string, devices []map[string]any) ([]map[string]any, []string, error) {
	linked := map[string]struct{}{}
	for _, d := range devices {
		if aid, _ := d["agent_id"].(string); reUUID.MatchString(aid) {
			linked[aid] = struct{}{}
		}
	}
	includeAgents := kind == "smart" && (source == "agents" || source == "connected_agents")
	inventorySmart := kind == "smart" && (source == "bitlocker_off" || source == "bitlocker_on" || source == "bitlocker" ||
		source == "software" || source == "app_version")

	list, err := s.Store.ListAgents(ctx, owner, branch)
	if err != nil {
		return nil, nil, err
	}

	invByAgent := map[string][]byte{}
	if inventorySmart {
		if irows, ierr := s.Store.DB.Query(ctx, `
			SELECT DISTINCT ON (ai.agent_id) ai.agent_id::text, COALESCE(ai.data, '{}'::jsonb)
			FROM agent_inventory ai
			JOIN agents a ON a.id = ai.agent_id
			WHERE a.status <> 'revoked'
			  AND ($1='' OR a.tenant_id=$1::uuid)
			  AND ($2='' OR a.branch_id=$2::uuid)
			ORDER BY ai.agent_id, ai.collected_at DESC`, owner, branch); ierr == nil {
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

	type storeAgentLite struct {
		id, hostname, ip, os, version, status, client, branch string
		online, linked, filtered                              bool
	}
	var out []map[string]any
	var ids []string
	seen := map[string]struct{}{}
	add := func(a storeAgentLite) {
		if _, ok := seen[a.id]; ok {
			return
		}
		seen[a.id] = struct{}{}
		ids = append(ids, a.id)
		out = append(out, map[string]any{
			"id": a.id, "hostname": a.hostname, "ip": a.ip, "os": a.os,
			"agent_version": a.version, "status": a.status, "online": a.online,
			"client": a.client, "branch": a.branch,
			"match": map[string]any{"linked_device": a.linked, "map_filter": a.filtered},
		})
	}

	for _, a := range list {
		if a.Status == "revoked" {
			continue
		}
		_, isLinked := linked[a.ID]
		lite := storeAgentLite{
			id: a.ID, hostname: a.Hostname, ip: a.LastIP, os: a.OS,
			version: a.AgentVersion, status: a.Status, online: a.Online,
			client: a.Client, branch: a.Branch, linked: isLinked,
		}
		if includeAgents {
			if source == "connected_agents" && !a.Online {
				continue
			}
			if source == "agents" && !a.Online && a.Status != "active" {
				continue
			}
			lite.filtered = true
			add(lite)
			continue
		}
		if inventorySmart {
			invRaw := invByAgent[a.ID]
			if len(invRaw) == 0 {
				invRaw = []byte("{}")
			}
			keep := false
			switch source {
			case "bitlocker_off":
				has, _, anyOff := inventoryBitLockerFlags(invRaw)
				keep = has && anyOff
			case "bitlocker_on":
				has, anyOn, _ := inventoryBitLockerFlags(invRaw)
				keep = has && anyOn
			case "bitlocker":
				has, _, _ := inventoryBitLockerFlags(invRaw)
				keep = has
			case "software", "app_version":
				keep = inventoryHasApp(invRaw, appMatch)
			}
			if keep {
				lite.filtered = true
				add(lite)
			}
			continue
		}
		if isLinked {
			add(lite)
		}
	}
	if out == nil {
		out = []map[string]any{}
	}
	return out, ids, nil
}

func inventoryHasApp(invRaw []byte, match string) bool {
	match = strings.ToLower(strings.TrimSpace(match))
	if match == "" || len(invRaw) == 0 {
		return false
	}
	var inv map[string]any
	if json.Unmarshal(invRaw, &inv) != nil || inv == nil {
		return false
	}
	apps, _ := inv["software"].([]any)
	if apps == nil {
		if soft, _ := inv["apps"].([]any); soft != nil {
			apps = soft
		}
	}
	for _, raw := range apps {
		m, _ := raw.(map[string]any)
		if m == nil {
			continue
		}
		name := strings.ToLower(strings.TrimSpace(fmt.Sprint(m["name"])))
		if name == "" {
			name = strings.ToLower(strings.TrimSpace(fmt.Sprint(m["display_name"])))
		}
		if name != "" && strings.Contains(name, match) {
			return true
		}
	}
	return false
}

type workspacePack struct {
	Agents     []map[string]any
	Hardware   []map[string]any
	History    []map[string]any
	Security   map[string]any
	AlertCount int
}

func (s *Server) buildWorkspacePack(ctx context.Context, deviceIDs, agentIDs []string, agentRows []map[string]any, siteIDForAlerts string) (*workspacePack, error) {
	if agentRows == nil {
		agentRows = []map[string]any{}
	}
	invByAgent := map[string][]byte{}
	if len(agentIDs) > 0 {
		if irows, ierr := s.Store.DB.Query(ctx, `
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
	var securityAV []map[string]any
	for _, a := range agentRows {
		aid, _ := a["id"].(string)
		host, _ := a["hostname"].(string)
		raw := invByAgent[aid]
		hw := map[string]any{"agent_id": aid, "hostname": host, "cpu": "—", "ram_gb": nil, "disk_gb": nil}
		if len(raw) > 0 {
			var inv map[string]any
			_ = json.Unmarshal(raw, &inv)
			fillWorkspaceHardware(hw, inv)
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
					securityFW = append(securityFW, map[string]any{"agent_id": aid, "hostname": host, "firewall": firewallEnabledLabel(fw)})
				}
				securityAV = append(securityAV, map[string]any{
					"agent_id": aid, "hostname": host, "antivirus": antivirusSummary(sec["antivirus"]),
				})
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
	if securityAV == nil {
		securityAV = []map[string]any{}
	}

	var history []map[string]any
	if len(deviceIDs) > 0 {
		hrows, herr := s.Store.DB.Query(ctx, `
			SELECT r.observed_at, c.kind, COALESCE(c.name,''), host(d.ip), COALESCE(d.hostname,''),
			       r.ok, COALESCE(r.latency_ms,0), COALESCE(r.message,'')
			FROM network_check_results r
			JOIN network_checks c ON c.id = r.check_id
			JOIN network_devices d ON d.id = c.device_id
			WHERE d.id = ANY($1::uuid[]) AND r.observed_at > now() - interval '7 days'
			ORDER BY r.observed_at DESC
			LIMIT 200`, deviceIDs)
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
	}
	if history == nil {
		history = []map[string]any{}
	}

	var alerts []map[string]any
	if siteIDForAlerts != "" {
		arows, aerr2 := s.Store.DB.Query(ctx, `
			SELECT id::text, created_at, severity, title, status
			FROM network_alerts WHERE site_id=$1::uuid
			ORDER BY created_at DESC LIMIT 100`, siteIDForAlerts)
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
	} else if len(deviceIDs) > 0 {
		arows, aerr2 := s.Store.DB.Query(ctx, `
			SELECT id::text, created_at, severity, title, status
			FROM network_alerts
			WHERE device_id = ANY($1::uuid[]) OR site_id IN (
				SELECT DISTINCT site_id FROM network_devices WHERE id = ANY($1::uuid[])
			)
			ORDER BY created_at DESC LIMIT 100`, deviceIDs)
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
	}
	if alerts == nil {
		alerts = []map[string]any{}
	}

	return &workspacePack{
		Agents:   agentRows,
		Hardware: hardware,
		History:  history,
		Security: map[string]any{
			"bitlocker": securityBL,
			"firewall":  securityFW,
			"antivirus": securityAV,
			"alerts":    alerts,
		},
		AlertCount: len(alerts),
	}, nil
}

// fillWorkspaceHardware maps agent inventory (0.10+/0.13.x) into rollup CPU/RAM/disk fields.
func fillWorkspaceHardware(hw map[string]any, inv map[string]any) {
	if hw == nil || inv == nil {
		return
	}
	if v := strings.TrimSpace(fmt.Sprint(inv["cpu_model"])); v != "" && v != "<nil>" {
		hw["cpu"] = v
	}
	if hwObj, ok := inv["hardware"].(map[string]any); ok {
		switch cpu := hwObj["cpu"].(type) {
		case map[string]any:
			if v := strings.TrimSpace(fmt.Sprint(cpu["name"])); hw["cpu"] == "—" && v != "" && v != "<nil>" {
				hw["cpu"] = v
			}
			if hw["cpu"] == "—" {
				if v := strings.TrimSpace(fmt.Sprint(cpu["model"])); v != "" && v != "<nil>" {
					hw["cpu"] = v
				}
			}
		case string:
			if hw["cpu"] == "—" && strings.TrimSpace(cpu) != "" {
				hw["cpu"] = strings.TrimSpace(cpu)
			}
		}
		if mods, ok := hwObj["memory_modules"].([]any); ok && len(mods) > 0 {
			var sum float64
			var n int
			for _, m := range mods {
				mm, ok := m.(map[string]any)
				if !ok {
					continue
				}
				if gb := coalesceNum(mm["size_gb"], mm["capacity_gb"]); gb != nil {
					sum += gb.(float64)
					n++
				}
			}
			if n > 0 {
				hw["ram_gb"] = math.Round(sum*10) / 10
			}
		}
		if hw["ram_gb"] == nil {
			hw["ram_gb"] = coalesceNum(hwObj["ram_gb"], hwObj["memory_gb"])
		}
	}
	if hw["cpu"] == "—" {
		if sys, ok := inv["system"].(map[string]any); ok {
			if v := strings.TrimSpace(fmt.Sprint(sys["cpu"])); v != "" && v != "<nil>" {
				hw["cpu"] = v
			}
			if v := strings.TrimSpace(fmt.Sprint(sys["processor"])); hw["cpu"] == "—" && v != "" && v != "<nil>" {
				hw["cpu"] = v
			}
		}
	}
	if hw["ram_gb"] == nil {
		if mem, ok := inv["memory"].(map[string]any); ok {
			hw["ram_gb"] = coalesceNum(mem["total_gb"], mem["size_gb"])
		}
	}
	if hw["ram_gb"] == nil {
		if mb := coalesceNum(inv["memory_mb"]); mb != nil {
			hw["ram_gb"] = math.Round(mb.(float64)/1024*10) / 10
		}
	}
	if disks, ok := inv["disks"].([]any); ok && len(disks) > 0 {
		var sum float64
		var n int
		for _, d := range disks {
			dm, ok := d.(map[string]any)
			if !ok {
				continue
			}
			if gb := coalesceNum(dm["size_gb"], dm["total_gb"]); gb != nil {
				sum += gb.(float64)
				n++
			}
		}
		if n > 0 {
			hw["disk_gb"] = math.Round(sum*10) / 10
		}
	}
}

func firewallEnabledLabel(fw map[string]any) any {
	if fw == nil {
		return nil
	}
	if v, ok := fw["enabled"]; ok && v != nil {
		switch t := v.(type) {
		case bool:
			return t
		case map[string]any:
			// domain/private/public profile map
			on, off := 0, 0
			for _, p := range []string{"domain", "private", "public"} {
				switch x := t[p].(type) {
				case bool:
					if x {
						on++
					} else {
						off++
					}
				}
			}
			if on > 0 && off == 0 {
				return true
			}
			if off > 0 && on == 0 {
				return false
			}
			if on > 0 && off > 0 {
				return "częściowo"
			}
		}
		return v
	}
	return nil
}

func antivirusSummary(v any) string {
	arr, ok := v.([]any)
	if !ok || len(arr) == 0 {
		return "brak danych"
	}
	names := make([]string, 0, 3)
	for _, it := range arr {
		m, ok := it.(map[string]any)
		if !ok {
			continue
		}
		name := strings.TrimSpace(fmt.Sprint(m["name"]))
		if name == "" || name == "<nil>" {
			name = strings.TrimSpace(fmt.Sprint(m["display_name"]))
		}
		if name == "" || name == "<nil>" {
			continue
		}
		names = append(names, name)
		if len(names) >= 3 {
			break
		}
	}
	if len(names) == 0 {
		return "brak danych"
	}
	return strings.Join(names, ", ")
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
