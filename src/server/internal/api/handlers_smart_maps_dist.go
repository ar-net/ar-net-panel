package api

// handlers_smart_maps_dist.go — smart map detail (devices + connected agents),
// device display naming helpers, and MSI distribution task aggregation.
// Kept separate from wave2 handlers to avoid merge conflicts.

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"

	"github.com/ar-net/ar-net-panel/server/internal/audit"
	"github.com/ar-net/ar-net-panel/server/internal/store"
)

func looksLikeIP(s string) bool {
	s = strings.TrimSpace(s)
	if s == "" {
		return false
	}
	return net.ParseIP(s) != nil
}

// preferDeviceName returns nVision-style primary label: hostname/DNS over bare IP.
func preferDeviceName(hostname, ip, agentHostname string) string {
	h := strings.TrimSpace(hostname)
	ah := strings.TrimSpace(agentHostname)
	ip = strings.TrimSpace(ip)
	if ah != "" && !looksLikeIP(ah) {
		// Prefer agent hostname when device hostname missing or is just IP/gateway placeholder.
		if h == "" || looksLikeIP(h) || strings.EqualFold(h, "gateway") {
			return ah
		}
	}
	if h != "" && !looksLikeIP(h) {
		return h
	}
	if ah != "" {
		return ah
	}
	if h != "" {
		return h
	}
	return ip
}

func classifyDeviceGroup(deviceType, hostname, vendor, sysdescr string) string {
	blob := strings.ToLower(strings.Join([]string{deviceType, hostname, vendor, sysdescr}, " "))
	switch {
	case strings.Contains(blob, "firewall") || strings.Contains(blob, "forti") ||
		strings.Contains(blob, "pfsense") || strings.Contains(blob, "opnsense") ||
		strings.Contains(blob, "palo alto"):
		return "Firewall"
	case deviceType == "router" || strings.Contains(blob, "router") ||
		(strings.Contains(blob, "gateway") && !strings.Contains(blob, "windows")):
		return "Router"
	case strings.Contains(blob, "nas") || strings.Contains(blob, "synology") ||
		strings.Contains(blob, "qnap") || strings.Contains(blob, "true nas") ||
		strings.Contains(blob, "netapp") || strings.Contains(blob, "storage"):
		return "NAS"
	case deviceType == "switch" || strings.Contains(blob, "switch") || strings.Contains(blob, "catalyst") ||
		strings.Contains(blob, "procurve") || strings.Contains(blob, "nx-os"):
		return "Switch"
	case deviceType == "printer" || strings.Contains(blob, "printer") || strings.Contains(blob, "mfp") ||
		strings.Contains(blob, "laserjet") || strings.Contains(blob, "officejet") || strings.Contains(blob, "jetdirect") ||
		strings.Contains(blob, "kyocera") || strings.Contains(blob, "xerox") || strings.Contains(blob, "ricoh") ||
		strings.Contains(blob, "brother") || strings.Contains(blob, "lexmark") || strings.Contains(blob, "canon") ||
		strings.Contains(blob, "epson"):
		return "Printer"
	case deviceType == "ap" || strings.Contains(blob, "access point") || strings.Contains(blob, "aironet") ||
		strings.Contains(blob, "unifi") || strings.Contains(blob, "wifi ap") || strings.Contains(blob, "wireless ap"):
		return "AP"
	case deviceType == "camera" || strings.Contains(blob, "ip camera") || strings.Contains(blob, "hikvision") ||
		strings.Contains(blob, "dahua") || strings.Contains(blob, "onvif") || strings.Contains(blob, "axis"):
		return "Camera"
	case deviceType == "ups" || strings.Contains(blob, "smart-ups") ||
		(strings.Contains(blob, "ups") && !strings.Contains(blob, "windows")):
		return "UPS"
	case strings.Contains(blob, "server") || deviceType == "server":
		return "Server"
	default:
		if deviceType != "" && deviceType != "unknown" && deviceType != "host" {
			return strings.ToUpper(deviceType[:1]) + deviceType[1:]
		}
		return "Host"
	}
}

func classifyOSGroup(os string) string {
	s := strings.ToLower(os)
	switch {
	case strings.Contains(s, "windows 11"):
		return "Windows 11"
	case strings.Contains(s, "windows 10"):
		return "Windows 10"
	case strings.Contains(s, "windows 8"):
		return "Windows 8"
	case strings.Contains(s, "windows 7") || strings.Contains(s, "nt 6.1"):
		return "Windows 7"
	case strings.Contains(s, "windows server 2025"):
		return "Windows Server 2025"
	case strings.Contains(s, "windows server 2022"):
		return "Windows Server 2022"
	case strings.Contains(s, "windows server 2019"):
		return "Windows Server 2019"
	case strings.Contains(s, "windows server 2016"):
		return "Windows Server 2016"
	case strings.Contains(s, "windows server 2012"):
		return "Windows Server 2012"
	case strings.Contains(s, "windows server"):
		return "Windows Server"
	case strings.Contains(s, "windows"):
		return "Windows"
	case strings.Contains(s, "linux") || strings.Contains(s, "ubuntu") || strings.Contains(s, "debian") ||
		strings.Contains(s, "centos") || strings.Contains(s, "rhel"):
		return "Linux"
	case strings.TrimSpace(os) == "":
		return "Nieznany OS"
	default:
		// Keep short caption for rare OSes.
		if len(os) > 40 {
			return strings.TrimSpace(os[:40]) + "…"
		}
		return strings.TrimSpace(os)
	}
}

// attachDeviceLatencies sets last_latency_ms from the best ICMP/PING check (or any check).
func (s *Server) attachDeviceLatencies(r *http.Request, devices []map[string]any) {
	if len(devices) == 0 {
		return
	}
	ids := make([]string, 0, len(devices))
	idx := map[string]int{}
	for i, d := range devices {
		id, _ := d["id"].(string)
		if id == "" {
			continue
		}
		idx[id] = i
		ids = append(ids, id)
	}
	if len(ids) == 0 {
		return
	}
	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT DISTINCT ON (c.device_id)
			c.device_id::text, c.last_latency_ms
		FROM network_checks c
		WHERE c.device_id = ANY($1::uuid[]) AND c.enabled AND c.last_latency_ms IS NOT NULL
		ORDER BY c.device_id,
			CASE WHEN lower(c.kind) IN ('icmp','ping') THEN 0 ELSE 1 END,
			c.last_run_at DESC NULLS LAST`, ids)
	if err != nil {
		return
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		var lat *float64
		if err := rows.Scan(&id, &lat); err != nil || lat == nil {
			continue
		}
		if i, ok := idx[id]; ok {
			devices[i]["last_latency_ms"] = *lat
		}
	}
}

func windowsIconKindFromOS(os string) string {
	s := strings.ToLower(os)
	switch {
	case strings.Contains(s, "windows server 2025"):
		return "winserver2025"
	case strings.Contains(s, "windows server 2022"):
		return "winserver2022"
	case strings.Contains(s, "windows server 2019"):
		return "winserver2019"
	case strings.Contains(s, "windows server 2016"):
		return "winserver2016"
	case strings.Contains(s, "windows server 2012"):
		return "winserver2012"
	case strings.Contains(s, "windows server"):
		return "winserver"
	case strings.Contains(s, "windows 11"):
		return "win11"
	case strings.Contains(s, "windows 10"):
		return "win10"
	case strings.Contains(s, "windows 8"):
		return "win8"
	case strings.Contains(s, "windows 7") || strings.Contains(s, "nt 6.1"):
		return "win7"
	case strings.Contains(s, "windows"):
		return "windows"
	default:
		return ""
	}
}

func deviceIconKind(group, agentOS, deviceType string, hasAgent bool) string {
	os := strings.ToLower(agentOS)
	g := strings.ToLower(group)
	t := strings.ToLower(deviceType)
	if kind := windowsIconKindFromOS(os); kind != "" {
		return kind
	}
	if kind := windowsIconKindFromOS(g); kind != "" {
		return kind
	}
	switch {
	case g == "firewall" || t == "firewall":
		return "firewall"
	case g == "router" || t == "router":
		return "router"
	case g == "nas" || t == "nas":
		return "nas"
	case g == "switch" || t == "switch":
		return "switch"
	case g == "printer" || t == "printer":
		return "printer"
	case g == "ap" || t == "ap":
		return "ap"
	case g == "camera" || t == "camera":
		return "camera"
	case g == "ups" || t == "ups":
		return "ups"
	case g == "linux" || strings.Contains(os, "linux") || strings.Contains(os, "ubuntu") || strings.Contains(os, "debian"):
		return "linux"
	case g == "server" || t == "server":
		return "server"
	case hasAgent:
		return "pc"
	default:
		return "host"
	}
}

func (s *Server) enrichDeviceDisplay(r *http.Request, devices []map[string]any) {
	s.annotateDevicesWithAgents(r, devices)
	for _, d := range devices {
		ip, _ := d["ip"].(string)
		host, _ := d["hostname"].(string)
		agentHost, _ := d["agent_hostname"].(string)
		name := preferDeviceName(host, ip, agentHost)
		d["display_name"] = name
		dtype, _ := d["device_type"].(string)
		vendor, _ := d["vendor"].(string)
		snmp, _ := d["snmp_sysdescr"].(string)
		group := classifyDeviceGroup(dtype, host+" "+name, vendor, snmp)
		agentOS, _ := d["agent_os"].(string)
		hasAgent, _ := d["has_agent"].(bool)
		// Prefer OS group label when an agent is linked and type is generic host.
		if hasAgent && (group == "Host" || dtype == "" || dtype == "unknown" || dtype == "host") {
			if og := classifyOSGroup(agentOS); strings.HasPrefix(og, "Windows") || og == "Linux" {
				group = og
			}
		}
		d["group"] = group
		d["icon_kind"] = deviceIconKind(group, agentOS, dtype, hasAgent)
	}
	s.attachDeviceLatencies(r, devices)
}

// attachAgentLatenciesFromLinkedDevices copies device ICMP latency onto agent nodes
// when Wave 9 correlate stored meta.linked_agent_id (or hostname/IP match in-memory).
func (s *Server) attachAgentLatenciesFromLinkedDevices(r *http.Request, agents, devices []map[string]any) {
	if len(agents) == 0 {
		return
	}
	byAgent := map[string]float64{}
	// Prefer explicit correlate link on device meta.
	ids := make([]string, 0, len(devices))
	for _, d := range devices {
		if id, _ := d["id"].(string); id != "" {
			ids = append(ids, id)
		}
	}
	if len(ids) > 0 {
		rows, err := s.Store.DB.Query(r.Context(), `
			SELECT COALESCE(d.meta->>'linked_agent_id',''),
			       (SELECT c.last_latency_ms FROM network_checks c
			         WHERE c.device_id=d.id AND c.enabled AND c.last_latency_ms IS NOT NULL
			         ORDER BY CASE WHEN lower(c.kind) IN ('icmp','ping') THEN 0 ELSE 1 END,
			                  c.last_run_at DESC NULLS LAST
			         LIMIT 1)
			FROM network_devices d
			WHERE d.id = ANY($1::uuid[])
			  AND COALESCE(d.meta->>'linked_agent_id','') <> ''`, ids)
		if err == nil {
			for rows.Next() {
				var aid string
				var lat *float64
				if rows.Scan(&aid, &lat) == nil && aid != "" && lat != nil {
					byAgent[aid] = *lat
				}
			}
			rows.Close()
		}
	}
	// Fallback: match agent hostname/IP to device already enriched with last_latency_ms.
	for _, d := range devices {
		lat, ok := d["last_latency_ms"].(float64)
		if !ok {
			continue
		}
		if linked, _ := d["agent_id"].(string); linked != "" {
			if _, exists := byAgent[linked]; !exists {
				byAgent[linked] = lat
			}
		}
		dhost, _ := d["hostname"].(string)
		dip, _ := d["ip"].(string)
		for _, a := range agents {
			aid, _ := a["id"].(string)
			if aid == "" {
				continue
			}
			if _, exists := byAgent[aid]; exists {
				continue
			}
			ahost, _ := a["hostname"].(string)
			aip, _ := a["ip"].(string)
			if (dhost != "" && strings.EqualFold(dhost, ahost)) || (dip != "" && dip == aip && aip != "") {
				byAgent[aid] = lat
			}
		}
	}
	for _, a := range agents {
		aid, _ := a["id"].(string)
		if lat, ok := byAgent[aid]; ok {
			a["last_latency_ms"] = lat
		}
	}
}

// handleNetworkMapGet returns one user/smart map with members and optional agents.
// Smart maps with filter.source=agents (or include_agents) get connected-agent nodes
// grouped by OS (Windows 10/11…).
func (s *Server) handleNetworkMapGet(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if !reUUID.MatchString(id) {
		writeErr(w, 404, "not_found", "Nie znaleziono mapy.")
		return
	}
	tid, bid := requestScope(r)
	var name, kind, vis, branch, desc string
	var filter, layout []byte
	var created, updated time.Time
	var owner string
	err := s.Store.DB.QueryRow(r.Context(), `
		SELECT m.id::text, m.tenant_id::text, m.name, m.kind, m.visibility, COALESCE(m.branch_id::text,''),
		       m.description, m.filter_jsonb, m.layout_jsonb, m.created_at, m.updated_at
		FROM network_maps m
		WHERE m.id=$1::uuid AND ($2='' OR m.tenant_id=$2::uuid)
		  AND ($3='' OR m.branch_id IS NULL OR m.branch_id=$3::uuid)`, id, tid, bid).
		Scan(&id, &owner, &name, &kind, &vis, &branch, &desc, &filter, &layout, &created, &updated)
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
	appMatch = strings.TrimSpace(appMatch)
	if appMatch == "" {
		if v, ok := filt["software"].(string); ok {
			appMatch = strings.TrimSpace(v)
		}
	}
	missingAgent := kind == "smart" && (source == "missing_agent" || source == "no_agent")
	importanceSmart := kind == "smart" && (source == "importance" || source == "critical_important" || source == "wazne")
	inventorySmart := kind == "smart" && (source == "bitlocker_off" || source == "bitlocker_on" || source == "bitlocker" ||
		source == "software" || source == "app_version")
	includeAgents := kind == "smart" && (source == "agents" || source == "connected_agents")
	if v, ok := filt["include_agents"].(bool); ok && v {
		includeAgents = true
	}
	if missingAgent || inventorySmart || importanceSmart {
		includeAgents = false
	}
	groupBy, _ := filt["group_by"].(string)
	if groupBy == "" {
		switch {
		case includeAgents:
			groupBy = "os"
		case missingAgent:
			groupBy = "device_type"
		case importanceSmart:
			groupBy = "importance"
		case source == "bitlocker_off" || source == "bitlocker_on" || source == "bitlocker":
			groupBy = "bitlocker"
		case source == "software" || source == "app_version":
			groupBy = "version"
		default:
			groupBy = "device_type"
		}
	}

	var devices []map[string]any
	if missingAgent {
		// Tenant-scoped devices without a linked agent (nVision "Brak agenta").
		drows, err := s.Store.DB.Query(r.Context(), `
			SELECT d.id::text, d.site_id::text, host(d.ip), COALESCE(d.mac::text,''), d.hostname, d.vendor,
			       d.device_type, d.status, d.last_seen_at, d.snmp_sysdescr, COALESCE(ns.name,'')
			FROM network_devices d
			JOIN network_sites ns ON ns.id = d.site_id
			WHERE ($1='' OR ns.tenant_id=$1::uuid)
			  AND ($2='' OR ns.branch_id=$2::uuid OR ns.branch_id IS NULL)
			ORDER BY d.ip
			LIMIT 4000`, owner, branch)
		if err != nil {
			s.internalErr(w, r, err)
			return
		}
		defer drows.Close()
		for drows.Next() {
			var did, site, ip, mac, host, vendor, dtype, status, snmp, siteName string
			var last *time.Time
			if err := drows.Scan(&did, &site, &ip, &mac, &host, &vendor, &dtype, &status, &last, &snmp, &siteName); err != nil {
				s.internalErr(w, r, err)
				return
			}
			devices = append(devices, map[string]any{
				"id": did, "site_id": site, "site": siteName, "ip": ip, "mac": mac, "hostname": host, "vendor": vendor,
				"device_type": dtype, "status": status, "last_seen_at": last, "snmp_sysdescr": snmp,
				"node_kind": "device",
			})
		}
	} else if importanceSmart {
		// Devices marked critical/important (atlas "Important" smart map).
		drows, err := s.Store.DB.Query(r.Context(), `
			SELECT d.id::text, d.site_id::text, host(d.ip), COALESCE(d.mac::text,''), d.hostname, d.vendor,
			       d.device_type, d.status, d.last_seen_at, d.snmp_sysdescr, COALESCE(ns.name,''),
			       lower(COALESCE(d.meta->>'importance',''))
			FROM network_devices d
			JOIN network_sites ns ON ns.id = d.site_id
			WHERE ($1='' OR ns.tenant_id=$1::uuid)
			  AND ($2='' OR ns.branch_id=$2::uuid OR ns.branch_id IS NULL)
			  AND lower(COALESCE(d.meta->>'importance','')) IN ('critical','important')
			ORDER BY CASE lower(COALESCE(d.meta->>'importance','')) WHEN 'critical' THEN 0 ELSE 1 END, d.ip
			LIMIT 4000`, owner, branch)
		if err != nil {
			s.internalErr(w, r, err)
			return
		}
		defer drows.Close()
		for drows.Next() {
			var did, site, ip, mac, host, vendor, dtype, status, snmp, siteName, importance string
			var last *time.Time
			if err := drows.Scan(&did, &site, &ip, &mac, &host, &vendor, &dtype, &status, &last, &snmp, &siteName, &importance); err != nil {
				s.internalErr(w, r, err)
				return
			}
			g := "Ważne"
			if importance == "critical" {
				g = "Krytyczne"
			} else if importance == "important" {
				g = "Ważne"
			}
			devices = append(devices, map[string]any{
				"id": did, "site_id": site, "site": siteName, "ip": ip, "mac": mac, "hostname": host, "vendor": vendor,
				"device_type": dtype, "status": status, "last_seen_at": last, "snmp_sysdescr": snmp,
				"importance": importance, "group": g, "node_kind": "device",
			})
		}
	} else {
		// Device members of this map
		drows, err := s.Store.DB.Query(r.Context(), `
			SELECT d.id::text, d.site_id::text, host(d.ip), COALESCE(d.mac::text,''), d.hostname, d.vendor,
			       d.device_type, d.status, d.last_seen_at, d.snmp_sysdescr
			FROM network_map_members mm
			JOIN network_devices d ON d.id = mm.device_id
			WHERE mm.map_id=$1::uuid
			ORDER BY d.ip
			LIMIT 2000`, id)
		if err != nil {
			s.internalErr(w, r, err)
			return
		}
		defer drows.Close()
		for drows.Next() {
			var did, site, ip, mac, host, vendor, dtype, status, snmp string
			var last *time.Time
			if err := drows.Scan(&did, &site, &ip, &mac, &host, &vendor, &dtype, &status, &last, &snmp); err != nil {
				s.internalErr(w, r, err)
				return
			}
			devices = append(devices, map[string]any{
				"id": did, "site_id": site, "ip": ip, "mac": mac, "hostname": host, "vendor": vendor,
				"device_type": dtype, "status": status, "last_seen_at": last, "snmp_sysdescr": snmp,
				"node_kind": "device",
			})
		}
	}
	if devices == nil {
		devices = []map[string]any{}
	}
	s.enrichDeviceDisplay(r, devices)
	s.attachCheckSummaries(r, devices)
	if missingAgent {
		filtered := devices[:0]
		for _, d := range devices {
			if has, _ := d["has_agent"].(bool); has {
				continue
			}
			// Skip pure gateways that never host an agent.
			dtype, _ := d["device_type"].(string)
			host, _ := d["hostname"].(string)
			if dtype == "router" || strings.EqualFold(host, "gateway") {
				continue
			}
			if groupBy == "site" {
				siteName, _ := d["site"].(string)
				if siteName == "" {
					siteName = "Bez lokalizacji"
				}
				d["group"] = siteName
			}
			filtered = append(filtered, d)
		}
		devices = filtered
	}

	var agents []map[string]any
	if includeAgents {
		list, aerr := s.Store.ListAgents(r.Context(), owner, branch)
		if aerr == nil {
			for _, a := range list {
				if a.Status == "revoked" {
					continue
				}
				// Connected agents: online only. source=agents: online + active offline.
				if source == "connected_agents" {
					if !a.Online {
						continue
					}
				} else if source == "agents" {
					if !a.Online && a.Status != "active" {
						continue
					}
				}
				osGroup := classifyOSGroup(a.OS)
				node := map[string]any{
					"id": a.ID, "agent_id": a.ID, "hostname": a.Hostname, "display_name": preferDeviceName(a.Hostname, a.LastIP, ""),
					"ip": a.LastIP, "last_ip": a.LastIP, "os": a.OS, "agent_os": a.OS, "os_group": osGroup,
					"agent_version": a.AgentVersion, "status": a.Status, "online": a.Online,
					"has_agent": true, "node_kind": "agent", "group": osGroup,
					"icon_kind": deviceIconKind(osGroup, a.OS, "host", true),
					"client": a.Client, "branch": a.Branch,
				}
				agents = append(agents, node)
			}
		}
	}
	if inventorySmart {
		list, aerr := s.Store.ListAgents(r.Context(), owner, branch)
		if aerr != nil {
			s.internalErr(w, r, aerr)
			return
		}
		invByAgent := map[string][]byte{}
		if irows, ierr := s.Store.DB.Query(r.Context(), `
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
				if err := irows.Scan(&aid, &raw); err != nil {
					continue
				}
				invByAgent[aid] = raw
			}
		}
		for _, a := range list {
			if a.Status == "revoked" {
				continue
			}
			invRaw := invByAgent[a.ID]
			if len(invRaw) == 0 {
				invRaw = []byte("{}")
			}
			osGroup := classifyOSGroup(a.OS)
			node := map[string]any{
				"id": a.ID, "agent_id": a.ID, "hostname": a.Hostname, "display_name": preferDeviceName(a.Hostname, a.LastIP, ""),
				"ip": a.LastIP, "last_ip": a.LastIP, "os": a.OS, "agent_os": a.OS, "os_group": osGroup,
				"agent_version": a.AgentVersion, "status": a.Status, "online": a.Online,
				"has_agent": true, "node_kind": "agent",
				"icon_kind": deviceIconKind(osGroup, a.OS, "host", true),
				"client": a.Client, "branch": a.Branch,
			}
			switch source {
			case "bitlocker_off", "bitlocker_on", "bitlocker":
				hasData, anyOn, anyOff := inventoryBitLockerFlags(invRaw)
				if !hasData {
					if source == "bitlocker" {
						node["group"] = "Brak danych"
						node["bitlocker"] = "unknown"
						agents = append(agents, node)
					}
					continue
				}
				node["bitlocker_on"] = anyOn
				node["bitlocker_off"] = anyOff
				switch source {
				case "bitlocker_off":
					if !anyOff {
						continue
					}
					node["group"] = "BitLocker wyłączony"
					node["bitlocker"] = "off"
				case "bitlocker_on":
					if !anyOn {
						continue
					}
					node["group"] = "BitLocker włączony"
					node["bitlocker"] = "on"
				default:
					if anyOff {
						node["group"] = "BitLocker wyłączony"
						node["bitlocker"] = "off"
					} else {
						node["group"] = "BitLocker włączony"
						node["bitlocker"] = "on"
					}
				}
				if groupBy == "os" {
					node["group"] = osGroup
				}
				agents = append(agents, node)
			case "software", "app_version":
				if appMatch == "" {
					continue
				}
				found, ver, fullName := inventorySoftwareMatch(invRaw, appMatch)
				if !found {
					continue
				}
				if ver == "" {
					ver = "bez wersji"
				}
				node["software_name"] = fullName
				node["software_version"] = ver
				node["app_match"] = appMatch
				switch groupBy {
				case "os":
					node["group"] = osGroup
				case "name":
					if fullName == "" {
						fullName = appMatch
					}
					node["group"] = fullName
				default:
					node["group"] = ver
				}
				agents = append(agents, node)
			}
		}
		devices = []map[string]any{}
	}
	if agents == nil {
		agents = []map[string]any{}
	}
	s.attachAgentLatenciesFromLinkedDevices(r, agents, devices)

	// Build groups for UI smart boxes.
	groups := map[string][]map[string]any{}
	groupOrder := []string{}
	addToGroup := func(g string, node map[string]any) {
		if g == "" {
			g = "Inne"
		}
		if _, ok := groups[g]; !ok {
			groupOrder = append(groupOrder, g)
			groups[g] = []map[string]any{}
		}
		groups[g] = append(groups[g], node)
	}
	if inventorySmart {
		for _, a := range agents {
			g, _ := a["group"].(string)
			addToGroup(g, a)
		}
	} else if includeAgents && (groupBy == "os" || source == "agents" || source == "connected_agents") {
		for _, a := range agents {
			g, _ := a["group"].(string)
			addToGroup(g, a)
		}
	} else if missingAgent || importanceSmart {
		for _, d := range devices {
			g, _ := d["group"].(string)
			addToGroup(g, d)
		}
	} else {
		for _, d := range devices {
			g, _ := d["group"].(string)
			addToGroup(g, d)
		}
		if includeAgents {
			for _, a := range agents {
				g := "Agenty"
				if groupBy == "os" {
					g, _ = a["group"].(string)
				}
				addToGroup(g, a)
			}
		}
	}
	var groupList []map[string]any
	for _, g := range groupOrder {
		groupList = append(groupList, map[string]any{
			"name": g, "count": len(groups[g]), "nodes": groups[g],
		})
	}
	if groupList == nil {
		groupList = []map[string]any{}
	}

	out := map[string]any{
		"id": id, "tenant_id": owner, "name": name, "kind": kind, "visibility": vis,
		"branch_id": branch, "description": desc,
		"filter": json.RawMessage(filter), "layout": json.RawMessage(layout),
		"created_at": created, "updated_at": updated,
		"devices": devices, "agents": agents, "groups": groupList,
		"group_by": groupBy, "include_agents": includeAgents || inventorySmart,
		"missing_agent": missingAgent, "importance_smart": importanceSmart, "source": source,
		"members": len(devices) + len(agents),
	}
	if appMatch != "" {
		out["app_match"] = appMatch
	}
	writeJSON(w, 200, out)
}

func inventoryBitLockerFlags(invRaw []byte) (hasData, anyOn, anyOff bool) {
	var inv map[string]any
	if err := json.Unmarshal(invRaw, &inv); err != nil || inv == nil {
		return false, false, false
	}
	sec, _ := inv["security"].(map[string]any)
	if sec == nil {
		return false, false, false
	}
	vols, _ := sec["bitlocker"].([]any)
	if len(vols) == 0 {
		return false, false, false
	}
	hasData = true
	for _, raw := range vols {
		v, _ := raw.(map[string]any)
		if v == nil {
			continue
		}
		if protected, ok := v["protected"].(bool); ok {
			if protected {
				anyOn = true
			} else {
				anyOff = true
			}
			continue
		}
		prot := strings.TrimSpace(fmt.Sprint(v["protection"]))
		switch strings.ToLower(prot) {
		case "1", "on", "true", "enabled", "protected":
			anyOn = true
		case "0", "off", "false", "disabled", "unprotected":
			anyOff = true
		}
	}
	return hasData, anyOn, anyOff
}

func inventorySoftwareMatch(invRaw []byte, needle string) (found bool, version, fullName string) {
	needle = strings.ToLower(strings.TrimSpace(needle))
	if needle == "" {
		return false, "", ""
	}
	var inv map[string]any
	if err := json.Unmarshal(invRaw, &inv); err != nil || inv == nil {
		return false, "", ""
	}
	apps, _ := inv["software"].([]any)
	for _, raw := range apps {
		a, _ := raw.(map[string]any)
		if a == nil {
			continue
		}
		name := strings.TrimSpace(fmt.Sprint(a["name"]))
		if name == "" || !strings.Contains(strings.ToLower(name), needle) {
			continue
		}
		ver := strings.TrimSpace(fmt.Sprint(a["version"]))
		if ver == "<nil>" {
			ver = ""
		}
		return true, ver, name
	}
	return false, "", ""
}

// handleMSIDistributionTasks aggregates deploy_msi (+ winget_upgrade with batch_id)
// commands into distribution tasks (progress %, state) for the Inventory UI.
func (s *Server) handleMSIDistributionTasks(w http.ResponseWriter, r *http.Request) {
	tid, bid := requestScope(r)
	limit := 80
	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT c.id::text,
		       COALESCE(NULLIF(c.payload->>'batch_id',''), c.id::text) AS batch_id,
		       COALESCE(NULLIF(c.payload->>'task_name',''), COALESCE(c.payload->>'package', c.payload->>'package_id'),'') AS task_name,
		       COALESCE(c.payload->>'package', c.payload->>'package_id','') AS package,
		       COALESCE(c.payload->>'args','') AS args,
		       c.type::text,
		       c.status::text,
		       c.created_at,
		       c.finished_at,
		       a.id::text, a.hostname, COALESCE(host(a.last_ip),'')
		FROM commands c
		JOIN agents a ON a.id = c.agent_id
		WHERE c.type IN ('deploy_msi', 'winget_upgrade')
		  AND ($1 = '' OR a.tenant_id = $1::uuid)
		  AND ($2 = '' OR a.branch_id = $2::uuid)
		  AND c.created_at > now() - interval '90 days'
		  AND (c.type = 'deploy_msi' OR NULLIF(c.payload->>'batch_id','') IS NOT NULL)
		ORDER BY c.created_at DESC
		LIMIT 4000`, tid, bid)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()

	type hostRow struct {
		CommandID string     `json:"command_id"`
		AgentID   string     `json:"agent_id"`
		Hostname  string     `json:"hostname"`
		IP        string     `json:"ip"`
		Status    string     `json:"status"`
		Finished  *time.Time `json:"finished_at,omitempty"`
	}
	type taskAcc struct {
		BatchID   string
		TaskName  string
		Package   string
		Args      string
		Kind      string
		Created   time.Time
		Hosts     []hostRow
		Queued    int
		Running   int
		Succeeded int
		Failed    int
		Cancelled int
		Other     int
	}
	order := []string{}
	byBatch := map[string]*taskAcc{}

	for rows.Next() {
		var cmdID, batchID, taskName, pkg, args, cmdType, status, agentID, hostname, ip string
		var created time.Time
		var finished *time.Time
		if err := rows.Scan(&cmdID, &batchID, &taskName, &pkg, &args, &cmdType, &status, &created, &finished, &agentID, &hostname, &ip); err != nil {
			s.internalErr(w, r, err)
			return
		}
		acc, ok := byBatch[batchID]
		if !ok {
			if len(order) >= limit {
				continue
			}
			kind := "msi"
			if cmdType == "winget_upgrade" {
				kind = "winget"
			}
			acc = &taskAcc{BatchID: batchID, TaskName: taskName, Package: pkg, Args: args, Kind: kind, Created: created, Hosts: []hostRow{}}
			byBatch[batchID] = acc
			order = append(order, batchID)
		}
		if created.Before(acc.Created) {
			acc.Created = created
		}
		if pkg != "" {
			acc.Package = pkg
		}
		if taskName != "" {
			acc.TaskName = taskName
		}
		if args != "" {
			acc.Args = args
		}
		acc.Hosts = append(acc.Hosts, hostRow{
			CommandID: cmdID, AgentID: agentID, Hostname: hostname, IP: ip, Status: status, Finished: finished,
		})
		switch status {
		case "queued", "delivered":
			acc.Queued++
		case "running":
			acc.Running++
		case "succeeded":
			acc.Succeeded++
		case "cancelled":
			acc.Cancelled++
		case "failed", "expired":
			acc.Failed++
		default:
			acc.Other++
		}
	}

	var tasks []map[string]any
	for _, bidKey := range order {
		acc := byBatch[bidKey]
		total := len(acc.Hosts)
		done := acc.Succeeded + acc.Failed + acc.Cancelled
		progress := 0
		if total > 0 {
			progress = (done * 100) / total
			if acc.Running > 0 && progress > 99 {
				progress = 99
			}
			if done == total {
				progress = 100
			}
		}
		state := "completed"
		stateLabel := "Ukończone"
		inProgress := acc.Queued + acc.Running
		if inProgress > 0 {
			state = "in_progress"
			stateLabel = "W trakcie"
		} else if acc.Failed > 0 && acc.Succeeded == 0 {
			state = "failed"
			stateLabel = "Niepowodzenie"
		} else if acc.Failed > 0 {
			state = "partial"
			stateLabel = "Częściowo"
		} else if acc.Cancelled > 0 && acc.Succeeded == 0 {
			state = "cancelled"
			stateLabel = "Anulowane"
		}
		name := acc.TaskName
		if name == "" {
			name = acc.Package
		}
		if name == "" {
			name = "Zadanie"
		}
		tasks = append(tasks, map[string]any{
			"id": acc.BatchID, "name": name, "package": acc.Package, "args": acc.Args, "kind": acc.Kind,
			"created_at": acc.Created, "progress": progress, "state": state, "state_label": stateLabel,
			"total": total, "succeeded": acc.Succeeded, "failed": acc.Failed, "cancelled": acc.Cancelled,
			"queued": acc.Queued, "running": acc.Running,
			"hosts": acc.Hosts,
		})
	}
	if tasks == nil {
		tasks = []map[string]any{}
	}
	writeJSON(w, 200, map[string]any{"tasks": tasks, "count": len(tasks)})
}

// handleMSIDistributionCancelQueued cancels queued/delivered deploy_msi commands in a batch.
func (s *Server) handleMSIDistributionCancelQueued(w http.ResponseWriter, r *http.Request) {
	batchID := strings.TrimSpace(chi.URLParam(r, "batchID"))
	if batchID == "" || len(batchID) > 64 {
		writeErr(w, 400, "bad_batch", "Nieprawidłowy batch_id.")
		return
	}
	var req struct {
		TOTPCode string `json:"totp_code"`
	}
	_ = decode(w, r, &req)
	if !s.reauth(w, r, req.TOTPCode) {
		return
	}
	tid, _ := requestScope(r)
	var n int64
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		tag, e := tx.Exec(r.Context(), `
			UPDATE commands c SET status='cancelled', finished_at=now()
			FROM agents a
			WHERE c.agent_id=a.id
			  AND c.type IN ('deploy_msi','winget_upgrade')
			  AND c.payload->>'batch_id'=$1
			  AND c.status IN ('queued','delivered')
			  AND ($2='' OR a.tenant_id=$2::uuid)`, batchID, tid)
		if e != nil {
			return audit.Entry{}, e
		}
		n = tag.RowsAffected()
		return audit.Entry{Action: "distribution.cancel_queued", ObjectType: "deploy_batch", ObjectID: batchID,
			Details: map[string]any{"cancelled": n}}, nil
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "cancelled": n, "batch_id": batchID})
}

// handleMSIDistributionRetryFailed re-enqueues failed/expired hosts of a deploy_msi batch.
func (s *Server) handleMSIDistributionRetryFailed(w http.ResponseWriter, r *http.Request) {
	batchID := strings.TrimSpace(chi.URLParam(r, "batchID"))
	if batchID == "" || len(batchID) > 64 {
		writeErr(w, 400, "bad_batch", "Nieprawidłowy batch_id.")
		return
	}
	var req struct {
		TOTPCode string `json:"totp_code"`
		NewBatch bool   `json:"new_batch"`
	}
	if !decode(w, r, &req) || !s.reauth(w, r, req.TOTPCode) {
		return
	}
	tid, _ := requestScope(r)
	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT DISTINCT ON (c.agent_id)
		       c.agent_id::text,
		       COALESCE(c.payload->>'package',''),
		       COALESCE(c.payload->>'args',''),
		       COALESCE(c.payload->>'task_name','')
		FROM commands c
		JOIN agents a ON a.id=c.agent_id
		WHERE c.type='deploy_msi'
		  AND c.payload->>'batch_id'=$1
		  AND c.status IN ('failed','expired')
		  AND ($2='' OR a.tenant_id=$2::uuid)
		ORDER BY c.agent_id, c.created_at DESC`, batchID, tid)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()
	type row struct{ agentID, pkg, args, taskName string }
	var list []row
	for rows.Next() {
		var rr row
		if rows.Scan(&rr.agentID, &rr.pkg, &rr.args, &rr.taskName) != nil {
			continue
		}
		if rr.pkg == "" {
			continue
		}
		list = append(list, rr)
	}
	if len(list) == 0 {
		writeErr(w, 404, "not_found", "Brak hostów failed/expired w tym zadaniu (tylko deploy_msi).")
		return
	}
	newBatch := batchID
	if req.NewBatch {
		newBatch = newDeployBatchID()
	}
	queued := []map[string]string{}
	skipped := []map[string]string{}
	for _, rr := range list {
		full := filepath.Join(s.deployDistDir(), rr.pkg)
		st, err := os.Stat(full)
		if err != nil || st.IsDir() {
			skipped = append(skipped, map[string]string{"agent_id": rr.agentID, "reason": "package_missing"})
			continue
		}
		taskName := rr.taskName
		if taskName == "" {
			taskName = rr.pkg
		}
		cmdID, err := s.enqueueDeployMSIBatch(r, rr.agentID, rr.pkg, rr.args, st.Size(), newBatch, taskName+" (retry)")
		if err != nil {
			skipped = append(skipped, map[string]string{"agent_id": rr.agentID, "reason": err.Error()})
			continue
		}
		queued = append(queued, map[string]string{"agent_id": rr.agentID, "command_id": cmdID})
	}
	writeJSON(w, 200, map[string]any{
		"ok": true, "batch_id": newBatch, "source_batch_id": batchID,
		"queued": queued, "skipped": skipped,
		"note": fmt.Sprintf("Ponowiono %d, pominięto %d", len(queued), len(skipped)),
	})
}

// newDeployBatchID returns a fresh batch id for bulk / single deploy grouping.
func newDeployBatchID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return hex.EncodeToString([]byte(time.Now().UTC().Format("20060102150405.000000000")))
	}
	return hex.EncodeToString(b[:])
}

// ensure list agents annotation also exposes agent hostname for display preference.
func annotateAgentHostname(d map[string]any, a store.AgentRow) {
	d["has_agent"] = true
	d["agent_id"] = a.ID
	d["agent_online"] = a.Online
	d["agent_hostname"] = a.Hostname
	d["agent_os"] = a.OS
	if prefer := preferDeviceName(strMap(d, "hostname"), strMap(d, "ip"), a.Hostname); prefer != "" {
		d["display_name"] = prefer
	}
}

func strMap(m map[string]any, k string) string {
	v, _ := m[k].(string)
	return v
}
