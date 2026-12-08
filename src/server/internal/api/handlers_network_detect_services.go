package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"

	"github.com/ar-net/ar-net-panel/server/internal/audit"
)

type detectServiceSpec struct {
	Chip    string
	Kind    string
	Name    string
	Port    int
	Params  map[string]any
	Probe   map[string]any // target for probeOneTarget; nil = create without probe (e.g. SNMP)
	SkipUDP bool
}

func defaultTCPServicePorts() []int {
	return []int{22, 80, 443, 445, 3389, 161, 9100, 53}
}

func (s *Server) tcpServicePorts(ctx context.Context) []int {
	opts, err := s.loadPanelOptions(ctx)
	if err != nil || opts == nil {
		return defaultTCPServicePorts()
	}
	var raw any
	for _, key := range []string{"monitoring", "monitorowanie"} {
		if mon, ok := opts[key].(map[string]any); ok {
			if v, ok := mon["tcp_services"]; ok {
				raw = v
				break
			}
		}
	}
	if raw == nil {
		raw = opts["tcp_services"]
	}
	ports := parsePortList(raw)
	if len(ports) == 0 {
		return defaultTCPServicePorts()
	}
	return ports
}

func parsePortList(raw any) []int {
	var out []int
	seen := map[int]bool{}
	add := func(n int) {
		if n < 1 || n > 65535 || seen[n] {
			return
		}
		seen[n] = true
		out = append(out, n)
	}
	switch v := raw.(type) {
	case []any:
		for _, x := range v {
			switch t := x.(type) {
			case float64:
				add(int(t))
			case int:
				add(t)
			case string:
				if n, err := strconv.Atoi(strings.TrimSpace(t)); err == nil {
					add(n)
				}
			}
		}
	case []string:
		for _, t := range v {
			if n, err := strconv.Atoi(strings.TrimSpace(t)); err == nil {
				add(n)
			}
		}
	case string:
		for _, part := range strings.Split(v, ",") {
			if n, err := strconv.Atoi(strings.TrimSpace(part)); err == nil {
				add(n)
			}
		}
	}
	return out
}

func specsForPorts(host string, ports []int) []detectServiceSpec {
	out := make([]detectServiceSpec, 0, len(ports)+1)
	// Always include ICMP/ping liveness.
	out = append(out, detectServiceSpec{
		Chip: "ping", Kind: "icmp", Name: "PING", Port: 0,
		Params: map[string]any{},
		Probe:  map[string]any{"host": host, "kind": "icmp"},
	})
	for _, port := range ports {
		switch port {
		case 22:
			out = append(out, detectServiceSpec{
				Chip: "ssh", Kind: "tcp_port", Name: "SSH", Port: 22,
				Params: map[string]any{"port": 22},
				Probe:  map[string]any{"host": host, "kind": "tcp_port", "port": 22},
			})
		case 53:
			out = append(out, detectServiceSpec{
				Chip: "dns", Kind: "tcp_port", Name: "DNS (TCP 53)", Port: 53,
				Params: map[string]any{"port": 53},
				Probe:  map[string]any{"host": host, "kind": "tcp_port", "port": 53},
			})
		case 80:
			out = append(out, detectServiceSpec{
				Chip: "http", Kind: "http", Name: "HTTP", Port: 80,
				Params: map[string]any{"port": 80, "url": fmt.Sprintf("http://%s/", host)},
				Probe:  map[string]any{"host": host, "kind": "http", "port": 80},
			})
		case 443:
			out = append(out, detectServiceSpec{
				Chip: "http", Kind: "tcp_port", Name: "HTTPS (TCP 443)", Port: 443,
				Params: map[string]any{"port": 443},
				Probe:  map[string]any{"host": host, "kind": "tcp_port", "port": 443},
			})
		case 445:
			out = append(out, detectServiceSpec{
				Chip: "smb", Kind: "smb", Name: "SMB", Port: 445,
				Params: map[string]any{"port": 445},
				Probe:  map[string]any{"host": host, "kind": "smb"},
			})
		case 3389:
			out = append(out, detectServiceSpec{
				Chip: "rdp", Kind: "tcp_port", Name: "RDP", Port: 3389,
				Params: map[string]any{"port": 3389},
				Probe:  map[string]any{"host": host, "kind": "tcp_port", "port": 3389},
			})
		case 161:
			out = append(out, detectServiceSpec{
				Chip: "snmp", Kind: "snmp", Name: "SNMP", Port: 161,
				Params:  map[string]any{"community": "public", "port": 161},
				SkipUDP: true, // panel cannot UDP-probe; seed check for agent scheduler
			})
		case 9100:
			out = append(out, detectServiceSpec{
				Chip: "print", Kind: "tcp_port", Name: "Raw print (9100)", Port: 9100,
				Params: map[string]any{"port": 9100},
				Probe:  map[string]any{"host": host, "kind": "tcp_port", "port": 9100},
			})
		default:
			out = append(out, detectServiceSpec{
				Chip: "", Kind: "tcp_port", Name: fmt.Sprintf("TCP %d", port), Port: port,
				Params: map[string]any{"port": port},
				Probe:  map[string]any{"host": host, "kind": "tcp_port", "port": port},
			})
		}
	}
	return out
}

func (s *Server) upsertDetectedCheck(ctx context.Context, deviceID string, spec detectServiceSpec, ok *bool, latency *float64, message string) (created, updated bool, checkID string, err error) {
	params, _ := json.Marshal(spec.Params)
	var existing string
	if spec.Port > 0 {
		err = s.Store.DB.QueryRow(ctx, `
			SELECT id::text FROM network_checks
			WHERE device_id=$1::uuid AND kind=$2
			  AND COALESCE((params->>'port')::int, 0)=$3
			ORDER BY created_at LIMIT 1`, deviceID, spec.Kind, spec.Port).Scan(&existing)
	} else {
		err = s.Store.DB.QueryRow(ctx, `
			SELECT id::text FROM network_checks
			WHERE device_id=$1::uuid AND kind=$2
			ORDER BY created_at LIMIT 1`, deviceID, spec.Kind).Scan(&existing)
	}
	if err != nil && err != pgx.ErrNoRows {
		return false, false, "", err
	}
	now := time.Now().UTC()
	if existing != "" {
		_, err = s.Store.DB.Exec(ctx, `
			UPDATE network_checks SET
				name=$2, params=$3::jsonb, enabled=true,
				last_run_at=$4, last_ok=$5, last_latency_ms=$6, last_message=$7
			WHERE id=$1::uuid`,
			existing, spec.Name, params, now, ok, latency, cleanText(message, 400))
		if err != nil {
			return false, false, "", err
		}
		return false, true, existing, nil
	}
	err = s.Store.DB.QueryRow(ctx, `
		INSERT INTO network_checks (device_id, kind, name, params, interval_sec, enabled, last_run_at, last_ok, last_latency_ms, last_message)
		VALUES ($1::uuid,$2,$3,$4::jsonb,60,true,$5,$6,$7,$8)
		RETURNING id::text`,
		deviceID, spec.Kind, spec.Name, params, now, ok, latency, cleanText(message, 400)).Scan(&checkID)
	if err != nil {
		return false, false, "", err
	}
	return true, false, checkID, nil
}

// handleDeviceDetectServices probes common TCP services (from panel tcp_services) and seeds network_checks.
func (s *Server) handleDeviceDetectServices(w http.ResponseWriter, r *http.Request) {
	deviceID := chi.URLParam(r, "id")
	if !reUUID.MatchString(deviceID) {
		writeErr(w, 404, "not_found", "Nie znaleziono urządzenia.")
		return
	}
	if !s.deviceInScope(w, r, deviceID) {
		return
	}
	var req struct {
		TOTPCode string `json:"totp_code"`
	}
	_ = decode(w, r, &req)
	if !s.reauth(w, r, req.TOTPCode) {
		return
	}
	var ip, hostname string
	err := s.Store.DB.QueryRow(r.Context(), `
		SELECT host(ip), COALESCE(hostname,'') FROM network_devices WHERE id=$1::uuid`, deviceID).Scan(&ip, &hostname)
	if err == pgx.ErrNoRows {
		writeErr(w, 404, "not_found", "Nie znaleziono urządzenia.")
		return
	}
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	ports := s.tcpServicePorts(r.Context())
	specs := specsForPorts(ip, ports)
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()

	var detected []map[string]any
	var createdN, updatedN, openN int
	for _, spec := range specs {
		item := map[string]any{
			"chip": spec.Chip, "kind": spec.Kind, "name": spec.Name, "port": spec.Port,
		}
		var okPtr *bool
		var latPtr *float64
		msg := ""
		if spec.SkipUDP {
			msg = "SNMP UDP — check utworzony; wymaga sondy/agenta"
			item["status"] = "pending"
			item["message"] = msg
			c, u, id, err := s.upsertDetectedCheck(ctx, deviceID, spec, nil, nil, msg)
			if err != nil {
				s.internalErr(w, r, err)
				return
			}
			if c {
				createdN++
			}
			if u {
				updatedN++
			}
			item["check_id"] = id
			item["created"] = c
			detected = append(detected, item)
			continue
		}
		res := probeOneTarget(ctx, spec.Probe)
		if skip, _ := res["skip"].(bool); skip {
			msg, _ = res["message"].(string)
			item["status"] = "skipped"
			item["message"] = msg
			detected = append(detected, item)
			continue
		}
		ok, _ := res["ok"].(bool)
		okPtr = &ok
		if lat, okLat := res["latency_ms"].(float64); okLat {
			latPtr = &lat
			item["latency_ms"] = lat
		}
		msg, _ = res["message"].(string)
		item["ok"] = ok
		item["message"] = msg
		if ok {
			item["status"] = "open"
			openN++
		} else {
			item["status"] = "closed"
		}
		// Seed check for open services always; also seed ping even if fail (status chip).
		if ok || spec.Kind == "icmp" {
			c, u, id, err := s.upsertDetectedCheck(ctx, deviceID, spec, okPtr, latPtr, msg)
			if err != nil {
				s.internalErr(w, r, err)
				return
			}
			if c {
				createdN++
			}
			if u {
				updatedN++
			}
			item["check_id"] = id
			item["created"] = c
			item["updated"] = u
		}
		detected = append(detected, item)
	}

	_ = s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		return audit.Entry{
			Action: "network.detect_services", ObjectType: "network_device", ObjectID: deviceID,
			Details: map[string]any{
				"ip": ip, "hostname": hostname, "open": openN,
				"created": createdN, "updated": updatedN, "ports": ports,
			},
		}, nil
	})

	// Return refreshed service chips.
	dev := map[string]any{"id": deviceID, "ip": ip, "hostname": hostname}
	list := []map[string]any{dev}
	s.attachCheckSummaries(r, list)
	writeJSON(w, 200, map[string]any{
		"ok": true, "device_id": deviceID, "ip": ip, "hostname": hostname,
		"ports": ports, "detected": detected,
		"open": openN, "created": createdN, "updated": updatedN,
		"services": list[0]["services"],
	})
}

// handleSiteDetectServices runs service detection for up-to-limit devices in a site.
func (s *Server) handleSiteDetectServices(w http.ResponseWriter, r *http.Request) {
	siteID := chi.URLParam(r, "id")
	if !reUUID.MatchString(siteID) {
		writeErr(w, 404, "not_found", "Nie znaleziono lokalizacji.")
		return
	}
	if !s.requireSite(w, r, siteID) {
		return
	}
	var req struct {
		TOTPCode string `json:"totp_code"`
		Limit    int    `json:"limit"`
	}
	_ = decode(w, r, &req)
	if !s.reauth(w, r, req.TOTPCode) {
		return
	}
	limit := req.Limit
	if limit <= 0 {
		limit = 40
	}
	if limit > 100 {
		limit = 100
	}
	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT id::text FROM network_devices
		WHERE site_id=$1::uuid AND status IN ('up','unknown')
		ORDER BY ip LIMIT $2`, siteID, limit)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if rows.Scan(&id) == nil {
			ids = append(ids, id)
		}
	}
	results := make([]map[string]any, 0, len(ids))
	var openTotal, createdTotal, updatedTotal int
	for _, id := range ids {
		// Reuse device handler logic via internal call pattern: build mini request is heavy;
		// call shared body by constructing a synthetic detect using same helpers.
		var ip, hostname string
		if err := s.Store.DB.QueryRow(r.Context(), `
			SELECT host(ip), COALESCE(hostname,'') FROM network_devices WHERE id=$1::uuid`, id).Scan(&ip, &hostname); err != nil {
			continue
		}
		ports := s.tcpServicePorts(r.Context())
		specs := specsForPorts(ip, ports)
		ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
		var openN, createdN, updatedN int
		for _, spec := range specs {
			if spec.SkipUDP {
				c, u, _, err := s.upsertDetectedCheck(ctx, id, spec, nil, nil, "SNMP UDP — wymaga sondy/agenta")
				if err == nil {
					if c {
						createdN++
					}
					if u {
						updatedN++
					}
				}
				continue
			}
			res := probeOneTarget(ctx, spec.Probe)
			if skip, _ := res["skip"].(bool); skip {
				continue
			}
			ok, _ := res["ok"].(bool)
			okPtr := &ok
			var latPtr *float64
			if lat, okLat := res["latency_ms"].(float64); okLat {
				latPtr = &lat
			}
			msg, _ := res["message"].(string)
			if ok || spec.Kind == "icmp" {
				c, u, _, err := s.upsertDetectedCheck(ctx, id, spec, okPtr, latPtr, msg)
				if err == nil {
					if c {
						createdN++
					}
					if u {
						updatedN++
					}
				}
			}
			if ok {
				openN++
			}
		}
		cancel()
		openTotal += openN
		createdTotal += createdN
		updatedTotal += updatedN
		results = append(results, map[string]any{
			"device_id": id, "ip": ip, "hostname": hostname,
			"open": openN, "created": createdN, "updated": updatedN,
		})
	}
	writeJSON(w, 200, map[string]any{
		"ok": true, "site_id": siteID, "devices": len(results),
		"open": openTotal, "created": createdTotal, "updated": updatedTotal,
		"results": results,
	})
}
