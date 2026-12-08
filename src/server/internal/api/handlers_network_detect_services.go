package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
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

// detectTCPProbe is a short dial used by service detection (site scans must finish under proxy limits).
func detectTCPProbe(ctx context.Context, host string, port int) (bool, float64, string) {
	if port < 1 || port > 65535 {
		return false, 0, "bad port"
	}
	d := net.Dialer{Timeout: 250 * time.Millisecond}
	start := time.Now()
	c, err := d.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	lat := float64(time.Since(start).Milliseconds())
	if err != nil {
		return false, lat, err.Error()
	}
	_ = c.Close()
	return true, lat, "open"
}

func detectProbeOne(ctx context.Context, t map[string]any) map[string]any {
	host, _ := t["host"].(string)
	kind, _ := t["kind"].(string)
	row := map[string]any{"host": host, "kind": kind}
	if host == "" {
		row["ok"] = false
		row["message"] = "empty host"
		return row
	}
	portOf := func() int {
		switch p := t["port"].(type) {
		case float64:
			return int(p)
		case int:
			return p
		case string:
			n, _ := strconv.Atoi(p)
			return n
		}
		return 0
	}
	switch kind {
	case "tcp_port":
		port := portOf()
		ok, lat, msg := detectTCPProbe(ctx, host, port)
		row["ok"], row["latency_ms"], row["message"], row["port"] = ok, lat, msg, port
	case "http":
		// Fast path: TCP 80 open is enough for detect; full HTTP probe is slower.
		port := portOf()
		if port == 0 {
			port = 80
		}
		ok, lat, msg := detectTCPProbe(ctx, host, port)
		row["ok"], row["latency_ms"], row["message"], row["port"] = ok, lat, msg, port
	case "snmp", "snmp_oid":
		row["skip"] = true
		row["message"] = "snmp skipped on panel (requires probe agent)"
	case "smb":
		ok, lat, msg := detectTCPProbe(ctx, host, 445)
		row["ok"], row["latency_ms"], row["message"], row["port"] = ok, lat, msg, 445
	default: // icmp substitute — few common ports, short dials
		ports := []int{443, 80, 445, 22}
		var lastMsg string
		var lastLat float64
		for _, port := range ports {
			ok, lat, msg := detectTCPProbe(ctx, host, port)
			lastMsg, lastLat = msg, lat
			if ok {
				row["ok"] = true
				row["latency_ms"] = lat
				row["message"] = fmt.Sprintf("tcp/%d open (icmp substitute)", port)
				row["port"] = port
				return row
			}
		}
		row["ok"] = false
		row["latency_ms"] = lastLat
		row["message"] = "no common TCP ports open: " + lastMsg
	}
	return row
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

type detectDeviceResult struct {
	DeviceID string           `json:"device_id"`
	IP       string           `json:"ip"`
	Hostname string           `json:"hostname"`
	Open     int              `json:"open"`
	Created  int              `json:"created"`
	Updated  int              `json:"updated"`
	Detected []map[string]any `json:"detected,omitempty"`
	Error    string           `json:"error,omitempty"`
}

func (s *Server) detectServicesOnDevice(ctx context.Context, deviceID, ip, hostname string, ports []int, withDetails bool) detectDeviceResult {
	out := detectDeviceResult{DeviceID: deviceID, IP: ip, Hostname: hostname}
	specs := specsForPorts(ip, ports)
	var detected []map[string]any
	for _, spec := range specs {
		if ctx.Err() != nil {
			out.Error = "timeout"
			break
		}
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
				out.Error = err.Error()
				break
			}
			if c {
				out.Created++
			}
			if u {
				out.Updated++
			}
			item["check_id"] = id
			item["created"] = c
			if withDetails {
				detected = append(detected, item)
			}
			continue
		}
		res := detectProbeOne(ctx, spec.Probe)
		if skip, _ := res["skip"].(bool); skip {
			msg, _ = res["message"].(string)
			item["status"] = "skipped"
			item["message"] = msg
			if withDetails {
				detected = append(detected, item)
			}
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
			out.Open++
		} else {
			item["status"] = "closed"
		}
		if ok || spec.Kind == "icmp" {
			c, u, id, err := s.upsertDetectedCheck(ctx, deviceID, spec, okPtr, latPtr, msg)
			if err != nil {
				out.Error = err.Error()
				break
			}
			if c {
				out.Created++
			}
			if u {
				out.Updated++
			}
			item["check_id"] = id
			item["created"] = c
			item["updated"] = u
		}
		if withDetails {
			detected = append(detected, item)
		}
	}
	if withDetails {
		out.Detected = detected
	}
	return out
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
	if !decode(w, r, &req) || !s.reauth(w, r, req.TOTPCode) {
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
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	res := s.detectServicesOnDevice(ctx, deviceID, ip, hostname, ports, true)
	if res.Error != "" && res.Error != "timeout" && len(res.Detected) == 0 {
		s.internalErr(w, r, fmt.Errorf("%s", res.Error))
		return
	}

	_ = s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		return audit.Entry{
			Action: "network.detect_services", ObjectType: "network_device", ObjectID: deviceID,
			Details: map[string]any{
				"ip": ip, "hostname": hostname, "open": res.Open,
				"created": res.Created, "updated": res.Updated, "ports": ports,
			},
		}, nil
	})

	dev := map[string]any{"id": deviceID, "ip": ip, "hostname": hostname}
	list := []map[string]any{dev}
	s.attachCheckSummaries(r, list)
	writeJSON(w, 200, map[string]any{
		"ok": true, "device_id": deviceID, "ip": ip, "hostname": hostname,
		"ports": ports, "detected": res.Detected,
		"open": res.Open, "created": res.Created, "updated": res.Updated,
		"services": list[0]["services"], "partial": res.Error == "timeout",
	})
}

// handleSiteDetectServices runs service detection for up-to-limit devices in a site.
// Bounded overall so reverse proxies (Caddy ~90s) do not return 502 EOF.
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
	if !decode(w, r, &req) || !s.reauth(w, r, req.TOTPCode) {
		return
	}
	limit := req.Limit
	if limit <= 0 {
		limit = 20
	}
	if limit > 40 {
		limit = 40
	}
	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT id::text, host(ip), COALESCE(hostname,'') FROM network_devices
		WHERE site_id=$1::uuid AND status IN ('up','unknown')
		ORDER BY ip LIMIT $2`, siteID, limit)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()
	type hostRow struct{ id, ip, hostname string }
	var hosts []hostRow
	for rows.Next() {
		var h hostRow
		if rows.Scan(&h.id, &h.ip, &h.hostname) == nil {
			hosts = append(hosts, h)
		}
	}

	ports := s.tcpServicePorts(r.Context())
	overall, cancel := context.WithTimeout(r.Context(), 55*time.Second)
	defer cancel()

	const workers = 8
	jobs := make(chan hostRow)
	var mu sync.Mutex
	results := make([]map[string]any, 0, len(hosts))
	var openTotal, createdTotal, updatedTotal, doneN int
	var truncated bool

	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for h := range jobs {
				if overall.Err() != nil {
					mu.Lock()
					truncated = true
					mu.Unlock()
					return
				}
				devCtx, devCancel := context.WithTimeout(overall, 6*time.Second)
				res := s.detectServicesOnDevice(devCtx, h.id, h.ip, h.hostname, ports, false)
				devCancel()
				mu.Lock()
				openTotal += res.Open
				createdTotal += res.Created
				updatedTotal += res.Updated
				doneN++
				if res.Error == "timeout" {
					truncated = true
				}
				results = append(results, map[string]any{
					"device_id": res.DeviceID, "ip": res.IP, "hostname": res.Hostname,
					"open": res.Open, "created": res.Created, "updated": res.Updated,
				})
				mu.Unlock()
			}
		}()
	}
feed:
	for _, h := range hosts {
		select {
		case <-overall.Done():
			truncated = true
			break feed
		case jobs <- h:
		}
	}
	close(jobs)
	wg.Wait()

	_ = s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		return audit.Entry{
			Action: "network.detect_services_site", ObjectType: "network_site", ObjectID: siteID,
			Details: map[string]any{
				"devices": doneN, "open": openTotal, "created": createdTotal, "updated": updatedTotal,
				"truncated": truncated, "limit": limit,
			},
		}, nil
	})

	writeJSON(w, 200, map[string]any{
		"ok": true, "site_id": siteID, "devices": doneN, "queued": len(hosts),
		"open": openTotal, "created": createdTotal, "updated": updatedTotal,
		"truncated": truncated, "results": results,
	})
}
