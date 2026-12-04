package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"

	"github.com/ar-net/ar-net-panel/server/internal/audit"
	"github.com/ar-net/ar-net-panel/server/internal/store"
)

func (s *Server) handleNetworkSites(w http.ResponseWriter, r *http.Request) {
	tid, bid := tenantScope(current(r).User)
	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT s.id::text, s.name, s.cidrs, s.probe_agent_id::text, s.enabled, s.created_at,
			COALESCE(s.tenant_id::text,''), COALESCE(s.branch_id::text,''), COALESCE(b.name,''),
			(SELECT count(*) FROM network_devices d WHERE d.site_id=s.id),
			(SELECT count(*) FROM network_alerts a WHERE a.site_id=s.id AND a.status='open')
		FROM network_sites s LEFT JOIN branches b ON b.id=s.branch_id
		WHERE ($1 = '' OR s.tenant_id = $1::uuid) AND ($2 = '' OR s.branch_id = $2::uuid)
		ORDER BY s.name`, tid, bid)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()
	var list []map[string]any
	for rows.Next() {
		var id, name, tenantID, branchID, branchName string
		var cidrs []string
		var probe *string
		var enabled bool
		var created time.Time
		var devices, alerts int
		if err := rows.Scan(&id, &name, &cidrs, &probe, &enabled, &created, &tenantID, &branchID, &branchName, &devices, &alerts); err != nil {
			s.internalErr(w, r, err)
			return
		}
		list = append(list, map[string]any{
			"id": id, "name": name, "cidrs": cidrs, "probe_agent_id": probe, "enabled": enabled,
			"tenant_id": tenantID, "branch_id": branchID, "branch": branchName,
			"created_at": created, "device_count": devices, "open_alerts": alerts,
		})
	}
	if list == nil {
		list = []map[string]any{}
	}
	writeJSON(w, 200, map[string]any{"sites": list})
}

func (s *Server) handleNetworkSiteCreate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name         string   `json:"name"`
		CIDRs        []string `json:"cidrs"`
		ProbeAgentID string   `json:"probe_agent_id"`
		TenantID     string   `json:"tenant_id"`
		BranchID     string   `json:"branch_id"`
		TOTPCode     string   `json:"totp_code"`
	}
	if !decode(w, r, &req) {
		return
	}
	if !s.reauth(w, r, req.TOTPCode) {
		return
	}
	req.Name = cleanText(req.Name, 120)
	if req.Name == "" {
		writeErr(w, 400, "bad_name", "Nazwa lokalizacji jest wymagana.")
		return
	}
	var id string
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		tenant := strings.TrimSpace(req.TenantID)
		if !reUUID.MatchString(tenant) {
			if err := tx.QueryRow(r.Context(), `SELECT id::text FROM tenants WHERE slug='default' LIMIT 1`).Scan(&tenant); err != nil {
				return audit.Entry{}, err
			}
		}
		var branch any
		if reUUID.MatchString(req.BranchID) {
			var ok bool
			if err := tx.QueryRow(r.Context(), `SELECT EXISTS(SELECT 1 FROM branches WHERE id=$1::uuid AND tenant_id=$2::uuid)`, req.BranchID, tenant).Scan(&ok); err != nil {
				return audit.Entry{}, err
			}
			if !ok {
				return audit.Entry{}, userErr{400, "bad_branch", "Oddział nie należy do wybranego klienta."}
			}
			branch = req.BranchID
		}
		var probe any
		if reUUID.MatchString(req.ProbeAgentID) {
			probe = req.ProbeAgentID
		}
		err := tx.QueryRow(r.Context(), `INSERT INTO network_sites (tenant_id, branch_id, name, cidrs, probe_agent_id)
			VALUES ($1::uuid,$2::uuid,$3,$4,$5::uuid) RETURNING id::text`, tenant, branch, req.Name, req.CIDRs, probe).Scan(&id)
		return audit.Entry{Action: "network.site_create", ObjectType: "network_site", ObjectID: id,
			Details: map[string]any{"name": req.Name, "tenant_id": tenant, "branch_id": req.BranchID}}, err
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 201, map[string]any{"ok": true, "id": id})
}

func (s *Server) handleNetworkDevices(w http.ResponseWriter, r *http.Request) {
	siteID := r.URL.Query().Get("site_id")
	tid, bid := tenantScope(current(r).User)
	q := `
		SELECT d.id::text, d.site_id::text, host(d.ip), COALESCE(d.mac::text,''), d.hostname, d.vendor, d.device_type, d.status,
			d.last_seen_at, d.snmp_sysdescr
		FROM network_devices d JOIN network_sites s ON s.id=d.site_id
		WHERE ($1 = '' OR s.tenant_id = $1::uuid) AND ($2 = '' OR s.branch_id = $2::uuid)`
	args := []any{tid, bid}
	if reUUID.MatchString(siteID) {
		args = append(args, siteID)
		q += fmt.Sprintf(` AND d.site_id=$%d::uuid`, len(args))
	}
	q += ` ORDER BY d.ip LIMIT 1000`
	rows, err := s.Store.DB.Query(r.Context(), q, args...)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()
	var list []map[string]any
	for rows.Next() {
		var id, site, ip, mac, host, vendor, dtype, status, snmp string
		var last *time.Time
		if err := rows.Scan(&id, &site, &ip, &mac, &host, &vendor, &dtype, &status, &last, &snmp); err != nil {
			s.internalErr(w, r, err)
			return
		}
		list = append(list, map[string]any{
			"id": id, "site_id": site, "ip": ip, "mac": mac, "hostname": host, "vendor": vendor,
			"device_type": dtype, "status": status, "last_seen_at": last, "snmp_sysdescr": snmp,
		})
	}
	if list == nil {
		list = []map[string]any{}
	}
	writeJSON(w, 200, map[string]any{"devices": list})
}

func (s *Server) handleNetworkMap(w http.ResponseWriter, r *http.Request) {
	siteID := chi.URLParam(r, "id")
	if !reUUID.MatchString(siteID) {
		writeErr(w, 404, "not_found", "Nie znaleziono lokalizacji.")
		return
	}
	if ok, err := s.siteVisible(r.Context(), current(r).User, siteID); err != nil {
		s.internalErr(w, r, err)
		return
	} else if !ok {
		writeErr(w, 404, "not_found", "Nie znaleziono lokalizacji.")
		return
	}
	var nodes json.RawMessage
	err := s.Store.DB.QueryRow(r.Context(), `SELECT COALESCE(nodes,'{}'::jsonb) FROM network_map_layout WHERE site_id=$1::uuid`, siteID).Scan(&nodes)
	if err == pgx.ErrNoRows {
		nodes = json.RawMessage(`{}`)
		err = nil
	}
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	devs, err := s.Store.DB.Query(r.Context(), `
		SELECT id::text, host(ip), hostname, status FROM network_devices WHERE site_id=$1::uuid`, siteID)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer devs.Close()
	var devices []map[string]any
	for devs.Next() {
		var id, ip, host, st string
		if err := devs.Scan(&id, &ip, &host, &st); err != nil {
			s.internalErr(w, r, err)
			return
		}
		devices = append(devices, map[string]any{"id": id, "ip": ip, "hostname": host, "status": st})
	}
	writeJSON(w, 200, map[string]any{"site_id": siteID, "layout": nodes, "devices": devices})
}

func (s *Server) handleNetworkProbeRun(w http.ResponseWriter, r *http.Request) {
	siteID := chi.URLParam(r, "id")
	var req struct {
		TOTPCode string `json:"totp_code"`
	}
	if !decode(w, r, &req) {
		return
	}
	if !reUUID.MatchString(siteID) {
		writeErr(w, 404, "not_found", "Nie znaleziono lokalizacji.")
		return
	}
	if !s.reauth(w, r, req.TOTPCode) {
		return
	}
	var probeID string
	var cidrs []string
	err := s.Store.DB.QueryRow(r.Context(), `SELECT probe_agent_id::text, cidrs FROM network_sites WHERE id=$1::uuid`, siteID).Scan(&probeID, &cidrs)
	if err == pgx.ErrNoRows || probeID == "" {
		writeErr(w, 409, "no_probe", "Lokalizacja nie ma przypisanego agenta-sondy.")
		return
	}
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	// Build targets from known devices + ICMP defaults for site (devices already discovered).
	drows, err := s.Store.DB.Query(r.Context(), `SELECT host(ip) FROM network_devices WHERE site_id=$1::uuid LIMIT 200`, siteID)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer drows.Close()
	var targets []map[string]any
	for drows.Next() {
		var ip string
		if err := drows.Scan(&ip); err != nil {
			s.internalErr(w, r, err)
			return
		}
		targets = append(targets, map[string]any{"host": ip, "kind": "icmp"})
		targets = append(targets, map[string]any{"host": ip, "kind": "tcp_port", "port": 445})
	}
	if len(targets) == 0 {
		// Seed .1 gateway guess from the first IPv4 CIDR so the first probe discovers something.
		for _, c := range cidrs {
			host := gatewayGuess(c)
			if host == "" {
				continue
			}
			targets = append(targets, map[string]any{"host": host, "kind": "icmp"})
			targets = append(targets, map[string]any{"host": host, "kind": "tcp_port", "port": 443})
			targets = append(targets, map[string]any{"host": host, "kind": "snmp", "community": "public"})
			break
		}
	}
	if len(targets) == 0 {
		writeErr(w, 409, "no_targets", "Brak urządzeń i CIDR do sondowania — dodaj urządzenie lub CIDR lokalizacji.")
		return
	}
	uid := current(r).User.ID
	var cmdID string
	err = s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		var err error
		cmdID, err = store.EnqueueCommand(r.Context(), tx, s.CmdSigner, probeID, "network_probe",
			map[string]any{"site_id": siteID, "cidrs": cidrs, "targets": targets}, 30*time.Minute, &uid, &uid)
		return audit.Entry{Action: "network.probe_run", ObjectType: "network_site", ObjectID: siteID, Details: map[string]any{"command_id": cmdID, "targets": len(targets)}}, err
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "command_id": cmdID, "targets": len(targets)})
}

func (s *Server) handleNetworkDeviceCreate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		SiteID   string `json:"site_id"`
		IP       string `json:"ip"`
		Hostname string `json:"hostname"`
		TOTPCode string `json:"totp_code"`
	}
	if !decode(w, r, &req) {
		return
	}
	if !reUUID.MatchString(req.SiteID) || req.IP == "" {
		writeErr(w, 400, "bad_request", "Wymagane site_id i ip.")
		return
	}
	if !s.reauth(w, r, req.TOTPCode) {
		return
	}
	var id string
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		err := tx.QueryRow(r.Context(), `
			INSERT INTO network_devices (site_id, ip, hostname, status)
			VALUES ($1::uuid,$2::inet,$3,'unknown')
			ON CONFLICT (site_id, ip) DO UPDATE SET hostname=EXCLUDED.hostname
			RETURNING id::text`, req.SiteID, req.IP, cleanText(req.Hostname, 253)).Scan(&id)
		return audit.Entry{Action: "network.device_create", ObjectType: "network_device", ObjectID: id, Details: map[string]any{"ip": req.IP}}, err
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 201, map[string]any{"ok": true, "id": id})
}

func (s *Server) handleNetworkMapPut(w http.ResponseWriter, r *http.Request) {
	siteID := chi.URLParam(r, "id")
	var req struct {
		Nodes    json.RawMessage `json:"nodes"`
		TOTPCode string          `json:"totp_code"`
	}
	if !decode(w, r, &req) {
		return
	}
	if !reUUID.MatchString(siteID) {
		writeErr(w, 404, "not_found", "Nie znaleziono lokalizacji.")
		return
	}
	if !s.reauth(w, r, req.TOTPCode) {
		return
	}
	if len(req.Nodes) == 0 {
		req.Nodes = json.RawMessage(`{}`)
	}
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		_, err := tx.Exec(r.Context(), `
			INSERT INTO network_map_layout (site_id, nodes, updated_at) VALUES ($1::uuid,$2::jsonb, now())
			ON CONFLICT (site_id) DO UPDATE SET nodes=EXCLUDED.nodes, updated_at=now()`, siteID, req.Nodes)
		return audit.Entry{Action: "network.map_update", ObjectType: "network_site", ObjectID: siteID}, err
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (s *Server) handleNetworkAlertAck(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if !reUUID.MatchString(id) {
		writeErr(w, 404, "not_found", "Nie znaleziono alertu.")
		return
	}
	tag, err := s.Store.DB.Exec(r.Context(), `UPDATE network_alerts SET status='ack' WHERE id=$1::uuid AND status='open'`, id)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	if tag.RowsAffected() == 0 {
		writeErr(w, 409, "bad_state", "Alert nie jest otwarty.")
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (s *Server) handleNetworkAlerts(w http.ResponseWriter, r *http.Request) {
	tid, bid := tenantScope(current(r).User)
	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT a.id::text, a.site_id::text, COALESCE(a.device_id::text,''), a.severity, a.title, a.status, a.created_at
		FROM network_alerts a JOIN network_sites s ON s.id=a.site_id
		WHERE a.status<>'closed' AND ($1 = '' OR s.tenant_id = $1::uuid) AND ($2 = '' OR s.branch_id = $2::uuid)
		ORDER BY a.created_at DESC LIMIT 200`, tid, bid)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()
	var list []map[string]any
	for rows.Next() {
		var id, site, device, sev, title, status string
		var created time.Time
		if err := rows.Scan(&id, &site, &device, &sev, &title, &status, &created); err != nil {
			s.internalErr(w, r, err)
			return
		}
		list = append(list, map[string]any{"id": id, "site_id": site, "device_id": device, "severity": sev, "title": title, "status": status, "created_at": created})
	}
	if list == nil {
		list = []map[string]any{}
	}
	writeJSON(w, 200, map[string]any{"alerts": list})
}

func cleanText(s string, max int) string {
	s = trimSpace(s)
	if len(s) > max {
		return s[:max]
	}
	return s
}

func trimSpace(s string) string {
	for len(s) > 0 && (s[0] == ' ' || s[0] == '\t' || s[0] == '\n') {
		s = s[1:]
	}
	for len(s) > 0 && (s[len(s)-1] == ' ' || s[len(s)-1] == '\t' || s[len(s)-1] == '\n') {
		s = s[:len(s)-1]
	}
	return s
}

// gatewayGuess returns network+1 for a simple dotted IPv4 CIDR (e.g. 192.168.10.0/24 → 192.168.10.1).
func gatewayGuess(cidr string) string {
	cidr = trimSpace(cidr)
	slash := -1
	for i := 0; i < len(cidr); i++ {
		if cidr[i] == '/' {
			slash = i
			break
		}
	}
	if slash <= 0 {
		return ""
	}
	ip := cidr[:slash]
	parts := [4]int{}
	n, err := fmt.Sscanf(ip, "%d.%d.%d.%d", &parts[0], &parts[1], &parts[2], &parts[3])
	if err != nil || n != 4 {
		return ""
	}
	parts[3] = 1
	return fmt.Sprintf("%d.%d.%d.%d", parts[0], parts[1], parts[2], parts[3])
}
