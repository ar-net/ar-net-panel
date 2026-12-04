package api

import (
	"encoding/json"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"

	"github.com/ar-net/ar-net-panel/server/internal/audit"
	"github.com/ar-net/ar-net-panel/server/internal/store"
)

func (s *Server) handleNetworkSites(w http.ResponseWriter, r *http.Request) {
	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT id::text, name, cidrs, probe_agent_id::text, enabled, created_at,
			(SELECT count(*) FROM network_devices d WHERE d.site_id=network_sites.id),
			(SELECT count(*) FROM network_alerts a WHERE a.site_id=network_sites.id AND a.status='open')
		FROM network_sites ORDER BY name`)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()
	var list []map[string]any
	for rows.Next() {
		var id, name string
		var cidrs []string
		var probe *string
		var enabled bool
		var created time.Time
		var devices, alerts int
		if err := rows.Scan(&id, &name, &cidrs, &probe, &enabled, &created, &devices, &alerts); err != nil {
			s.internalErr(w, r, err)
			return
		}
		list = append(list, map[string]any{
			"id": id, "name": name, "cidrs": cidrs, "probe_agent_id": probe, "enabled": enabled,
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
		var tenant string
		if err := tx.QueryRow(r.Context(), `SELECT id::text FROM tenants WHERE slug='default' LIMIT 1`).Scan(&tenant); err != nil {
			return audit.Entry{}, err
		}
		var probe any
		if reUUID.MatchString(req.ProbeAgentID) {
			probe = req.ProbeAgentID
		}
		err := tx.QueryRow(r.Context(), `INSERT INTO network_sites (tenant_id, name, cidrs, probe_agent_id)
			VALUES ($1::uuid,$2,$3,$4::uuid) RETURNING id::text`, tenant, req.Name, req.CIDRs, probe).Scan(&id)
		return audit.Entry{Action: "network.site_create", ObjectType: "network_site", ObjectID: id, Details: map[string]any{"name": req.Name}}, err
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 201, map[string]any{"ok": true, "id": id})
}

func (s *Server) handleNetworkDevices(w http.ResponseWriter, r *http.Request) {
	siteID := r.URL.Query().Get("site_id")
	q := `
		SELECT d.id::text, d.site_id::text, host(d.ip), COALESCE(d.mac::text,''), d.hostname, d.vendor, d.device_type, d.status,
			d.last_seen_at, d.snmp_sysdescr
		FROM network_devices d`
	var args []any
	if reUUID.MatchString(siteID) {
		q += ` WHERE d.site_id=$1::uuid`
		args = append(args, siteID)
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
		// Seed placeholder gateway-style checks from first CIDR host .1 when empty.
		targets = append(targets, map[string]any{"host": "127.0.0.1", "kind": "icmp"})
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

func (s *Server) handleNetworkAlerts(w http.ResponseWriter, r *http.Request) {
	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT id::text, site_id::text, COALESCE(device_id::text,''), severity, title, status, created_at
		FROM network_alerts WHERE status<>'closed' ORDER BY created_at DESC LIMIT 200`)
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
