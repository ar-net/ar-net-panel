package api

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"

	"github.com/ar-net/ar-net-panel/server/internal/agentapi"
	"github.com/ar-net/ar-net-panel/server/internal/audit"
	"github.com/ar-net/ar-net-panel/server/internal/store"
)

func (s *Server) handleNetworkSites(w http.ResponseWriter, r *http.Request) {
	tid, bid := requestScope(r)
	// Backfill seed devices for empty sites (e.g. created before auto-seed).
	seedRows, err := s.Store.DB.Query(r.Context(), `
		SELECT s.id::text, s.cidrs FROM network_sites s
		WHERE ($1 = '' OR s.tenant_id = $1::uuid) AND ($2 = '' OR s.branch_id = $2::uuid)
		  AND NOT EXISTS (SELECT 1 FROM network_devices d WHERE d.site_id=s.id)`, tid, bid)
	if err == nil {
		for seedRows.Next() {
			var id string
			var cidrs []string
			if seedRows.Scan(&id, &cidrs) == nil {
				_ = s.seedSiteDevices(r.Context(), id, cidrs)
			}
		}
		seedRows.Close()
	}
	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT s.id::text, s.name, s.cidrs, s.probe_agent_id::text, s.enabled, s.created_at,
			COALESCE(s.tenant_id::text,''), COALESCE(s.branch_id::text,''), COALESCE(b.name,''),
			(SELECT count(*) FROM network_devices d WHERE d.site_id=s.id),
			(SELECT count(*) FROM network_devices d WHERE d.site_id=s.id AND d.status='up'),
			(SELECT count(*) FROM network_devices d WHERE d.site_id=s.id AND d.status='down'),
			(SELECT count(*) FROM network_devices d WHERE d.site_id=s.id AND d.status NOT IN ('up','down')),
			(SELECT count(*) FROM network_alerts a WHERE a.site_id=s.id AND a.status='open'),
			s.last_probe_at, COALESCE(s.probe_interval_min, 5)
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
		var devices, upDevices, downDevices, warnDevices, alerts, intervalMin int
		var lastProbe *time.Time
		if err := rows.Scan(&id, &name, &cidrs, &probe, &enabled, &created, &tenantID, &branchID, &branchName, &devices, &upDevices, &downDevices, &warnDevices, &alerts, &lastProbe, &intervalMin); err != nil {
			s.internalErr(w, r, err)
			return
		}
		list = append(list, map[string]any{
			"id": id, "name": name, "cidrs": cidrs, "probe_agent_id": probe, "enabled": enabled,
			"tenant_id": tenantID, "branch_id": branchID, "branch": branchName,
			"created_at": created, "device_count": devices, "up_count": upDevices,
			"down_count": downDevices, "warn_count": warnDevices, "open_alerts": alerts,
			"last_probe_at": lastProbe, "probe_interval_min": intervalMin,
		})
	}
	if list == nil {
		list = []map[string]any{}
	}
	writeJSON(w, 200, map[string]any{"sites": list, "discovery": map[string]any{
		"mode": "continuous", "default_interval_min": 5,
		"note": "Sonda skanuje cały CIDR (nie tylko znane IP) i powtarza się automatycznie.",
	}})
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
		if err != nil {
			return audit.Entry{}, err
		}
		if err := seedSiteDevicesTx(r.Context(), tx, id, req.CIDRs); err != nil {
			return audit.Entry{}, err
		}
		return audit.Entry{Action: "network.site_create", ObjectType: "network_site", ObjectID: id,
			Details: map[string]any{"name": req.Name, "tenant_id": tenant, "branch_id": req.BranchID}}, nil
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 201, map[string]any{"ok": true, "id": id})
}

func (s *Server) handleNetworkSiteUpdate(w http.ResponseWriter, r *http.Request) {
	siteID := chi.URLParam(r, "id")
	var req struct {
		Name         *string  `json:"name"`
		CIDRs        []string `json:"cidrs"`
		ProbeAgentID *string  `json:"probe_agent_id"`
		Enabled      *bool    `json:"enabled"`
		TOTPCode     string   `json:"totp_code"`
	}
	if !decode(w, r, &req) {
		return
	}
	if !reUUID.MatchString(siteID) {
		writeErr(w, 404, "not_found", "Nie znaleziono lokalizacji.")
		return
	}
	if !s.requireSite(w, r, siteID) {
		return
	}
	if !s.reauth(w, r, req.TOTPCode) {
		return
	}
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		var name string
		var cidrs []string
		var probe *string
		var enabled bool
		if err := tx.QueryRow(r.Context(), `SELECT name, cidrs, probe_agent_id::text, enabled FROM network_sites WHERE id=$1::uuid`, siteID).
			Scan(&name, &cidrs, &probe, &enabled); err != nil {
			if err == pgx.ErrNoRows {
				return audit.Entry{}, userErr{404, "not_found", "Nie znaleziono lokalizacji."}
			}
			return audit.Entry{}, err
		}
		if req.Name != nil {
			name = cleanText(*req.Name, 120)
			if name == "" {
				return audit.Entry{}, userErr{400, "bad_name", "Nazwa lokalizacji jest wymagana."}
			}
		}
		if req.CIDRs != nil {
			cidrs = req.CIDRs
		}
		var probeArg any
		if req.ProbeAgentID != nil {
			p := strings.TrimSpace(*req.ProbeAgentID)
			if p == "" {
				probeArg = nil
			} else if reUUID.MatchString(p) {
				probeArg = p
			} else {
				return audit.Entry{}, userErr{400, "bad_probe", "Nieprawidłowy agent-sonda."}
			}
		} else if probe != nil && *probe != "" {
			probeArg = *probe
		}
		if req.Enabled != nil {
			enabled = *req.Enabled
		}
		if _, err := tx.Exec(r.Context(), `UPDATE network_sites SET name=$2, cidrs=$3, probe_agent_id=$4::uuid, enabled=$5 WHERE id=$1::uuid`,
			siteID, name, cidrs, probeArg, enabled); err != nil {
			return audit.Entry{}, err
		}
		if err := seedSiteDevicesTx(r.Context(), tx, siteID, cidrs); err != nil {
			return audit.Entry{}, err
		}
		return audit.Entry{Action: "network.site_update", ObjectType: "network_site", ObjectID: siteID,
			Details: map[string]any{"name": name, "cidrs": cidrs}}, nil
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (s *Server) handleNetworkSiteDelete(w http.ResponseWriter, r *http.Request) {
	siteID := chi.URLParam(r, "id")
	var req struct {
		TOTPCode string `json:"totp_code"`
	}
	_ = decode(w, r, &req)
	if !reUUID.MatchString(siteID) {
		writeErr(w, 404, "not_found", "Nie znaleziono lokalizacji.")
		return
	}
	if !s.requireSite(w, r, siteID) {
		return
	}
	if !s.reauth(w, r, req.TOTPCode) {
		return
	}
	var name string
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		if err := tx.QueryRow(r.Context(), `SELECT name FROM network_sites WHERE id=$1::uuid`, siteID).Scan(&name); err != nil {
			if err == pgx.ErrNoRows {
				return audit.Entry{}, userErr{404, "not_found", "Nie znaleziono lokalizacji."}
			}
			return audit.Entry{}, err
		}
		_, err := tx.Exec(r.Context(), `DELETE FROM network_sites WHERE id=$1::uuid`, siteID)
		return audit.Entry{Action: "network.site_delete", ObjectType: "network_site", ObjectID: siteID,
			Details: map[string]any{"name": name}}, err
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) handleNetworkDevices(w http.ResponseWriter, r *http.Request) {
	siteID := r.URL.Query().Get("site_id")
	tid, bid := requestScope(r)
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
	s.enrichDeviceDisplay(r, list)
	if strings.Contains(r.URL.Query().Get("include"), "check_summary") {
		s.attachCheckSummaries(r, list)
	}
	writeJSON(w, 200, map[string]any{"devices": list})
}

// handleNetworkDiscovery returns enrolled agents vs discovered hosts without an agent (panel-style gap list).
func (s *Server) handleNetworkDiscovery(w http.ResponseWriter, r *http.Request) {
	siteID := strings.TrimSpace(r.URL.Query().Get("site_id"))
	tid, bid := requestScope(r)
	agents, err := s.Store.ListAgents(r.Context(), tid, bid)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	q := `
		SELECT d.id::text, d.site_id::text, host(d.ip), d.hostname, d.status, s.name, s.cidrs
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

	type agentHit struct {
		ID, Hostname, LastIP, Status string
		Online                       bool
	}
	byIP := map[string]agentHit{}
	byHost := map[string]agentHit{}
	var withAgent []map[string]any
	for _, a := range agents {
		if a.Status == "revoked" {
			continue
		}
		hit := agentHit{ID: a.ID, Hostname: a.Hostname, LastIP: a.LastIP, Status: a.Status, Online: a.Online}
		if a.LastIP != "" {
			byIP[a.LastIP] = hit
		}
		if a.Hostname != "" {
			byHost[strings.ToLower(a.Hostname)] = hit
		}
		withAgent = append(withAgent, map[string]any{
			"agent_id": a.ID, "hostname": a.Hostname, "last_ip": a.LastIP,
			"status": a.Status, "online": a.Online, "agent_version": a.AgentVersion, "client": a.Client,
		})
	}
	var without []map[string]any
	var matched int
	for rows.Next() {
		var id, site, ip, host, st, siteName string
		var cidrs []string
		if err := rows.Scan(&id, &site, &ip, &host, &st, &siteName, &cidrs); err != nil {
			s.internalErr(w, r, err)
			return
		}
		_, ok := byIP[ip]
		if !ok && host != "" {
			_, ok = byHost[strings.ToLower(host)]
		}
		if ok {
			matched++
			continue
		}
		without = append(without, map[string]any{
			"device_id": id, "site_id": site, "site": siteName, "ip": ip, "hostname": host,
			"status": st, "cidrs": cidrs,
		})
	}
	if withAgent == nil {
		withAgent = []map[string]any{}
	}
	if without == nil {
		without = []map[string]any{}
	}
	writeJSON(w, 200, map[string]any{
		"agents_with_agent":   withAgent,
		"hosts_without_agent": without,
		"matched_devices":     matched,
		"note":                "Hosts without agent come from network_devices (manual add or probe). Install MSI/ZIP on those IPs.",
	})
}

func (s *Server) annotateDevicesWithAgents(r *http.Request, devices []map[string]any) {
	tid, bid := requestScope(r)
	agents, err := s.Store.ListAgents(r.Context(), tid, bid)
	if err != nil {
		return
	}
	byIP := map[string]store.AgentRow{}
	byHost := map[string]store.AgentRow{}
	for _, a := range agents {
		if a.Status == "revoked" {
			continue
		}
		if a.LastIP != "" {
			byIP[a.LastIP] = a
		}
		if a.Hostname != "" {
			byHost[strings.ToLower(a.Hostname)] = a
		}
	}
	for _, d := range devices {
		ip, _ := d["ip"].(string)
		host, _ := d["hostname"].(string)
		if a, ok := byIP[ip]; ok {
			annotateAgentHostname(d, a)
			continue
		}
		if host != "" {
			if a, ok := byHost[strings.ToLower(host)]; ok {
				annotateAgentHostname(d, a)
				continue
			}
		}
		d["has_agent"] = false
		d["display_name"] = preferDeviceName(host, ip, "")
	}
}

func (s *Server) handleNetworkMap(w http.ResponseWriter, r *http.Request) {
	siteID := chi.URLParam(r, "id")
	if !reUUID.MatchString(siteID) {
		writeErr(w, 404, "not_found", "Nie znaleziono lokalizacji.")
		return
	}
	if !s.requireSite(w, r, siteID) {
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
	// Backfill gateway/seed hosts for sites created before auto-seed existed.
	var cidrs []string
	_ = s.Store.DB.QueryRow(r.Context(), `SELECT cidrs FROM network_sites WHERE id=$1::uuid`, siteID).Scan(&cidrs)
	_ = s.seedSiteDevices(r.Context(), siteID, cidrs)

	devs, err := s.Store.DB.Query(r.Context(), `
		SELECT id::text, host(ip), hostname, device_type, status, COALESCE(vendor,''), COALESCE(snmp_sysdescr,'')
		FROM network_devices WHERE site_id=$1::uuid ORDER BY ip`, siteID)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer devs.Close()
	var devices []map[string]any
	for devs.Next() {
		var id, ip, host, dtype, st, vendor, snmp string
		if err := devs.Scan(&id, &ip, &host, &dtype, &st, &vendor, &snmp); err != nil {
			s.internalErr(w, r, err)
			return
		}
		devices = append(devices, map[string]any{
			"id": id, "ip": ip, "hostname": host, "device_type": dtype, "status": st,
			"vendor": vendor, "snmp_sysdescr": snmp, "node_kind": "device",
		})
	}
	if devices == nil {
		devices = []map[string]any{}
	}
	s.enrichDeviceDisplay(r, devices)
	s.attachCheckSummaries(r, devices)
	writeJSON(w, 200, map[string]any{"site_id": siteID, "layout": nodes, "devices": devices})
}

func (s *Server) handleNetworkProbeRun(w http.ResponseWriter, r *http.Request) {
	siteID := chi.URLParam(r, "id")
	var req struct {
		TOTPCode     string `json:"totp_code"`
		ProbeAgentID string `json:"probe_agent_id"` // "" / "panel" = this server; UUID = agent on remote LAN
		Persist      *bool  `json:"persist"`
	}
	if !decode(w, r, &req) {
		return
	}
	if !reUUID.MatchString(siteID) {
		writeErr(w, 404, "not_found", "Nie znaleziono lokalizacji.")
		return
	}
	if !s.requireSite(w, r, siteID) {
		return
	}
	if !s.reauth(w, r, req.TOTPCode) {
		return
	}
	var probeID *string
	var cidrs []string
	err := s.Store.DB.QueryRow(r.Context(), `SELECT probe_agent_id::text, cidrs FROM network_sites WHERE id=$1::uuid`, siteID).Scan(&probeID, &cidrs)
	if err == pgx.ErrNoRows {
		writeErr(w, 404, "not_found", "Nie znaleziono lokalizacji.")
		return
	}
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	chosen := strings.TrimSpace(req.ProbeAgentID)
	if chosen == "" {
		if probeID != nil && strings.TrimSpace(*probeID) != "" {
			chosen = strings.TrimSpace(*probeID)
		} else {
			chosen = "panel" // default: panel host probes the LAN it sits on
		}
	}
	usePanel := chosen == "panel" || strings.EqualFold(chosen, "local") || chosen == "-"
	persist := true
	if req.Persist != nil {
		persist = *req.Persist
	}
	if !usePanel {
		if !reUUID.MatchString(chosen) {
			writeErr(w, 400, "bad_probe", "Nieprawidłowy agent-sonda.")
			return
		}
		var st string
		err = s.Store.DB.QueryRow(r.Context(), `SELECT status::text FROM agents WHERE id=$1::uuid`, chosen).Scan(&st)
		if err == pgx.ErrNoRows {
			writeErr(w, 400, "bad_probe", "Wybrany agent-sonda nie istnieje.")
			return
		}
		if err != nil {
			s.internalErr(w, r, err)
			return
		}
		if st == "revoked" {
			writeErr(w, 409, "revoked", "Wybrany agent-sonda jest odwołany.")
			return
		}
		if persist && (probeID == nil || *probeID != chosen) {
			if _, err := s.Store.DB.Exec(r.Context(), `UPDATE network_sites SET probe_agent_id=$2::uuid WHERE id=$1::uuid`, siteID, chosen); err != nil {
				s.internalErr(w, r, err)
				return
			}
		}
	} else if persist && probeID != nil && *probeID != "" {
		// Panel probe: clear agent binding so next run stays local.
		if _, err := s.Store.DB.Exec(r.Context(), `UPDATE network_sites SET probe_agent_id=NULL WHERE id=$1::uuid`, siteID); err != nil {
			s.internalErr(w, r, err)
			return
		}
	}

	targets, err := s.buildProbeTargets(r.Context(), siteID, cidrs)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	if len(targets) == 0 {
		writeErr(w, 409, "no_targets", "Brak urządzeń i CIDR do sondowania — dodaj urządzenie lub CIDR lokalizacji.")
		return
	}

	if usePanel {
		// Full CIDR scans can take minutes — run in background so the API stays responsive.
		go s.runPanelProbeJob(siteID, cidrs, targets)
		writeJSON(w, 200, map[string]any{
			"ok": true, "source": "panel", "targets": len(targets), "async": true,
			"note": fmt.Sprintf("Sonda panelu uruchomiona w tle (%d adresów z CIDR). Odśwież mapę za chwilę — odkryte hosty pojawią się automatycznie.", len(targets)),
		})
		return
	}

	uid := current(r).User.ID
	var cmdID string
	err = s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		var err error
		cmdID, err = store.EnqueueCommand(r.Context(), tx, s.CmdSigner, chosen, "network_probe",
			map[string]any{"site_id": siteID, "cidrs": cidrs, "targets": targets}, 30*time.Minute, &uid, &uid)
		return audit.Entry{Action: "network.probe_run", ObjectType: "network_site", ObjectID: siteID,
			Details: map[string]any{"command_id": cmdID, "targets": len(targets), "probe_agent_id": chosen}}, err
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "command_id": cmdID, "targets": len(targets), "probe_agent_id": chosen, "source": "agent",
		"note": fmt.Sprintf("Sonda agenta w kolejce — pełny skan CIDR (%d hostów).", len(targets))})
}

const maxDiscoveryHosts = 1024

func (s *Server) buildProbeTargets(ctx context.Context, siteID string, cidrs []string) ([]map[string]any, error) {
	_ = s.seedSiteDevices(ctx, siteID, cidrs)
	seen := map[string]bool{}
	var hosts []string
	add := func(ip string) {
		ip = strings.TrimSpace(ip)
		if ip == "" || seen[ip] {
			return
		}
		seen[ip] = true
		hosts = append(hosts, ip)
	}
	// Always sweep configured CIDRs (this was the bug: known devices short-circuited discovery).
	for _, c := range cidrs {
		for _, host := range cidrSeedHosts(c, maxDiscoveryHosts) {
			add(host)
			if len(hosts) >= maxDiscoveryHosts {
				break
			}
		}
		if len(hosts) >= maxDiscoveryHosts {
			break
		}
	}
	drows, err := s.Store.DB.Query(ctx, `SELECT host(ip) FROM network_devices WHERE site_id=$1::uuid`, siteID)
	if err != nil {
		return nil, err
	}
	defer drows.Close()
	for drows.Next() {
		var ip string
		if err := drows.Scan(&ip); err != nil {
			return nil, err
		}
		add(ip)
	}
	targets := make([]map[string]any, 0, len(hosts))
	for _, host := range hosts {
		// One liveness probe per host (ICMP on agent / TCP common ports on panel).
		targets = append(targets, map[string]any{"host": host, "kind": "icmp"})
	}
	return targets, nil
}

func (s *Server) runPanelProbeJob(siteID string, cidrs []string, targets []map[string]any) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	results := runPanelProbe(ctx, targets)
	payload, _ := json.Marshal(map[string]any{"site_id": siteID, "cidrs": cidrs, "targets": targets, "source": "panel"})
	details := map[string]any{"results": results, "up": countProbeUp(results), "total": len(results), "source": "panel"}
	err := pgx.BeginFunc(ctx, s.Store.DB, func(tx pgx.Tx) error {
		if err := agentapi.ApplyNetworkProbeResult(ctx, tx, "", payload, details); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `UPDATE network_sites SET last_probe_at=now() WHERE id=$1::uuid`, siteID)
		return err
	})
	if err != nil {
		slog.Error("panel probe job", "site", siteID, "err", err)
		return
	}
	slog.Info("panel probe done", "site", siteID, "targets", len(targets), "up", details["up"])
}

func countProbeUp(results []map[string]any) int {
	n := 0
	for _, r := range results {
		if ok, _ := r["ok"].(bool); ok {
			n++
		}
	}
	return n
}

// runPanelProbe checks targets from the panel host (TCP). ICMP is emulated via common TCP ports
// because the distroless container has no CAP_NET_RAW.
func runPanelProbe(ctx context.Context, targets []map[string]any) []map[string]any {
	workers := 64
	if len(targets) < workers {
		workers = len(targets)
	}
	if workers < 1 {
		return nil
	}
	type job struct {
		idx int
		t   map[string]any
	}
	jobs := make(chan job, len(targets))
	out := make([]map[string]any, len(targets))
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				out[j.idx] = probeOneTarget(ctx, j.t)
			}
		}()
	}
	for i, t := range targets {
		jobs <- job{i, t}
	}
	close(jobs)
	wg.Wait()
	return out
}

func probeOneTarget(ctx context.Context, t map[string]any) map[string]any {
	host, _ := t["host"].(string)
	kind, _ := t["kind"].(string)
	row := map[string]any{"host": host, "kind": kind}
	if host == "" {
		row["ok"] = false
		row["message"] = "empty host"
		return row
	}
	switch kind {
	case "tcp_port":
		port := 0
		switch p := t["port"].(type) {
		case float64:
			port = int(p)
		case int:
			port = p
		case string:
			port, _ = strconv.Atoi(p)
		}
		ok, lat, msg := tcpProbe(ctx, host, port)
		row["ok"] = ok
		row["latency_ms"] = lat
		row["message"] = msg
		row["port"] = port
	case "http":
		url, _ := t["url"].(string)
		if url == "" {
			port := 80
			switch p := t["port"].(type) {
			case float64:
				port = int(p)
			case int:
				port = p
			}
			url = fmt.Sprintf("http://%s:%d/", host, port)
		}
		ok, lat, msg := httpProbe(ctx, url)
		row["ok"] = ok
		row["latency_ms"] = lat
		row["message"] = msg
		row["url"] = url
	case "snmp", "snmp_oid":
		// Panel cannot do real UDP SNMP — skip without fail/alerts; agent path handles SNMP.
		row["skip"] = true
		row["message"] = "snmp skipped on panel (requires probe agent)"
	case "smb":
		// SMB check: TCP dial to port 445.
		ok, lat, msg := tcpProbe(ctx, host, 445)
		row["ok"] = ok
		row["latency_ms"] = lat
		row["message"] = msg
		row["port"] = 445
	case "pop3":
		// POP3 check: TCP dial to port 110 (or 995 for TLS) + read banner.
		port := 110
		if p, ok := t["port"]; ok {
			switch v := p.(type) {
			case float64:
				port = int(v)
			case int:
				port = v
			}
		}
		ok, lat, msg := tcpBannerProbe(ctx, host, port, "+OK")
		row["ok"] = ok
		row["latency_ms"] = lat
		row["message"] = msg
		row["port"] = port
	case "imap":
		// IMAP check: TCP dial to port 143 (or 993 for TLS) + read banner.
		port := 143
		if p, ok := t["port"]; ok {
			switch v := p.(type) {
			case float64:
				port = int(v)
			case int:
				port = v
			}
		}
		ok, lat, msg := tcpBannerProbe(ctx, host, port, "* OK")
		row["ok"] = ok
		row["latency_ms"] = lat
		row["message"] = msg
		row["port"] = port
	case "sql":
		// SQL check: TCP dial to port 1433 (MSSQL), 3306 (MySQL), 5432 (Postgres), or custom.
		port := 1433
		if p, ok := t["port"]; ok {
			switch v := p.(type) {
			case float64:
				port = int(v)
			case int:
				port = v
			}
		}
		ok, lat, msg := tcpProbe(ctx, host, port)
		row["ok"] = ok
		row["latency_ms"] = lat
		row["message"] = msg
		row["port"] = port
	default: // icmp → TCP liveness on common ports (no raw ICMP in container)
		ports := []int{445, 443, 80, 22, 3389}
		var lastMsg string
		var lastLat float64
		for _, port := range ports {
			ok, lat, msg := tcpProbe(ctx, host, port)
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

// tcpBannerProbe connects to TCP host:port and checks that the server greeting
// contains the expected prefix (e.g. "+OK" for POP3, "* OK" for IMAP).
func tcpBannerProbe(ctx context.Context, host string, port int, expectPrefix string) (bool, float64, string) {
	if port < 1 || port > 65535 {
		return false, 0, "bad port"
	}
	d := net.Dialer{Timeout: 2 * time.Second}
	start := time.Now()
	c, err := d.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	lat := float64(time.Since(start).Milliseconds())
	if err != nil {
		return false, lat, err.Error()
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 256)
	n, err := c.Read(buf)
	if err != nil || n == 0 {
		return false, lat, "no banner received"
	}
	banner := string(buf[:n])
	if strings.HasPrefix(banner, expectPrefix) {
		return true, lat, "banner: " + strings.TrimSpace(banner[:min(len(banner), 80)])
	}
	return false, lat, "unexpected banner: " + strings.TrimSpace(banner[:min(len(banner), 80)])
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func tcpProbe(ctx context.Context, host string, port int) (bool, float64, string) {
	if port < 1 || port > 65535 {
		return false, 0, "bad port"
	}
	d := net.Dialer{Timeout: 800 * time.Millisecond}
	start := time.Now()
	c, err := d.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	lat := float64(time.Since(start).Milliseconds())
	if err != nil {
		return false, lat, err.Error()
	}
	_ = c.Close()
	return true, lat, "open"
}

func (s *Server) handleNetworkDeviceCreate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		SiteID     string `json:"site_id"`
		IP         string `json:"ip"`
		Hostname   string `json:"hostname"`
		DeviceType string `json:"device_type"`
		Importance string `json:"importance"`
		IsServer   *bool  `json:"is_server"`
		IsRouter   *bool  `json:"is_router"`
		TOTPCode   string `json:"totp_code"`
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
	dtype := strings.ToLower(strings.TrimSpace(req.DeviceType))
	allowedTypes := map[string]bool{
		"unknown": true, "host": true, "server": true, "router": true, "switch": true,
		"printer": true, "nas": true, "firewall": true, "ap": true, "camera": true,
	}
	if dtype == "" {
		dtype = "unknown"
	}
	if req.IsServer != nil && *req.IsServer {
		dtype = "server"
	}
	if req.IsRouter != nil && *req.IsRouter {
		dtype = "router"
	}
	if !allowedTypes[dtype] {
		writeErr(w, 400, "bad_type", "Nieobsługiwany typ urządzenia.")
		return
	}
	imp := strings.ToLower(strings.TrimSpace(req.Importance))
	if imp == "" {
		imp = "normal"
	}
	allowedImp := map[string]bool{"critical": true, "important": true, "normal": true, "low": true}
	if !allowedImp[imp] {
		writeErr(w, 400, "bad_importance", "Ważność: critical|important|normal|low")
		return
	}
	metaObj := map[string]any{"importance": imp}
	if req.IsServer != nil {
		metaObj["is_server"] = *req.IsServer
	}
	if req.IsRouter != nil {
		metaObj["is_router"] = *req.IsRouter
	}
	metaBytes, _ := json.Marshal(metaObj)
	var id string
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		err := tx.QueryRow(r.Context(), `
			INSERT INTO network_devices (site_id, ip, hostname, device_type, status, meta)
			VALUES ($1::uuid,$2::inet,$3,$4,'unknown',$5::jsonb)
			ON CONFLICT (site_id, ip) DO UPDATE SET
				hostname=EXCLUDED.hostname,
				device_type=EXCLUDED.device_type,
				meta = COALESCE(network_devices.meta,'{}'::jsonb) || EXCLUDED.meta
			RETURNING id::text`, req.SiteID, req.IP, cleanText(req.Hostname, 253), dtype, string(metaBytes)).Scan(&id)
		return audit.Entry{Action: "network.device_create", ObjectType: "network_device", ObjectID: id,
			Details: map[string]any{"ip": req.IP, "device_type": dtype, "importance": imp}}, err
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 201, map[string]any{"ok": true, "id": id, "device_type": dtype, "importance": imp})
}

func (s *Server) handleNetworkDeviceDelete(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	var req struct {
		TOTPCode string `json:"totp_code"`
	}
	_ = decode(w, r, &req)
	if !reUUID.MatchString(id) {
		writeErr(w, 404, "not_found", "Nie znaleziono urządzenia.")
		return
	}
	if !s.deviceInScope(w, r, id) {
		return
	}
	if !s.reauth(w, r, req.TOTPCode) {
		return
	}
	var ip, host string
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		if err := tx.QueryRow(r.Context(), `SELECT host(ip), COALESCE(hostname,'') FROM network_devices WHERE id=$1::uuid`, id).Scan(&ip, &host); err != nil {
			if err == pgx.ErrNoRows {
				return audit.Entry{}, userErr{404, "not_found", "Nie znaleziono urządzenia."}
			}
			return audit.Entry{}, err
		}
		_, err := tx.Exec(r.Context(), `DELETE FROM network_devices WHERE id=$1::uuid`, id)
		return audit.Entry{Action: "network.device_delete", ObjectType: "network_device", ObjectID: id,
			Details: map[string]any{"ip": ip, "hostname": host}}, err
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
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
	if !s.requireSite(w, r, siteID) {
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
	tid, bid := requestScope(r)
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

// seedSiteDevices inserts only the likely gateway when the site has no devices yet
// (full discovery comes from CIDR sweeps, not from seeding).
func (s *Server) seedSiteDevices(ctx context.Context, siteID string, cidrs []string) error {
	var n int
	if err := s.Store.DB.QueryRow(ctx, `SELECT count(*) FROM network_devices WHERE site_id=$1::uuid`, siteID).Scan(&n); err != nil {
		return err
	}
	if n > 0 {
		return nil
	}
	gw := gatewayGuess(firstCIDR(cidrs))
	if gw == "" {
		return nil
	}
	_, err := s.Store.DB.Exec(ctx, `
		INSERT INTO network_devices (site_id, ip, hostname, device_type, status)
		VALUES ($1::uuid,$2::inet,'gateway','router','unknown')
		ON CONFLICT (site_id, ip) DO NOTHING`, siteID, gw)
	return err
}

func seedSiteDevicesTx(ctx context.Context, tx pgx.Tx, siteID string, cidrs []string) error {
	gw := gatewayGuess(firstCIDR(cidrs))
	if gw == "" {
		return nil
	}
	_, err := tx.Exec(ctx, `
		INSERT INTO network_devices (site_id, ip, hostname, device_type, status)
		VALUES ($1::uuid,$2::inet,'gateway','router','unknown')
		ON CONFLICT (site_id, ip) DO NOTHING`, siteID, gw)
	return err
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

func firstCIDR(cidrs []string) string {
	for _, c := range cidrs {
		if trimSpace(c) != "" {
			return trimSpace(c)
		}
	}
	return ""
}

// gatewayGuess returns network+1 for a simple dotted IPv4 CIDR (e.g. 192.168.10.0/24 → 192.168.10.1).
func gatewayGuess(cidr string) string {
	hosts := cidrSeedHosts(cidr, 1)
	if len(hosts) == 0 {
		return ""
	}
	return hosts[0]
}

// cidrSeedHosts returns up to maxHosts usable IPv4 addresses from a CIDR (network+1 …), capped for signed probes.
func cidrSeedHosts(cidr string, maxHosts int) []string {
	cidr = trimSpace(cidr)
	if cidr == "" || maxHosts <= 0 {
		return nil
	}
	_, ipnet, err := net.ParseCIDR(cidr)
	if err != nil {
		// Fallback for bare "a.b.c.0/24" already handled by ParseCIDR; try gateway-only guess.
		slash := strings.IndexByte(cidr, '/')
		if slash <= 0 {
			return nil
		}
		ip := net.ParseIP(cidr[:slash])
		if ip == nil || ip.To4() == nil {
			return nil
		}
		v4 := ip.To4()
		v4[3] = 1
		return []string{v4.String()}
	}
	ones, bits := ipnet.Mask.Size()
	if bits != 32 || ones < 16 {
		// Refuse huge ranges; only seed gateway for wide nets.
		ip := ipnet.IP.To4()
		if ip == nil {
			return nil
		}
		gw := make(net.IP, len(ip))
		copy(gw, ip)
		gw[3] = 1
		if ipnet.Contains(gw) {
			return []string{gw.String()}
		}
		return nil
	}
	start := ipnet.IP.Mask(ipnet.Mask).To4()
	if start == nil {
		return nil
	}
	ip := make(net.IP, len(start))
	copy(ip, start)
	var out []string
	for ; ipnet.Contains(ip); incIP(ip) {
		v4 := ip.To4()
		if v4 == nil {
			break
		}
		// Skip network and broadcast for typical /24+.
		if ones >= 24 {
			last := v4[3]
			if last == 0 || last == 255 {
				continue
			}
		}
		out = append(out, v4.String())
		if len(out) >= maxHosts {
			break
		}
	}
	return out
}

func incIP(ip net.IP) {
	for j := len(ip) - 1; j >= 0; j-- {
		ip[j]++
		if ip[j] > 0 {
			break
		}
	}
}

// handleSnmpInterfaces returns stored ifIn/ifOut counter deltas for a network device.
// Data is populated by probe agents executing snmp_poll_interfaces commands (agent ≥ 0.10.16).
func (s *Server) handleSnmpInterfaces(w http.ResponseWriter, r *http.Request) {
	deviceID := chi.URLParam(r, "id")
	if !reUUID.MatchString(deviceID) {
		writeErr(w, 404, "not_found", "Nie znaleziono urządzenia.")
		return
	}
	q := r.URL.Query()
	hours, _ := strconv.Atoi(q.Get("hours"))
	if hours <= 0 || hours > 24*7 {
		hours = 24
	}

	// Verify device visibility (tenant scope).
	tid, bid := requestScope(r)
	var devCheck int
	err := s.Store.DB.QueryRow(r.Context(), `
		SELECT count(*) FROM network_devices d
		JOIN network_sites s ON s.id=d.site_id
		WHERE d.id=$1::uuid
		  AND ($2='' OR s.tenant_id=$2::uuid)
		  AND ($3='' OR s.branch_id=$3::uuid)`, deviceID, tid, bid).Scan(&devCheck)
	if err != nil || devCheck == 0 {
		writeErr(w, 404, "not_found", "Nie znaleziono urządzenia.")
		return
	}

	// Retrieve raw counter samples; compute per-interval rates in Go.
	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT if_index, if_name, if_descr, if_speed, COALESCE(if_oper_status,0), in_octets, out_octets, in_errors, out_errors, sampled_at
		FROM snmp_interface_counters
		WHERE device_id=$1::uuid AND sampled_at > now() - ($2::int * interval '1 hour')
		ORDER BY if_index, sampled_at ASC
		LIMIT 10000`, deviceID, hours)
	if err != nil {
		// Pre-migrate / missing column: return empty.
		writeJSON(w, 200, map[string]any{"interfaces": []any{}, "hours": hours, "note": "Wymaga agenta sondy ≥ 0.10.16 (snmp_poll_interfaces)."})
		return
	}
	defer rows.Close()

	type sample struct {
		at                             time.Time
		inOct, outOct, inErr, outErr   int64
		oper                           int
	}
	type ifData struct {
		name, descr    string
		speed          *int64
		operStatus     int
		samples        []sample
	}
	byIface := map[int]*ifData{}
	ifOrder := []int{}

	for rows.Next() {
		var idx int
		var name, descr string
		var speed *int64
		var oper int
		var inOct, outOct, inErr, outErr int64
		var at time.Time
		if err := rows.Scan(&idx, &name, &descr, &speed, &oper, &inOct, &outOct, &inErr, &outErr, &at); err != nil {
			continue
		}
		if _, ok := byIface[idx]; !ok {
			byIface[idx] = &ifData{name: name, descr: descr, speed: speed, operStatus: oper}
			ifOrder = append(ifOrder, idx)
		} else if oper > 0 {
			byIface[idx].operStatus = oper
		}
		byIface[idx].samples = append(byIface[idx].samples, sample{at: at, inOct: inOct, outOct: outOct, inErr: inErr, outErr: outErr, oper: oper})
	}

	// Calculate per-interval rates (bps = octets_delta * 8 / seconds_delta).
	type ratePoint struct {
		T      time.Time `json:"t"`
		InBps  float64   `json:"in_bps"`
		OutBps float64   `json:"out_bps"`
	}
	type ifaceResult struct {
		Index      int         `json:"if_index"`
		Name       string      `json:"if_name"`
		Descr      string      `json:"if_descr"`
		Speed      *int64      `json:"if_speed,omitempty"`
		OperStatus int         `json:"if_oper_status,omitempty"`
		Points     []ratePoint `json:"points"`
	}

	var result []ifaceResult
	for _, idx := range ifOrder {
		d := byIface[idx]
		var pts []ratePoint
		for i := 1; i < len(d.samples); i++ {
			prev, cur := d.samples[i-1], d.samples[i]
			secs := cur.at.Sub(prev.at).Seconds()
			if secs <= 0 {
				continue
			}
			// Prefer 64-bit (ifHC*) — wrap only when delta is absurd for interval (legacy 32-bit).
			inDelta := cur.inOct - prev.inOct
			if inDelta < 0 {
				if prev.inOct <= (1<<32) && cur.inOct <= (1<<32) {
					inDelta += 1 << 32
				} else {
					continue
				}
			}
			outDelta := cur.outOct - prev.outOct
			if outDelta < 0 {
				if prev.outOct <= (1<<32) && cur.outOct <= (1<<32) {
					outDelta += 1 << 32
				} else {
					continue
				}
			}
			pts = append(pts, ratePoint{
				T:      cur.at,
				InBps:  float64(inDelta) * 8 / secs,
				OutBps: float64(outDelta) * 8 / secs,
			})
		}
		if pts == nil {
			pts = []ratePoint{}
		}
		result = append(result, ifaceResult{
			Index: idx, Name: d.name, Descr: d.descr, Speed: d.speed,
			OperStatus: d.operStatus, Points: pts,
		})
	}
	if result == nil {
		result = []ifaceResult{}
	}
	writeJSON(w, 200, map[string]any{
		"interfaces": result,
		"hours":      hours,
		"note":       "Dane z agenta sondy (snmp_poll_interfaces); 1 próbka / 5 min; prędkość w bps.",
	})
}
