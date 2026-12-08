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

// serviceChip maps a check kind (+ optional tcp port) to a dense chip key.
func serviceChipKey(kind string, params []byte) string {
	kind = strings.ToLower(strings.TrimSpace(kind))
	switch kind {
	case "icmp":
		return "ping"
	case "http", "https":
		return "http"
	case "smb":
		return "smb"
	case "snmp", "snmp_get", "snmp_walk", "snmpv3":
		return "snmp"
	case "tcp_port":
		var p struct {
			Port int `json:"port"`
		}
		_ = json.Unmarshal(params, &p)
		switch p.Port {
		case 53:
			return "dns"
		case 3389:
			return "rdp"
		case 22:
			return "ssh"
		case 80, 443:
			return "http"
		case 445:
			return "smb"
		case 9100:
			return "print"
		default:
			return ""
		}
	default:
		return ""
	}
}

func chipStatus(ok *bool) string {
	if ok == nil {
		return "na"
	}
	if *ok {
		return "ok"
	}
	return "fail"
}

func emptyServiceSummary() map[string]string {
	return map[string]string{
		"ping": "na", "dns": "na", "http": "na", "snmp": "na",
		"rdp": "na", "ssh": "na", "smb": "na", "print": "na",
	}
}

// attachCheckSummaries fills services chip map for each device when include=check_summary.
func (s *Server) attachCheckSummaries(r *http.Request, devices []map[string]any) {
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
		devices[i]["services"] = emptyServiceSummary()
	}
	if len(ids) == 0 {
		return
	}
	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT c.device_id::text, c.kind, c.params, c.last_ok
		FROM network_checks c
		WHERE c.device_id = ANY($1::uuid[]) AND c.enabled`, ids)
	if err != nil {
		return
	}
	defer rows.Close()
	for rows.Next() {
		var deviceID, kind string
		var params []byte
		var lastOK *bool
		if err := rows.Scan(&deviceID, &kind, &params, &lastOK); err != nil {
			continue
		}
		key := serviceChipKey(kind, params)
		if key == "" {
			continue
		}
		i, ok := idx[deviceID]
		if !ok {
			continue
		}
		svc, _ := devices[i]["services"].(map[string]string)
		if svc == nil {
			svc = emptyServiceSummary()
		}
		// Prefer fail over ok over na when multiple checks map to same chip.
		cur := svc[key]
		next := chipStatus(lastOK)
		if cur == "fail" || (cur == "ok" && next == "na") {
			continue
		}
		if next == "fail" || cur == "na" || next == "ok" {
			svc[key] = next
		}
		devices[i]["services"] = svc
	}
}

func (s *Server) handleNetworkTree(w http.ResponseWriter, r *http.Request) {
	tid, bid := requestScope(r)
	sites, err := s.Store.DB.Query(r.Context(), `
		SELECT s.id::text, s.name, COALESCE(s.branch_id::text,''),
		       COALESCE((SELECT COUNT(*) FROM network_devices d WHERE d.site_id=s.id),0)::int,
		       COALESCE((SELECT COUNT(*) FROM network_devices d WHERE d.site_id=s.id AND d.status='up'),0)::int,
		       COALESCE((SELECT COUNT(*) FROM network_devices d WHERE d.site_id=s.id AND d.status='down'),0)::int,
		       COALESCE((SELECT COUNT(*) FROM network_devices d WHERE d.site_id=s.id AND d.status NOT IN ('up','down')),0)::int,
		       COALESCE((SELECT COUNT(*) FROM network_alerts a WHERE a.site_id=s.id AND a.status='open'),0)::int
		FROM network_sites s
		WHERE ($1='' OR s.tenant_id=$1::uuid) AND ($2='' OR s.branch_id=$2::uuid)
		ORDER BY s.name`, tid, bid)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer sites.Close()
	var siteNodes []map[string]any
	for sites.Next() {
		var id, name, branch string
		var total, up, down, warn, alerts int
		if err := sites.Scan(&id, &name, &branch, &total, &up, &down, &warn, &alerts); err != nil {
			s.internalErr(w, r, err)
			return
		}
		siteNodes = append(siteNodes, map[string]any{
			"id": id, "name": name, "branch_id": branch,
			"devices": total, "up": up, "down": down, "warn": warn, "open_alerts": alerts,
			"kind": "site",
		})
	}
	maps, err := s.Store.DB.Query(r.Context(), `
		SELECT m.id::text, m.name, m.kind, m.visibility, COALESCE(m.branch_id::text,''),
		       COALESCE((SELECT COUNT(*) FROM network_map_members mm WHERE mm.map_id=m.id),0)::int
		FROM network_maps m
		WHERE ($1='' OR m.tenant_id=$1::uuid) AND ($2='' OR m.branch_id IS NULL OR m.branch_id=$2::uuid)
		ORDER BY m.visibility, m.name`, tid, bid)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer maps.Close()
	var privateMaps, publicMaps []map[string]any
	for maps.Next() {
		var id, name, kind, vis, branch string
		var members int
		if err := maps.Scan(&id, &name, &kind, &vis, &branch, &members); err != nil {
			s.internalErr(w, r, err)
			return
		}
		node := map[string]any{
			"id": id, "name": name, "kind": kind, "visibility": vis,
			"branch_id": branch, "members": members, "node": "map",
		}
		if vis == "public" {
			publicMaps = append(publicMaps, node)
		} else {
			privateMaps = append(privateMaps, node)
		}
	}
	if siteNodes == nil {
		siteNodes = []map[string]any{}
	}
	if privateMaps == nil {
		privateMaps = []map[string]any{}
	}
	if publicMaps == nil {
		publicMaps = []map[string]any{}
	}
	writeJSON(w, 200, map[string]any{
		"sites":          siteNodes,
		"maps_private":   privateMaps,
		"maps_public":    publicMaps,
		"networks_label": "SIECI",
	})
}

func (s *Server) handleNetworkMapsList(w http.ResponseWriter, r *http.Request) {
	tid, bid := requestScope(r)
	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT m.id::text, m.name, m.kind, m.visibility, COALESCE(m.branch_id::text,''), m.description,
		       m.filter_jsonb, m.layout_jsonb, m.created_at, m.updated_at,
		       COALESCE((SELECT COUNT(*) FROM network_map_members mm WHERE mm.map_id=m.id),0)::int
		FROM network_maps m
		WHERE ($1='' OR m.tenant_id=$1::uuid) AND ($2='' OR m.branch_id IS NULL OR m.branch_id=$2::uuid)
		ORDER BY m.name`, tid, bid)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()
	var list []map[string]any
	for rows.Next() {
		var id, name, kind, vis, branch, desc string
		var filter, layout []byte
		var created, updated time.Time
		var members int
		if err := rows.Scan(&id, &name, &kind, &vis, &branch, &desc, &filter, &layout, &created, &updated, &members); err != nil {
			s.internalErr(w, r, err)
			return
		}
		list = append(list, map[string]any{
			"id": id, "name": name, "kind": kind, "visibility": vis, "branch_id": branch,
			"description": desc, "filter": json.RawMessage(filter), "layout": json.RawMessage(layout),
			"created_at": created, "updated_at": updated, "members": members,
		})
	}
	if list == nil {
		list = []map[string]any{}
	}
	writeJSON(w, 200, map[string]any{"maps": list})
}

func (s *Server) handleNetworkMapCreate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TenantID    string          `json:"tenant_id"`
		BranchID    string          `json:"branch_id"`
		Name        string          `json:"name"`
		Kind        string          `json:"kind"`
		Visibility  string          `json:"visibility"`
		Description string          `json:"description"`
		Filter      json.RawMessage `json:"filter"`
		DeviceIDs   []string        `json:"device_ids"`
		TOTPCode    string          `json:"totp_code"`
	}
	if !decode(w, r, &req) {
		return
	}
	if !s.reauth(w, r, req.TOTPCode) {
		return
	}
	tid, _ := requestScope(r)
	if tid == "" {
		tid = strings.TrimSpace(req.TenantID)
	}
	if !reUUID.MatchString(tid) {
		writeErr(w, 400, "tenant_required", "Wybierz klienta.")
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		writeErr(w, 400, "bad_name", "Podaj nazwę mapy.")
		return
	}
	kind := req.Kind
	if kind != "smart" {
		kind = "user"
	}
	vis := req.Visibility
	if vis != "public" {
		vis = "private"
	}
	filter := []byte("{}")
	if len(req.Filter) > 0 {
		filter = req.Filter
	} else if kind == "smart" && strings.Contains(strings.ToLower(name), "agent") {
		// Default smart map named like "Podłączone agenty" → agents by OS.
		filter = []byte(`{"source":"agents","group_by":"os","include_agents":true}`)
	}
	var branch any
	if reUUID.MatchString(req.BranchID) {
		branch = req.BranchID
	}
	var id string
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		if err := tx.QueryRow(r.Context(), `
			INSERT INTO network_maps (tenant_id, branch_id, name, kind, visibility, description, filter_jsonb)
			VALUES ($1::uuid, $2, $3, $4, $5, $6, $7::jsonb) RETURNING id::text`,
			tid, branch, name, kind, vis, strings.TrimSpace(req.Description), filter).Scan(&id); err != nil {
			return audit.Entry{}, err
		}
		for _, did := range req.DeviceIDs {
			if !reUUID.MatchString(did) {
				continue
			}
			_, _ = tx.Exec(r.Context(), `
				INSERT INTO network_map_members (map_id, device_id) VALUES ($1::uuid, $2::uuid)
				ON CONFLICT DO NOTHING`, id, did)
		}
		return audit.Entry{Action: "network_map.create", ObjectType: "network_map", ObjectID: id,
			Details: map[string]any{"name": name, "kind": kind}}, nil
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 201, map[string]any{"id": id, "name": name, "kind": kind, "visibility": vis})
}

func (s *Server) handleNetworkMapUpdate(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if !reUUID.MatchString(id) {
		writeErr(w, 404, "not_found", "Nie znaleziono mapy.")
		return
	}
	var req struct {
		Name        *string          `json:"name"`
		Visibility  *string          `json:"visibility"`
		Description *string          `json:"description"`
		Filter      *json.RawMessage `json:"filter"`
		Layout      *json.RawMessage `json:"layout"`
		DeviceIDs   *[]string        `json:"device_ids"`
		TOTPCode    string           `json:"totp_code"`
	}
	if !decode(w, r, &req) {
		return
	}
	if !s.reauth(w, r, req.TOTPCode) {
		return
	}
	tid, _ := requestScope(r)
	var owner string
	if err := s.Store.DB.QueryRow(r.Context(), `SELECT tenant_id::text FROM network_maps WHERE id=$1::uuid`, id).Scan(&owner); err != nil {
		writeErr(w, 404, "not_found", "Nie znaleziono mapy.")
		return
	}
	if tid != "" && tid != owner {
		writeErr(w, 403, "forbidden", "Brak dostępu.")
		return
	}
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		if req.Name != nil {
			if _, err := tx.Exec(r.Context(), `UPDATE network_maps SET name=$2, updated_at=now() WHERE id=$1::uuid`, id, strings.TrimSpace(*req.Name)); err != nil {
				return audit.Entry{}, err
			}
		}
		if req.Visibility != nil {
			vis := "private"
			if *req.Visibility == "public" {
				vis = "public"
			}
			if _, err := tx.Exec(r.Context(), `UPDATE network_maps SET visibility=$2, updated_at=now() WHERE id=$1::uuid`, id, vis); err != nil {
				return audit.Entry{}, err
			}
		}
		if req.Description != nil {
			if _, err := tx.Exec(r.Context(), `UPDATE network_maps SET description=$2, updated_at=now() WHERE id=$1::uuid`, id, *req.Description); err != nil {
				return audit.Entry{}, err
			}
		}
		if req.Filter != nil {
			if _, err := tx.Exec(r.Context(), `UPDATE network_maps SET filter_jsonb=$2::jsonb, updated_at=now() WHERE id=$1::uuid`, id, []byte(*req.Filter)); err != nil {
				return audit.Entry{}, err
			}
		}
		if req.Layout != nil {
			if _, err := tx.Exec(r.Context(), `UPDATE network_maps SET layout_jsonb=$2::jsonb, updated_at=now() WHERE id=$1::uuid`, id, []byte(*req.Layout)); err != nil {
				return audit.Entry{}, err
			}
		}
		if req.DeviceIDs != nil {
			if _, err := tx.Exec(r.Context(), `DELETE FROM network_map_members WHERE map_id=$1::uuid`, id); err != nil {
				return audit.Entry{}, err
			}
			for _, did := range *req.DeviceIDs {
				if !reUUID.MatchString(did) {
					continue
				}
				_, _ = tx.Exec(r.Context(), `
					INSERT INTO network_map_members (map_id, device_id) VALUES ($1::uuid, $2::uuid)
					ON CONFLICT DO NOTHING`, id, did)
			}
		}
		return audit.Entry{Action: "network_map.update", ObjectType: "network_map", ObjectID: id}, nil
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "id": id})
}

func (s *Server) handleNetworkMapDelete(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if !reUUID.MatchString(id) {
		writeErr(w, 404, "not_found", "Nie znaleziono mapy.")
		return
	}
	var req struct {
		TOTPCode string `json:"totp_code"`
	}
	_ = decode(w, r, &req)
	if !s.reauth(w, r, req.TOTPCode) {
		return
	}
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		tag, err := tx.Exec(r.Context(), `DELETE FROM network_maps WHERE id=$1::uuid`, id)
		if err != nil {
			return audit.Entry{}, err
		}
		if tag.RowsAffected() == 0 {
			return audit.Entry{}, userErr{status: 404, code: "not_found", msg: "Nie znaleziono mapy."}
		}
		return audit.Entry{Action: "network_map.delete", ObjectType: "network_map", ObjectID: id}, nil
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) handleNetworkDeviceDuplicates(w http.ResponseWriter, r *http.Request) {
	tid, bid := requestScope(r)
	rows, err := s.Store.DB.Query(r.Context(), `
		WITH scoped AS (
		  SELECT d.id::text, d.site_id::text, s.name AS site_name, host(d.ip) AS ip,
		         COALESCE(d.mac::text,'') AS mac, lower(d.hostname) AS host_l, d.hostname, d.status
		  FROM network_devices d JOIN network_sites s ON s.id=d.site_id
		  WHERE ($1='' OR s.tenant_id=$1::uuid) AND ($2='' OR s.branch_id=$2::uuid)
		)
		SELECT 'mac' AS reason, mac AS key, json_agg(json_build_object(
		  'id', id, 'site_id', site_id, 'site', site_name, 'ip', ip, 'hostname', hostname, 'status', status
		) ORDER BY ip)::text
		FROM scoped WHERE mac <> '' AND mac <> '00:00:00:00:00:00'
		GROUP BY mac HAVING COUNT(*) > 1
		UNION ALL
		SELECT 'hostname', host_l, json_agg(json_build_object(
		  'id', id, 'site_id', site_id, 'site', site_name, 'ip', ip, 'hostname', hostname, 'status', status, 'mac', mac
		) ORDER BY ip)::text
		FROM scoped WHERE host_l <> ''
		GROUP BY host_l HAVING COUNT(DISTINCT site_id) > 1 OR COUNT(*) > 1
		LIMIT 200`, tid, bid)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()
	var groups []map[string]any
	for rows.Next() {
		var reason, key, raw string
		if err := rows.Scan(&reason, &key, &raw); err != nil {
			s.internalErr(w, r, err)
			return
		}
		var devices []any
		_ = json.Unmarshal([]byte(raw), &devices)
		groups = append(groups, map[string]any{"reason": reason, "key": key, "devices": devices})
	}
	if groups == nil {
		groups = []map[string]any{}
	}
	writeJSON(w, 200, map[string]any{"duplicates": groups, "count": len(groups)})
}
