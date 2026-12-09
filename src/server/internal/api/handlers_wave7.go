package api

// handlers_wave7.go — Wave 7 depth: SNMP environmental OID profiles,
// EXE/registry inventory, file distribute (WMI-copy thin slice),
// and self-service activity portal summary.

import (
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"

	"github.com/ar-net/ar-net-panel/server/internal/audit"
	"github.com/ar-net/ar-net-panel/server/internal/store"
)

// ---------- SNMP OID profiles ----------

func (s *Server) handleSNMPOidProfilesList(w http.ResponseWriter, r *http.Request) {
	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT id::text, name, device_class, description, oids, enabled, created_at
		FROM snmp_oid_profiles
		WHERE enabled
		ORDER BY device_class, name`)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()
	var list []map[string]any
	for rows.Next() {
		var id, name, class, desc string
		var oids []byte
		var enabled bool
		var created time.Time
		if err := rows.Scan(&id, &name, &class, &desc, &oids, &enabled, &created); err != nil {
			s.internalErr(w, r, err)
			return
		}
		var oidList any = []any{}
		_ = json.Unmarshal(oids, &oidList)
		list = append(list, map[string]any{
			"id": id, "name": name, "device_class": class, "description": desc,
			"oids": oidList, "enabled": enabled, "created_at": created,
		})
	}
	writeJSON(w, 200, map[string]any{"profiles": nz(list)})
}

// handleSNMPOidProfileApply creates snmp_oid checks on a device from a profile.
func (s *Server) handleSNMPOidProfileApply(w http.ResponseWriter, r *http.Request) {
	profileID := chi.URLParam(r, "id")
	if !reUUID.MatchString(profileID) {
		writeErr(w, 404, "not_found", "Nie znaleziono profilu.")
		return
	}
	var req struct {
		DeviceID    string `json:"device_id"`
		Community   string `json:"community"`
		IntervalSec int    `json:"interval_sec"`
		TOTPCode    string `json:"totp_code"`
	}
	if !decode(w, r, &req) || !s.reauth(w, r, req.TOTPCode) {
		return
	}
	deviceID := strings.TrimSpace(req.DeviceID)
	if !reUUID.MatchString(deviceID) {
		writeErr(w, 400, "device_id_required", "device_id jest wymagane.")
		return
	}
	if !s.deviceInScope(w, r, deviceID) {
		return
	}
	community := strings.TrimSpace(req.Community)
	if community == "" {
		community = "public"
	}
	interval := req.IntervalSec
	if interval == 0 {
		interval = 300
	}
	if interval < 15 || interval > 86400 {
		writeErr(w, 400, "bad_interval", "interval_sec 15–86400")
		return
	}

	var name, class string
	var oidsRaw []byte
	err := s.Store.DB.QueryRow(r.Context(), `
		SELECT name, device_class, oids FROM snmp_oid_profiles WHERE id=$1::uuid AND enabled`,
		profileID).Scan(&name, &class, &oidsRaw)
	if err != nil {
		writeErr(w, 404, "not_found", "Nie znaleziono profilu.")
		return
	}
	entries := parseSNMPProfileOIDs(oidsRaw)
	if len(entries) == 0 {
		writeErr(w, 400, "empty_oids", "Profil nie zawiera OID.")
		return
	}

	var created []string
	var skipped int
	err = s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		for _, e := range entries {
			params, _ := json.Marshal(map[string]any{
				"community": community,
				"oid":       e.OID,
				"unit":      e.Unit,
				"kind":      e.Kind,
				"profile":   name,
			})
			checkName := cleanText(e.Name, 80)
			if checkName == "" {
				checkName = e.OID
			}
			checkName = cleanText(name+" · "+checkName, 120)
			var existing string
			_ = tx.QueryRow(r.Context(), `
				SELECT id::text FROM network_checks
				WHERE device_id=$1::uuid AND kind='snmp_oid' AND params->>'oid'=$2
				ORDER BY created_at LIMIT 1`, deviceID, e.OID).Scan(&existing)
			if existing != "" {
				_, err := tx.Exec(r.Context(), `
					UPDATE network_checks SET name=$2, params=$3::jsonb, enabled=true,
						interval_sec=CASE WHEN interval_sec < 15 THEN $4 ELSE interval_sec END
					WHERE id=$1::uuid`, existing, checkName, params, interval)
				if err != nil {
					return audit.Entry{}, err
				}
				skipped++
				created = append(created, existing)
				continue
			}
			var cid string
			if err := tx.QueryRow(r.Context(), `
				INSERT INTO network_checks (device_id, kind, name, params, interval_sec, enabled, fail_threshold)
				VALUES ($1::uuid, 'snmp_oid', $2, $3::jsonb, $4, true, 2)
				RETURNING id::text`, deviceID, checkName, params, interval).Scan(&cid); err != nil {
				return audit.Entry{}, err
			}
			created = append(created, cid)
		}
		return audit.Entry{
			Action: "network.snmp_profile_apply", ObjectType: "network_device", ObjectID: deviceID,
			Details: map[string]any{
				"profile_id": profileID, "profile": name, "device_class": class,
				"checks": len(created), "skipped": skipped, "community": community,
			},
		}, nil
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 201, map[string]any{
		"ok": true, "profile": name, "device_class": class,
		"created": len(created) - skipped, "updated": skipped, "check_ids": created,
	})
}

type snmpProfileOID struct {
	Name string
	OID  string
	Unit string
	Kind string
}

func parseSNMPProfileOIDs(raw []byte) []snmpProfileOID {
	var items []map[string]any
	if err := json.Unmarshal(raw, &items); err != nil {
		return nil
	}
	out := make([]snmpProfileOID, 0, len(items))
	for _, it := range items {
		oid, _ := it["oid"].(string)
		oid = strings.TrimSpace(oid)
		if oid == "" {
			continue
		}
		name, _ := it["name"].(string)
		unit, _ := it["unit"].(string)
		kind, _ := it["kind"].(string)
		if kind == "" {
			kind = "gauge"
		}
		out = append(out, snmpProfileOID{
			Name: strings.TrimSpace(name),
			OID:  oid,
			Unit: strings.TrimSpace(unit),
			Kind: kind,
		})
	}
	return out
}

// ---------- EXE / registry inventory ----------

func (s *Server) handleAgentExeRegistryCollect(w http.ResponseWriter, r *http.Request) {
	var req struct {
		MaxExe   int    `json:"max_exe"`
		TOTPCode string `json:"totp_code"`
	}
	if !decode(w, r, &req) || !s.reauth(w, r, req.TOTPCode) {
		return
	}
	id := chi.URLParam(r, "id")
	if !reUUID.MatchString(id) || !s.agentInScope(w, r, id) {
		return
	}
	if s.CmdSigner == nil {
		writeErr(w, 503, "no_signer", "Brak klucza podpisu komend.")
		return
	}
	payload := map[string]any{}
	if req.MaxExe > 0 {
		payload["max_exe"] = req.MaxExe
	}
	uid := current(r).User.ID
	var cmdID string
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		cid, e := store.EnqueueCommand(r.Context(), tx, s.CmdSigner, id, "collect_exe_registry", payload, 2*time.Hour, &uid, &uid)
		cmdID = cid
		return audit.Entry{Action: "agent.collect_exe_registry", ObjectType: "agent", ObjectID: id,
			Details: map[string]any{"command_id": cid}}, e
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "command_id": cmdID, "type": "collect_exe_registry"})
}

func (s *Server) handleAgentExeInventory(w http.ResponseWriter, r *http.Request) {
	agentID := chi.URLParam(r, "id")
	if !reUUID.MatchString(agentID) {
		writeErr(w, 404, "not_found", "Nie znaleziono agenta.")
		return
	}
	if ok, err := s.agentVisible(r, agentID); err != nil {
		s.internalErr(w, r, err)
		return
	} else if !ok {
		writeErr(w, 404, "not_found", "Nie znaleziono agenta.")
		return
	}
	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT id, path, product_name, company, file_version, product_version,
		       COALESCE(size_bytes,0), scanned_at
		FROM inventory_exe_files WHERE agent_id=$1::uuid
		ORDER BY product_name, path LIMIT 3000`, agentID)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()
	var list []map[string]any
	for rows.Next() {
		var id, size int64
		var path, product, company, fver, pver string
		var scanned time.Time
		if err := rows.Scan(&id, &path, &product, &company, &fver, &pver, &size, &scanned); err != nil {
			s.internalErr(w, r, err)
			return
		}
		list = append(list, map[string]any{
			"id": id, "path": path, "product_name": product, "company": company,
			"file_version": fver, "product_version": pver, "size_bytes": size, "scanned_at": scanned,
		})
	}
	writeJSON(w, 200, map[string]any{"exe_files": nz(list), "count": len(list)})
}

func (s *Server) handleAgentRegistryInventory(w http.ResponseWriter, r *http.Request) {
	agentID := chi.URLParam(r, "id")
	if !reUUID.MatchString(agentID) {
		writeErr(w, 404, "not_found", "Nie znaleziono agenta.")
		return
	}
	if ok, err := s.agentVisible(r, agentID); err != nil {
		s.internalErr(w, r, err)
		return
	} else if !ok {
		writeErr(w, 404, "not_found", "Nie znaleziono agenta.")
		return
	}
	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT id, hive, path, name, value_text, kind, scanned_at
		FROM inventory_registry_entries WHERE agent_id=$1::uuid
		ORDER BY hive, path, name LIMIT 2000`, agentID)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()
	var list []map[string]any
	for rows.Next() {
		var id int64
		var hive, path, name, value, kind string
		var scanned time.Time
		if err := rows.Scan(&id, &hive, &path, &name, &value, &kind, &scanned); err != nil {
			s.internalErr(w, r, err)
			return
		}
		list = append(list, map[string]any{
			"id": id, "hive": hive, "path": path, "name": name,
			"value_text": value, "kind": kind, "scanned_at": scanned,
		})
	}
	writeJSON(w, 200, map[string]any{"registry_entries": nz(list), "count": len(list)})
}

// ---------- File distribute (WMI-copy thin slice) ----------

func (s *Server) handleAgentFileDistribute(w http.ResponseWriter, r *http.Request) {
	var req struct {
		DestPath   string `json:"dest_path"`
		URL        string `json:"url"`
		SourcePath string `json:"source_path"`
		TOTPCode   string `json:"totp_code"`
	}
	if !decode(w, r, &req) || !s.reauth(w, r, req.TOTPCode) {
		return
	}
	id := chi.URLParam(r, "id")
	if !reUUID.MatchString(id) || !s.agentInScope(w, r, id) {
		return
	}
	dest := strings.TrimSpace(req.DestPath)
	url := strings.TrimSpace(req.URL)
	src := strings.TrimSpace(req.SourcePath)
	if dest == "" {
		writeErr(w, 400, "dest_required", "dest_path jest wymagane.")
		return
	}
	if url == "" && src == "" {
		writeErr(w, 400, "source_required", "Podaj url lub source_path.")
		return
	}
	if s.CmdSigner == nil {
		writeErr(w, 503, "no_signer", "Brak klucza podpisu komend.")
		return
	}
	payload := map[string]any{"dest_path": cleanText(dest, 500)}
	if url != "" {
		payload["url"] = cleanText(url, 2000)
	}
	if src != "" {
		payload["source_path"] = cleanText(src, 500)
	}
	uid := current(r).User.ID
	var cmdID string
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		cid, e := store.EnqueueCommand(r.Context(), tx, s.CmdSigner, id, "file_distribute", payload, 2*time.Hour, &uid, &uid)
		cmdID = cid
		return audit.Entry{Action: "agent.file_distribute", ObjectType: "agent", ObjectID: id,
			Details: map[string]any{"command_id": cid, "dest_path": dest}}, e
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "command_id": cmdID, "type": "file_distribute"})
}

// ---------- Self-service activity portal ----------

func (s *Server) handleMyActivity(w http.ResponseWriter, r *http.Request) {
	u := current(r).User
	// Portal always self-scopes to the signed-in user's windows_accounts
	// (client role maps via activityAccounts; others use the same column).
	accts := activityAccounts(r)
	if len(accts) == 0 && u != nil {
		for _, a := range u.WindowsAccounts {
			a = strings.TrimSpace(a)
			if a != "" {
				accts = append(accts, a)
			}
		}
	}
	tid, bid := requestScope(r)
	from, to := activityRange(r)

	out := map[string]any{
		"windows_accounts": nzSlice(accts),
		"from":             from,
		"to":               to,
		"scoped":           len(accts) > 0,
	}
	if len(accts) == 0 {
		writeJSON(w, 200, map[string]any{
			"windows_accounts": []string{},
			"from":             from, "to": to, "scoped": false,
			"note":             "Brak powiązanych kont Windows — poproś administratora o mapowanie windows_accounts na koncie panelu.",
			"work_time":        map[string]any{"active_seconds": 0, "idle_seconds": 0},
			"top_apps":         []any{},
			"top_websites":     []any{},
		})
		return
	}

	// Build account filter manually so operators with windows_accounts also self-scope.
	acctFilter := ` AND ` + sqlAccountMatch("s.account", 5)
	sessArgs := []any{tid, bid, from, to, accts}
	var activeSec, idleSec int64
	_ = s.Store.DB.QueryRow(r.Context(), `
		SELECT COALESCE(SUM(active_seconds),0), COALESCE(SUM(idle_seconds),0)
		FROM activity_sessions s
		WHERE ($1='' OR s.tenant_id=$1::uuid)
		  AND ($2='' OR EXISTS (SELECT 1 FROM agents ag WHERE ag.id=s.agent_id AND ag.branch_id=$2::uuid))
		  AND s.started_at >= $3 AND s.started_at <= $4`+acctFilter, sessArgs...).Scan(&activeSec, &idleSec)
	out["work_time"] = map[string]any{"active_seconds": activeSec, "idle_seconds": idleSec}

	appFilter := ` AND ` + sqlAccountMatch("u.account", 5)
	appArgs := []any{tid, bid, from, to, accts}
	appRows, err := s.Store.DB.Query(r.Context(), `
		SELECT exe_name, COALESCE(NULLIF(display_name,''), exe_name), SUM(active_ms)::bigint
		FROM activity_app_usage u
		WHERE ($1='' OR u.tenant_id=$1::uuid)
		  AND ($2='' OR EXISTS (SELECT 1 FROM agents ag WHERE ag.id=u.agent_id AND ag.branch_id=$2::uuid))
		  AND u.day >= $3::date AND u.day <= $4::date`+appFilter+`
		GROUP BY 1,2 ORDER BY 3 DESC LIMIT 15`, appArgs...)
	if err != nil {
		out["top_apps"] = []any{}
	} else {
		defer appRows.Close()
		var apps []map[string]any
		for appRows.Next() {
			var exe, name string
			var ms int64
			if err := appRows.Scan(&exe, &name, &ms); err != nil {
				break
			}
			apps = append(apps, map[string]any{"exe_name": exe, "display_name": name, "active_ms": ms})
		}
		out["top_apps"] = nz(apps)
	}

	webFilter := ` AND ` + sqlAccountMatch("w.account", 5)
	webArgs := []any{tid, bid, from, to, accts}
	webRows, err := s.Store.DB.Query(r.Context(), `
		SELECT host, SUM(visits)::int, SUM(active_seconds)::int
		FROM activity_websites w
		WHERE ($1='' OR w.tenant_id=$1::uuid)
		  AND ($2='' OR EXISTS (SELECT 1 FROM agents ag WHERE ag.id=w.agent_id AND ag.branch_id=$2::uuid))
		  AND w.day >= $3::date AND w.day <= $4::date`+webFilter+`
		GROUP BY 1 ORDER BY 2 DESC LIMIT 15`, webArgs...)
	if err != nil {
		out["top_websites"] = []any{}
	} else {
		defer webRows.Close()
		var sites []map[string]any
		for webRows.Next() {
			var host string
			var visits, sec int
			if err := webRows.Scan(&host, &visits, &sec); err != nil {
				break
			}
			sites = append(sites, map[string]any{"host": host, "visits": visits, "active_seconds": sec})
		}
		out["top_websites"] = nz(sites)
	}

	writeJSON(w, 200, out)
}

func nzSlice(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}
