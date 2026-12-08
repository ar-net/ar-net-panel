package api

// handlers_wave4.go — Wave 4 depth: file-scan results UI APIs, RD monitor/mask,
// report favorites/history, encrypted USB policy flag, WinGet enqueue,
// Android inventory barcode ingest.

import (
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"

	"github.com/ar-net/ar-net-panel/server/internal/audit"
	"github.com/ar-net/ar-net-panel/server/internal/reports"
	"github.com/ar-net/ar-net-panel/server/internal/store"
)

// ---------- File scan results ----------

func (s *Server) handleAgentFileScanResults(w http.ResponseWriter, r *http.Request) {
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
		SELECT id, path, kind, size_bytes, scanned_at,
			mtime, COALESCE(sha256,''), COALESCE(mime,''), zip_entries, COALESCE(preview_text,''),
			COALESCE(command_id::text,'')
		FROM file_scan_results WHERE agent_id=$1::uuid
		ORDER BY size_bytes DESC NULLS LAST, path ASC LIMIT 2000`, agentID)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()
	var list []map[string]any
	for rows.Next() {
		var id int64
		var path, kind, sha, mime, preview, cmdID string
		var size int64
		var scanned time.Time
		var mtime *time.Time
		var zipRaw []byte
		if err := rows.Scan(&id, &path, &kind, &size, &scanned, &mtime, &sha, &mime, &zipRaw, &preview, &cmdID); err != nil {
			s.internalErr(w, r, err)
			return
		}
		var zip any = []any{}
		_ = json.Unmarshal(zipRaw, &zip)
		list = append(list, map[string]any{
			"id": id, "path": path, "kind": kind, "size_bytes": size, "scanned_at": scanned,
			"mtime": mtime, "sha256": sha, "mime": mime, "zip_entries": zip,
			"preview_text": preview, "command_id": cmdID,
		})
	}
	writeJSON(w, 200, map[string]any{"results": nz(list), "count": len(list)})
}

// ---------- Remote: monitor + screen mask ----------

func (s *Server) handleRemoteMonitor(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if !reUUID.MatchString(id) || !s.remoteSessionVisible(w, r, id) {
		return
	}
	var req struct {
		MonitorIndex int    `json:"monitor_index"`
		TOTPCode     string `json:"totp_code"`
	}
	if !decode(w, r, &req) || !s.reauth(w, r, req.TOTPCode) {
		return
	}
	if req.MonitorIndex < 0 {
		req.MonitorIndex = 0
	}
	if req.MonitorIndex > 15 {
		req.MonitorIndex = 15
	}
	var agentID, status string
	err := s.Store.DB.QueryRow(r.Context(), `
		SELECT agent_id::text, status FROM remote_sessions WHERE id=$1::uuid`, id).Scan(&agentID, &status)
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	if status != "pending" && status != "active" {
		writeErr(w, 409, "bad_state", "Sesja nie jest aktywna.")
		return
	}
	uid := current(r).User.ID
	var cmdID string
	err = s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		if _, e := tx.Exec(r.Context(), `UPDATE remote_sessions SET monitor_index=$2 WHERE id=$1::uuid`, id, req.MonitorIndex); e != nil {
			return audit.Entry{}, e
		}
		var e error
		cmdID, e = store.EnqueueCommand(r.Context(), tx, s.CmdSigner, agentID, "remote_control", map[string]any{
			"session_id": id, "action": "set_monitor", "monitor_index": req.MonitorIndex,
		}, 30*time.Minute, &uid, &uid)
		return audit.Entry{
			Action: "remote.set_monitor", ObjectType: "remote_session", ObjectID: id,
			Details: map[string]any{"monitor_index": req.MonitorIndex, "command_id": cmdID},
		}, e
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	if s.Remote != nil {
		if live := s.Remote.Get(id); live != nil {
			live.SetMonitorIndex(req.MonitorIndex)
		}
	}
	writeJSON(w, 200, map[string]any{"ok": true, "monitor_index": req.MonitorIndex, "command_id": cmdID})
}

func (s *Server) handleRemoteScreenMask(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if !reUUID.MatchString(id) || !s.remoteSessionVisible(w, r, id) {
		return
	}
	var req struct {
		Clear    bool    `json:"clear"`
		X        float64 `json:"x"`
		Y        float64 `json:"y"`
		W        float64 `json:"w"`
		H        float64 `json:"h"`
		TOTPCode string  `json:"totp_code"`
	}
	if !decode(w, r, &req) || !s.reauth(w, r, req.TOTPCode) {
		return
	}
	var agentID, status string
	err := s.Store.DB.QueryRow(r.Context(), `
		SELECT agent_id::text, status FROM remote_sessions WHERE id=$1::uuid`, id).Scan(&agentID, &status)
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	if status != "pending" && status != "active" {
		writeErr(w, 409, "bad_state", "Sesja nie jest aktywna.")
		return
	}
	uid := current(r).User.ID
	var mask any
	action := "clear_mask"
	if !req.Clear {
		action = "set_mask"
		mask = map[string]any{"x": req.X, "y": req.Y, "w": req.W, "h": req.H}
	}
	maskJSON, _ := json.Marshal(mask)
	if mask == nil {
		maskJSON = []byte("null")
	}
	var cmdID string
	err = s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		if _, e := tx.Exec(r.Context(), `UPDATE remote_sessions SET screen_mask=$2::jsonb WHERE id=$1::uuid`, id, maskJSON); e != nil {
			return audit.Entry{}, e
		}
		payload := map[string]any{"session_id": id, "action": action}
		if mask != nil {
			payload["mask"] = mask
		}
		var e error
		cmdID, e = store.EnqueueCommand(r.Context(), tx, s.CmdSigner, agentID, "remote_control", payload, 30*time.Minute, &uid, &uid)
		return audit.Entry{
			Action: "remote.screen_mask", ObjectType: "remote_session", ObjectID: id,
			Details: map[string]any{"action": action, "command_id": cmdID},
		}, e
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "action": action, "command_id": cmdID})
}

// ---------- Report favorites + history ----------

func (s *Server) handleReportFavoritesList(w http.ResponseWriter, r *http.Request) {
	uid := current(r).User.ID
	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT f.id::text, COALESCE(f.tenant_id::text,''), f.kind, f.label, f.params, f.created_at,
		       COALESCE(f.space_id::text,''), COALESCE(s.name,'')
		FROM report_favorites f
		LEFT JOIN report_spaces s ON s.id = f.space_id
		WHERE f.user_id=$1::uuid
		ORDER BY COALESCE(s.name,''), f.created_at DESC LIMIT 100`, uid)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()
	var list []map[string]any
	for rows.Next() {
		var id, ten, kind, label, spaceID, spaceName string
		var params []byte
		var created time.Time
		if err := rows.Scan(&id, &ten, &kind, &label, &params, &created, &spaceID, &spaceName); err != nil {
			s.internalErr(w, r, err)
			return
		}
		var p any = map[string]any{}
		_ = json.Unmarshal(params, &p)
		list = append(list, map[string]any{
			"id": id, "tenant_id": ten, "kind": kind, "label": label,
			"title": reports.KindTitle(kind), "params": p, "created_at": created,
			"space_id": spaceID, "space_name": spaceName,
		})
	}
	writeJSON(w, 200, map[string]any{"favorites": nz(list)})
}

func (s *Server) handleReportFavoriteCreate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Kind     string         `json:"kind"`
		Label    string         `json:"label"`
		TenantID string         `json:"tenant_id"`
		SpaceID  string         `json:"space_id"`
		Params   map[string]any `json:"params"`
	}
	if !decode(w, r, &req) {
		return
	}
	if !reports.ValidKind(req.Kind) {
		writeErr(w, 400, "bad_kind", "Nieznany typ raportu.")
		return
	}
	tid, _ := requestScope(r)
	if tid == "" {
		tid = strings.TrimSpace(req.TenantID)
	}
	label := trunc(strings.TrimSpace(req.Label), 120)
	if label == "" {
		label = reports.KindTitle(req.Kind)
	}
	params, _ := json.Marshal(req.Params)
	if params == nil {
		params = []byte("{}")
	}
	spaceID := strings.TrimSpace(req.SpaceID)
	if spaceID != "" && !reUUID.MatchString(spaceID) {
		writeErr(w, 400, "bad_space", "Nieprawidłowe space_id.")
		return
	}
	uid := current(r).User.ID
	var id string
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		_, _ = tx.Exec(r.Context(), `
			DELETE FROM report_favorites
			WHERE user_id=$1::uuid AND kind=$2
			  AND COALESCE(tenant_id,'00000000-0000-0000-0000-000000000000'::uuid)
			      = COALESCE(NULLIF($3,'')::uuid,'00000000-0000-0000-0000-000000000000'::uuid)`,
			uid, req.Kind, tid)
		e := tx.QueryRow(r.Context(), `
			INSERT INTO report_favorites (user_id, tenant_id, kind, label, params, space_id)
			VALUES ($1::uuid, NULLIF($2,'')::uuid, $3, $4, $5::jsonb, NULLIF($6,'')::uuid) RETURNING id::text`,
			uid, tid, req.Kind, label, params, spaceID).Scan(&id)
		return audit.Entry{
			Action: "reports.favorite", ObjectType: "report_favorite", ObjectID: id,
			Details: map[string]any{"kind": req.Kind, "space_id": spaceID},
		}, e
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 201, map[string]any{"id": id, "kind": req.Kind, "label": label})
}

func (s *Server) handleReportFavoriteDelete(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if !reUUID.MatchString(id) {
		writeErr(w, 404, "not_found", "Nie znaleziono.")
		return
	}
	uid := current(r).User.ID
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		tag, e := tx.Exec(r.Context(), `DELETE FROM report_favorites WHERE id=$1::uuid AND user_id=$2::uuid`, id, uid)
		if e != nil {
			return audit.Entry{}, e
		}
		if tag.RowsAffected() == 0 {
			return audit.Entry{}, userErr{404, "not_found", "Nie znaleziono ulubionego."}
		}
		return audit.Entry{Action: "reports.favorite_delete", ObjectType: "report_favorite", ObjectID: id}, nil
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (s *Server) handleReportHistory(w http.ResponseWriter, r *http.Request) {
	uid := current(r).User.ID
	tid, _ := requestScope(r)
	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT id::text, COALESCE(tenant_id::text,''), kind, format, status, created_at, finished_at,
			COALESCE(result_path,''), COALESCE(error,'')
		FROM report_jobs
		WHERE requested_by=$1::uuid AND ($2='' OR tenant_id IS NULL OR tenant_id=$2::uuid)
		ORDER BY created_at DESC LIMIT 50`, uid, tid)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()
	var list []map[string]any
	for rows.Next() {
		var id, ten, kind, format, status, path, errMsg string
		var created time.Time
		var finished *time.Time
		if err := rows.Scan(&id, &ten, &kind, &format, &status, &created, &finished, &path, &errMsg); err != nil {
			s.internalErr(w, r, err)
			return
		}
		list = append(list, map[string]any{
			"id": id, "tenant_id": ten, "kind": kind, "title": reports.KindTitle(kind),
			"format": format, "status": status, "created_at": created, "finished_at": finished,
			"result_path": path, "error": errMsg,
		})
	}
	writeJSON(w, 200, map[string]any{"history": nz(list)})
}

// ---------- WinGet upgrade ----------

func (s *Server) handleAgentWingetUpgrade(w http.ResponseWriter, r *http.Request) {
	var req struct {
		PackageID string `json:"package_id"`
		BatchID   string `json:"batch_id"`
		TaskName  string `json:"task_name"`
		TOTPCode  string `json:"totp_code"`
	}
	if !decode(w, r, &req) || !s.reauth(w, r, req.TOTPCode) {
		return
	}
	id := chi.URLParam(r, "id")
	if !reUUID.MatchString(id) || !s.agentInScope(w, r, id) {
		return
	}
	pkg := trunc(strings.TrimSpace(req.PackageID), 200)
	if pkg == "" {
		writeErr(w, 400, "bad_package", "package_id wymagane (np. Microsoft.VisualStudioCode).")
		return
	}
	batchID := strings.TrimSpace(req.BatchID)
	taskName := cleanText(req.TaskName, 120)
	uid := current(r).User.ID
	var cmdID string
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		payload := map[string]any{"package_id": pkg, "silent": true}
		if batchID != "" {
			payload["batch_id"] = trunc(batchID, 64)
		}
		if taskName != "" {
			payload["task_name"] = taskName
		}
		cid, e := store.EnqueueCommand(r.Context(), tx, s.CmdSigner, id, "winget_upgrade", payload, 2*time.Hour, &uid, &uid)
		cmdID = cid
		return audit.Entry{
			Action: "agent.winget_upgrade", ObjectType: "agent", ObjectID: id,
			Details: map[string]any{"package_id": pkg, "command_id": cid, "batch_id": batchID},
		}, e
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	out := map[string]any{"ok": true, "command_id": cmdID, "package_id": pkg}
	if batchID != "" {
		out["batch_id"] = batchID
	}
	writeJSON(w, 200, out)
}

// ---------- Android / mobile inventory barcode ----------

func (s *Server) handleMobileInventoryScanList(w http.ResponseWriter, r *http.Request) {
	tid, _ := requestScope(r)
	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT s.id::text, COALESCE(s.tenant_id::text,''), s.barcode, s.match_status,
			COALESCE(s.matched_asset_id::text,''), COALESCE(a.tag,''), COALESCE(a.name,''),
			s.created_at, COALESCE(s.device_id::text,''), COALESCE(s.audit_label,'')
		FROM mobile_inventory_scans s
		LEFT JOIN assets a ON a.id=s.matched_asset_id
		WHERE ($1='' OR s.tenant_id=$1::uuid)
		ORDER BY s.created_at DESC LIMIT 200`, tid)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()
	var list []map[string]any
	for rows.Next() {
		var id, ten, barcode, status, assetID, tag, name, device, audit string
		var created time.Time
		if err := rows.Scan(&id, &ten, &barcode, &status, &assetID, &tag, &name, &created, &device, &audit); err != nil {
			s.internalErr(w, r, err)
			return
		}
		list = append(list, map[string]any{
			"id": id, "tenant_id": ten, "barcode": barcode, "match_status": status,
			"matched_asset_id": assetID, "asset_tag": tag, "asset_name": name,
			"device_id": device, "audit_label": audit, "created_at": created,
		})
	}
	writeJSON(w, 200, map[string]any{"scans": nz(list)})
}

func (s *Server) handleMobileInventoryScanCreate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TenantID   string         `json:"tenant_id"`
		DeviceID   string         `json:"device_id"`
		Barcode    string         `json:"barcode"`
		AuditLabel string         `json:"audit_label"`
		Payload    map[string]any `json:"payload"`
	}
	if !decode(w, r, &req) {
		return
	}
	barcode := trunc(strings.TrimSpace(req.Barcode), 200)
	if barcode == "" {
		writeErr(w, 400, "bad_barcode", "barcode wymagane.")
		return
	}
	tid, _ := requestScope(r)
	if tid == "" {
		tid = strings.TrimSpace(req.TenantID)
	}
	if tid == "" {
		writeErr(w, 400, "tenant_required", "Wybierz klienta.")
		return
	}
	uid := current(r).User.ID
	raw, _ := json.Marshal(req.Payload)
	if raw == nil {
		raw = []byte("{}")
	}
	var id, matchStatus, matchedAsset string
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		var assetID string
		_ = tx.QueryRow(r.Context(), `
			SELECT id::text FROM assets
			WHERE tenant_id=$1::uuid AND (tag=$2 OR serial=$2 OR id::text=$2)
			ORDER BY updated_at DESC LIMIT 1`, tid, barcode).Scan(&assetID)
		matchStatus = "unmatched"
		var matched any
		if assetID != "" {
			matchStatus = "matched"
			matched = assetID
			matchedAsset = assetID
		}
		var device any
		if reUUID.MatchString(strings.TrimSpace(req.DeviceID)) {
			device = req.DeviceID
		}
		auditLabel := trunc(strings.TrimSpace(req.AuditLabel), 120)
		e := tx.QueryRow(r.Context(), `
			INSERT INTO mobile_inventory_scans
				(tenant_id, device_id, barcode, raw_payload, matched_asset_id, match_status, scanned_by, audit_label)
			VALUES ($1::uuid, $2::uuid, $3, $4::jsonb, $5::uuid, $6, $7::uuid, $8)
			RETURNING id::text`, tid, device, barcode, raw, matched, matchStatus, uid, auditLabel).Scan(&id)
		return audit.Entry{
			Action: "inventory.mobile_barcode", ObjectType: "mobile_inventory_scan", ObjectID: id,
			Details: map[string]any{"barcode": barcode, "match_status": matchStatus, "asset_id": matchedAsset, "audit_label": auditLabel},
		}, e
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 201, map[string]any{
		"id": id, "barcode": barcode, "match_status": matchStatus, "matched_asset_id": matchedAsset,
		"audit_label": trunc(strings.TrimSpace(req.AuditLabel), 120),
	})
}
