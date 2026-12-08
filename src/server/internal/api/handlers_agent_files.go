package api

import (
	"encoding/json"
	"fmt"
	"io"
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

const maxAgentHostFileBytes = 64 << 20

func (s *Server) agentHostFilesDir(agentID string) string {
	return filepath.Join(s.deployDistDir(), "host-files", agentID)
}

// handleAgentCommandsList returns recent signed commands for an agent (incl. full result.details).
// Used by SPA pollAgentCmd for Pliki explorer, processes, etc.
func (s *Server) handleAgentCommandsList(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if !reUUID.MatchString(id) || !s.agentInScope(w, r, id) {
		return
	}
	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT id::text, type, status, created_at, delivered_at, finished_at, COALESCE(result, '{}'::jsonb)
		FROM commands WHERE agent_id=$1::uuid
		ORDER BY created_at DESC LIMIT 40`, id)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()
	var list []map[string]any
	for rows.Next() {
		var cid, typ, st string
		var created time.Time
		var delivered, finished *time.Time
		var raw []byte
		if err := rows.Scan(&cid, &typ, &st, &created, &delivered, &finished, &raw); err != nil {
			s.internalErr(w, r, err)
			return
		}
		var result any
		if len(raw) > 0 && string(raw) != "null" {
			_ = json.Unmarshal(raw, &result)
		}
		m := map[string]any{
			"id": cid, "type": typ, "status": st, "created_at": created, "result": result,
		}
		if delivered != nil {
			m["delivered_at"] = delivered
		}
		if finished != nil {
			m["finished_at"] = finished
		}
		if resMap, ok := result.(map[string]any); ok {
			if lt, ok := resMap["log_tail"].(string); ok && lt != "" {
				m["log_tail"] = lt
			}
			if det, ok := resMap["details"]; ok {
				m["details"] = det
			}
		}
		list = append(list, m)
	}
	writeJSON(w, 200, map[string]any{"commands": nz(list)})
}

// handleAgentFileList queues file_list (drives when path empty).
func (s *Server) handleAgentFileList(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Path     string `json:"path"`
		TOTPCode string `json:"totp_code"`
	}
	if !decode(w, r, &req) || !s.reauth(w, r, req.TOTPCode) {
		return
	}
	path := strings.TrimSpace(req.Path)
	if strings.Contains(path, "..") {
		writeErr(w, 400, "bad_path", "Ścieżka nie może zawierać '..'.")
		return
	}
	id := chi.URLParam(r, "id")
	if !reUUID.MatchString(id) || !s.agentInScope(w, r, id) {
		return
	}
	uid := current(r).User.ID
	var cmdID string
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		cid, e := store.EnqueueCommand(r.Context(), tx, s.CmdSigner, id, "file_list", map[string]any{
			"path": path,
		}, 2*time.Hour, &uid, &uid)
		cmdID = cid
		return audit.Entry{Action: "agent.file_list", ObjectType: "agent", ObjectID: id,
			Details: map[string]any{"command_id": cid, "path": path}}, e
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "command_id": cmdID, "type": "file_list"})
}

// handleAgentFileGet queues file_get — agent uploads bytes to panel storage.
func (s *Server) handleAgentFileGet(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Path     string `json:"path"`
		TOTPCode string `json:"totp_code"`
	}
	if !decode(w, r, &req) || !s.reauth(w, r, req.TOTPCode) {
		return
	}
	path := strings.TrimSpace(req.Path)
	if path == "" || strings.Contains(path, "..") {
		writeErr(w, 400, "bad_path", "Podaj ścieżkę pliku na hoście (bez '..').")
		return
	}
	id := chi.URLParam(r, "id")
	if !reUUID.MatchString(id) || !s.agentInScope(w, r, id) {
		return
	}
	name := filepath.Base(path)
	if name == "" || name == "." || name == ".." {
		writeErr(w, 400, "bad_filename", "Nieprawidłowa nazwa pliku.")
		return
	}
	uid := current(r).User.ID
	var xferID, cmdID string
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		e := tx.QueryRow(r.Context(), `
			INSERT INTO agent_file_transfers (agent_id, direction, filename, host_path, status, created_by)
			VALUES ($1::uuid,'download',$2,$3,'pending',$4::uuid) RETURNING id::text`,
			id, name, path, uid).Scan(&xferID)
		if e != nil {
			return audit.Entry{}, e
		}
		cmdID, e = store.EnqueueCommand(r.Context(), tx, s.CmdSigner, id, "file_get", map[string]any{
			"transfer_id":  xferID,
			"host_path":    path,
			"filename":     name,
			"upload_path":  "/agent/v1/host-files/" + xferID + "/upload",
		}, 2*time.Hour, &uid, &uid)
		return audit.Entry{Action: "agent.file_get", ObjectType: "agent_file_transfer", ObjectID: xferID,
			Details: map[string]any{"command_id": cmdID, "path": path}}, e
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 201, map[string]any{
		"ok": true, "transfer_id": xferID, "command_id": cmdID, "filename": name,
	})
}

// handleAgentFileTransfersList returns recent host file pulls for an agent.
func (s *Server) handleAgentFileTransfersList(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if !reUUID.MatchString(id) || !s.agentInScope(w, r, id) {
		return
	}
	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT id::text, direction, filename, host_path, size_bytes, status, error, created_at, finished_at
		FROM agent_file_transfers WHERE agent_id=$1::uuid
		ORDER BY created_at DESC LIMIT 50`, id)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()
	var list []map[string]any
	for rows.Next() {
		var xferID, dir, name, hostPath, status, errMsg string
		var size int64
		var created time.Time
		var finished *time.Time
		if err := rows.Scan(&xferID, &dir, &name, &hostPath, &size, &status, &errMsg, &created, &finished); err != nil {
			s.internalErr(w, r, err)
			return
		}
		list = append(list, map[string]any{
			"id": xferID, "direction": dir, "filename": name, "host_path": hostPath,
			"size_bytes": size, "status": status, "error": errMsg,
			"created_at": created, "finished_at": finished,
		})
	}
	writeJSON(w, 200, map[string]any{"transfers": nz(list)})
}

// handleAgentFileTransferDownload streams a completed host-file pull to the operator.
func (s *Server) handleAgentFileTransferDownload(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	xferID := chi.URLParam(r, "xfer")
	if !reUUID.MatchString(id) || !reUUID.MatchString(xferID) || !s.agentInScope(w, r, id) {
		return
	}
	var filename, storage, status string
	var size int64
	err := s.Store.DB.QueryRow(r.Context(), `
		SELECT filename, size_bytes, storage_path, status
		FROM agent_file_transfers WHERE id=$1::uuid AND agent_id=$2::uuid`, xferID, id).
		Scan(&filename, &size, &storage, &status)
	if err == pgx.ErrNoRows {
		writeErr(w, 404, "not_found", "Nie znaleziono transferu.")
		return
	}
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	if status != "done" || storage == "" {
		writeErr(w, 409, "not_ready", "Plik jeszcze niedostępny (status: "+status+").")
		return
	}
	f, err := os.Open(storage)
	if err != nil {
		writeErr(w, 404, "missing_file", "Plik usunięty z dysku panelu.")
		return
	}
	defer f.Close()
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, strings.ReplaceAll(filename, `"`, "")))
	if size > 0 {
		w.Header().Set("Content-Length", fmt.Sprintf("%d", size))
	}
	_, _ = io.Copy(w, f)
}

// handleAgentServiceControl queues start/stop/restart for a Windows service.
func (s *Server) handleAgentServiceControl(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Service  string `json:"service"`
		Action   string `json:"action"`
		TOTPCode string `json:"totp_code"`
	}
	if !decode(w, r, &req) || !s.reauth(w, r, req.TOTPCode) {
		return
	}
	svc := strings.TrimSpace(req.Service)
	action := strings.ToLower(strings.TrimSpace(req.Action))
	if svc == "" {
		writeErr(w, 400, "bad_request", "service wymagane.")
		return
	}
	switch action {
	case "start", "stop", "restart", "pause", "continue", "resume":
	default:
		action = "restart"
	}
	id := chi.URLParam(r, "id")
	if !reUUID.MatchString(id) || !s.agentInScope(w, r, id) {
		return
	}
	uid := current(r).User.ID
	var cmdID string
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		cid, e := store.EnqueueCommand(r.Context(), tx, s.CmdSigner, id, "service_control", map[string]any{
			"service": svc, "action": action,
		}, 2*time.Hour, &uid, &uid)
		cmdID = cid
		return audit.Entry{Action: "agent.service_control", ObjectType: "agent", ObjectID: id,
			Details: map[string]any{"command_id": cid, "service": svc, "action": action}}, e
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "command_id": cmdID, "type": "service_control"})
}
