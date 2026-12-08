package api

import (
	"context"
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

const maxAgentHostFileBytes = 256 << 20

func (s *Server) uploadRootDir() string {
	if s.Cfg != nil && strings.TrimSpace(s.Cfg.UploadDir) != "" {
		return s.Cfg.UploadDir
	}
	return "/var/lib/arnet/uploads"
}

func (s *Server) agentHostFilesDir(agentID string) string {
	return filepath.Join(s.uploadRootDir(), "host-files", agentID)
}

// winPathBase returns the last path element for Windows or POSIX paths (Linux filepath.Base
// leaves "C:\\TEMP\\a.log" intact because '\' is not a separator).
func winPathBase(p string) string {
	p = strings.TrimSpace(p)
	p = strings.ReplaceAll(p, `\`, `/`)
	return filepath.Base(p)
}

// waitAgentCommand polls until the command finishes or timeout elapses.
func (s *Server) waitAgentCommand(ctx context.Context, cmdID string, wait time.Duration) (status string, result map[string]any, err error) {
	deadline := time.Now().Add(wait)
	for {
		var st string
		var raw []byte
		err = s.Store.DB.QueryRow(ctx, `
			SELECT status, COALESCE(result, '{}'::jsonb) FROM commands WHERE id=$1::uuid`, cmdID).
			Scan(&st, &raw)
		if err != nil {
			return "", nil, err
		}
		var res map[string]any
		_ = json.Unmarshal(raw, &res)
		if st == "succeeded" || st == "failed" || st == "cancelled" || st == "expired" {
			return st, res, nil
		}
		if time.Now().After(deadline) {
			return st, res, nil
		}
		select {
		case <-ctx.Done():
			return st, res, ctx.Err()
		case <-time.After(300 * time.Millisecond):
		}
	}
}

func (s *Server) cancelStaleInteractiveCommands(ctx context.Context, agentID string) {
	_, _ = s.Store.DB.Exec(ctx, `
		UPDATE commands SET status='cancelled', finished_at=now(),
		  result=COALESCE(result,'{}'::jsonb) || jsonb_build_object('log_tail','cancelled: stale interactive')
		WHERE agent_id=$1::uuid
		  AND status IN ('queued','delivered','running')
		  AND type IN ('file_list','file_get','file_put','process_list','process_kill','collect_winget')
		  AND created_at < now() - interval '10 minutes'`, agentID)
}

// handleAgentCommandsList returns recent signed commands for an agent (incl. full result.details).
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

// handleAgentFileList queues file_list and waits briefly so SPA gets entries in one round-trip.
func (s *Server) handleAgentFileList(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Path     string `json:"path"`
		TOTPCode string `json:"totp_code"`
		WaitSec  int    `json:"wait_sec"`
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
	s.cancelStaleInteractiveCommands(r.Context(), id)
	uid := current(r).User.ID
	var cmdID string
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		cid, e := store.EnqueueCommand(r.Context(), tx, s.CmdSigner, id, "file_list", map[string]any{
			"path": path,
		}, 30*time.Minute, &uid, &uid)
		cmdID = cid
		return audit.Entry{Action: "agent.file_list", ObjectType: "agent", ObjectID: id,
			Details: map[string]any{"command_id": cid, "path": path}}, e
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	wait := time.Duration(req.WaitSec) * time.Second
	if wait <= 0 {
		wait = 25 * time.Second
	}
	if wait > 45*time.Second {
		wait = 45 * time.Second
	}
	st, res, werr := s.waitAgentCommand(r.Context(), cmdID, wait)
	if werr != nil && r.Context().Err() != nil {
		writeJSON(w, 200, map[string]any{"ok": true, "command_id": cmdID, "type": "file_list", "status": "queued", "pending": true})
		return
	}
	out := map[string]any{"ok": st == "succeeded", "command_id": cmdID, "type": "file_list", "status": st}
	if res != nil {
		out["result"] = res
		if det, ok := res["details"]; ok {
			out["details"] = det
		}
		if msg, ok := res["log_tail"].(string); ok {
			out["message"] = msg
		}
	}
	if st != "succeeded" && st != "failed" {
		out["pending"] = true
	}
	writeJSON(w, 200, out)
}

// handleAgentFileGet queues file_get and waits for agent upload.
func (s *Server) handleAgentFileGet(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Path     string `json:"path"`
		TOTPCode string `json:"totp_code"`
		WaitSec  int    `json:"wait_sec"`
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
	name := winPathBase(path)
	if name == "" || name == "." || name == ".." {
		writeErr(w, 400, "bad_filename", "Nieprawidłowa nazwa pliku.")
		return
	}
	s.cancelStaleInteractiveCommands(r.Context(), id)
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
			"transfer_id": xferID,
			"host_path":   path,
			"filename":    name,
			"upload_path": "/agent/v1/host-files/" + xferID + "/upload",
		}, 30*time.Minute, &uid, &uid)
		return audit.Entry{Action: "agent.file_get", ObjectType: "agent_file_transfer", ObjectID: xferID,
			Details: map[string]any{"command_id": cmdID, "path": path}}, e
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	wait := time.Duration(req.WaitSec) * time.Second
	if wait <= 0 {
		wait = 60 * time.Second
	}
	if wait > 180*time.Second {
		wait = 180 * time.Second
	}
	st, res, _ := s.waitAgentCommand(r.Context(), cmdID, wait)
	if st == "failed" {
		msg := ""
		if res != nil {
			if lt, ok := res["log_tail"].(string); ok {
				msg = lt
			}
		}
		_, _ = s.Store.DB.Exec(r.Context(), `
			UPDATE agent_file_transfers SET status='failed', error=$2, finished_at=now()
			WHERE id=$1::uuid AND status IN ('pending','transferring')`, xferID, msg)
	}
	out := map[string]any{
		"ok": st == "succeeded", "transfer_id": xferID, "command_id": cmdID, "filename": name, "status": st,
	}
	if res != nil {
		out["result"] = res
		if msg, ok := res["log_tail"].(string); ok {
			out["message"] = msg
		}
	}
	if st != "succeeded" && st != "failed" {
		out["pending"] = true
	}
	writeJSON(w, 201, out)
}

// handleAgentFilePut uploads a local operator file and pushes it to the host (file_put).
func (s *Server) handleAgentFilePut(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if !reUUID.MatchString(id) || !s.agentInScope(w, r, id) {
		return
	}
	if err := r.ParseMultipartForm(maxAgentHostFileBytes); err != nil {
		writeErr(w, 400, "bad_multipart", "Nie udało się odczytać pliku (max 256 MiB).")
		return
	}
	if !s.reauth(w, r, r.FormValue("totp_code")) {
		return
	}
	destDir := strings.TrimSpace(r.FormValue("dest_dir"))
	if destDir == "" || strings.Contains(destDir, "..") {
		writeErr(w, 400, "bad_path", "Podaj katalog docelowy na hoście (bez '..').")
		return
	}
	file, hdr, err := r.FormFile("file")
	if err != nil {
		writeErr(w, 400, "file_required", "Pole 'file' jest wymagane.")
		return
	}
	defer file.Close()
	name := winPathBase(hdr.Filename)
	if name == "" || name == "." || name == ".." {
		writeErr(w, 400, "bad_filename", "Nieprawidłowa nazwa pliku.")
		return
	}
	hostPath := strings.TrimRight(destDir, `/\`) + `\` + name
	s.cancelStaleInteractiveCommands(r.Context(), id)
	uid := current(r).User.ID
	dir := s.agentHostFilesDir(id)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		s.internalErr(w, r, err)
		return
	}
	var xferID, cmdID string
	err = s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		e := tx.QueryRow(r.Context(), `
			INSERT INTO agent_file_transfers (agent_id, direction, filename, host_path, status, created_by)
			VALUES ($1::uuid,'upload',$2,$3,'pending',$4::uuid) RETURNING id::text`,
			id, name, hostPath, uid).Scan(&xferID)
		return audit.Entry{Action: "agent.file_put", ObjectType: "agent_file_transfer", ObjectID: xferID,
			Details: map[string]any{"path": hostPath}}, e
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	storage := filepath.Join(dir, xferID+"_"+name)
	outFile, err := os.OpenFile(storage, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o640)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	n, copyErr := io.Copy(outFile, io.LimitReader(file, maxAgentHostFileBytes+1))
	_ = outFile.Close()
	if copyErr != nil || n > maxAgentHostFileBytes {
		_ = os.Remove(storage)
		_, _ = s.Store.DB.Exec(r.Context(), `
			UPDATE agent_file_transfers SET status='failed', error='too large or IO', finished_at=now()
			WHERE id=$1::uuid`, xferID)
		writeErr(w, 400, "too_large", "Plik przekracza limit 256 MiB.")
		return
	}
	_, _ = s.Store.DB.Exec(r.Context(), `
		UPDATE agent_file_transfers SET size_bytes=$2, storage_path=$3, status='pending'
		WHERE id=$1::uuid`, xferID, n, storage)

	err = s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		var e error
		cmdID, e = store.EnqueueCommand(r.Context(), tx, s.CmdSigner, id, "file_put", map[string]any{
			"transfer_id":   xferID,
			"host_path":     hostPath,
			"filename":      name,
			"download_path": "/agent/v1/host-files/" + xferID + "/download",
			"size":          n,
		}, 30*time.Minute, &uid, &uid)
		return audit.Entry{Action: "agent.file_put_cmd", ObjectType: "agent_file_transfer", ObjectID: xferID,
			Details: map[string]any{"command_id": cmdID, "path": hostPath}}, e
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	st, res, _ := s.waitAgentCommand(r.Context(), cmdID, 45*time.Second)
	if st == "succeeded" {
		_, _ = s.Store.DB.Exec(r.Context(), `
			UPDATE agent_file_transfers SET status='done', finished_at=now() WHERE id=$1::uuid`, xferID)
	} else if st == "failed" {
		msg := ""
		if res != nil {
			if lt, ok := res["log_tail"].(string); ok {
				msg = lt
			}
		}
		_, _ = s.Store.DB.Exec(r.Context(), `
			UPDATE agent_file_transfers SET status='failed', error=$2, finished_at=now() WHERE id=$1::uuid`, xferID, msg)
	}
	out := map[string]any{
		"ok": st == "succeeded", "transfer_id": xferID, "command_id": cmdID,
		"filename": name, "host_path": hostPath, "status": st, "size_bytes": n,
	}
	if res != nil {
		if msg, ok := res["log_tail"].(string); ok {
			out["message"] = msg
		}
	}
	if st != "succeeded" && st != "failed" {
		out["pending"] = true
	}
	writeJSON(w, 201, out)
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
