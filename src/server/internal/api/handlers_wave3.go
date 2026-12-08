package api

// handlers_wave3.go — Wave 3: RD BlockInput + file transfer, tray IM,
// temporary USB unblock, deferred MSI deploy, multi-host scripts, asset types.

import (
	"crypto/sha256"
	"encoding/hex"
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

const maxRemoteTransferBytes = 256 << 20 // 256 MiB

func (s *Server) remoteFilesDir(sessionID string) string {
	root := "/var/lib/arnet/uploads"
	if s.Cfg != nil && strings.TrimSpace(s.Cfg.UploadDir) != "" {
		root = s.Cfg.UploadDir
	}
	return filepath.Join(root, "remote-files", sessionID)
}

// ---------- Remote: BlockInput toggle ----------

func (s *Server) handleRemoteBlockInput(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if !reUUID.MatchString(id) {
		writeErr(w, 404, "not_found", "Nie znaleziono sesji.")
		return
	}
	if !s.remoteSessionVisible(w, r, id) {
		return
	}
	var req struct {
		Block    bool   `json:"block"`
		TOTPCode string `json:"totp_code"`
	}
	if !decode(w, r, &req) {
		return
	}
	if !s.reauth(w, r, req.TOTPCode) {
		return
	}
	var agentID, status string
	var viewOnly bool
	err := s.Store.DB.QueryRow(r.Context(), `
		SELECT agent_id::text, view_only, status FROM remote_sessions WHERE id=$1::uuid`, id).
		Scan(&agentID, &viewOnly, &status)
	if err == pgx.ErrNoRows {
		writeErr(w, 404, "not_found", "Nie znaleziono sesji.")
		return
	}
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	if status != "pending" && status != "active" {
		writeErr(w, 409, "bad_state", "Sesja nie jest aktywna.")
		return
	}
	if viewOnly && req.Block {
		writeErr(w, 400, "view_only", "Blokada lokalnego inputu wymaga sesji z kontrolą (nie view-only).")
		return
	}
	uid := current(r).User.ID
	action := "unblock_input"
	if req.Block {
		action = "block_input"
	}
	var cmdID string
	err = s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		if _, e := tx.Exec(r.Context(), `UPDATE remote_sessions SET block_input=$2 WHERE id=$1::uuid`, id, req.Block); e != nil {
			return audit.Entry{}, e
		}
		var e error
		cmdID, e = store.EnqueueCommand(r.Context(), tx, s.CmdSigner, agentID, "remote_control", map[string]any{
			"session_id": id,
			"action":     action,
		}, 30*time.Minute, &uid, &uid)
		return audit.Entry{
			Action: "remote.block_input", ObjectType: "remote_session", ObjectID: id,
			Details: map[string]any{"block": req.Block, "command_id": cmdID},
		}, e
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	if s.Remote != nil {
		if live := s.Remote.Get(id); live != nil {
			live.SetBlockInput(req.Block)
		}
	}
	writeJSON(w, 200, map[string]any{"ok": true, "block_input": req.Block, "command_id": cmdID})
}

// ---------- Remote: file transfer ----------

func (s *Server) handleRemoteFilesList(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if !reUUID.MatchString(id) {
		writeErr(w, 404, "not_found", "Nie znaleziono sesji.")
		return
	}
	if !s.remoteSessionVisible(w, r, id) {
		return
	}
	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT id::text, direction, filename, size_bytes, status, error, created_at, finished_at
		FROM remote_file_transfers WHERE session_id=$1::uuid
		ORDER BY created_at DESC LIMIT 100`, id)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()
	var list []map[string]any
	for rows.Next() {
		var xferID, dir, name, status, errMsg string
		var size int64
		var created time.Time
		var finished *time.Time
		if err := rows.Scan(&xferID, &dir, &name, &size, &status, &errMsg, &created, &finished); err != nil {
			s.internalErr(w, r, err)
			return
		}
		list = append(list, map[string]any{
			"id": xferID, "direction": dir, "filename": name, "size_bytes": size,
			"status": status, "error": errMsg, "created_at": created, "finished_at": finished,
		})
	}
	writeJSON(w, 200, map[string]any{"transfers": nz(list)})
}

func (s *Server) handleRemoteFileUpload(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if !reUUID.MatchString(id) {
		writeErr(w, 404, "not_found", "Nie znaleziono sesji.")
		return
	}
	if !s.remoteSessionVisible(w, r, id) {
		return
	}
	var agentID, status string
	err := s.Store.DB.QueryRow(r.Context(), `
		SELECT agent_id::text, status FROM remote_sessions WHERE id=$1::uuid`, id).Scan(&agentID, &status)
	if err == pgx.ErrNoRows {
		writeErr(w, 404, "not_found", "Nie znaleziono sesji.")
		return
	}
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	if status != "pending" && status != "active" {
		writeErr(w, 409, "bad_state", "Sesja nie jest aktywna.")
		return
	}
	if err := r.ParseMultipartForm(maxRemoteTransferBytes); err != nil {
		writeErr(w, 400, "bad_multipart", "Nie udało się odczytać pliku (max 256 MiB).")
		return
	}
	file, hdr, err := r.FormFile("file")
	if err != nil {
		writeErr(w, 400, "file_required", "Pole 'file' jest wymagane.")
		return
	}
	defer file.Close()
	name := filepath.Base(strings.TrimSpace(hdr.Filename))
	if name == "" || name == "." || name == ".." {
		writeErr(w, 400, "bad_filename", "Nieprawidłowa nazwa pliku.")
		return
	}
	destDir := s.remoteFilesDir(id)
	if err := os.MkdirAll(destDir, 0o750); err != nil {
		s.internalErr(w, r, err)
		return
	}
	uid := current(r).User.ID
	var xferID string
	err = s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		e := tx.QueryRow(r.Context(), `
			INSERT INTO remote_file_transfers (session_id, direction, filename, status, created_by)
			VALUES ($1::uuid,'upload',$2,'pending',$3::uuid) RETURNING id::text`,
			id, name, uid).Scan(&xferID)
		return audit.Entry{
			Action: "remote.file_upload", ObjectType: "remote_session", ObjectID: id,
			Details: map[string]any{"filename": name, "transfer_id": xferID},
		}, e
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	storage := filepath.Join(destDir, xferID+"_"+name)
	out, err := os.OpenFile(storage, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o640)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	n, copyErr := io.Copy(out, io.LimitReader(file, maxRemoteTransferBytes+1))
	_ = out.Close()
	if copyErr != nil || n > maxRemoteTransferBytes {
		_, _ = s.Store.DB.Exec(r.Context(), `
			UPDATE remote_file_transfers SET status='failed', error='too large or IO error', finished_at=now()
			WHERE id=$1::uuid`, xferID)
		_ = os.Remove(storage)
		writeErr(w, 400, "too_large", "Plik przekracza limit 256 MiB.")
		return
	}
	_, _ = s.Store.DB.Exec(r.Context(), `
		UPDATE remote_file_transfers SET size_bytes=$2, storage_path=$3, status='transferring'
		WHERE id=$1::uuid`, xferID, n, storage)

	var cmdID string
	_ = s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		var e error
		cmdID, e = store.EnqueueCommand(r.Context(), tx, s.CmdSigner, agentID, "remote_control", map[string]any{
			"session_id":  id,
			"action":      "fetch_file",
			"transfer_id": xferID,
			"filename":    name,
			"size":        n,
			"download_path": "/agent/v1/remote/files/" + xferID + "/download",
		}, 2*time.Hour, &uid, &uid)
		return audit.Entry{
			Action: "remote.file_push", ObjectType: "remote_file_transfer", ObjectID: xferID,
			Details: map[string]any{"command_id": cmdID, "filename": name},
		}, e
	})
	writeJSON(w, 201, map[string]any{
		"ok": true, "transfer_id": xferID, "filename": name, "size_bytes": n, "command_id": cmdID,
	})
}

func (s *Server) handleRemoteFileDownloadRequest(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if !reUUID.MatchString(id) {
		writeErr(w, 404, "not_found", "Nie znaleziono sesji.")
		return
	}
	if !s.remoteSessionVisible(w, r, id) {
		return
	}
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
	name := filepath.Base(path)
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
	var xferID, cmdID string
	err = s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		e := tx.QueryRow(r.Context(), `
			INSERT INTO remote_file_transfers (session_id, direction, filename, status, created_by)
			VALUES ($1::uuid,'download',$2,'pending',$3::uuid) RETURNING id::text`,
			id, name, uid).Scan(&xferID)
		if e != nil {
			return audit.Entry{}, e
		}
		cmdID, e = store.EnqueueCommand(r.Context(), tx, s.CmdSigner, agentID, "remote_control", map[string]any{
			"session_id":   id,
			"action":       "push_file",
			"transfer_id":  xferID,
			"host_path":    path,
			"filename":     name,
			"upload_path":  "/agent/v1/remote/files/" + xferID + "/upload",
		}, 2*time.Hour, &uid, &uid)
		return audit.Entry{
			Action: "remote.file_pull", ObjectType: "remote_file_transfer", ObjectID: xferID,
			Details: map[string]any{"path": path, "command_id": cmdID},
		}, e
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 201, map[string]any{"ok": true, "transfer_id": xferID, "command_id": cmdID, "filename": name})
}

func (s *Server) handleRemoteFileGet(w http.ResponseWriter, r *http.Request) {
	sessionID := chi.URLParam(r, "id")
	xferID := chi.URLParam(r, "xfer")
	if !reUUID.MatchString(sessionID) || !reUUID.MatchString(xferID) {
		writeErr(w, 404, "not_found", "Nie znaleziono.")
		return
	}
	if !s.remoteSessionVisible(w, r, sessionID) {
		return
	}
	var filename, storage, status string
	var size int64
	err := s.Store.DB.QueryRow(r.Context(), `
		SELECT filename, size_bytes, storage_path, status
		FROM remote_file_transfers WHERE id=$1::uuid AND session_id=$2::uuid`, xferID, sessionID).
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

// ---------- Tray IM ----------

func (s *Server) handleAgentIMList(w http.ResponseWriter, r *http.Request) {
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
		SELECT id, direction, body, delivered_at, created_at, COALESCE(created_by::text,'')
		FROM hd_tray_im_messages WHERE agent_id=$1::uuid
		ORDER BY id DESC LIMIT 100`, agentID)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()
	var list []map[string]any
	for rows.Next() {
		var id int64
		var dir, body, createdBy string
		var delivered *time.Time
		var created time.Time
		if err := rows.Scan(&id, &dir, &body, &delivered, &created, &createdBy); err != nil {
			s.internalErr(w, r, err)
			return
		}
		list = append(list, map[string]any{
			"id": id, "direction": dir, "body": body, "delivered_at": delivered,
			"created_at": created, "created_by": createdBy,
		})
	}
	writeJSON(w, 200, map[string]any{"messages": nz(list)})
}

func (s *Server) handleAgentIMSend(w http.ResponseWriter, r *http.Request) {
	agentID := chi.URLParam(r, "id")
	if !reUUID.MatchString(agentID) {
		writeErr(w, 404, "not_found", "Nie znaleziono agenta.")
		return
	}
	var req struct {
		Body     string `json:"body"`
		TOTPCode string `json:"totp_code"`
	}
	if !decode(w, r, &req) || !s.reauth(w, r, req.TOTPCode) {
		return
	}
	body := trunc(strings.TrimSpace(req.Body), 4000)
	if body == "" {
		writeErr(w, 400, "empty", "Treść wiadomości jest wymagana.")
		return
	}
	if ok, err := s.agentVisible(r, agentID); err != nil {
		s.internalErr(w, r, err)
		return
	} else if !ok {
		writeErr(w, 404, "not_found", "Nie znaleziono agenta.")
		return
	}
	uid := current(r).User.ID
	var msgID int64
	var cmdID string
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		e := tx.QueryRow(r.Context(), `
			INSERT INTO hd_tray_im_messages (agent_id, direction, body, created_by)
			VALUES ($1::uuid,'operator',$2,$3::uuid) RETURNING id`, agentID, body, uid).Scan(&msgID)
		if e != nil {
			return audit.Entry{}, e
		}
		cmdID, e = store.EnqueueCommand(r.Context(), tx, s.CmdSigner, agentID, "hd_im", map[string]any{
			"message_id": msgID,
			"text":       body,
			"direction":  "operator",
		}, 2*time.Hour, &uid, &uid)
		return audit.Entry{
			Action: "helpdesk.tray_im", ObjectType: "agent", ObjectID: agentID,
			Details: map[string]any{"message_id": msgID, "command_id": cmdID},
		}, e
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 201, map[string]any{"ok": true, "message_id": msgID, "command_id": cmdID})
}

// ---------- Temporary USB unblock ----------

func (s *Server) handleUSBTempUnblockList(w http.ResponseWriter, r *http.Request) {
	tid, _ := requestScope(r)
	agentID := strings.TrimSpace(r.URL.Query().Get("agent_id"))
	args := []any{}
	where := []string{"u.revoked_at IS NULL", "u.expires_at > now()"}
	n := 1
	if tid != "" {
		where = append(where, "u.tenant_id=$"+itoa(n)+"::uuid")
		args = append(args, tid)
		n++
	}
	if agentID != "" && reUUID.MatchString(agentID) {
		where = append(where, "u.agent_id=$"+itoa(n)+"::uuid")
		args = append(args, agentID)
		n++
	}
	_ = n
	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT u.id::text, u.tenant_id::text, u.agent_id::text, COALESCE(a.hostname,''),
			u.device_id, u.reason, u.created_at, u.expires_at, COALESCE(u.created_by::text,'')
		FROM usb_temp_unblocks u
		LEFT JOIN agents a ON a.id=u.agent_id
		WHERE `+strings.Join(where, " AND ")+`
		ORDER BY u.expires_at ASC LIMIT 200`, args...)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()
	var list []map[string]any
	for rows.Next() {
		var id, ten, ag, host, device, reason, createdBy string
		var created, expires time.Time
		if err := rows.Scan(&id, &ten, &ag, &host, &device, &reason, &created, &expires, &createdBy); err != nil {
			s.internalErr(w, r, err)
			return
		}
		list = append(list, map[string]any{
			"id": id, "tenant_id": ten, "agent_id": ag, "hostname": host,
			"device_id": device, "reason": reason, "created_at": created,
			"expires_at": expires, "created_by": createdBy,
		})
	}
	writeJSON(w, 200, map[string]any{"unblocks": nz(list)})
}

func (s *Server) handleUSBTempUnblockCreate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		AgentID   string `json:"agent_id"`
		DeviceID  string `json:"device_id"`
		Reason    string `json:"reason"`
		Minutes   int    `json:"minutes"`
		TOTPCode  string `json:"totp_code"`
	}
	if !decode(w, r, &req) || !s.reauth(w, r, req.TOTPCode) {
		return
	}
	agentID := strings.TrimSpace(req.AgentID)
	if !reUUID.MatchString(agentID) {
		writeErr(w, 400, "bad_agent", "agent_id wymagane.")
		return
	}
	if ok, err := s.agentVisible(r, agentID); err != nil {
		s.internalErr(w, r, err)
		return
	} else if !ok {
		writeErr(w, 404, "not_found", "Nie znaleziono agenta.")
		return
	}
	minutes := req.Minutes
	if minutes <= 0 {
		minutes = 60
	}
	if minutes > 24*60 {
		minutes = 24 * 60
	}
	var tenantID string
	_ = s.Store.DB.QueryRow(r.Context(), `SELECT COALESCE(tenant_id::text,'') FROM agents WHERE id=$1::uuid`, agentID).Scan(&tenantID)
	if tenantID == "" {
		writeErr(w, 400, "no_tenant", "Agent bez klienta SaaS.")
		return
	}
	uid := current(r).User.ID
	expires := time.Now().Add(time.Duration(minutes) * time.Minute)
	device := trunc(strings.TrimSpace(req.DeviceID), 200)
	reason := trunc(strings.TrimSpace(req.Reason), 500)
	var id, cmdID string
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		e := tx.QueryRow(r.Context(), `
			INSERT INTO usb_temp_unblocks (tenant_id, agent_id, device_id, reason, created_by, expires_at)
			VALUES ($1::uuid,$2::uuid,$3,$4,$5::uuid,$6) RETURNING id::text`,
			tenantID, agentID, device, reason, uid, expires).Scan(&id)
		if e != nil {
			return audit.Entry{}, e
		}
		cmdID, e = store.EnqueueCommand(r.Context(), tx, s.CmdSigner, agentID, "usb_temp_unblock", map[string]any{
			"unblock_id": id,
			"device_id":  device,
			"expires_at": expires.UTC().Format(time.RFC3339),
			"reason":     reason,
		}, time.Until(expires)+time.Hour, &uid, &uid)
		return audit.Entry{
			Action: "dataguard.usb_temp_unblock", ObjectType: "usb_temp_unblock", ObjectID: id,
			Details: map[string]any{"agent_id": agentID, "minutes": minutes, "command_id": cmdID},
		}, e
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 201, map[string]any{"ok": true, "id": id, "expires_at": expires, "command_id": cmdID})
}

func (s *Server) handleUSBTempUnblockRevoke(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if !reUUID.MatchString(id) {
		writeErr(w, 404, "not_found", "Nie znaleziono.")
		return
	}
	tid, _ := requestScope(r)
	var agentID string
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		e := tx.QueryRow(r.Context(), `
			UPDATE usb_temp_unblocks SET revoked_at=now()
			WHERE id=$1::uuid AND revoked_at IS NULL AND ($2='' OR tenant_id=$2::uuid)
			RETURNING agent_id::text`, id, tid).Scan(&agentID)
		if e == pgx.ErrNoRows {
			return audit.Entry{}, userErr{404, "not_found", "Nie znaleziono odblokowania."}
		}
		return audit.Entry{
			Action: "dataguard.usb_temp_unblock_revoke", ObjectType: "usb_temp_unblock", ObjectID: id,
			Details: map[string]any{"agent_id": agentID},
		}, e
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// ---------- Deferred MSI deploy ----------

func (s *Server) handleDeployDeferredList(w http.ResponseWriter, r *http.Request) {
	tid, _ := requestScope(r)
	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT d.id::text, d.agent_id::text, COALESCE(a.hostname,''), d.package, d.args, d.batch_id,
			COALESCE(d.task_name,''), d.status, COALESCE(d.command_id::text,''), d.created_at, d.expires_at, d.last_error
		FROM deploy_deferred d
		LEFT JOIN agents a ON a.id=d.agent_id
		WHERE ($1='' OR d.tenant_id=$1::uuid)
		ORDER BY d.created_at DESC LIMIT 200`, tid)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()
	var list []map[string]any
	for rows.Next() {
		var id, ag, host, pkg, args, batch, taskName, status, cmdID, lastErr string
		var created, expires time.Time
		if err := rows.Scan(&id, &ag, &host, &pkg, &args, &batch, &taskName, &status, &cmdID, &created, &expires, &lastErr); err != nil {
			s.internalErr(w, r, err)
			return
		}
		list = append(list, map[string]any{
			"id": id, "agent_id": ag, "hostname": host, "package": pkg, "args": args,
			"batch_id": batch, "task_name": taskName, "status": status, "command_id": cmdID,
			"created_at": created, "expires_at": expires, "last_error": lastErr,
		})
	}
	writeJSON(w, 200, map[string]any{"deferred": nz(list)})
}

func (s *Server) handleDeployDeferredCancel(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if !reUUID.MatchString(id) {
		writeErr(w, 404, "not_found", "Nie znaleziono.")
		return
	}
	tid, _ := requestScope(r)
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		tag, e := tx.Exec(r.Context(), `
			UPDATE deploy_deferred SET status='cancelled'
			WHERE id=$1::uuid AND status='waiting' AND ($2='' OR tenant_id=$2::uuid)`, id, tid)
		if e != nil {
			return audit.Entry{}, e
		}
		if tag.RowsAffected() == 0 {
			return audit.Entry{}, userErr{409, "bad_state", "Nie można anulować (brak lub już kolejkowany)."}
		}
		return audit.Entry{Action: "deploy.deferred_cancel", ObjectType: "deploy_deferred", ObjectID: id}, nil
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// ---------- Asset types / attributes ----------

func (s *Server) handleAssetTypesList(w http.ResponseWriter, r *http.Request) {
	tid, _ := requestScope(r)
	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT t.id::text, COALESCE(t.tenant_id::text,''), t.slug, t.name, t.icon, t.enabled, t.created_at
		FROM asset_types t
		WHERE t.enabled AND (t.tenant_id IS NULL OR ($1<>'' AND t.tenant_id=$1::uuid))
		ORDER BY CASE WHEN t.tenant_id IS NULL THEN 1 ELSE 0 END, t.name`, tid)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()
	var list []map[string]any
	for rows.Next() {
		var id, ten, slug, name, icon string
		var enabled bool
		var created time.Time
		if err := rows.Scan(&id, &ten, &slug, &name, &icon, &enabled, &created); err != nil {
			s.internalErr(w, r, err)
			return
		}
		attrs, _ := s.loadAssetTypeAttrs(r, id)
		list = append(list, map[string]any{
			"id": id, "tenant_id": ten, "slug": slug, "name": name, "icon": icon,
			"enabled": enabled, "created_at": created, "attributes": attrs,
		})
	}
	writeJSON(w, 200, map[string]any{"types": nz(list)})
}

func (s *Server) loadAssetTypeAttrs(r *http.Request, typeID string) ([]map[string]any, error) {
	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT id::text, key, label, data_type, required, enum_values, sort_order
		FROM asset_type_attributes WHERE type_id=$1::uuid ORDER BY sort_order, key`, typeID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []map[string]any
	for rows.Next() {
		var id, key, label, dtype string
		var required bool
		var enums []byte
		var sort int
		if err := rows.Scan(&id, &key, &label, &dtype, &required, &enums, &sort); err != nil {
			return nil, err
		}
		var enumVals any = []any{}
		_ = json.Unmarshal(enums, &enumVals)
		out = append(out, map[string]any{
			"id": id, "key": key, "label": label, "data_type": dtype,
			"required": required, "enum_values": enumVals, "sort_order": sort,
		})
	}
	return nz(out), nil
}

func (s *Server) handleAssetTypeCreate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TenantID string `json:"tenant_id"`
		Slug     string `json:"slug"`
		Name     string `json:"name"`
		Icon     string `json:"icon"`
		TOTPCode string `json:"totp_code"`
	}
	if !decode(w, r, &req) || !s.reauth(w, r, req.TOTPCode) {
		return
	}
	tid, _ := requestScope(r)
	if tid == "" {
		tid = strings.TrimSpace(req.TenantID)
	}
	if tid == "" {
		writeErr(w, 400, "tenant_required", "Wybierz klienta (SaaS).")
		return
	}
	slug := strings.ToLower(strings.TrimSpace(req.Slug))
	name := strings.TrimSpace(req.Name)
	if slug == "" || name == "" {
		writeErr(w, 400, "bad_request", "Wymagane: slug, name.")
		return
	}
	var id string
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		e := tx.QueryRow(r.Context(), `
			INSERT INTO asset_types (tenant_id, slug, name, icon)
			VALUES ($1::uuid,$2,$3,$4) RETURNING id::text`,
			tid, slug, name, trunc(req.Icon, 40)).Scan(&id)
		return audit.Entry{
			Action: "assets.type_create", ObjectType: "asset_type", ObjectID: id,
			Details: map[string]any{"slug": slug, "tenant_id": tid},
		}, e
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 201, map[string]any{"id": id, "slug": slug})
}

func (s *Server) handleAssetTypeAttrCreate(w http.ResponseWriter, r *http.Request) {
	typeID := chi.URLParam(r, "id")
	if !reUUID.MatchString(typeID) {
		writeErr(w, 404, "not_found", "Nie znaleziono typu.")
		return
	}
	var req struct {
		Key        string   `json:"key"`
		Label      string   `json:"label"`
		DataType   string   `json:"data_type"`
		Required   bool     `json:"required"`
		EnumValues []string `json:"enum_values"`
		SortOrder  int      `json:"sort_order"`
		TOTPCode   string   `json:"totp_code"`
	}
	if !decode(w, r, &req) || !s.reauth(w, r, req.TOTPCode) {
		return
	}
	key := strings.ToLower(strings.TrimSpace(req.Key))
	label := strings.TrimSpace(req.Label)
	dtype := strings.ToLower(strings.TrimSpace(req.DataType))
	if dtype == "" {
		dtype = "string"
	}
	if key == "" || label == "" {
		writeErr(w, 400, "bad_request", "Wymagane: key, label.")
		return
	}
	switch dtype {
	case "string", "int", "bool", "date", "enum":
	default:
		writeErr(w, 400, "bad_type", "data_type: string|int|bool|date|enum.")
		return
	}
	enums, _ := json.Marshal(req.EnumValues)
	tid, _ := requestScope(r)
	var id string
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		var ok bool
		_ = tx.QueryRow(r.Context(), `
			SELECT true FROM asset_types
			WHERE id=$1::uuid AND (tenant_id IS NULL OR ($2<>'' AND tenant_id=$2::uuid))`, typeID, tid).Scan(&ok)
		if !ok {
			return audit.Entry{}, userErr{404, "not_found", "Nie znaleziono typu."}
		}
		e := tx.QueryRow(r.Context(), `
			INSERT INTO asset_type_attributes (type_id, key, label, data_type, required, enum_values, sort_order)
			VALUES ($1::uuid,$2,$3,$4,$5,$6::jsonb,$7) RETURNING id::text`,
			typeID, key, label, dtype, req.Required, enums, req.SortOrder).Scan(&id)
		return audit.Entry{
			Action: "assets.type_attr_create", ObjectType: "asset_type", ObjectID: typeID,
			Details: map[string]any{"attr_id": id, "key": key},
		}, e
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 201, map[string]any{"id": id, "key": key})
}

func (s *Server) handleAssetPatchAttributes(w http.ResponseWriter, r *http.Request) {
	assetID := chi.URLParam(r, "id")
	if !reUUID.MatchString(assetID) {
		writeErr(w, 404, "not_found", "Nie znaleziono zasobu.")
		return
	}
	var req struct {
		TypeID     string         `json:"type_id"`
		Attributes map[string]any `json:"attributes"`
		TOTPCode   string         `json:"totp_code"`
	}
	if !decode(w, r, &req) {
		return
	}
	tid, _ := requestScope(r)
	attrs, _ := json.Marshal(req.Attributes)
	if attrs == nil {
		attrs = []byte("{}")
	}
	var typeID any
	if reUUID.MatchString(strings.TrimSpace(req.TypeID)) {
		typeID = req.TypeID
	}
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		tag, e := tx.Exec(r.Context(), `
			UPDATE assets SET type_id=COALESCE($2::uuid, type_id), attributes=$3::jsonb, updated_at=now()
			WHERE id=$1::uuid AND ($4='' OR tenant_id=$4::uuid)`, assetID, typeID, attrs, tid)
		if e != nil {
			return audit.Entry{}, e
		}
		if tag.RowsAffected() == 0 {
			return audit.Entry{}, userErr{404, "not_found", "Nie znaleziono zasobu."}
		}
		return audit.Entry{
			Action: "assets.attributes_patch", ObjectType: "asset", ObjectID: assetID,
			Details: map[string]any{"type_id": req.TypeID},
		}, nil
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// ---------- Script run history (HelpDesk) ----------

func (s *Server) handleScriptRunHistory(w http.ResponseWriter, r *http.Request) {
	tid, _ := requestScope(r)
	limit := 50
	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT c.id::text, c.agent_id::text, COALESCE(a.hostname,''), c.status, c.created_at, c.finished_at,
			COALESCE(c.log_tail,''), COALESCE(c.payload->>'slug',''), COALESCE(c.payload->>'engine',''),
			COALESCE(c.payload->>'batch_id','')
		FROM commands c
		JOIN agents a ON a.id=c.agent_id
		WHERE c.type='run_script'
		  AND ($1='' OR a.tenant_id=$1::uuid)
		ORDER BY c.created_at DESC LIMIT $2`, tid, limit)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()
	var list []map[string]any
	for rows.Next() {
		var id, ag, host, status, logTail, slug, eng, batch string
		var created time.Time
		var finished *time.Time
		if err := rows.Scan(&id, &ag, &host, &status, &created, &finished, &logTail, &slug, &eng, &batch); err != nil {
			s.internalErr(w, r, err)
			return
		}
		list = append(list, map[string]any{
			"command_id": id, "agent_id": ag, "hostname": host, "status": status,
			"created_at": created, "finished_at": finished, "log_tail": logTail,
			"slug": slug, "engine": eng, "batch_id": batch,
		})
	}
	writeJSON(w, 200, map[string]any{"runs": nz(list)})
}

func scriptBodyHash(body string) string {
	sum := sha256.Sum256([]byte(body))
	return hex.EncodeToString(sum[:])
}
