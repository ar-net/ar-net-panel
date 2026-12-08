package agentapi

// Wave 3 agent endpoints: remote file transfer, tray IM replies, deferred deploy
// promotion, and temporary USB unblock merge into usb_policy.

import (
	"context"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"

	"github.com/ar-net/ar-net-panel/server/internal/store"
)

func (h *Handler) remoteFilesRoot() string {
	base := strings.TrimSpace(h.UploadDir)
	if base == "" {
		base = "/var/lib/arnet/uploads"
	}
	return filepath.Join(base, "remote-files")
}

func (h *Handler) handleRemoteFileDownload(w http.ResponseWriter, r *http.Request) {
	a := current(r)
	xferID := chi.URLParam(r, "id")
	if !reUUID.MatchString(xferID) {
		writeErr(w, 404, "not_found", "transfer not found")
		return
	}
	var agentID, storage, filename, status, sessionID string
	var size int64
	err := h.DB.QueryRow(r.Context(), `
		SELECT t.session_id::text, rs.agent_id::text, t.storage_path, t.filename, t.size_bytes, t.status
		FROM remote_file_transfers t
		JOIN remote_sessions rs ON rs.id=t.session_id
		WHERE t.id=$1::uuid`, xferID).Scan(&sessionID, &agentID, &storage, &filename, &size, &status)
	if err != nil || agentID != a.ID {
		writeErr(w, 404, "not_found", "transfer not found")
		return
	}
	if status != "transferring" && status != "pending" && status != "done" {
		writeErr(w, 409, "bad_state", "transfer not downloadable")
		return
	}
	if storage == "" {
		writeErr(w, 404, "missing", "file missing")
		return
	}
	f, err := os.Open(storage)
	if err != nil {
		writeErr(w, 404, "missing", "file missing")
		return
	}
	defer f.Close()
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("X-ArNet-Filename", filename)
	if size > 0 {
		w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
	}
	_, _ = io.Copy(w, f)
	_, _ = h.DB.Exec(r.Context(), `
		UPDATE remote_file_transfers SET status='done', finished_at=now()
		WHERE id=$1::uuid AND status IN ('pending','transferring')`, xferID)
}

func (h *Handler) handleRemoteFileUpload(w http.ResponseWriter, r *http.Request) {
	a := current(r)
	xferID := chi.URLParam(r, "id")
	if !reUUID.MatchString(xferID) {
		writeErr(w, 404, "not_found", "transfer not found")
		return
	}
	var agentID, filename, sessionID, status string
	err := h.DB.QueryRow(r.Context(), `
		SELECT t.session_id::text, rs.agent_id::text, t.filename, t.status
		FROM remote_file_transfers t
		JOIN remote_sessions rs ON rs.id=t.session_id
		WHERE t.id=$1::uuid`, xferID).Scan(&sessionID, &agentID, &filename, &status)
	if err != nil || agentID != a.ID {
		writeErr(w, 404, "not_found", "transfer not found")
		return
	}
	if status != "pending" && status != "transferring" {
		writeErr(w, 409, "bad_state", "transfer closed")
		return
	}
	dir := filepath.Join(h.remoteFilesRoot(), sessionID)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		internalErr(w, r, err)
		return
	}
	storage := filepath.Join(dir, xferID+"_"+filepath.Base(filename))
	out, err := os.OpenFile(storage, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o640)
	if err != nil {
		internalErr(w, r, err)
		return
	}
	n, copyErr := io.Copy(out, io.LimitReader(r.Body, (64<<20)+1))
	_ = out.Close()
	if copyErr != nil || n > 64<<20 {
		_ = os.Remove(storage)
		_, _ = h.DB.Exec(r.Context(), `
			UPDATE remote_file_transfers SET status='failed', error='too large or IO', finished_at=now()
			WHERE id=$1::uuid`, xferID)
		writeErr(w, 400, "too_large", "file too large")
		return
	}
	_, _ = h.DB.Exec(r.Context(), `
		UPDATE remote_file_transfers
		SET size_bytes=$2, storage_path=$3, status='done', finished_at=now()
		WHERE id=$1::uuid`, xferID, n, storage)
	writeJSON(w, 200, map[string]any{"ok": true, "size_bytes": n})
}

func (h *Handler) handleTrayIMReply(w http.ResponseWriter, r *http.Request) {
	a := current(r)
	var req struct {
		Body string `json:"body"`
	}
	if !decode(w, r, &req, 16<<10) {
		return
	}
	body := cleanText(req.Body, 4000)
	if body == "" {
		writeErr(w, 400, "empty", "body required")
		return
	}
	var id int64
	err := h.DB.QueryRow(r.Context(), `
		INSERT INTO hd_tray_im_messages (agent_id, direction, body, delivered_at)
		VALUES ($1::uuid,'host',$2,now()) RETURNING id`, a.ID, body).Scan(&id)
	if err != nil {
		internalErr(w, r, err)
		return
	}
	writeJSON(w, 201, map[string]any{"ok": true, "message_id": id})
}

// promoteDeferredDeploys queues waiting MSI installs when the agent comes online.
func (h *Handler) promoteDeferredDeploys(ctx context.Context, agentID string) int {
	if h.CmdSigner == nil {
		return 0
	}
	rows, err := h.DB.Query(ctx, `
		SELECT id::text, package, args, batch_id, COALESCE(task_name,'')
		FROM deploy_deferred
		WHERE agent_id=$1::uuid AND status='waiting' AND expires_at>now()
		ORDER BY created_at ASC LIMIT 20`, agentID)
	if err != nil {
		return 0
	}
	defer rows.Close()
	type item struct{ id, pkg, args, batch, taskName string }
	var items []item
	for rows.Next() {
		var it item
		if rows.Scan(&it.id, &it.pkg, &it.args, &it.batch, &it.taskName) != nil {
			continue
		}
		items = append(items, it)
	}
	promoted := 0
	for _, it := range items {
		var size int64
		full := filepath.Join(h.distDir(), filepath.Base(it.pkg))
		if st, err := os.Stat(full); err == nil && !st.IsDir() {
			size = st.Size()
		}
		err := pgx.BeginFunc(ctx, h.DB, func(tx pgx.Tx) error {
			payload := map[string]any{
				"package": it.pkg, "args": it.args, "size": size, "batch_id": it.batch,
			}
			if it.taskName != "" {
				payload["task_name"] = it.taskName
			}
			cmdID, e := store.EnqueueCommand(ctx, tx, h.CmdSigner, agentID, "deploy_msi", payload, 2*time.Hour, nil, nil)
			if e != nil {
				return e
			}
			_, e = tx.Exec(ctx, `
				UPDATE deploy_deferred SET status='queued', command_id=$2::uuid
				WHERE id=$1::uuid AND status='waiting'`, it.id, cmdID)
			return e
		})
		if err == nil {
			promoted++
		} else {
			_, _ = h.DB.Exec(ctx, `
				UPDATE deploy_deferred SET last_error=$2 WHERE id=$1::uuid`, it.id, err.Error())
		}
	}
	_, _ = h.DB.Exec(ctx, `
		UPDATE deploy_deferred SET status='failed', last_error='expired'
		WHERE agent_id=$1::uuid AND status='waiting' AND expires_at<=now()`, agentID)
	return promoted
}

func mergeTempUSBUnblocks(ctx context.Context, db interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
}, agentID string, pol map[string]any) map[string]any {
	rows, err := db.Query(ctx, `
		SELECT id::text, device_id, expires_at
		FROM usb_temp_unblocks
		WHERE agent_id=$1::uuid AND revoked_at IS NULL AND expires_at>now()
		ORDER BY expires_at ASC`, agentID)
	if err != nil {
		return pol
	}
	defer rows.Close()
	var unblocks []map[string]any
	for rows.Next() {
		var id, device string
		var exp time.Time
		if rows.Scan(&id, &device, &exp) != nil {
			continue
		}
		unblocks = append(unblocks, map[string]any{
			"id": id, "device_id": device, "expires_at": exp.UTC().Format(time.RFC3339),
		})
	}
	if len(unblocks) == 0 {
		return pol
	}
	if pol == nil {
		pol = map[string]any{"mode": "audit", "enabled": true, "allow_list": []any{}}
	}
	pol["temp_unblocks"] = unblocks
	return pol
}
