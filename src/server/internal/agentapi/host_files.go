package agentapi

import (
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/go-chi/chi/v5"
)

const maxHostFileBytes = 256 << 20

func (h *Handler) hostFilesRoot() string {
	base := strings.TrimSpace(h.UploadDir)
	if base == "" {
		base = "/var/lib/arnet/uploads"
	}
	return filepath.Join(base, "host-files")
}

func winPathBase(p string) string {
	p = strings.TrimSpace(p)
	p = strings.ReplaceAll(p, `\`, `/`)
	return filepath.Base(p)
}

func safeStorageName(name string) string {
	name = winPathBase(name)
	if name == "" || name == "." || name == ".." {
		return "file.bin"
	}
	var b strings.Builder
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9',
			r == '.', r == '-', r == '_', r == ' ', r == '(', r == ')':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	out := strings.TrimSpace(b.String())
	if out == "" {
		return "file.bin"
	}
	return out
}

// handleHostFileUpload receives a file_get payload from the agent (no RD session).
func (h *Handler) handleHostFileUpload(w http.ResponseWriter, r *http.Request) {
	a := current(r)
	xferID := chi.URLParam(r, "id")
	if !reUUID.MatchString(xferID) {
		writeErr(w, 404, "not_found", "transfer not found")
		return
	}
	var agentID, filename, status string
	err := h.DB.QueryRow(r.Context(), `
		SELECT agent_id::text, filename, status
		FROM agent_file_transfers WHERE id=$1::uuid`, xferID).Scan(&agentID, &filename, &status)
	if err != nil || agentID != a.ID {
		writeErr(w, 404, "not_found", "transfer not found")
		return
	}
	if status != "pending" && status != "transferring" {
		writeErr(w, 409, "bad_state", "transfer closed")
		return
	}
	dir := filepath.Join(h.hostFilesRoot(), agentID)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		internalErr(w, r, err)
		return
	}
	storage := filepath.Join(dir, xferID+"_"+safeStorageName(filename))
	out, err := os.OpenFile(storage, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o640)
	if err != nil {
		internalErr(w, r, err)
		return
	}
	n, copyErr := io.Copy(out, io.LimitReader(r.Body, maxHostFileBytes+1))
	_ = out.Close()
	if copyErr != nil || n > maxHostFileBytes {
		_ = os.Remove(storage)
		_, _ = h.DB.Exec(r.Context(), `
			UPDATE agent_file_transfers SET status='failed', error='too large or IO', finished_at=now()
			WHERE id=$1::uuid`, xferID)
		writeErr(w, 400, "too_large", "file too large")
		return
	}
	_, _ = h.DB.Exec(r.Context(), `
		UPDATE agent_file_transfers
		SET size_bytes=$2, storage_path=$3, status='done', finished_at=now()
		WHERE id=$1::uuid`, xferID, n, storage)
	writeJSON(w, 200, map[string]any{"ok": true, "size_bytes": n})
}

// handleHostFileDownload lets the agent pull a file_put payload (operator → host).
func (h *Handler) handleHostFileDownload(w http.ResponseWriter, r *http.Request) {
	a := current(r)
	xferID := chi.URLParam(r, "id")
	if !reUUID.MatchString(xferID) {
		writeErr(w, 404, "not_found", "transfer not found")
		return
	}
	var agentID, filename, storage, status, direction string
	err := h.DB.QueryRow(r.Context(), `
		SELECT agent_id::text, filename, storage_path, status, direction
		FROM agent_file_transfers WHERE id=$1::uuid`, xferID).
		Scan(&agentID, &filename, &storage, &status, &direction)
	if err != nil || agentID != a.ID || direction != "upload" {
		writeErr(w, 404, "not_found", "transfer not found")
		return
	}
	if status != "pending" && status != "transferring" {
		writeErr(w, 409, "bad_state", "transfer closed")
		return
	}
	if storage == "" {
		writeErr(w, 404, "missing_file", "payload missing")
		return
	}
	f, err := os.Open(storage)
	if err != nil {
		writeErr(w, 404, "missing_file", "payload missing")
		return
	}
	defer f.Close()
	_, _ = h.DB.Exec(r.Context(), `
		UPDATE agent_file_transfers SET status='transferring' WHERE id=$1::uuid AND status='pending'`, xferID)
	w.Header().Set("Content-Type", "application/octet-stream")
	safe := strings.ReplaceAll(safeStorageName(filename), `"`, "")
	w.Header().Set("Content-Disposition", `attachment; filename="`+safe+`"`)
	_, _ = io.Copy(w, f)
}
