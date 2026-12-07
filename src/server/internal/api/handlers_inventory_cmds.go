package api

import (
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"

	"github.com/ar-net/ar-net-panel/server/internal/audit"
	"github.com/ar-net/ar-net-panel/server/internal/store"
)

// handleAgentFileScan queues a signed file_scan command (Ar-Net multimedia/zip inventory).
// Payload is filled from the tenant file_scan_policies row when present.
func (s *Server) handleAgentFileScan(w http.ResponseWriter, r *http.Request) {
	payload := map[string]any{"timeout_sec": 300}
	id := chi.URLParam(r, "id")
	var tenantID string
	if reUUID.MatchString(id) {
		_ = s.Store.DB.QueryRow(r.Context(), `SELECT COALESCE(tenant_id::text,'') FROM agents WHERE id=$1::uuid`, id).Scan(&tenantID)
	}
	tid, _ := requestScope(r)
	if tid == "" {
		tid = tenantID
	}
	var enabled, scanProfiles, scanPF bool
	var extraPaths, exts []string
	var maxSizeMB, maxResults int
	err := s.Store.DB.QueryRow(r.Context(), `
		SELECT enabled, scan_user_profiles, scan_program_files,
		       extra_paths, include_extensions, max_file_size_mb, max_results
		FROM file_scan_policies
		WHERE ($1='' OR tenant_id=$1::uuid)
		ORDER BY CASE WHEN tenant_id IS NOT NULL THEN 0 ELSE 1 END, created_at
		LIMIT 1`, tid).Scan(&enabled, &scanProfiles, &scanPF, &extraPaths, &exts, &maxSizeMB, &maxResults)
	if err == nil {
		payload["scan_user_profiles"] = scanProfiles
		payload["scan_program_files"] = scanPF
		if len(extraPaths) > 0 {
			payload["extra_paths"] = extraPaths
		}
		if len(exts) > 0 {
			payload["include_extensions"] = exts
		}
		if maxSizeMB > 0 {
			payload["max_file_size_mb"] = maxSizeMB
		}
		if maxResults > 0 {
			payload["max_results"] = maxResults
		}
		payload["policy_enabled"] = enabled
	} else {
		payload["scan_user_profiles"] = true
		payload["scan_program_files"] = false
		payload["max_file_size_mb"] = 100
		payload["max_results"] = 2000
	}
	s.enqueueAgentTypedCmd(w, r, "file_scan", payload)
}

// handleAgentUninstallMSI queues uninstall_msi with product code / name from body.
func (s *Server) handleAgentUninstallMSI(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ProductCode string `json:"product_code"`
		Name        string `json:"name"`
		TOTPCode    string `json:"totp_code"`
	}
	if !decode(w, r, &req) || !s.reauth(w, r, req.TOTPCode) {
		return
	}
	id := chi.URLParam(r, "id")
	if !reUUID.MatchString(id) || !s.agentInScope(w, r, id) {
		return
	}
	pc := strings.TrimSpace(req.ProductCode)
	name := strings.TrimSpace(req.Name)
	if pc == "" && name == "" {
		writeErr(w, 400, "bad_request", "Podaj product_code lub name.")
		return
	}
	uid := current(r).User.ID
	payload := map[string]any{"product_code": pc, "name": name}
	var cmdID string
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		cid, e := store.EnqueueCommand(r.Context(), tx, s.CmdSigner, id, "uninstall_msi", payload, 2*time.Hour, &uid, &uid)
		cmdID = cid
		return audit.Entry{Action: "agent.uninstall_msi", ObjectType: "agent", ObjectID: id, Details: payload}, e
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"command_id": cmdID, "ok": true})
}

func (s *Server) enqueueAgentTypedCmd(w http.ResponseWriter, r *http.Request, typ string, payload map[string]any) {
	if s.CmdSigner == nil {
		writeErr(w, 503, "no_signer", "Brak klucza podpisu komend.")
		return
	}
	var req struct {
		TOTPCode string `json:"totp_code"`
	}
	if !decode(w, r, &req) || !s.reauth(w, r, req.TOTPCode) {
		return
	}
	id := chi.URLParam(r, "id")
	if !reUUID.MatchString(id) || !s.agentInScope(w, r, id) {
		return
	}
	uid := current(r).User.ID
	var cmdID string
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		cid, e := store.EnqueueCommand(r.Context(), tx, s.CmdSigner, id, typ, payload, 2*time.Hour, &uid, &uid)
		cmdID = cid
		return audit.Entry{Action: "agent." + typ, ObjectType: "agent", ObjectID: id, Details: map[string]any{"command_id": cid}}, e
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"command_id": cmdID, "ok": true, "type": typ})
}

// handleHDCategoryStaffList returns staff assigned to a category.
func (s *Server) handleHDCategoryStaffList(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if !reUUID.MatchString(id) {
		writeErr(w, 404, "not_found", "Nie znaleziono kategorii.")
		return
	}
	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT u.id::text, u.email, COALESCE(u.display_name,'')
		FROM hd_category_staff cs JOIN users u ON u.id=cs.user_id
		WHERE cs.category_id=$1::uuid ORDER BY u.email`, id)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()
	var list []map[string]any
	for rows.Next() {
		var uid, email, name string
		if rows.Scan(&uid, &email, &name) != nil {
			continue
		}
		list = append(list, map[string]any{"user_id": uid, "email": email, "display_name": name})
	}
	writeJSON(w, 200, map[string]any{"staff": nz(list)})
}

// handleHDCategoryStaffSet replaces staff for a category (user_ids[]).
func (s *Server) handleHDCategoryStaffSet(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if !reUUID.MatchString(id) {
		writeErr(w, 404, "not_found", "Nie znaleziono kategorii.")
		return
	}
	var req struct {
		UserIDs  []string `json:"user_ids"`
		TOTPCode string   `json:"totp_code"`
	}
	if !decode(w, r, &req) || !s.reauth(w, r, req.TOTPCode) {
		return
	}
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		if _, e := tx.Exec(r.Context(), `DELETE FROM hd_category_staff WHERE category_id=$1::uuid`, id); e != nil {
			return audit.Entry{}, e
		}
		for _, uid := range req.UserIDs {
			uid = strings.TrimSpace(uid)
			if !reUUID.MatchString(uid) {
				continue
			}
			if _, e := tx.Exec(r.Context(), `
				INSERT INTO hd_category_staff (category_id, user_id) VALUES ($1::uuid,$2::uuid)
				ON CONFLICT DO NOTHING`, id, uid); e != nil {
				return audit.Entry{}, e
			}
		}
		return audit.Entry{Action: "helpdesk.category.staff", ObjectType: "hd_ticket_category", ObjectID: id,
			Details: map[string]any{"count": len(req.UserIDs)}}, nil
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}
