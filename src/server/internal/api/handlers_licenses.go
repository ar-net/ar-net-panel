package api

import (
	"encoding/json"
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

func (s *Server) handleLicenseList(w http.ResponseWriter, r *http.Request) {
	tid, _ := tenantScope(current(r).User)
	q := `
		SELECT l.id::text, l.tenant_id::text, t.name, l.name, l.product_pattern, l.seats,
			l.notes, COALESCE(l.license_key,''), l.enabled, l.created_at
		FROM software_licenses l JOIN tenants t ON t.id=l.tenant_id
		WHERE ($1 = '' OR l.tenant_id=$1::uuid)
		ORDER BY t.name, l.name`
	rows, err := s.Store.DB.Query(r.Context(), q, tid)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()
	var list []map[string]any
	for rows.Next() {
		var id, tenantID, tenant, name, pattern, notes, key string
		var seats int
		var enabled bool
		var created time.Time
		if err := rows.Scan(&id, &tenantID, &tenant, &name, &pattern, &seats, &notes, &key, &enabled, &created); err != nil {
			s.internalErr(w, r, err)
			return
		}
		installed := s.countSoftwareMatches(r, tenantID, pattern)
		list = append(list, map[string]any{
			"id": id, "tenant_id": tenantID, "tenant": tenant, "name": name,
			"product_pattern": pattern, "seats": seats, "notes": notes,
			"license_key": key, "has_key": key != "", "enabled": enabled,
			"created_at": created, "installed": installed,
			"compliance": map[string]any{"ok": seats == 0 || installed <= seats, "delta": installed - seats},
		})
	}
	if list == nil {
		list = []map[string]any{}
	}
	writeJSON(w, 200, map[string]any{"licenses": list})
}

func (s *Server) countSoftwareMatches(r *http.Request, tenantID, pattern string) int {
	pattern = strings.TrimSpace(strings.ToLower(pattern))
	if pattern == "" {
		return 0
	}
	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT COALESCE(i.data->'software', '[]'::jsonb)
		FROM agents a
		JOIN LATERAL (
			SELECT data FROM agent_inventory WHERE agent_id=a.id ORDER BY collected_at DESC LIMIT 1
		) i ON true
		WHERE a.status<>'revoked' AND a.tenant_id=$1::uuid`, tenantID)
	if err != nil {
		return 0
	}
	defer rows.Close()
	n := 0
	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&raw); err != nil || len(raw) == 0 {
			continue
		}
		var apps []map[string]any
		if json.Unmarshal(raw, &apps) != nil {
			continue
		}
		for _, app := range apps {
			name, _ := app["name"].(string)
			if strings.Contains(strings.ToLower(name), pattern) {
				n++
			}
		}
	}
	return n
}

func (s *Server) handleLicenseCreate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TenantID       string `json:"tenant_id"`
		Name           string `json:"name"`
		ProductPattern string `json:"product_pattern"`
		Seats          int    `json:"seats"`
		Notes          string `json:"notes"`
		LicenseKey     string `json:"license_key"`
		TOTPCode       string `json:"totp_code"`
	}
	if !decode(w, r, &req) || !s.reauth(w, r, req.TOTPCode) {
		return
	}
	if !reUUID.MatchString(req.TenantID) || strings.TrimSpace(req.Name) == "" {
		writeErr(w, 400, "bad_request", "Wymagane tenant_id i name.")
		return
	}
	if req.Seats < 0 {
		req.Seats = 0
	}
	var id string
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		err := tx.QueryRow(r.Context(), `
			INSERT INTO software_licenses (tenant_id, name, product_pattern, seats, notes, license_key)
			VALUES ($1::uuid,$2,$3,$4,$5,$6) RETURNING id::text`,
			req.TenantID, cleanText(req.Name, 200), cleanText(req.ProductPattern, 200), req.Seats,
			cleanText(req.Notes, 500), cleanText(req.LicenseKey, 500),
		).Scan(&id)
		return audit.Entry{Action: "license.create", ObjectType: "software_license", ObjectID: id}, err
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 201, map[string]any{"ok": true, "id": id})
}

func (s *Server) handleLicensePatch(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if !reUUID.MatchString(id) {
		writeErr(w, 404, "not_found", "Nie znaleziono.")
		return
	}
	var req struct {
		Name           *string `json:"name"`
		ProductPattern *string `json:"product_pattern"`
		Seats          *int    `json:"seats"`
		Notes          *string `json:"notes"`
		LicenseKey     *string `json:"license_key"`
		Enabled        *bool   `json:"enabled"`
		TOTPCode       string  `json:"totp_code"`
	}
	if !decode(w, r, &req) || !s.reauth(w, r, req.TOTPCode) {
		return
	}
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		var curName, curPat, curNotes, curKey string
		var curSeats int
		var curEnabled bool
		if err := tx.QueryRow(r.Context(), `
			SELECT name, product_pattern, seats, notes, COALESCE(license_key,''), enabled
			FROM software_licenses WHERE id=$1::uuid`, id).
			Scan(&curName, &curPat, &curSeats, &curNotes, &curKey, &curEnabled); err != nil {
			if err == pgx.ErrNoRows {
				return audit.Entry{}, userErr{404, "not_found", "Nie znaleziono."}
			}
			return audit.Entry{}, err
		}
		if req.Name != nil {
			curName = cleanText(*req.Name, 200)
		}
		if req.ProductPattern != nil {
			curPat = cleanText(*req.ProductPattern, 200)
		}
		if req.Seats != nil {
			curSeats = *req.Seats
			if curSeats < 0 {
				curSeats = 0
			}
		}
		if req.Notes != nil {
			curNotes = cleanText(*req.Notes, 500)
		}
		if req.LicenseKey != nil {
			curKey = cleanText(*req.LicenseKey, 500)
		}
		if req.Enabled != nil {
			curEnabled = *req.Enabled
		}
		_, err := tx.Exec(r.Context(), `
			UPDATE software_licenses SET name=$2, product_pattern=$3, seats=$4, notes=$5, license_key=$6, enabled=$7
			WHERE id=$1::uuid`, id, curName, curPat, curSeats, curNotes, curKey, curEnabled)
		return audit.Entry{Action: "license.update", ObjectType: "software_license", ObjectID: id,
			Details: map[string]any{"seats": curSeats, "enabled": curEnabled}}, err
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (s *Server) handleLicenseDelete(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if !reUUID.MatchString(id) {
		writeErr(w, 404, "not_found", "Nie znaleziono.")
		return
	}
	var req struct {
		TOTPCode string `json:"totp_code"`
	}
	if r.ContentLength != 0 {
		_ = decode(w, r, &req)
	}
	if !s.reauth(w, r, req.TOTPCode) {
		return
	}
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		_, err := tx.Exec(r.Context(), `DELETE FROM software_licenses WHERE id=$1::uuid`, id)
		return audit.Entry{Action: "license.delete", ObjectType: "software_license", ObjectID: id}, err
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (s *Server) handleMSIPackages(w http.ResponseWriter, r *http.Request) {
	dir := "/opt/arnet/downloads"
	if s.Cfg != nil && s.Cfg.AgentDistDir != "" {
		dir = s.Cfg.AgentDistDir
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		writeJSON(w, 200, map[string]any{"packages": []any{}, "note": err.Error()})
		return
	}
	var list []map[string]any
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		low := strings.ToLower(name)
		if !strings.HasSuffix(low, ".msi") && !strings.HasSuffix(low, ".exe") {
			continue
		}
		if strings.HasPrefix(strings.ToLower(name), "arnetagent") {
			continue // agent packages stay in OTA flow
		}
		info, _ := e.Info()
		size := int64(0)
		mod := time.Time{}
		if info != nil {
			size = info.Size()
			mod = info.ModTime()
		}
		list = append(list, map[string]any{"name": name, "size": size, "modified_at": mod})
	}
	if list == nil {
		list = []map[string]any{}
	}
	writeJSON(w, 200, map[string]any{"packages": list})
}

func (s *Server) handleAgentDeployMSI(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if !reUUID.MatchString(id) {
		writeErr(w, 404, "not_found", "Nie znaleziono agenta.")
		return
	}
	var req struct {
		Package  string `json:"package"`
		Args     string `json:"args"`
		TOTPCode string `json:"totp_code"`
	}
	if !decode(w, r, &req) || !s.reauth(w, r, req.TOTPCode) {
		return
	}
	pkg := filepath.Base(strings.TrimSpace(req.Package))
	if pkg == "" || pkg != req.Package && strings.Contains(req.Package, "..") {
		writeErr(w, 400, "bad_package", "Nieprawidłowa nazwa pakietu.")
		return
	}
	if pkg != filepath.Base(pkg) || strings.ContainsAny(pkg, `/\`) {
		writeErr(w, 400, "bad_package", "Nieprawidłowa nazwa pakietu.")
		return
	}
	low := strings.ToLower(pkg)
	if !strings.HasSuffix(low, ".msi") && !strings.HasSuffix(low, ".exe") {
		writeErr(w, 400, "bad_package", "Dozwolone tylko .msi / .exe.")
		return
	}
	dir := "/opt/arnet/downloads"
	if s.Cfg != nil && s.Cfg.AgentDistDir != "" {
		dir = s.Cfg.AgentDistDir
	}
	full := filepath.Join(dir, pkg)
	st, err := os.Stat(full)
	if err != nil || st.IsDir() {
		writeErr(w, 404, "not_found", "Pakiet nie istnieje w downloads.")
		return
	}
	d, err := s.Store.GetAgentDetail(r.Context(), id)
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	if store.CompareVersions(d.AgentVersion, "0.7.0") < 0 {
		writeErr(w, 409, "agent_too_old", "Wymagany agent ≥ 0.7.0 do deploy_msi.")
		return
	}
	uid := current(r).User.ID
	var cmdID string
	err = s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		var e error
		cmdID, e = store.EnqueueCommand(r.Context(), tx, s.CmdSigner, id, "deploy_msi", map[string]any{
			"package": pkg,
			"args":    cleanText(req.Args, 400),
			"size":    st.Size(),
		}, 2*time.Hour, &uid, &uid)
		return audit.Entry{Action: "agent.deploy_msi", ObjectType: "agent", ObjectID: id,
			Details: map[string]any{"package": pkg}}, e
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "command_id": cmdID, "note": "Zlecono instalację " + pkg})
}
