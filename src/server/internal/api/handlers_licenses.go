package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"

	"github.com/ar-net/ar-net-panel/server/internal/audit"
	"github.com/ar-net/ar-net-panel/server/internal/store"
)

func (s *Server) handleLicenseList(w http.ResponseWriter, r *http.Request) {
	tid, _ := requestScope(r)
	q := `
		SELECT l.id::text, l.tenant_id::text, t.name, l.name, l.product_pattern, l.seats,
			l.notes, COALESCE(l.license_key,''), l.enabled, l.created_at,
			COALESCE(l.pattern_id::text,''), COALESCE(sp.name,''),
			COALESCE(sp.publisher_regex,''), COALESCE(sp.product_regex,'')
		FROM software_licenses l
		JOIN tenants t ON t.id=l.tenant_id
		LEFT JOIN software_patterns sp ON sp.id=l.pattern_id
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
		var patternID, patternName, pubRe, prodRe string
		var seats int
		var enabled bool
		var created time.Time
		if err := rows.Scan(&id, &tenantID, &tenant, &name, &pattern, &seats, &notes, &key, &enabled, &created,
			&patternID, &patternName, &pubRe, &prodRe); err != nil {
			s.internalErr(w, r, err)
			return
		}
		matchPat := pattern
		if prodRe != "" {
			matchPat = prodRe
		}
		installed := s.countSoftwareMatches(r, tenantID, matchPat, pubRe)
		list = append(list, map[string]any{
			"id": id, "tenant_id": tenantID, "tenant": tenant, "name": name,
			"product_pattern": pattern, "seats": seats, "notes": notes,
			"license_key": key, "has_key": key != "", "enabled": enabled,
			"pattern_id": nzEmpty(patternID), "pattern_name": patternName,
			"created_at": created, "installed": installed,
			"compliance": map[string]any{"ok": seats == 0 || installed <= seats, "delta": installed - seats},
		})
	}
	if list == nil {
		list = []map[string]any{}
	}
	writeJSON(w, 200, map[string]any{"licenses": list})
}

// countSoftwareMatches counts inventory software rows for a tenant.
// productPattern is case-insensitive regex when it compiles; otherwise substring.
// publisherPattern (optional) filters publisher the same way.
func (s *Server) countSoftwareMatches(r *http.Request, tenantID, productPattern, publisherPattern string) int {
	productPattern = strings.TrimSpace(productPattern)
	publisherPattern = strings.TrimSpace(publisherPattern)
	if productPattern == "" && publisherPattern == "" {
		return 0
	}
	prodRe := compileSoftMatch(productPattern)
	pubRe := compileSoftMatch(publisherPattern)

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
			pub, _ := app["publisher"].(string)
			if publisherPattern != "" && !softMatch(pubRe, publisherPattern, pub) {
				continue
			}
			if productPattern != "" && !softMatch(prodRe, productPattern, name) {
				continue
			}
			n++
		}
	}
	return n
}

func compileSoftMatch(pat string) *regexp.Regexp {
	pat = strings.TrimSpace(pat)
	if pat == "" {
		return nil
	}
	re, err := regexp.Compile("(?i)" + pat)
	if err != nil {
		return nil
	}
	return re
}

func softMatch(re *regexp.Regexp, rawPat, value string) bool {
	if re != nil {
		return re.MatchString(value)
	}
	return strings.Contains(strings.ToLower(value), strings.ToLower(strings.TrimSpace(rawPat)))
}

func (s *Server) resolveLicensePattern(r *http.Request, tenantID, patternID, fallbackProduct string) (productPat, publisherPat, resolvedID string, err error) {
	productPat = strings.TrimSpace(fallbackProduct)
	if patternID == "" || !reUUID.MatchString(patternID) {
		return productPat, "", "", nil
	}
	var name, pubRe, prodRe, patTenant string
	err = s.Store.DB.QueryRow(r.Context(), `
		SELECT name, publisher_regex, product_regex, COALESCE(tenant_id::text,'')
		FROM software_patterns WHERE id=$1::uuid`, patternID).Scan(&name, &pubRe, &prodRe, &patTenant)
	if err != nil {
		return "", "", "", err
	}
	if patTenant != "" && tenantID != "" && patTenant != tenantID {
		return "", "", "", userErr{400, "bad_pattern", "Wzorzec spoza zakresu klienta."}
	}
	if strings.TrimSpace(prodRe) != "" {
		productPat = prodRe
	} else if productPat == "" {
		productPat = name
	}
	return productPat, pubRe, patternID, nil
}

func (s *Server) handleLicenseCreate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TenantID       string `json:"tenant_id"`
		Name           string `json:"name"`
		ProductPattern string `json:"product_pattern"`
		PatternID      string `json:"pattern_id"`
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
	productPat, _, patternID, perr := s.resolveLicensePattern(r, req.TenantID, strings.TrimSpace(req.PatternID), req.ProductPattern)
	if perr != nil {
		s.txErr(w, r, perr)
		return
	}
	if productPat == "" {
		productPat = req.Name
	}
	var id string
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		err := tx.QueryRow(r.Context(), `
			INSERT INTO software_licenses (tenant_id, name, product_pattern, seats, notes, license_key, pattern_id)
			VALUES ($1::uuid,$2,$3,$4,$5,$6, NULLIF($7,'')::uuid) RETURNING id::text`,
			req.TenantID, cleanText(req.Name, 200), cleanText(productPat, 500), req.Seats,
			cleanText(req.Notes, 500), cleanText(req.LicenseKey, 500), patternID,
		).Scan(&id)
		return audit.Entry{Action: "license.create", ObjectType: "software_license", ObjectID: id,
			Details: map[string]any{"pattern_id": patternID}}, err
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
		PatternID      *string `json:"pattern_id"`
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
		var curName, curPat, curNotes, curKey, curPatternID, tenantID string
		var curSeats int
		var curEnabled bool
		if err := tx.QueryRow(r.Context(), `
			SELECT name, product_pattern, seats, notes, COALESCE(license_key,''), enabled,
			       COALESCE(pattern_id::text,''), tenant_id::text
			FROM software_licenses WHERE id=$1::uuid`, id).
			Scan(&curName, &curPat, &curSeats, &curNotes, &curKey, &curEnabled, &curPatternID, &tenantID); err != nil {
			if err == pgx.ErrNoRows {
				return audit.Entry{}, userErr{404, "not_found", "Nie znaleziono."}
			}
			return audit.Entry{}, err
		}
		if req.Name != nil {
			curName = cleanText(*req.Name, 200)
		}
		if req.ProductPattern != nil {
			curPat = cleanText(*req.ProductPattern, 500)
		}
		if req.PatternID != nil {
			prod, _, pid, rerr := s.resolveLicensePattern(r, tenantID, strings.TrimSpace(*req.PatternID), curPat)
			if rerr != nil {
				return audit.Entry{}, rerr
			}
			curPatternID = pid
			if prod != "" {
				curPat = cleanText(prod, 500)
			}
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
			UPDATE software_licenses SET name=$2, product_pattern=$3, seats=$4, notes=$5, license_key=$6, enabled=$7,
			  pattern_id=NULLIF($8,'')::uuid
			WHERE id=$1::uuid`, id, curName, curPat, curSeats, curNotes, curKey, curEnabled, curPatternID)
		return audit.Entry{Action: "license.update", ObjectType: "software_license", ObjectID: id,
			Details: map[string]any{"seats": curSeats, "enabled": curEnabled, "pattern_id": curPatternID}}, err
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

const maxDeployUploadBytes = 512 << 20 // 512 MiB

func (s *Server) deployDistDir() string {
	if s.Cfg != nil && s.Cfg.AgentDistDir != "" {
		return s.Cfg.AgentDistDir
	}
	return "/opt/arnet/downloads"
}

func validateOperatorPackageName(name string) (string, error) {
	pkg := filepath.Base(strings.TrimSpace(name))
	if pkg == "" || pkg != strings.TrimSpace(name) || strings.ContainsAny(pkg, `/\`) {
		return "", userErr{400, "bad_package", "Nieprawidłowa nazwa pakietu."}
	}
	low := strings.ToLower(pkg)
	if !strings.HasSuffix(low, ".msi") && !strings.HasSuffix(low, ".exe") {
		return "", userErr{400, "bad_package", "Dozwolone tylko .msi / .exe."}
	}
	if strings.HasPrefix(low, "arnetagent") {
		return "", userErr{400, "bad_package", "Paczki Agenta OTA zostają w przepływie self_update."}
	}
	return pkg, nil
}

func (s *Server) handleMSIPackageUpload(w http.ResponseWriter, r *http.Request) {
	totp := strings.TrimSpace(r.Header.Get("X-ArNet-TOTP"))
	if totp == "" {
		totp = strings.TrimSpace(r.URL.Query().Get("totp_code"))
	}
	if !s.reauth(w, r, totp) {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxDeployUploadBytes+1<<20)
	if err := r.ParseMultipartForm(32 << 20); err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) || errors.Is(err, http.ErrBodyReadAfterClose) {
			writeErr(w, http.StatusRequestEntityTooLarge, "body_too_large", "Plik za duży (max 512 MiB).")
			return
		}
		writeErr(w, 400, "bad_request", "Oczekiwano multipart/form-data z polem file.")
		return
	}
	f, hdr, err := r.FormFile("file")
	if err != nil {
		writeErr(w, 400, "bad_request", "Brak pliku (pole file).")
		return
	}
	defer f.Close()
	pkg, err := validateOperatorPackageName(hdr.Filename)
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	dir := s.deployDistDir()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		s.internalErr(w, r, err)
		return
	}
	dst := filepath.Join(dir, pkg)
	tmp, err := os.CreateTemp(dir, ".upload-*")
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	n, copyErr := io.Copy(tmp, io.LimitReader(f, maxDeployUploadBytes+1))
	_ = tmp.Close()
	if copyErr != nil {
		s.internalErr(w, r, copyErr)
		return
	}
	if n > maxDeployUploadBytes {
		writeErr(w, http.StatusRequestEntityTooLarge, "body_too_large", "Plik za duży (max 512 MiB).")
		return
	}
	if n == 0 {
		writeErr(w, 400, "empty_file", "Pusty plik.")
		return
	}
	if err := os.Rename(tmpName, dst); err != nil {
		_ = os.Remove(dst)
		if err2 := os.Rename(tmpName, dst); err2 != nil {
			s.internalErr(w, r, err2)
			return
		}
	}
	_ = s.Audit.Record(r.Context(), audit.Entry{
		ActorType: "user", ActorID: current(r).User.ID, IP: clientIP(r),
		Action: "msi_package.upload", ObjectType: "msi_package", ObjectID: pkg, Result: "ok",
		Details: map[string]any{"size": n},
	})
	writeJSON(w, 201, map[string]any{"ok": true, "name": pkg, "size": n})
}

func (s *Server) handleMSIPackageDelete(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TOTPCode string `json:"totp_code"`
	}
	if !decode(w, r, &req) || !s.reauth(w, r, req.TOTPCode) {
		return
	}
	pkg, err := validateOperatorPackageName(chi.URLParam(r, "name"))
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	full := filepath.Join(s.deployDistDir(), pkg)
	if err := os.Remove(full); err != nil {
		if os.IsNotExist(err) {
			writeErr(w, 404, "not_found", "Pakiet nie istnieje.")
			return
		}
		s.internalErr(w, r, err)
		return
	}
	_ = s.Audit.Record(r.Context(), audit.Entry{
		ActorType: "user", ActorID: current(r).User.ID, IP: clientIP(r),
		Action: "msi_package.delete", ObjectType: "msi_package", ObjectID: pkg, Result: "ok",
	})
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (s *Server) enqueueDeployMSI(r *http.Request, agentID, pkg, args string, size int64) (string, error) {
	return s.enqueueDeployMSIBatch(r, agentID, pkg, args, size, "", "")
}

func (s *Server) enqueueDeployMSIBatch(r *http.Request, agentID, pkg, args string, size int64, batchID, taskName string) (string, error) {
	d, err := s.Store.GetAgentDetail(r.Context(), agentID)
	if err != nil {
		return "", err
	}
	if store.CompareVersions(d.AgentVersion, "0.7.0") < 0 {
		return "", userErr{409, "agent_too_old", "Wymagany agent ≥ 0.7.0 do deploy_msi (" + d.Hostname + ")."}
	}
	if strings.TrimSpace(batchID) == "" {
		batchID = newDeployBatchID()
	}
	taskName = cleanText(taskName, 120)
	uid := current(r).User.ID
	var cmdID string
	err = s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		payload := map[string]any{
			"package":  pkg,
			"args":     cleanText(args, 400),
			"size":     size,
			"batch_id": batchID,
		}
		if taskName != "" {
			payload["task_name"] = taskName
		}
		var e error
		cmdID, e = store.EnqueueCommand(r.Context(), tx, s.CmdSigner, agentID, "deploy_msi", payload, 2*time.Hour, &uid, &uid)
		return audit.Entry{Action: "agent.deploy_msi", ObjectType: "agent", ObjectID: agentID,
			Details: map[string]any{"package": pkg, "hostname": d.Hostname, "batch_id": batchID, "task_name": taskName}}, e
	})
	return cmdID, err
}

func (s *Server) handleAgentDeployMSI(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if !reUUID.MatchString(id) {
		writeErr(w, 404, "not_found", "Nie znaleziono agenta.")
		return
	}
	var req struct {
		Package          string `json:"package"`
		Args             string `json:"args"`
		TaskName         string `json:"task_name"`
		TOTPCode         string `json:"totp_code"`
		DeferUntilOnline bool   `json:"defer_until_online"`
		DeferHours       int    `json:"defer_hours"`
	}
	if !decode(w, r, &req) || !s.reauth(w, r, req.TOTPCode) {
		return
	}
	pkg, err := validateOperatorPackageName(req.Package)
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	full := filepath.Join(s.deployDistDir(), pkg)
	st, err := os.Stat(full)
	if err != nil || st.IsDir() {
		writeErr(w, 404, "not_found", "Pakiet nie istnieje w downloads.")
		return
	}
	vis, err := s.agentVisible(r, id)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	if !vis {
		writeErr(w, 404, "not_found", "Nie znaleziono agenta.")
		return
	}
	taskName := cleanText(req.TaskName, 120)
	if taskName == "" {
		taskName = pkg
	}
	var agentStatus, tenantID string
	_ = s.Store.DB.QueryRow(r.Context(), `
		SELECT status::text, COALESCE(tenant_id::text,'') FROM agents WHERE id=$1::uuid`, id).
		Scan(&agentStatus, &tenantID)
	deferDeploy := req.DeferUntilOnline || agentStatus == "offline"
	if deferDeploy {
		hours := req.DeferHours
		if hours <= 0 {
			hours = 72
		}
		if hours > 30*24 {
			hours = 30 * 24
		}
		uid := current(r).User.ID
		batchID := newDeployBatchID()
		expires := time.Now().Add(time.Duration(hours) * time.Hour)
		var defID string
		err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
			e := tx.QueryRow(r.Context(), `
				INSERT INTO deploy_deferred (tenant_id, agent_id, package, args, batch_id, task_name, created_by, expires_at)
				VALUES (NULLIF($1,'')::uuid,$2::uuid,$3,$4,$5,$6,$7::uuid,$8) RETURNING id::text`,
				tenantID, id, pkg, cleanText(req.Args, 400), batchID, taskName, uid, expires).Scan(&defID)
			return audit.Entry{
				Action: "agent.deploy_msi_deferred", ObjectType: "deploy_deferred", ObjectID: defID,
				Details: map[string]any{"package": pkg, "agent_id": id, "batch_id": batchID, "task_name": taskName},
			}, e
		})
		if err != nil {
			s.txErr(w, r, err)
			return
		}
		writeJSON(w, 200, map[string]any{
			"ok": true, "deferred_id": defID, "deferred": true, "batch_id": batchID, "task_name": taskName,
			"expires_at": expires, "note": "Deploy odłożony do online: " + pkg,
		})
		return
	}
	cmdID, err := s.enqueueDeployMSIBatch(r, id, pkg, req.Args, st.Size(), "", taskName)
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "command_id": cmdID, "task_name": taskName, "note": "Zlecono instalację " + pkg})
}

func (s *Server) handleAgentsDeployMSIBulk(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Package          string   `json:"package"`
		Args             string   `json:"args"`
		TaskName         string   `json:"task_name"`
		AgentIDs         []string `json:"agent_ids"`
		DeferUntilOnline bool     `json:"defer_until_online"`
		DeferOffline     bool     `json:"defer_offline"` // auto-defer hosts currently offline
		DeferHours       int      `json:"defer_hours"`
		TOTPCode         string   `json:"totp_code"`
	}
	if !decode(w, r, &req) || !s.reauth(w, r, req.TOTPCode) {
		return
	}
	pkg, err := validateOperatorPackageName(req.Package)
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	if len(req.AgentIDs) == 0 || len(req.AgentIDs) > 200 {
		writeErr(w, 400, "bad_agents", "Podaj 1–200 agentów.")
		return
	}
	full := filepath.Join(s.deployDistDir(), pkg)
	st, err := os.Stat(full)
	if err != nil || st.IsDir() {
		writeErr(w, 404, "not_found", "Pakiet nie istnieje w downloads.")
		return
	}
	batchID := newDeployBatchID()
	taskName := cleanText(req.TaskName, 120)
	if taskName == "" {
		taskName = pkg
	}
	hours := req.DeferHours
	if hours <= 0 {
		hours = 72
	}
	if hours > 30*24 {
		hours = 30 * 24
	}
	expires := time.Now().Add(time.Duration(hours) * time.Hour)
	uid := current(r).User.ID
	queued := []map[string]string{}
	deferred := []map[string]string{}
	skipped := []map[string]string{}
	for _, id := range req.AgentIDs {
		id = strings.TrimSpace(id)
		if !reUUID.MatchString(id) {
			skipped = append(skipped, map[string]string{"agent_id": id, "reason": "bad_id"})
			continue
		}
		vis, verr := s.agentVisible(r, id)
		if verr != nil {
			skipped = append(skipped, map[string]string{"agent_id": id, "reason": verr.Error()})
			continue
		}
		if !vis {
			skipped = append(skipped, map[string]string{"agent_id": id, "reason": "not_found"})
			continue
		}
		var agentStatus, tenantID string
		_ = s.Store.DB.QueryRow(r.Context(), `
			SELECT status::text, COALESCE(tenant_id::text,'') FROM agents WHERE id=$1::uuid`, id).
			Scan(&agentStatus, &tenantID)
		doDefer := req.DeferUntilOnline || (req.DeferOffline && agentStatus == "offline")
		if doDefer {
			var defID string
			err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
				e := tx.QueryRow(r.Context(), `
					INSERT INTO deploy_deferred (tenant_id, agent_id, package, args, batch_id, task_name, created_by, expires_at)
					VALUES (NULLIF($1,'')::uuid,$2::uuid,$3,$4,$5,$6,$7::uuid,$8) RETURNING id::text`,
					tenantID, id, pkg, cleanText(req.Args, 400), batchID, taskName, uid, expires).Scan(&defID)
				return audit.Entry{
					Action: "agent.deploy_msi_deferred", ObjectType: "deploy_deferred", ObjectID: defID,
					Details: map[string]any{"package": pkg, "agent_id": id, "batch_id": batchID, "task_name": taskName},
				}, e
			})
			if err != nil {
				skipped = append(skipped, map[string]string{"agent_id": id, "reason": err.Error()})
				continue
			}
			deferred = append(deferred, map[string]string{"agent_id": id, "deferred_id": defID})
			continue
		}
		cmdID, err := s.enqueueDeployMSIBatch(r, id, pkg, req.Args, st.Size(), batchID, taskName)
		if err != nil {
			skipped = append(skipped, map[string]string{"agent_id": id, "reason": err.Error()})
			continue
		}
		queued = append(queued, map[string]string{"agent_id": id, "command_id": cmdID})
	}
	writeJSON(w, 200, map[string]any{
		"ok": true, "package": pkg, "batch_id": batchID, "task_name": taskName,
		"queued": queued, "deferred": deferred, "skipped": skipped,
		"note": fmt.Sprintf("Zlecono %d, odłożono %d, pominięto %d", len(queued), len(deferred), len(skipped)),
	})
}

// ---- Kiosk self-service catalog (Inventory parity) ----

func (s *Server) handleMSICatalog(w http.ResponseWriter, r *http.Request) {
	tid, _ := requestScope(r)
	var rows pgx.Rows
	var err error
	if tid == "" {
		// Unscoped kiosk/MSP list: global catalog entries only (tenant-specific rows need a client context).
		rows, err = s.Store.DB.Query(r.Context(), `
			SELECT id::text, pkg_name, display_name, description, version, default_args, enabled, created_at
			FROM msi_catalog
			WHERE enabled AND tenant_id IS NULL
			ORDER BY display_name, pkg_name`)
	} else {
		rows, err = s.Store.DB.Query(r.Context(), `
			SELECT id::text, pkg_name, display_name, description, version, default_args, enabled, created_at
			FROM msi_catalog
			WHERE enabled AND (tenant_id IS NULL OR tenant_id=$1::uuid)
			ORDER BY display_name, pkg_name`, tid)
	}
	if err != nil {
		writeJSON(w, 200, map[string]any{"catalog": []any{}, "note": "Tabela msi_catalog nie istnieje — uruchom migracje."})
		return
	}
	defer rows.Close()
	var list []map[string]any
	for rows.Next() {
		var id, name, dname, desc, ver, args string
		var enabled bool
		var created time.Time
		if err := rows.Scan(&id, &name, &dname, &desc, &ver, &args, &enabled, &created); err != nil {
			continue
		}
		// Only include catalog items whose package file actually exists on disk.
		full := filepath.Join(s.deployDistDir(), name)
		if _, ferr := os.Stat(full); ferr != nil {
			continue
		}
		list = append(list, map[string]any{
			"id": id, "pkg_name": name, "display_name": dname, "description": desc,
			"version": ver, "default_args": args, "created_at": created,
		})
	}
	if list == nil {
		list = []map[string]any{}
	}
	writeJSON(w, 200, map[string]any{"catalog": list})
}

func (s *Server) handleMSICatalogCreate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		PkgName     string `json:"pkg_name"`
		DisplayName string `json:"display_name"`
		Description string `json:"description"`
		Version     string `json:"version"`
		DefaultArgs string `json:"default_args"`
		TOTPCode    string `json:"totp_code"`
	}
	if !decode(w, r, &req) || !s.reauth(w, r, req.TOTPCode) {
		return
	}
	pkg, err := validateOperatorPackageName(req.PkgName)
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	full := filepath.Join(s.deployDistDir(), pkg)
	if _, ferr := os.Stat(full); ferr != nil {
		writeErr(w, 404, "not_found", "Pakiet nie istnieje w downloads — najpierw wgraj plik.")
		return
	}
	tid, _ := requestScope(r)
	var id string
	err = s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		e := tx.QueryRow(r.Context(), `
			INSERT INTO msi_catalog (tenant_id, pkg_name, display_name, description, version, default_args, created_by)
			VALUES (NULLIF($1,'')::uuid, $2, $3, $4, $5, $6, $7::uuid)
			ON CONFLICT (tenant_id, pkg_name) DO UPDATE
			  SET display_name=EXCLUDED.display_name, description=EXCLUDED.description,
			      version=EXCLUDED.version, default_args=EXCLUDED.default_args, enabled=true, updated_at=now()
			RETURNING id::text`,
			tid, pkg, trunc(req.DisplayName, 200), trunc(req.Description, 1000),
			trunc(req.Version, 50), trunc(req.DefaultArgs, 400), current(r).User.ID).Scan(&id)
		return audit.Entry{Action: "msi_catalog.upsert", ObjectType: "msi_catalog", ObjectID: id,
			Details: map[string]any{"pkg_name": pkg, "tenant_id": tid}}, e
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 201, map[string]any{"ok": true, "id": id})
}

func (s *Server) handleMSICatalogDelete(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	var req struct {
		TOTPCode string `json:"totp_code"`
	}
	if !decode(w, r, &req) || !s.reauth(w, r, req.TOTPCode) {
		return
	}
	tid, _ := requestScope(r)
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		tag, e := tx.Exec(r.Context(), `UPDATE msi_catalog SET enabled=false WHERE id=$1::uuid AND ($2='' OR tenant_id=$2::uuid)`, id, tid)
		if e == nil && tag.RowsAffected() == 0 {
			e = store.ErrNotFound
		}
		return audit.Entry{Action: "msi_catalog.disable", ObjectType: "msi_catalog", ObjectID: id}, e
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// handleAgentCatalogDeploy allows client/operator users to deploy a catalog item to a specific agent
// without TOTP (self-service flow); the package must exist in msi_catalog for the tenant.
func (s *Server) handleAgentCatalogDeploy(w http.ResponseWriter, r *http.Request) {
	agentID := chi.URLParam(r, "id")
	if !reUUID.MatchString(agentID) {
		writeErr(w, 404, "not_found", "Nie znaleziono agenta.")
		return
	}
	var req struct {
		CatalogID string `json:"catalog_id"`
	}
	if !decode(w, r, &req) {
		return
	}
	if !reUUID.MatchString(req.CatalogID) {
		writeErr(w, 400, "bad_catalog", "Podaj catalog_id.")
		return
	}
	tid, _ := requestScope(r)
	// Verify catalog item belongs to tenant and package exists on disk.
	var pkg, args string
	err := s.Store.DB.QueryRow(r.Context(), `
		SELECT pkg_name, default_args FROM msi_catalog
		WHERE id=$1::uuid AND enabled
		  AND ($2='' OR tenant_id IS NULL OR tenant_id=$2::uuid)`, req.CatalogID, tid).Scan(&pkg, &args)
	if err != nil {
		writeErr(w, 404, "not_found", "Pozycja katalogu niedostępna lub nie należy do Twojej organizacji.")
		return
	}
	full := filepath.Join(s.deployDistDir(), pkg)
	st, ferr := os.Stat(full)
	if ferr != nil || st.IsDir() {
		writeErr(w, 404, "not_found", "Plik pakietu niedostępny.")
		return
	}
	// Verify agent belongs to tenant scope.
	ok, err := s.agentVisible(r, agentID)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	if !ok {
		writeErr(w, 404, "not_found", "Nie znaleziono agenta.")
		return
	}
	cmdID, err := s.enqueueDeployMSI(r, agentID, pkg, args, st.Size())
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "command_id": cmdID, "note": "Zlecono instalację " + pkg + " (kiosk)."})
}
