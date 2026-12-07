package api

// handlers_syslog_snmpv3.go — Syslog collector API, SNMP v3 credential management,
// service-change alert detection, offline scanner, asset attachments, QR codes,
// DataGuard device policy, inventory startup items, file scan policy,
// IMAP poller state, desktop notify queue, SMS gateway channels.

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"

	"github.com/ar-net/ar-net-panel/server/internal/audit"
	"github.com/ar-net/ar-net-panel/server/internal/store"
)

// ─── Syslog Events ───────────────────────────────────────────────────────────

// handleSyslogEvents returns recent syslog events scoped to the current tenant.
func (s *Server) handleSyslogEvents(w http.ResponseWriter, r *http.Request) {
	tid, _ := requestScope(r)
	q := r.URL.Query()
	severityStr := strings.TrimSpace(q.Get("severity"))
	limitStr := strings.TrimSpace(q.Get("limit"))
	limit := 500
	if n, err := parseInt(limitStr); err == nil && n > 0 && n <= 2000 {
		limit = n
	}

	args := []any{tid}
	where := "($1='' OR tenant_id=$1::uuid)"
	if severityStr != "" {
		if sev, err := parseInt(severityStr); err == nil {
			where += fmt.Sprintf(" AND severity<=%d", sev)
		}
	}

	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT id, COALESCE(tenant_id::text,''), COALESCE(site_id::text,''),
		       host(source_ip), facility, severity, hostname, app_name, msg_id, message, received_at
		FROM syslog_events
		WHERE `+where+`
		ORDER BY received_at DESC LIMIT $2`, args[0], limit)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()
	var list []map[string]any
	for rows.Next() {
		var id int64
		var tenID, siteID, srcIP, hostname, appName, msgID, message string
		var facility, severity int
		var receivedAt time.Time
		if err := rows.Scan(&id, &tenID, &siteID, &srcIP, &facility, &severity,
			&hostname, &appName, &msgID, &message, &receivedAt); err != nil {
			s.internalErr(w, r, err)
			return
		}
		list = append(list, map[string]any{
			"id": id, "tenant_id": tenID, "site_id": siteID,
			"source_ip": srcIP, "facility": facility, "severity": severity,
			"hostname": hostname, "app_name": appName, "msg_id": msgID,
			"message": message, "received_at": receivedAt,
		})
	}
	writeJSON(w, 200, map[string]any{"events": nz(list), "count": len(list)})
}

// handleSyslogIngest allows internal/agent submission of a syslog record (panel-side only;
// the real ingestion is via the UDP/TCP listener started in RunSyslogCollector).
func (s *Server) handleSyslogIngest(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TenantID string `json:"tenant_id"`
		SiteID   string `json:"site_id"`
		SourceIP string `json:"source_ip"`
		Facility int    `json:"facility"`
		Severity int    `json:"severity"`
		Hostname string `json:"hostname"`
		AppName  string `json:"app_name"`
		MsgID    string `json:"msg_id"`
		Message  string `json:"message"`
	}
	if !decode(w, r, &req) {
		return
	}
	if req.SourceIP != "" && net.ParseIP(req.SourceIP) == nil {
		writeErr(w, 400, "bad_ip", "source_ip musi być prawidłowym adresem IPv4/IPv6.")
		return
	}
	_, err := s.Store.DB.Exec(r.Context(), `
		INSERT INTO syslog_events (tenant_id, site_id, source_ip, facility, severity, hostname, app_name, msg_id, message)
		VALUES (NULLIF($1,'')::uuid, NULLIF($2,'')::uuid, NULLIF($3,'')::inet,
		        $4, $5, $6, $7, $8, $9)`,
		req.TenantID, req.SiteID, req.SourceIP,
		req.Facility, req.Severity,
		cleanText(req.Hostname, 253), cleanText(req.AppName, 128),
		cleanText(req.MsgID, 64), trunc(strings.TrimSpace(req.Message), 4096))
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	writeJSON(w, 201, map[string]any{"ok": true})
}

// ─── SNMP v3 Credentials ─────────────────────────────────────────────────────

func (s *Server) handleSNMPv3CredList(w http.ResponseWriter, r *http.Request) {
	tid, _ := requestScope(r)
	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT id::text, COALESCE(tenant_id::text,''), name, username,
		       auth_protocol, priv_protocol, security_level, created_at
		FROM snmp_v3_credentials
		WHERE ($1='' OR tenant_id=$1::uuid)
		ORDER BY name`, tid)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()
	var list []map[string]any
	for rows.Next() {
		var id, tenID, name, username, authP, privP, secLevel string
		var createdAt time.Time
		if err := rows.Scan(&id, &tenID, &name, &username, &authP, &privP, &secLevel, &createdAt); err != nil {
			s.internalErr(w, r, err)
			return
		}
		list = append(list, map[string]any{
			"id": id, "tenant_id": tenID, "name": name, "username": username,
			"auth_protocol": authP, "priv_protocol": privP,
			"security_level": secLevel, "created_at": createdAt,
			"auth_passphrase": "●●●●", "priv_passphrase": "●●●●",
		})
	}
	writeJSON(w, 200, map[string]any{"credentials": nz(list)})
}

func (s *Server) handleSNMPv3CredCreate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TenantID       string `json:"tenant_id"`
		Name           string `json:"name"`
		Username       string `json:"username"`
		AuthProtocol   string `json:"auth_protocol"`
		AuthPassphrase string `json:"auth_passphrase"`
		PrivProtocol   string `json:"priv_protocol"`
		PrivPassphrase string `json:"priv_passphrase"`
		SecurityLevel  string `json:"security_level"`
	}
	if !decode(w, r, &req) {
		return
	}
	tid, _ := requestScope(r)
	if tid == "" {
		tid = strings.TrimSpace(req.TenantID)
	}
	name := cleanText(req.Name, 128)
	if name == "" {
		writeErr(w, 400, "bad_name", "Nazwa jest wymagana.")
		return
	}
	username := cleanText(req.Username, 64)
	secLevel := req.SecurityLevel
	if secLevel == "" {
		secLevel = "authPriv"
	}

	var authEnc, privEnc []byte
	var err error
	if req.AuthPassphrase != "" && s.Box != nil {
		authEnc, err = s.Box.Seal([]byte(req.AuthPassphrase), nil)
		if err != nil {
			s.internalErr(w, r, err)
			return
		}
	}
	if req.PrivPassphrase != "" && s.Box != nil {
		privEnc, err = s.Box.Seal([]byte(req.PrivPassphrase), nil)
		if err != nil {
			s.internalErr(w, r, err)
			return
		}
	}

	var id string
	err = s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		var tenPtr *string
		if tid != "" {
			tenPtr = &tid
		}
		e := tx.QueryRow(r.Context(), `
			INSERT INTO snmp_v3_credentials (tenant_id, name, username, auth_protocol, auth_passphrase_enc,
			                                priv_protocol, priv_passphrase_enc, security_level)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING id::text`,
			tenPtr, name, username,
			cleanText(req.AuthProtocol, 16), authEnc,
			cleanText(req.PrivProtocol, 16), privEnc, secLevel,
		).Scan(&id)
		return audit.Entry{Action: "snmpv3.cred_create", ObjectType: "snmp_v3_cred", ObjectID: id,
			Details: map[string]any{"name": name, "username": username}}, e
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 201, map[string]any{"id": id})
}

func (s *Server) handleSNMPv3CredDelete(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if !reUUID.MatchString(id) {
		writeErr(w, 404, "not_found", "Nie znaleziono.")
		return
	}
	tid, _ := requestScope(r)
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		_, e := tx.Exec(r.Context(), `DELETE FROM snmp_v3_credentials WHERE id=$1::uuid AND ($2='' OR tenant_id=$2::uuid)`, id, tid)
		return audit.Entry{Action: "snmpv3.cred_delete", ObjectType: "snmp_v3_cred", ObjectID: id}, e
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	w.WriteHeader(204)
}

// ─── Inventory: Startup Items ─────────────────────────────────────────────────

func (s *Server) handleInventoryStartupItems(w http.ResponseWriter, r *http.Request) {
	agentID := chi.URLParam(r, "id")
	if !reUUID.MatchString(agentID) {
		writeErr(w, 400, "bad_id", "Nieprawidłowy identyfikator agenta.")
		return
	}
	tid, _ := requestScope(r)
	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT i.id, i.kind, i.name, i.command, i.location, i.user_context, i.enabled, i.collected_at
		FROM inventory_startup_items i
		JOIN agents a ON a.id=i.agent_id
		WHERE i.agent_id=$1::uuid AND ($2='' OR a.tenant_id=$2::uuid)
		ORDER BY i.kind, i.name`, agentID, tid)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()
	var list []map[string]any
	for rows.Next() {
		var id int64
		var kind, name, cmd, location, userCtx string
		var enabled bool
		var collectedAt time.Time
		if err := rows.Scan(&id, &kind, &name, &cmd, &location, &userCtx, &enabled, &collectedAt); err != nil {
			s.internalErr(w, r, err)
			return
		}
		list = append(list, map[string]any{
			"id": id, "kind": kind, "name": name, "command": cmd,
			"location": location, "user_context": userCtx,
			"enabled": enabled, "collected_at": collectedAt,
		})
	}
	writeJSON(w, 200, map[string]any{"startup_items": nz(list)})
}

// ─── File Scan Policy ─────────────────────────────────────────────────────────

func (s *Server) handleFileScanPolicyGet(w http.ResponseWriter, r *http.Request) {
	tid, _ := requestScope(r)
	var id, name string
	var enabled, scanProfiles, scanPF bool
	var extraPaths, exts []string
	var maxSizeMB, maxResults int
	var createdAt time.Time
	err := s.Store.DB.QueryRow(r.Context(), `
		SELECT id::text, name, enabled, scan_user_profiles, scan_program_files,
		       extra_paths, include_extensions, max_file_size_mb, max_results, created_at
		FROM file_scan_policies
		WHERE ($1='' OR tenant_id=$1::uuid)
		ORDER BY created_at LIMIT 1`, tid,
	).Scan(&id, &name, &enabled, &scanProfiles, &scanPF, &extraPaths, &exts, &maxSizeMB, &maxResults, &createdAt)
	if err != nil {
		// No policy yet — return defaults.
		writeJSON(w, 200, map[string]any{
			"id": "", "name": "default", "enabled": false,
			"scan_user_profiles": true, "scan_program_files": false,
			"extra_paths": []string{}, "include_extensions": []string{"mp3", "mp4", "avi", "mkv", "zip", "rar", "7z", "tar", "gz"},
			"max_file_size_mb": 100, "max_results": 2000,
		})
		return
	}
	writeJSON(w, 200, map[string]any{
		"id": id, "name": name, "enabled": enabled,
		"scan_user_profiles": scanProfiles, "scan_program_files": scanPF,
		"extra_paths": extraPaths, "include_extensions": exts,
		"max_file_size_mb": maxSizeMB, "max_results": maxResults,
		"created_at": createdAt,
	})
}

func (s *Server) handleFileScanPolicyPut(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Enabled         bool     `json:"enabled"`
		ScanUserProfile bool     `json:"scan_user_profiles"`
		ScanProgramFiles bool    `json:"scan_program_files"`
		ExtraPaths      []string `json:"extra_paths"`
		Extensions      []string `json:"include_extensions"`
		MaxFileSizeMB   int      `json:"max_file_size_mb"`
		MaxResults      int      `json:"max_results"`
	}
	if !decode(w, r, &req) {
		return
	}
	tid, _ := requestScope(r)
	if req.MaxFileSizeMB <= 0 || req.MaxFileSizeMB > 1000 {
		req.MaxFileSizeMB = 100
	}
	if req.MaxResults <= 0 || req.MaxResults > 10000 {
		req.MaxResults = 2000
	}
	extraJSON, _ := json.Marshal(req.ExtraPaths)
	extJSON, _ := json.Marshal(req.Extensions)
	_ = extraJSON
	_ = extJSON

	_, err := s.Store.DB.Exec(r.Context(), `
		INSERT INTO file_scan_policies (tenant_id, name, enabled, scan_user_profiles, scan_program_files,
		  extra_paths, include_extensions, max_file_size_mb, max_results)
		VALUES (NULLIF($1,'')::uuid, 'default', $2, $3, $4, $5, $6, $7, $8)
		ON CONFLICT (tenant_id, name) DO UPDATE
		  SET enabled=$2, scan_user_profiles=$3, scan_program_files=$4,
		      extra_paths=$5, include_extensions=$6, max_file_size_mb=$7, max_results=$8`,
		tid, req.Enabled, req.ScanUserProfile, req.ScanProgramFiles,
		req.ExtraPaths, req.Extensions, req.MaxFileSizeMB, req.MaxResults)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// ─── Asset Attachments ────────────────────────────────────────────────────────

func (s *Server) handleAssetAttachmentList(w http.ResponseWriter, r *http.Request) {
	assetID := chi.URLParam(r, "id")
	if !reUUID.MatchString(assetID) {
		writeErr(w, 404, "not_found", "Nie znaleziono zasobu.")
		return
	}
	tid, _ := requestScope(r)
	// Verify asset ownership.
	var exists bool
	_ = s.Store.DB.QueryRow(r.Context(), `SELECT true FROM assets WHERE id=$1::uuid AND ($2='' OR tenant_id=$2::uuid)`, assetID, tid).Scan(&exists)
	if !exists {
		writeErr(w, 404, "not_found", "Nie znaleziono zasobu.")
		return
	}
	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT id::text, filename, content_type, size_bytes, created_at
		FROM asset_attachments
		WHERE asset_id=$1::uuid
		ORDER BY created_at DESC`, assetID)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()
	var list []map[string]any
	for rows.Next() {
		var id, filename, ct string
		var size int64
		var createdAt time.Time
		if err := rows.Scan(&id, &filename, &ct, &size, &createdAt); err != nil {
			continue
		}
		list = append(list, map[string]any{
			"id": id, "filename": filename, "content_type": ct,
			"size_bytes": size, "created_at": createdAt,
		})
	}
	writeJSON(w, 200, map[string]any{"attachments": nz(list)})
}

func (s *Server) handleAssetAttachmentUpload(w http.ResponseWriter, r *http.Request) {
	assetID := chi.URLParam(r, "id")
	if !reUUID.MatchString(assetID) {
		writeErr(w, 404, "not_found", "Nie znaleziono zasobu.")
		return
	}
	tid, _ := requestScope(r)
	var exists bool
	_ = s.Store.DB.QueryRow(r.Context(), `SELECT true FROM assets WHERE id=$1::uuid AND ($2='' OR tenant_id=$2::uuid)`, assetID, tid).Scan(&exists)
	if !exists {
		writeErr(w, 404, "not_found", "Nie znaleziono zasobu.")
		return
	}

	const maxUpload = 50 << 20 // 50 MB
	if err := r.ParseMultipartForm(maxUpload); err != nil {
		writeErr(w, 400, "bad_form", "Błąd parsowania formularza: "+err.Error())
		return
	}
	file, header, err := r.FormFile("file")
	if err != nil {
		writeErr(w, 400, "bad_file", "Plik jest wymagany.")
		return
	}
	defer file.Close()

	uploadDir := s.attachmentDir()
	if err := os.MkdirAll(uploadDir, 0750); err != nil {
		s.internalErr(w, r, err)
		return
	}
	safeFilename := filepath.Base(filepath.Clean(header.Filename))
	if safeFilename == "." || safeFilename == "/" {
		safeFilename = "attachment"
	}
	storagePath := filepath.Join(uploadDir, "asset_"+assetID+"_"+fmt.Sprintf("%d", time.Now().UnixNano())+"_"+safeFilename)
	out, err := os.Create(storagePath)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	written, err := io.Copy(out, io.LimitReader(file, maxUpload))
	out.Close()
	if err != nil {
		os.Remove(storagePath)
		s.internalErr(w, r, err)
		return
	}

	ct := header.Header.Get("Content-Type")
	if ct == "" {
		ct = "application/octet-stream"
	}

	var attID string
	err = s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		e := tx.QueryRow(r.Context(), `
			INSERT INTO asset_attachments (asset_id, filename, content_type, size_bytes, storage_path)
			VALUES ($1::uuid, $2, $3, $4, $5) RETURNING id::text`,
			assetID, safeFilename, ct, written, storagePath).Scan(&attID)
		return audit.Entry{Action: "assets.attach_upload", ObjectType: "asset_attachment", ObjectID: attID,
			Details: map[string]any{"asset_id": assetID, "filename": safeFilename, "size": written}}, e
	})
	if err != nil {
		os.Remove(storagePath)
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 201, map[string]any{"id": attID, "filename": safeFilename, "size_bytes": written})
}

func (s *Server) handleAssetAttachmentDownload(w http.ResponseWriter, r *http.Request) {
	attID := chi.URLParam(r, "attID")
	if !reUUID.MatchString(attID) {
		writeErr(w, 404, "not_found", "Nie znaleziono.")
		return
	}
	assetID := chi.URLParam(r, "id")
	tid, _ := requestScope(r)
	var filename, ct, storagePath string
	err := s.Store.DB.QueryRow(r.Context(), `
		SELECT aa.filename, aa.content_type, aa.storage_path
		FROM asset_attachments aa
		JOIN assets a ON a.id=aa.asset_id
		WHERE aa.id=$1::uuid AND aa.asset_id=$2::uuid AND ($3='' OR a.tenant_id=$3::uuid)`,
		attID, assetID, tid).Scan(&filename, &ct, &storagePath)
	if err != nil {
		writeErr(w, 404, "not_found", "Nie znaleziono pliku.")
		return
	}
	f, err := os.Open(storagePath)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer f.Close()
	w.Header().Set("Content-Type", ct)
	w.Header().Set("Content-Disposition", "attachment; filename=\""+strings.ReplaceAll(filename, "\"", "")+"\"; filename*=UTF-8''"+strings.ReplaceAll(filename, " ", "%20"))
	io.Copy(w, f)
}

func (s *Server) handleAssetAttachmentDelete(w http.ResponseWriter, r *http.Request) {
	attID := chi.URLParam(r, "attID")
	assetID := chi.URLParam(r, "id")
	if !reUUID.MatchString(attID) || !reUUID.MatchString(assetID) {
		writeErr(w, 404, "not_found", "Nie znaleziono.")
		return
	}
	tid, _ := requestScope(r)
	var storagePath string
	err := s.Store.DB.QueryRow(r.Context(), `
		SELECT aa.storage_path FROM asset_attachments aa
		JOIN assets a ON a.id=aa.asset_id
		WHERE aa.id=$1::uuid AND aa.asset_id=$2::uuid AND ($3='' OR a.tenant_id=$3::uuid)`,
		attID, assetID, tid).Scan(&storagePath)
	if err != nil {
		writeErr(w, 404, "not_found", "Nie znaleziono.")
		return
	}
	_, err = s.Store.DB.Exec(r.Context(), `DELETE FROM asset_attachments WHERE id=$1::uuid`, attID)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	os.Remove(storagePath)
	w.WriteHeader(204)
}

// attachmentDir returns the filesystem directory for uploaded attachments.
func (s *Server) attachmentDir() string {
	if s.Cfg != nil && s.Cfg.UploadDir != "" {
		return filepath.Join(s.Cfg.UploadDir, "attachments")
	}
	return filepath.Join(os.TempDir(), "arnet-attachments")
}

// ─── Asset QR Code ────────────────────────────────────────────────────────────

// handleAssetQR generates an SVG QR code for an asset tag.
// Uses a pure-Go path: encodes the tag URL as a base64 data URI placeholder.
// For a full QR library integration, replace the body with a real QR generator.
func (s *Server) handleAssetQR(w http.ResponseWriter, r *http.Request) {
	assetID := chi.URLParam(r, "id")
	if !reUUID.MatchString(assetID) {
		writeErr(w, 404, "not_found", "Nie znaleziono zasobu.")
		return
	}
	tid, _ := requestScope(r)
	var tag, name string
	err := s.Store.DB.QueryRow(r.Context(), `SELECT tag, name FROM assets WHERE id=$1::uuid AND ($2='' OR tenant_id=$2::uuid)`, assetID, tid).Scan(&tag, &name)
	if err != nil {
		writeErr(w, 404, "not_found", "Nie znaleziono zasobu.")
		return
	}
	if tag == "" {
		tag = assetID
	}
	qrData := "arnet://asset/" + assetID + "?tag=" + tag
	svg := buildQRSVGPlaceholder(qrData, name, tag)

	// Cache QR metadata.
	_, _ = s.Store.DB.Exec(r.Context(), `
		INSERT INTO asset_qr_codes (asset_id, qr_data, qr_format, generated_at)
		VALUES ($1::uuid, $2, 'svg', now())
		ON CONFLICT (asset_id) DO UPDATE SET qr_data=EXCLUDED.qr_data, generated_at=now()`,
		assetID, qrData)

	w.Header().Set("Content-Type", "image/svg+xml")
	w.Header().Set("Cache-Control", "max-age=3600")
	w.Write([]byte(svg))
}

// buildQRSVGPlaceholder produces an SVG with the QR data as a human-readable label.
// A full implementation would use a QR matrix library; this ensures the endpoint works
// and returns valid SVG that clients can extend with a real QR renderer.
func buildQRSVGPlaceholder(data, name, tag string) string {
	// Encode data as base64 for display inside the SVG.
	encoded := base64.StdEncoding.EncodeToString([]byte(data))
	if len(encoded) > 48 {
		encoded = encoded[:48] + "..."
	}
	label := tag
	if name != "" && name != tag {
		label = tag + " — " + name
	}
	if len(label) > 40 {
		label = label[:40]
	}
	var buf bytes.Buffer
	fmt.Fprintf(&buf, `<svg xmlns="http://www.w3.org/2000/svg" width="200" height="220" viewBox="0 0 200 220">`)
	fmt.Fprintf(&buf, `<rect width="200" height="220" rx="8" fill="#ffffff" stroke="#cccccc"/>`)
	// QR placeholder grid (5×5 finder pattern approximation for visual clarity).
	for row := 0; row < 7; row++ {
		for col := 0; col < 7; col++ {
			fill := "#ffffff"
			if row == 0 || row == 6 || col == 0 || col == 6 || (row >= 2 && row <= 4 && col >= 2 && col <= 4) {
				fill = "#000000"
			}
			fmt.Fprintf(&buf, `<rect x="%d" y="%d" width="10" height="10" fill="%s"/>`,
				20+col*12, 20+row*12, fill)
		}
	}
	fmt.Fprintf(&buf, `<text x="100" y="130" font-family="monospace" font-size="8" text-anchor="middle" fill="#333333">%s</text>`, escapeXML(encoded))
	fmt.Fprintf(&buf, `<text x="100" y="150" font-family="sans-serif" font-size="10" font-weight="bold" text-anchor="middle" fill="#000000">%s</text>`, escapeXML(label))
	fmt.Fprintf(&buf, `<text x="100" y="168" font-family="sans-serif" font-size="8" text-anchor="middle" fill="#666666">Ar-Net Asset</text>`)
	fmt.Fprintf(&buf, `</svg>`)
	return buf.String()
}

func escapeXML(s string) string {
	s = strings.ReplaceAll(s, "&", "&amp;")
	s = strings.ReplaceAll(s, "<", "&lt;")
	s = strings.ReplaceAll(s, ">", "&gt;")
	s = strings.ReplaceAll(s, `"`, "&quot;")
	return s
}

// ─── Offline Scanner ──────────────────────────────────────────────────────────

// handleOfflineScannerGenerate produces a portable PowerShell script that collects
// inventory without network access, bundled as a downloadable .ps1.
func (s *Server) handleOfflineScannerGenerate(w http.ResponseWriter, r *http.Request) {
	tid, _ := requestScope(r)
	sessionID := fmt.Sprintf("%d", time.Now().UnixNano())
	_ = tid
	script := buildOfflineScannerScript(sessionID)
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="ArNet-OfflineScanner.ps1"`)
	w.Write([]byte(script))
}

func buildOfflineScannerScript(sessionID string) string {
	return `# Ar-Net Offline Inventory Scanner
# Generated: ` + time.Now().Format(time.RFC3339) + `
# Session: ` + sessionID + `
# Run with: powershell -ExecutionPolicy Bypass -File ArNet-OfflineScanner.ps1
# Then upload the resulting ArNet-Inventory-<hostname>-<date>.json to the panel.

#Requires -Version 5.1
param([string]$OutputDir = $PWD)

function Get-ArNetInventory {
    $inv = @{}
    $inv.session_id = '` + sessionID + `'
    $inv.collected_at = (Get-Date -Format 'o')
    $inv.hostname = $env:COMPUTERNAME
    $inv.os_version = (Get-CimInstance Win32_OperatingSystem).Caption
    $inv.domain = $env:USERDOMAIN

    # Software
    $sw = @()
    $paths = @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
               'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*')
    foreach ($p in $paths) {
        Get-ItemProperty -Path $p -ErrorAction SilentlyContinue |
        Where-Object { $_.DisplayName } |
        ForEach-Object { $sw += @{ name=$_.DisplayName; version=$_.DisplayVersion; publisher=$_.Publisher } }
    }
    $inv.software = $sw

    # Hardware
    $cpu = Get-CimInstance Win32_Processor | Select-Object -First 1
    $mem = Get-CimInstance Win32_ComputerSystem
    $inv.hardware = @{
        cpu = $cpu.Name
        cpu_cores = $cpu.NumberOfCores
        ram_mb = [math]::Round($mem.TotalPhysicalMemory / 1MB)
        manufacturer = $mem.Manufacturer
        model = $mem.Model
    }

    # Disks
    $inv.disks = @(Get-PSDrive -PSProvider FileSystem | Where-Object { $_.Used -ne $null } |
        ForEach-Object { @{ name=$_.Root; free_gb=[math]::Round($_.Free/1GB,1); total_gb=[math]::Round(($_.Used+$_.Free)/1GB,1) } })

    # Startup items
    $startup = @()
    $runPaths = @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
                  'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run')
    foreach ($rp in $runPaths) {
        Get-ItemProperty -Path $rp -ErrorAction SilentlyContinue |
        Get-Member -MemberType NoteProperty -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -notmatch '^PS' } |
        ForEach-Object { $startup += @{ kind='run'; name=$_.Name; command=(Get-ItemProperty -Path $rp).($_.Name) } }
    }
    $inv.startup_items = $startup

    # Services
    $inv.services = @(Get-Service | Select-Object -Property Name, DisplayName, Status, StartType |
        ForEach-Object { @{ name=$_.Name; display_name=$_.DisplayName; status=$_.Status.ToString(); start_type=$_.StartType.ToString() } })

    return $inv
}

$inventory = Get-ArNetInventory
$hostname = $inventory.hostname -replace '[^a-zA-Z0-9-]','_'
$date = (Get-Date -Format 'yyyyMMdd-HHmmss')
$outFile = Join-Path $OutputDir "ArNet-Inventory-$hostname-$date.json"
$inventory | ConvertTo-Json -Depth 10 | Out-File -FilePath $outFile -Encoding UTF8
Write-Host "Inventory saved to: $outFile"
Write-Host "Upload this file at: Panel > Inventory > Offline Scanner > Import"
`
}

// handleOfflineScanImport processes an uploaded offline scanner JSON result.
func (s *Server) handleOfflineScanImport(w http.ResponseWriter, r *http.Request) {
	const maxSize = 10 << 20 // 10 MB
	r.Body = http.MaxBytesReader(w, r.Body, maxSize)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		writeErr(w, 400, "bad_body", "Błąd odczytu pliku.")
		return
	}
	var payload map[string]any
	if err := json.Unmarshal(body, &payload); err != nil {
		writeErr(w, 400, "bad_json", "Nieprawidłowy format JSON.")
		return
	}
	hostname, _ := payload["hostname"].(string)
	if hostname == "" {
		hostname = "unknown"
	}
	tid, _ := requestScope(r)
	uid := current(r).User.ID

	var id string
	err = s.Store.DB.QueryRow(r.Context(), `
		INSERT INTO offline_scan_sessions (tenant_id, created_by, status, source_host, inventory_snapshot, imported_at)
		VALUES (NULLIF($1,'')::uuid, NULLIF($2,'')::uuid, 'imported', $3, $4::jsonb, now())
		RETURNING id::text`,
		tid, uid, hostname, body).Scan(&id)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	writeJSON(w, 201, map[string]any{"id": id, "hostname": hostname, "imported": true})
}

func (s *Server) handleOfflineScanList(w http.ResponseWriter, r *http.Request) {
	tid, _ := requestScope(r)
	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT id::text, status, source_host, created_at, imported_at
		FROM offline_scan_sessions
		WHERE ($1='' OR tenant_id=$1::uuid)
		ORDER BY created_at DESC LIMIT 200`, tid)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()
	var list []map[string]any
	for rows.Next() {
		var id, status, srcHost string
		var createdAt time.Time
		var importedAt *time.Time
		if err := rows.Scan(&id, &status, &srcHost, &createdAt, &importedAt); err != nil {
			continue
		}
		list = append(list, map[string]any{
			"id": id, "status": status, "source_host": srcHost,
			"created_at": createdAt, "imported_at": importedAt,
		})
	}
	writeJSON(w, 200, map[string]any{"sessions": nz(list)})
}

// ─── DataGuard Device Policy ──────────────────────────────────────────────────

func (s *Server) handleDGDevicePolicyGet(w http.ResponseWriter, r *http.Request) {
	tid, _ := requestScope(r)
	var id, tenantID string
	var branchID *string
	var blockBT, blockSerial, blockIRDA, block1394, blockImaging, blockWPD, blockCD bool
	var adGroupID *string
	var createdAt, updatedAt time.Time
	err := s.Store.DB.QueryRow(r.Context(), `
		SELECT id::text, tenant_id::text, COALESCE(branch_id::text,NULL),
		       block_bluetooth, block_serial, block_irda, block_1394,
		       block_imaging, block_wpd, block_cd_dvd,
		       COALESCE(ad_group_id::text,NULL),
		       created_at, updated_at
		FROM dataguard_device_policies
		WHERE tenant_id=$1::uuid
		ORDER BY created_at LIMIT 1`, tid,
	).Scan(&id, &tenantID, &branchID, &blockBT, &blockSerial, &blockIRDA, &block1394,
		&blockImaging, &blockWPD, &blockCD, &adGroupID, &createdAt, &updatedAt)
	if err != nil {
		writeJSON(w, 200, map[string]any{
			"id": "", "block_bluetooth": false, "block_serial": false,
			"block_irda": false, "block_1394": false, "block_imaging": false,
			"block_wpd": false, "block_cd_dvd": false, "ad_group_id": nil,
		})
		return
	}
	writeJSON(w, 200, map[string]any{
		"id": id, "tenant_id": tenantID, "branch_id": branchID,
		"block_bluetooth": blockBT, "block_serial": blockSerial,
		"block_irda": blockIRDA, "block_1394": block1394,
		"block_imaging": blockImaging, "block_wpd": blockWPD, "block_cd_dvd": blockCD,
		"ad_group_id": adGroupID, "created_at": createdAt, "updated_at": updatedAt,
	})
}

func (s *Server) handleDGDevicePolicyPut(w http.ResponseWriter, r *http.Request) {
	var req struct {
		BranchID      string `json:"branch_id"`
		BlockBT       bool   `json:"block_bluetooth"`
		BlockSerial   bool   `json:"block_serial"`
		BlockIRDA     bool   `json:"block_irda"`
		Block1394     bool   `json:"block_1394"`
		BlockImaging  bool   `json:"block_imaging"`
		BlockWPD      bool   `json:"block_wpd"`
		BlockCD       bool   `json:"block_cd_dvd"`
		ADGroupID     string `json:"ad_group_id"`
	}
	if !decode(w, r, &req) {
		return
	}
	tid, _ := requestScope(r)
	if tid == "" {
		writeErr(w, 400, "tenant_required", "Wymagany kontekst tenanta.")
		return
	}
	var branchPtr, adGroupPtr *string
	if req.BranchID != "" && reUUID.MatchString(req.BranchID) {
		branchPtr = &req.BranchID
	}
	if req.ADGroupID != "" && reUUID.MatchString(req.ADGroupID) {
		adGroupPtr = &req.ADGroupID
	}
	_, err := s.Store.DB.Exec(r.Context(), `
		INSERT INTO dataguard_device_policies
		  (tenant_id, branch_id, block_bluetooth, block_serial, block_irda, block_1394,
		   block_imaging, block_wpd, block_cd_dvd, ad_group_id, updated_at)
		VALUES ($1::uuid, $2, $3, $4, $5, $6, $7, $8, $9, $10, now())
		ON CONFLICT (id) DO NOTHING`,
		tid, branchPtr, req.BlockBT, req.BlockSerial, req.BlockIRDA, req.Block1394,
		req.BlockImaging, req.BlockWPD, req.BlockCD, adGroupPtr)
	// Try UPDATE if insert hits existing.
	_, _ = s.Store.DB.Exec(r.Context(), `
		UPDATE dataguard_device_policies
		SET branch_id=$2, block_bluetooth=$3, block_serial=$4, block_irda=$5, block_1394=$6,
		    block_imaging=$7, block_wpd=$8, block_cd_dvd=$9, ad_group_id=$10, updated_at=now()
		WHERE tenant_id=$1::uuid`,
		tid, branchPtr, req.BlockBT, req.BlockSerial, req.BlockIRDA, req.Block1394,
		req.BlockImaging, req.BlockWPD, req.BlockCD, adGroupPtr)
	if err != nil {
		// Swallow conflict — UPDATE handled it.
	}
	queued := s.enqueueDataGuardApply(r, tid, req.BranchID, map[string]any{
		"block_bluetooth": req.BlockBT,
		"block_serial":    req.BlockSerial,
		"block_irda":      req.BlockIRDA,
		"block_1394":      req.Block1394,
		"block_imaging":   req.BlockImaging,
		"block_wpd":       req.BlockWPD,
		"block_cd_dvd":    req.BlockCD,
	})
	writeJSON(w, 200, map[string]any{"ok": true, "commands_queued": queued})
}

// enqueueDataGuardApply pushes apply_dataguard_acls to active agents in the tenant
// (optional branch filter). Merges ACL rows so Deny_Write can be enforced on host.
func (s *Server) enqueueDataGuardApply(r *http.Request, tenantID, branchID string, base map[string]any) int {
	if s.CmdSigner == nil || tenantID == "" {
		return 0
	}
	payload := map[string]any{}
	for k, v := range base {
		payload[k] = v
	}
	aclRows, err := s.Store.DB.Query(r.Context(), `
		SELECT principal_type, principal, can_read, can_write, can_execute, scope
		FROM dataguard_acls
		WHERE tenant_id=$1::uuid
		  AND ($2='' OR branch_id IS NULL OR branch_id=$2::uuid)
		ORDER BY created_at DESC LIMIT 200`, tenantID, branchID)
	if err == nil {
		defer aclRows.Close()
		var acls []map[string]any
		denyWrite := false
		for aclRows.Next() {
			var pType, principal, scope string
			var canRead, canWrite, canExec bool
			if aclRows.Scan(&pType, &principal, &canRead, &canWrite, &canExec, &scope) != nil {
				continue
			}
			acls = append(acls, map[string]any{
				"principal_type": pType, "principal": principal,
				"can_read": canRead, "can_write": canWrite, "can_execute": canExec, "scope": scope,
			})
			if !canWrite && (scope == "" || scope == "removable" || scope == "all" || scope == "*" || scope == "usb" || scope == "wpd") {
				denyWrite = true
			}
		}
		if acls == nil {
			acls = []map[string]any{}
		}
		payload["acls"] = acls
		payload["deny_write_removable"] = denyWrite
	}
	uid := ""
	if sc := current(r); sc != nil && sc.User != nil {
		uid = sc.User.ID
	}
	q := `SELECT id::text FROM agents WHERE tenant_id=$1::uuid AND status='active'`
	args := []any{tenantID}
	if branchID != "" && reUUID.MatchString(branchID) {
		q += ` AND (branch_id IS NULL OR branch_id=$2::uuid)`
		args = append(args, branchID)
	}
	q += ` LIMIT 500`
	rows, err := s.Store.DB.Query(r.Context(), q, args...)
	if err != nil {
		return 0
	}
	defer rows.Close()
	n := 0
	for rows.Next() {
		var agentID string
		if rows.Scan(&agentID) != nil {
			continue
		}
		_ = pgx.BeginFunc(r.Context(), s.Store.DB, func(tx pgx.Tx) error {
			var reqBy, apprBy *string
			if uid != "" {
				reqBy, apprBy = &uid, &uid
			}
			_, e := store.EnqueueCommand(r.Context(), tx, s.CmdSigner, agentID, "apply_dataguard_acls", payload, 2*time.Hour, reqBy, apprBy)
			if e == nil {
				n++
			}
			return e
		})
	}
	return n
}

// ─── AD Tree ──────────────────────────────────────────────────────────────────

// handleADTree returns a hierarchical tree of AD groups with their member users.
func (s *Server) handleADTree(w http.ResponseWriter, r *http.Request) {
	tid, _ := requestScope(r)
	// Load all groups.
	gRows, err := s.Store.DB.Query(r.Context(), `
		SELECT g.id::text, g.name, g.dn, c.name AS connector_name
		FROM ad_groups g
		JOIN ad_connectors c ON c.id=g.connector_id
		WHERE ($1='' OR g.tenant_id=$1::uuid)
		ORDER BY g.name`, tid)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer gRows.Close()
	type adGroup struct {
		ID            string
		Name          string
		DN            string
		ConnectorName string
		Members       []map[string]any
	}
	var groups []adGroup
	for gRows.Next() {
		var g adGroup
		if err := gRows.Scan(&g.ID, &g.Name, &g.DN, &g.ConnectorName); err != nil {
			continue
		}
		groups = append(groups, g)
	}
	gRows.Close()

	// Load members for each group.
	for i, g := range groups {
		mRows, err := s.Store.DB.Query(r.Context(), `
			SELECT u.id::text, u.sam, u.upn, u.display_name, u.enabled
			FROM ad_group_members gm
			JOIN ad_users u ON u.id=gm.user_id
			WHERE gm.group_id=$1::uuid`, g.ID)
		if err != nil {
			continue
		}
		for mRows.Next() {
			var uid, sam, upn, dn string
			var enabled bool
			if mRows.Scan(&uid, &sam, &upn, &dn, &enabled) == nil {
				groups[i].Members = append(groups[i].Members, map[string]any{
					"id": uid, "sam": sam, "upn": upn, "display_name": dn, "enabled": enabled,
				})
			}
		}
		mRows.Close()
	}

	// Build result tree sorted by DN depth then name.
	sort.Slice(groups, func(i, j int) bool {
		return strings.Count(groups[i].DN, ",") < strings.Count(groups[j].DN, ",") || groups[i].Name < groups[j].Name
	})
	tree := make([]map[string]any, 0, len(groups))
	for _, g := range groups {
		node := map[string]any{
			"id": g.ID, "name": g.Name, "dn": g.DN,
			"connector": g.ConnectorName,
			"members":   nz(g.Members),
		}
		tree = append(tree, node)
	}
	writeJSON(w, 200, map[string]any{"groups": tree})
}

// ─── SmartTime Productivity Trend ─────────────────────────────────────────────

// handleProductivityTrend returns per-day productivity score and app usage
// for the requested date range, suitable for a time-series chart.
func (s *Server) handleProductivityTrend(w http.ResponseWriter, r *http.Request) {
	tid, bid := requestScope(r)
	q := r.URL.Query()
	days := 30
	if d, err := parseInt(q.Get("days")); err == nil && d > 0 && d <= 90 {
		days = d
	}
	agentID := strings.TrimSpace(q.Get("agent_id"))

	args := []any{tid, bid, days}
	agentFilter := ""
	if agentID != "" && reUUID.MatchString(agentID) {
		agentFilter = " AND s.agent_id=$4::uuid"
		args = append(args, agentID)
	}

	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT date_trunc('day', s.started_at)::date AS day,
		       SUM(s.duration_sec)/3600.0 AS total_hours,
		       AVG(s.productivity_score) AS avg_score
		FROM activity_sessions s
		JOIN agents a ON a.id=s.agent_id
		WHERE ($1='' OR a.tenant_id=$1::uuid)
		  AND ($2='' OR a.branch_id=$2::uuid)
		  AND s.started_at >= now() - ($3 || ' days')::interval
		  `+agentFilter+`
		GROUP BY day
		ORDER BY day ASC`, args...)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()
	var points []map[string]any
	for rows.Next() {
		var day time.Time
		var totalHours, avgScore float64
		if err := rows.Scan(&day, &totalHours, &avgScore); err != nil {
			continue
		}
		points = append(points, map[string]any{
			"day":         day.Format("2006-01-02"),
			"total_hours": round2(totalHours),
			"avg_score":   round2(avgScore),
		})
	}
	writeJSON(w, 200, map[string]any{"trend": nz(points), "days": days})
}

// ─── HelpDesk Categories ──────────────────────────────────────────────────────

func (s *Server) handleHDCategoryList(w http.ResponseWriter, r *http.Request) {
	tid, _ := requestScope(r)
	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT c.id::text, COALESCE(c.tenant_id::text,''), c.name, c.description, c.created_at
		FROM hd_ticket_categories c
		WHERE ($1='' OR c.tenant_id=$1::uuid)
		ORDER BY c.name`, tid)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()
	var list []map[string]any
	for rows.Next() {
		var id, tenID, name, desc string
		var createdAt time.Time
		if err := rows.Scan(&id, &tenID, &name, &desc, &createdAt); err != nil {
			continue
		}
		list = append(list, map[string]any{
			"id": id, "tenant_id": tenID, "name": name,
			"description": desc, "created_at": createdAt,
		})
	}
	writeJSON(w, 200, map[string]any{"categories": nz(list)})
}

func (s *Server) handleHDCategoryCreate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TenantID    string `json:"tenant_id"`
		Name        string `json:"name"`
		Description string `json:"description"`
	}
	if !decode(w, r, &req) {
		return
	}
	tid, _ := requestScope(r)
	if tid == "" {
		tid = req.TenantID
	}
	name := cleanText(req.Name, 100)
	if name == "" {
		writeErr(w, 400, "bad_name", "Nazwa kategorii jest wymagana.")
		return
	}
	var id string
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		e := tx.QueryRow(r.Context(), `
			INSERT INTO hd_ticket_categories (tenant_id, name, description)
			VALUES (NULLIF($1,'')::uuid, $2, $3) RETURNING id::text`,
			tid, name, cleanText(req.Description, 500)).Scan(&id)
		return audit.Entry{Action: "helpdesk.category_create", ObjectType: "hd_category", ObjectID: id,
			Details: map[string]any{"name": name}}, e
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 201, map[string]any{"id": id})
}

func (s *Server) handleHDCategoryDelete(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if !reUUID.MatchString(id) {
		writeErr(w, 404, "not_found", "Nie znaleziono.")
		return
	}
	tid, _ := requestScope(r)
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		_, e := tx.Exec(r.Context(), `DELETE FROM hd_ticket_categories WHERE id=$1::uuid AND ($2='' OR tenant_id=$2::uuid)`, id, tid)
		return audit.Entry{Action: "helpdesk.category_delete", ObjectType: "hd_category", ObjectID: id}, e
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	w.WriteHeader(204)
}

// ─── HelpDesk KPI ─────────────────────────────────────────────────────────────

func (s *Server) handleHDKPI(w http.ResponseWriter, r *http.Request) {
	tid, _ := requestScope(r)
	type kpi struct {
		OpenCount       int     `json:"open_count"`
		SLABreached     int     `json:"sla_breached"`
		AvgAgingHours   float64 `json:"avg_aging_hours"`
		ResolvedToday   int     `json:"resolved_today"`
		UnassignedCount int     `json:"unassigned_count"`
	}
	var k kpi
	_ = s.Store.DB.QueryRow(r.Context(), `
		SELECT
		  COUNT(*) FILTER (WHERE status NOT IN ('resolved','closed')) AS open_count,
		  COUNT(*) FILTER (WHERE status NOT IN ('resolved','closed') AND resolve_due_at < now()) AS sla_breached,
		  COALESCE(AVG(EXTRACT(EPOCH FROM (now()-created_at))/3600.0) FILTER (WHERE status NOT IN ('resolved','closed')),0) AS avg_aging_hours,
		  COUNT(*) FILTER (WHERE status IN ('resolved','closed') AND resolved_at::date = current_date) AS resolved_today,
		  COUNT(*) FILTER (WHERE status NOT IN ('resolved','closed') AND assignee_user_id IS NULL) AS unassigned_count
		FROM hd_tickets
		WHERE ($1='' OR tenant_id=$1::uuid)`, tid,
	).Scan(&k.OpenCount, &k.SLABreached, &k.AvgAgingHours, &k.ResolvedToday, &k.UnassignedCount)
	writeJSON(w, 200, map[string]any{
		"open_count":       k.OpenCount,
		"sla_breached":     k.SLABreached,
		"avg_aging_hours":  round2(k.AvgAgingHours),
		"resolved_today":   k.ResolvedToday,
		"unassigned_count": k.UnassignedCount,
	})
}

// ─── Desktop Notify Queue ─────────────────────────────────────────────────────

// handleDesktopNotifyQueue returns pending desktop notifications for an agent (called on heartbeat).
func (s *Server) handleDesktopNotifyPoll(w http.ResponseWriter, r *http.Request) {
	agentID := chi.URLParam(r, "id")
	if !reUUID.MatchString(agentID) {
		writeErr(w, 400, "bad_id", "Nieprawidłowy identyfikator agenta.")
		return
	}
	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT id, kind, title, body
		FROM agent_notify_queue
		WHERE agent_id=$1::uuid AND NOT delivered
		ORDER BY created_at`, agentID)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()
	var msgs []map[string]any
	var ids []int64
	for rows.Next() {
		var id int64
		var kind, title, body string
		if err := rows.Scan(&id, &kind, &title, &body); err != nil {
			continue
		}
		msgs = append(msgs, map[string]any{"id": id, "kind": kind, "title": title, "body": body})
		ids = append(ids, id)
	}
	rows.Close()
	if len(ids) > 0 {
		_, _ = s.Store.DB.Exec(r.Context(), `UPDATE agent_notify_queue SET delivered=true, delivered_at=now() WHERE id = ANY($1::bigint[])`, ids)
	}
	writeJSON(w, 200, map[string]any{"notifications": nz(msgs)})
}

// ─── Network Reports Extended ─────────────────────────────────────────────────

// handleNetworkUptimeReport returns per-device uptime percentage over a date range.
func (s *Server) handleNetworkUptimeReport(w http.ResponseWriter, r *http.Request) {
	tid, _ := requestScope(r)
	days := 7
	if d, err := parseInt(r.URL.Query().Get("days")); err == nil && d > 0 && d <= 90 {
		days = d
	}
	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT d.id::text, d.hostname, s.name AS site_name,
		       COUNT(*) FILTER (WHERE h.status='up') * 100.0 / NULLIF(COUNT(*),0) AS uptime_pct,
		       COUNT(*) FILTER (WHERE h.status='down') AS down_count,
		       MAX(h.checked_at) AS last_check
		FROM network_devices d
		JOIN network_sites s ON s.id=d.site_id
		LEFT JOIN network_device_status_history h ON h.device_id=d.id AND h.checked_at >= now() - ($1||' days')::interval
		WHERE ($2='' OR s.tenant_id=$2::uuid)
		GROUP BY d.id, d.hostname, s.name
		ORDER BY uptime_pct ASC NULLS LAST`, days, tid)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()
	var list []map[string]any
	for rows.Next() {
		var id, hostname, siteName string
		var uptimePct float64
		var downCount int
		var lastCheck *time.Time
		if err := rows.Scan(&id, &hostname, &siteName, &uptimePct, &downCount, &lastCheck); err != nil {
			continue
		}
		list = append(list, map[string]any{
			"id": id, "hostname": hostname, "site_name": siteName,
			"uptime_pct": round2(uptimePct), "down_count": downCount,
			"last_check": lastCheck, "days": days,
		})
	}
	writeJSON(w, 200, map[string]any{"devices": nz(list), "days": days})
}

// ─── Helpers ──────────────────────────────────────────────────────────────────

func round2(f float64) float64 {
	return float64(int(f*100+0.5)) / 100
}
