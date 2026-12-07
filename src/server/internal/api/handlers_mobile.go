package api

// handlers_mobile.go — Mobile Device Management (MDM-light registry).
// Table: mobile_devices (migration 00038).
// Agents and operators register devices; heartbeat keeps last_seen_at fresh.

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"

	"github.com/ar-net/ar-net-panel/server/internal/audit"
	"github.com/ar-net/ar-net-panel/server/internal/auth"
	"github.com/ar-net/ar-net-panel/server/internal/store"
)

const mobileOnlineWindow = 15 * time.Minute

func mobileDeviceRowToJSON(id, tenantID, tenant, deviceID, platform, model, osVer, agentVer string, lastSeen *time.Time, meta []byte) map[string]any {
	var metaObj map[string]any
	if len(meta) > 0 {
		_ = json.Unmarshal(meta, &metaObj)
	}
	if metaObj == nil {
		metaObj = map[string]any{}
	}
	deviceName := strings.TrimSpace(firstString(metaObj["friendly_name"], metaObj["device_name"]))
	online := false
	if lastSeen != nil && time.Since(*lastSeen) <= mobileOnlineWindow {
		online = true
	}
	return map[string]any{
		"id": id, "tenant_id": tenantID, "tenant": tenant,
		"device_id": deviceID, "platform": platform, "model": model,
		"os_version": osVer, "agent_version": agentVer,
		"device_name": deviceName, "online": online,
		"last_seen_at": lastSeen, "meta": metaObj,
	}
}

func firstString(vals ...any) string {
	for _, v := range vals {
		if s, ok := v.(string); ok && strings.TrimSpace(s) != "" {
			return strings.TrimSpace(s)
		}
	}
	return ""
}

func normalizeMobilePlatform(p string) string {
	p = strings.ToLower(strings.TrimSpace(p))
	switch p {
	case "android", "ios", "other":
		return p
	case "":
		return "android"
	default:
		return "other"
	}
}

func (s *Server) mobileDeviceInScope(ctx context.Context, id, tid string) (bool, error) {
	var ok bool
	err := s.Store.DB.QueryRow(ctx, `
		SELECT EXISTS(
			SELECT 1 FROM mobile_devices
			WHERE id=$1::uuid AND ($2='' OR tenant_id=$2::uuid)
		)`, id, tid).Scan(&ok)
	return ok, err
}

// handleMobileDeviceList returns registered mobile devices for the current tenant scope.
func (s *Server) handleMobileDeviceList(w http.ResponseWriter, r *http.Request) {
	tid, _ := requestScope(r)
	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT m.id::text, COALESCE(m.tenant_id::text,''), COALESCE(t.name,''),
		       m.device_id, m.platform, m.model, m.os_version,
		       m.agent_version, m.last_seen_at, m.meta
		FROM mobile_devices m
		LEFT JOIN tenants t ON t.id=m.tenant_id
		WHERE ($1='' OR m.tenant_id=$1::uuid)
		ORDER BY m.last_seen_at DESC NULLS LAST`, tid)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()
	var list []map[string]any
	for rows.Next() {
		var id, tenantID, tenant, deviceID, platform, model, osVer, agentVer string
		var lastSeen *time.Time
		var meta []byte
		if err := rows.Scan(&id, &tenantID, &tenant, &deviceID, &platform,
			&model, &osVer, &agentVer, &lastSeen, &meta); err != nil {
			s.internalErr(w, r, err)
			return
		}
		list = append(list, mobileDeviceRowToJSON(id, tenantID, tenant, deviceID, platform, model, osVer, agentVer, lastSeen, meta))
	}
	if list == nil {
		list = []map[string]any{}
	}
	writeJSON(w, 200, map[string]any{"devices": list})
}

// handleMobileDeviceGet returns one device when it is visible in the current scope.
func (s *Server) handleMobileDeviceGet(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	tid, _ := requestScope(r)
	var idOut, tenantID, tenant, deviceID, platform, model, osVer, agentVer string
	var lastSeen *time.Time
	var meta []byte
	err := s.Store.DB.QueryRow(r.Context(), `
		SELECT m.id::text, COALESCE(m.tenant_id::text,''), COALESCE(t.name,''),
		       m.device_id, m.platform, m.model, m.os_version,
		       m.agent_version, m.last_seen_at, m.meta
		FROM mobile_devices m
		LEFT JOIN tenants t ON t.id=m.tenant_id
		WHERE m.id=$1::uuid AND ($2='' OR m.tenant_id=$2::uuid)`,
		id, tid,
	).Scan(&idOut, &tenantID, &tenant, &deviceID, &platform, &model, &osVer, &agentVer, &lastSeen, &meta)
	if err != nil {
		if err == pgx.ErrNoRows {
			writeErr(w, 404, "not_found", "Nie znaleziono urządzenia mobilnego.")
			return
		}
		s.internalErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"device": mobileDeviceRowToJSON(idOut, tenantID, tenant, deviceID, platform, model, osVer, agentVer, lastSeen, meta)})
}

// handleMobileDeviceRegister registers or updates a mobile device (full inventory fields).
// Body: { tenant_id, device_id, platform, model, os_version, agent_version, meta }
func (s *Server) handleMobileDeviceRegister(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TenantID     string         `json:"tenant_id"`
		DeviceID     string         `json:"device_id"`
		Platform     string         `json:"platform"`
		Model        string         `json:"model"`
		OsVersion    string         `json:"os_version"`
		AgentVersion string         `json:"agent_version"`
		Meta         map[string]any `json:"meta"`
	}
	if !decode(w, r, &req) {
		return
	}

	deviceID := strings.TrimSpace(req.DeviceID)
	if deviceID == "" {
		writeErr(w, 400, "device_id_required", "device_id jest wymagane.")
		return
	}
	tid, _ := requestScope(r)
	tenantID := req.TenantID
	if tid != "" {
		tenantID = tid
	}
	if strings.TrimSpace(tenantID) == "" {
		writeErr(w, 400, "tenant_required", "tenant_id jest wymagane.")
		return
	}
	platform := normalizeMobilePlatform(req.Platform)
	meta, _ := json.Marshal(req.Meta)
	if meta == nil {
		meta = []byte("{}")
	}

	var id string
	err := s.Store.DB.QueryRow(r.Context(), `
		INSERT INTO mobile_devices (tenant_id, device_id, platform, model, os_version, agent_version, last_seen_at, meta)
		VALUES ($1::uuid, $2, $3, $4, $5, $6, now(), $7::jsonb)
		ON CONFLICT (tenant_id, device_id) DO UPDATE
		  SET platform=EXCLUDED.platform, model=EXCLUDED.model,
		      os_version=EXCLUDED.os_version, agent_version=EXCLUDED.agent_version,
		      last_seen_at=now(), meta=EXCLUDED.meta
		RETURNING id::text`,
		tenantID, deviceID, platform,
		cleanText(req.Model, 120), cleanText(req.OsVersion, 60),
		cleanText(req.AgentVersion, 30), meta,
	).Scan(&id)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"id": id, "registered": true})
}

// handleMobileDeviceHeartbeat updates last_seen_at and optional lightweight telemetry.
// Body: { device_id, tenant_id?, agent_version?, os_version?, meta? }
func (s *Server) handleMobileDeviceHeartbeat(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TenantID     string         `json:"tenant_id"`
		DeviceID     string         `json:"device_id"`
		AgentVersion string         `json:"agent_version"`
		OsVersion    string         `json:"os_version"`
		Meta         map[string]any `json:"meta"`
	}
	if !decode(w, r, &req) {
		return
	}
	deviceID := strings.TrimSpace(req.DeviceID)
	if deviceID == "" {
		writeErr(w, 400, "device_id_required", "device_id jest wymagane.")
		return
	}
	tid, _ := requestScope(r)
	tenantID := req.TenantID
	if tid != "" {
		tenantID = tid
	}
	if strings.TrimSpace(tenantID) == "" {
		writeErr(w, 400, "tenant_required", "tenant_id jest wymagane.")
		return
	}

	metaPatch := []byte("{}")
	if req.Meta != nil {
		metaPatch, _ = json.Marshal(req.Meta)
	}
	var id string
	err := s.Store.DB.QueryRow(r.Context(), `
		UPDATE mobile_devices SET
		  last_seen_at=now(),
		  agent_version=CASE WHEN $3<>'' THEN $3 ELSE agent_version END,
		  os_version=CASE WHEN $4<>'' THEN $4 ELSE os_version END,
		  meta=CASE WHEN $5::jsonb <> '{}'::jsonb THEN meta || $5::jsonb ELSE meta END
		WHERE tenant_id=$1::uuid AND device_id=$2
		RETURNING id::text`,
		tenantID, deviceID,
		cleanText(req.AgentVersion, 30), cleanText(req.OsVersion, 60),
		metaPatch,
	).Scan(&id)
	if err != nil {
		if err == pgx.ErrNoRows {
			writeErr(w, 404, "not_found", "Nie znaleziono urządzenia — najpierw zarejestruj.")
			return
		}
		s.internalErr(w, r, err)
		return
	}
	pending, _ := s.mobilePendingCommands(r.Context(), id)
	writeJSON(w, 200, map[string]any{
		"id": id, "heartbeat": true, "last_seen_at": time.Now().UTC(),
		"pending_commands": pending,
	})
}

// handleMobileDevicePatch updates editable inventory fields for one device.
func (s *Server) handleMobileDevicePatch(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	tid, _ := requestScope(r)
	ok, err := s.mobileDeviceInScope(r.Context(), id, tid)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	if !ok {
		writeErr(w, 404, "not_found", "Nie znaleziono urządzenia mobilnego.")
		return
	}

	var req struct {
		Platform     *string        `json:"platform"`
		Model        *string        `json:"model"`
		OsVersion    *string        `json:"os_version"`
		AgentVersion *string        `json:"agent_version"`
		Meta         map[string]any `json:"meta"`
	}
	if !decode(w, r, &req) {
		return
	}

	platformSQL := "platform"
	modelSQL := "model"
	osSQL := "os_version"
	agentSQL := "agent_version"
	args := []any{id, tid}
	argN := 3
	sets := []string{}

	if req.Platform != nil {
		sets = append(sets, platformSQL+"=$"+strconv.Itoa(argN))
		args = append(args, normalizeMobilePlatform(*req.Platform))
		argN++
	}
	if req.Model != nil {
		sets = append(sets, modelSQL+"=$"+strconv.Itoa(argN))
		args = append(args, cleanText(*req.Model, 120))
		argN++
	}
	if req.OsVersion != nil {
		sets = append(sets, osSQL+"=$"+strconv.Itoa(argN))
		args = append(args, cleanText(*req.OsVersion, 60))
		argN++
	}
	if req.AgentVersion != nil {
		sets = append(sets, agentSQL+"=$"+strconv.Itoa(argN))
		args = append(args, cleanText(*req.AgentVersion, 30))
		argN++
	}
	if req.Meta != nil {
		meta, _ := json.Marshal(req.Meta)
		sets = append(sets, "meta=$"+strconv.Itoa(argN)+"::jsonb")
		args = append(args, meta)
		argN++
	}
	if len(sets) == 0 {
		writeErr(w, 400, "no_fields", "Brak pól do aktualizacji.")
		return
	}

	q := `UPDATE mobile_devices SET ` + strings.Join(sets, ", ") + `
		WHERE id=$1::uuid AND ($2='' OR tenant_id=$2::uuid)`
	ct, err := s.Store.DB.Exec(r.Context(), q, args...)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	if ct.RowsAffected() == 0 {
		writeErr(w, 404, "not_found", "Nie znaleziono urządzenia mobilnego.")
		return
	}
	writeJSON(w, 200, map[string]any{"updated": id})
}

// handleMobileDeviceDelete removes a device from the registry.
func (s *Server) handleMobileDeviceDelete(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	tid, _ := requestScope(r)
	ct, err := s.Store.DB.Exec(r.Context(), `
		DELETE FROM mobile_devices WHERE id=$1::uuid AND ($2='' OR tenant_id=$2::uuid)`, id, tid)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	if ct.RowsAffected() == 0 {
		writeErr(w, 404, "not_found", "Nie znaleziono urządzenia mobilnego.")
		return
	}
	writeJSON(w, 200, map[string]any{"deleted": id})
}

// ─── Mobile enrollment tokens (light MDM) ─────────────────────────────────────

func (s *Server) handleMobileEnrollmentTokenList(w http.ResponseWriter, r *http.Request) {
	tid, _ := requestScope(r)
	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT e.id::text, e.tenant_id::text, COALESCE(t.name,''), e.description,
		       e.expires_at, e.used_at, e.revoked_at, e.created_at,
		       COALESCE(e.created_by::text,''),
		       COALESCE(d.device_id,''), COALESCE(d.id::text,'')
		FROM mobile_enrollment_tokens e
		JOIN tenants t ON t.id=e.tenant_id
		LEFT JOIN mobile_devices d ON d.id=e.used_by_device_id
		WHERE ($1='' OR e.tenant_id=$1::uuid)
		ORDER BY e.created_at DESC`, tid)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()
	var list []map[string]any
	for rows.Next() {
		var id, tenantID, tenant, desc, createdBy, usedDeviceID, usedDeviceRowID string
		var expiresAt, createdAt time.Time
		var usedAt, revokedAt *time.Time
		if err := rows.Scan(&id, &tenantID, &tenant, &desc, &expiresAt, &usedAt, &revokedAt, &createdAt, &createdBy, &usedDeviceID, &usedDeviceRowID); err != nil {
			s.internalErr(w, r, err)
			return
		}
		list = append(list, map[string]any{
			"id": id, "tenant_id": tenantID, "tenant": tenant, "description": desc,
			"expires_at": expiresAt, "used_at": usedAt, "revoked_at": revokedAt,
			"created_at": createdAt, "created_by": createdBy,
			"used_device_id": usedDeviceRowID, "used_device_name": usedDeviceID,
		})
	}
	if list == nil {
		list = []map[string]any{}
	}
	writeJSON(w, 200, map[string]any{"tokens": list})
}

func (s *Server) handleMobileEnrollmentTokenCreate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TenantID    string `json:"tenant_id"`
		Description string `json:"description"`
		TTLHours    int    `json:"ttl_hours"`
		TOTPCode    string `json:"totp_code"`
	}
	if !decode(w, r, &req) {
		return
	}
	tid, _ := requestScope(r)
	tenantID := req.TenantID
	if tid != "" {
		tenantID = tid
	}
	if !reUUID.MatchString(tenantID) {
		writeErr(w, 400, "bad_tenant", "Wybierz klienta.")
		return
	}
	if req.TTLHours <= 0 || req.TTLHours > 168 {
		req.TTLHours = 48
	}
	desc := cleanText(req.Description, 200)
	if !s.reauth(w, r, req.TOTPCode) {
		return
	}
	token := "arnet-mob-" + auth.RandomToken(24)
	exp := s.now().Add(time.Duration(req.TTLHours) * time.Hour)
	uid := ""
	if sc := current(r); sc != nil && sc.User != nil {
		uid = sc.User.ID
	}
	var id string
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		err := tx.QueryRow(r.Context(), `
			INSERT INTO mobile_enrollment_tokens (tenant_id, token_hash, description, expires_at, created_by)
			VALUES ($1,$2,$3,$4,NULLIF($5,'')::uuid)
			RETURNING id::text`,
			tenantID, auth.HashToken(token), desc, exp, uid,
		).Scan(&id)
		return audit.Entry{
			Action: "mobile_enrollment_token.create", ObjectType: "mobile_enrollment_token", ObjectID: id,
			Details: map[string]any{"tenant_id": tenantID, "ttl_hours": req.TTLHours},
		}, err
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 201, map[string]any{"id": id, "token": token, "expires_at": exp})
}

func (s *Server) handleMobileEnrollmentTokenRevoke(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	var req struct {
		TOTPCode string `json:"totp_code"`
	}
	if !decode(w, r, &req) || !s.reauth(w, r, req.TOTPCode) {
		return
	}
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		tag, err := tx.Exec(r.Context(), `
			UPDATE mobile_enrollment_tokens SET revoked_at=now()
			WHERE id=$1::uuid AND revoked_at IS NULL AND used_at IS NULL`, id)
		if err == nil && tag.RowsAffected() == 0 {
			err = store.ErrNotFound
		}
		return audit.Entry{Action: "mobile_enrollment_token.revoke", ObjectType: "mobile_enrollment_token", ObjectID: id}, err
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// handleMobilePublicEnroll registers a device using a one-time mobile enrollment token (no panel session).
func (s *Server) handleMobilePublicEnroll(w http.ResponseWriter, r *http.Request) {
	var req struct {
		EnrollmentToken string         `json:"enrollment_token"`
		DeviceID        string         `json:"device_id"`
		Platform        string         `json:"platform"`
		Model           string         `json:"model"`
		OsVersion       string         `json:"os_version"`
		AgentVersion    string         `json:"agent_version"`
		Meta            map[string]any `json:"meta"`
	}
	if !decode(w, r, &req) {
		return
	}
	deviceID := strings.TrimSpace(req.DeviceID)
	if deviceID == "" {
		writeErr(w, 400, "device_id_required", "device_id jest wymagane.")
		return
	}
	rawTok := strings.TrimSpace(req.EnrollmentToken)
	if rawTok == "" {
		writeErr(w, 400, "token_required", "enrollment_token jest wymagane.")
		return
	}
	platform := normalizeMobilePlatform(req.Platform)
	meta, _ := json.Marshal(req.Meta)
	if meta == nil {
		meta = []byte("{}")
	}

	var devRowID, tenantID string
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		var tokID, tokTenant string
		var expiresAt time.Time
		var usedAt, revokedAt *time.Time
		err := tx.QueryRow(r.Context(), `
			SELECT id::text, tenant_id::text, expires_at, used_at, revoked_at
			FROM mobile_enrollment_tokens
			WHERE token_hash=$1 FOR UPDATE`,
			auth.HashToken(rawTok),
		).Scan(&tokID, &tokTenant, &expiresAt, &usedAt, &revokedAt)
		if err != nil {
			if err == pgx.ErrNoRows {
				return audit.Entry{}, userErr{401, "bad_token", "Nieprawidłowy token rejestracji mobilnej."}
			}
			return audit.Entry{}, err
		}
		if revokedAt != nil {
			return audit.Entry{}, userErr{401, "token_revoked", "Token został unieważniony."}
		}
		if usedAt != nil {
			return audit.Entry{}, userErr{401, "token_used", "Token został już użyty."}
		}
		if s.now().After(expiresAt) {
			return audit.Entry{}, userErr{401, "token_expired", "Token wygasł."}
		}
		err = tx.QueryRow(r.Context(), `
			INSERT INTO mobile_devices (tenant_id, device_id, platform, model, os_version, agent_version, last_seen_at, meta)
			VALUES ($1::uuid, $2, $3, $4, $5, $6, now(), $7::jsonb)
			ON CONFLICT (tenant_id, device_id) DO UPDATE
			  SET platform=EXCLUDED.platform, model=EXCLUDED.model,
			      os_version=EXCLUDED.os_version, agent_version=EXCLUDED.agent_version,
			      last_seen_at=now(), meta=EXCLUDED.meta
			RETURNING id::text, tenant_id::text`,
			tokTenant, deviceID, platform,
			cleanText(req.Model, 120), cleanText(req.OsVersion, 60),
			cleanText(req.AgentVersion, 30), meta,
		).Scan(&devRowID, &tenantID)
		if err != nil {
			return audit.Entry{}, err
		}
		if _, err := tx.Exec(r.Context(), `
			UPDATE mobile_enrollment_tokens
			SET used_at=now(), used_by_device_id=$2::uuid
			WHERE id=$1::uuid`, tokID, devRowID); err != nil {
			return audit.Entry{}, err
		}
		return audit.Entry{
			Action: "mobile_device.enroll", ObjectType: "mobile_device", ObjectID: devRowID,
			Details: map[string]any{"device_id": deviceID, "token_id": tokID},
		}, nil
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 201, map[string]any{"id": devRowID, "tenant_id": tenantID, "device_id": deviceID, "registered": true})
}

// handleMobilePublicHeartbeat is the unauthenticated heartbeat for enrolled mobile assistants.
func (s *Server) handleMobilePublicHeartbeat(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TenantID     string         `json:"tenant_id"`
		DeviceID     string         `json:"device_id"`
		AgentVersion string         `json:"agent_version"`
		OsVersion    string         `json:"os_version"`
		Meta         map[string]any `json:"meta"`
	}
	if !decode(w, r, &req) {
		return
	}
	deviceID := strings.TrimSpace(req.DeviceID)
	tenantID := strings.TrimSpace(req.TenantID)
	if deviceID == "" || tenantID == "" {
		writeErr(w, 400, "device_required", "tenant_id i device_id są wymagane.")
		return
	}
	metaPatch := []byte("{}")
	if req.Meta != nil {
		metaPatch, _ = json.Marshal(req.Meta)
	}
	var id string
	err := s.Store.DB.QueryRow(r.Context(), `
		UPDATE mobile_devices SET
		  last_seen_at=now(),
		  agent_version=CASE WHEN $3<>'' THEN $3 ELSE agent_version END,
		  os_version=CASE WHEN $4<>'' THEN $4 ELSE os_version END,
		  meta=CASE WHEN $5::jsonb <> '{}'::jsonb THEN meta || $5::jsonb ELSE meta END
		WHERE tenant_id=$1::uuid AND device_id=$2
		RETURNING id::text`,
		tenantID, deviceID,
		cleanText(req.AgentVersion, 30), cleanText(req.OsVersion, 60),
		metaPatch,
	).Scan(&id)
	if err != nil {
		if err == pgx.ErrNoRows {
			writeErr(w, 404, "not_found", "Nie znaleziono urządzenia — zarejestruj tokenem.")
			return
		}
		s.internalErr(w, r, err)
		return
	}
	pending, _ := s.mobilePendingCommands(r.Context(), id)
	writeJSON(w, 200, map[string]any{
		"id": id, "heartbeat": true, "last_seen_at": time.Now().UTC(),
		"pending_commands": pending,
	})
}

func (s *Server) mobilePendingCommands(ctx context.Context, deviceRowID string) ([]map[string]any, error) {
	rows, err := s.Store.DB.Query(ctx, `
		SELECT id::text, kind, message, created_at
		FROM mobile_device_commands
		WHERE device_id=$1::uuid AND status='pending'
		ORDER BY created_at`, deviceRowID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []map[string]any
	for rows.Next() {
		var id, kind, msg string
		var createdAt time.Time
		if err := rows.Scan(&id, &kind, &msg, &createdAt); err != nil {
			continue
		}
		out = append(out, map[string]any{"id": id, "kind": kind, "message": msg, "created_at": createdAt})
	}
	if out == nil {
		out = []map[string]any{}
	}
	return out, nil
}

// handleMobileDeviceCommandList lists commands for one device.
func (s *Server) handleMobileDeviceCommandList(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	tid, _ := requestScope(r)
	ok, err := s.mobileDeviceInScope(r.Context(), id, tid)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	if !ok {
		writeErr(w, 404, "not_found", "Nie znaleziono urządzenia mobilnego.")
		return
	}
	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT id::text, kind, status, message, created_at, acked_at, completed_at, result_message
		FROM mobile_device_commands
		WHERE device_id=$1::uuid
		ORDER BY created_at DESC
		LIMIT 50`, id)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()
	var list []map[string]any
	for rows.Next() {
		var cid, kind, status, msg, result string
		var createdAt time.Time
		var ackedAt, completedAt *time.Time
		if err := rows.Scan(&cid, &kind, &status, &msg, &createdAt, &ackedAt, &completedAt, &result); err != nil {
			continue
		}
		list = append(list, map[string]any{
			"id": cid, "kind": kind, "status": status, "message": msg,
			"created_at": createdAt, "acked_at": ackedAt, "completed_at": completedAt,
			"result_message": result,
		})
	}
	if list == nil {
		list = []map[string]any{}
	}
	writeJSON(w, 200, map[string]any{"commands": list})
}

// handleMobileDeviceCommandCreate queues lock/wipe/unlock for delivery on next heartbeat.
func (s *Server) handleMobileDeviceCommandCreate(w http.ResponseWriter, r *http.Request) {
	deviceRowID := chi.URLParam(r, "id")
	tid, _ := requestScope(r)
	ok, err := s.mobileDeviceInScope(r.Context(), deviceRowID, tid)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	if !ok {
		writeErr(w, 404, "not_found", "Nie znaleziono urządzenia mobilnego.")
		return
	}
	var req struct {
		Kind    string `json:"kind"`
		Message string `json:"message"`
	}
	if !decode(w, r, &req) {
		return
	}
	kind := strings.ToLower(strings.TrimSpace(req.Kind))
	switch kind {
	case "lock", "wipe", "unlock":
	default:
		writeErr(w, 400, "bad_kind", "kind musi być: lock, wipe lub unlock.")
		return
	}
	msg := cleanText(req.Message, 500)
	uid := ""
	if sc := current(r); sc != nil && sc.User != nil {
		uid = sc.User.ID
	}
	var tenantID, cmdID string
	err = s.Store.DB.QueryRow(r.Context(), `SELECT tenant_id::text FROM mobile_devices WHERE id=$1::uuid`, deviceRowID).Scan(&tenantID)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	err = s.Store.DB.QueryRow(r.Context(), `
		INSERT INTO mobile_device_commands (device_id, tenant_id, kind, message, created_by)
		VALUES ($1::uuid, $2::uuid, $3, $4, NULLIF($5,'')::uuid)
		RETURNING id::text`,
		deviceRowID, tenantID, kind, msg, uid,
	).Scan(&cmdID)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	s.audit(r, uid, "mobile_device.command", "mobile_device", deviceRowID, "ok",
		map[string]any{"command_id": cmdID, "kind": kind})
	writeJSON(w, 201, map[string]any{"id": cmdID, "kind": kind, "status": "pending"})
}

// handleMobilePublicCommandAck records command execution from the mobile assistant.
func (s *Server) handleMobilePublicCommandAck(w http.ResponseWriter, r *http.Request) {
	cmdID := chi.URLParam(r, "id")
	var req struct {
		TenantID      string `json:"tenant_id"`
		DeviceID      string `json:"device_id"`
		Status        string `json:"status"`
		ResultMessage string `json:"result_message"`
	}
	if !decode(w, r, &req) {
		return
	}
	deviceID := strings.TrimSpace(req.DeviceID)
	tenantID := strings.TrimSpace(req.TenantID)
	if deviceID == "" || tenantID == "" {
		writeErr(w, 400, "device_required", "tenant_id i device_id są wymagane.")
		return
	}
	st := strings.ToLower(strings.TrimSpace(req.Status))
	if st != "done" && st != "failed" {
		writeErr(w, 400, "bad_status", "status musi być done lub failed.")
		return
	}
	result := cleanText(req.ResultMessage, 1000)
	var devRowID string
	err := s.Store.DB.QueryRow(r.Context(), `
		SELECT id::text FROM mobile_devices WHERE tenant_id=$1::uuid AND device_id=$2`,
		tenantID, deviceID,
	).Scan(&devRowID)
	if err != nil {
		if err == pgx.ErrNoRows {
			writeErr(w, 404, "not_found", "Nie znaleziono urządzenia.")
			return
		}
		s.internalErr(w, r, err)
		return
	}
	ct, err := s.Store.DB.Exec(r.Context(), `
		UPDATE mobile_device_commands SET
		  status=$3,
		  acked_at=COALESCE(acked_at, now()),
		  completed_at=now(),
		  result_message=$4
		WHERE id=$1::uuid AND device_id=$2::uuid AND status IN ('pending','acked')`,
		cmdID, devRowID, st, result)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	if ct.RowsAffected() == 0 {
		writeErr(w, 404, "not_found", "Nie znaleziono oczekującej komendy.")
		return
	}
	writeJSON(w, 200, map[string]any{"id": cmdID, "status": st})
}

// handleMobilePublicInventoryScan ingests a barcode from an enrolled Android scanner (no panel session).
func (s *Server) handleMobilePublicInventoryScan(w http.ResponseWriter, r *http.Request) {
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
	deviceID := strings.TrimSpace(req.DeviceID)
	tenantID := strings.TrimSpace(req.TenantID)
	barcode := trunc(strings.TrimSpace(req.Barcode), 200)
	if deviceID == "" || tenantID == "" {
		writeErr(w, 400, "device_required", "tenant_id i device_id są wymagane.")
		return
	}
	if barcode == "" {
		writeErr(w, 400, "bad_barcode", "barcode wymagane.")
		return
	}
	var devRowID string
	err := s.Store.DB.QueryRow(r.Context(), `
		SELECT id::text FROM mobile_devices WHERE tenant_id=$1::uuid AND device_id=$2`,
		tenantID, deviceID,
	).Scan(&devRowID)
	if err != nil {
		if err == pgx.ErrNoRows {
			writeErr(w, 404, "not_found", "Nie znaleziono urządzenia — zarejestruj tokenem.")
			return
		}
		s.internalErr(w, r, err)
		return
	}
	raw, _ := json.Marshal(req.Payload)
	if raw == nil {
		raw = []byte("{}")
	}
	auditLabel := trunc(strings.TrimSpace(req.AuditLabel), 120)
	var assetID string
	_ = s.Store.DB.QueryRow(r.Context(), `
		SELECT id::text FROM assets
		WHERE tenant_id=$1::uuid AND (tag=$2 OR serial=$2 OR id::text=$2)
		ORDER BY updated_at DESC LIMIT 1`, tenantID, barcode).Scan(&assetID)
	matchStatus := "unmatched"
	var matched any
	if assetID != "" {
		matchStatus = "matched"
		matched = assetID
	}
	var id string
	err = s.Store.DB.QueryRow(r.Context(), `
		INSERT INTO mobile_inventory_scans
		  (tenant_id, device_id, barcode, raw_payload, matched_asset_id, match_status, scanned_by, audit_label)
		VALUES ($1::uuid, $2::uuid, $3, $4::jsonb, $5::uuid, $6, NULL, $7)
		RETURNING id::text`,
		tenantID, devRowID, barcode, raw, matched, matchStatus, auditLabel,
	).Scan(&id)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	_, _ = s.Store.DB.Exec(r.Context(), `
		UPDATE mobile_devices SET last_seen_at=now() WHERE id=$1::uuid`, devRowID)
	writeJSON(w, 201, map[string]any{
		"id": id, "barcode": barcode, "match_status": matchStatus,
		"matched_asset_id": assetID, "audit_label": auditLabel,
		"device_row_id": devRowID,
	})
}