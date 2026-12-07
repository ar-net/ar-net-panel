package api

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/ar-net/ar-net-panel/server/internal/audit"
	"github.com/ar-net/ar-net-panel/server/internal/auth"
	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"
)

type productLicenseDTO struct {
	ID               string    `json:"id"`
	TenantID         string    `json:"tenant_id"`
	TenantName       string    `json:"tenant_name,omitempty"`
	TenantSlug       string    `json:"tenant_slug,omitempty"`
	LicenseKeyMasked string    `json:"license_key_masked"`
	LicenseKey       string    `json:"license_key,omitempty"`
	KeyRevealable    bool      `json:"key_revealable"`
	IssuedToName     string    `json:"issued_to_name"`
	IssuedToEmail    string    `json:"issued_to_email"`
	Organization     string    `json:"organization"`
	AgentSeats       int       `json:"agent_seats"`
	AgentsUsed       int       `json:"agents_used"`
	Modules          []string  `json:"modules"`
	SupportUntil     *string   `json:"support_until,omitempty"`
	RelayQuotaBytes  int64     `json:"relay_quota_bytes"`
	Status           string    `json:"status"`
	Notes            string    `json:"notes,omitempty"`
	CreatedAt        time.Time `json:"created_at"`
}

func (s *Server) licenseKeyAAD(tenantID string) []byte {
	return []byte("tenant-license:" + tenantID)
}

func (s *Server) sealLicenseKey(tenantID, plain string) ([]byte, error) {
	if s.Box == nil {
		return nil, errors.New("secretbox unavailable")
	}
	return s.Box.Seal([]byte(plain), s.licenseKeyAAD(tenantID))
}

func (s *Server) openLicenseKey(tenantID string, enc []byte) (string, error) {
	if s.Box == nil || len(enc) == 0 {
		return "", errors.New("no encrypted key")
	}
	plain, err := s.Box.Open(enc, s.licenseKeyAAD(tenantID))
	if err != nil {
		return "", err
	}
	return string(plain), nil
}

func (s *Server) loadTenantLicense(ctx context.Context, tenantID string) (productLicenseDTO, string, error) {
	var dto productLicenseDTO
	var suffix string
	var enc []byte
	err := s.Store.DB.QueryRow(ctx, `
		SELECT l.id::text, l.tenant_id::text, COALESCE(t.name,''), COALESCE(t.slug,''),
		       l.license_key_suffix, l.license_key_enc, l.issued_to_name, l.issued_to_email, l.organization,
		       l.agent_seats, COALESCE(l.modules, '{}'::text[]), l.support_until::text, l.relay_quota_bytes, l.status, l.notes, l.created_at,
		       (SELECT COUNT(*)::int FROM agents a WHERE a.tenant_id=l.tenant_id AND a.status<>'revoked' AND a.enrolled_at IS NOT NULL)
		FROM tenant_licenses l
		JOIN tenants t ON t.id=l.tenant_id
		WHERE l.tenant_id=$1::uuid`, tenantID).Scan(
		&dto.ID, &dto.TenantID, &dto.TenantName, &dto.TenantSlug,
		&suffix, &enc, &dto.IssuedToName, &dto.IssuedToEmail, &dto.Organization,
		&dto.AgentSeats, &dto.Modules, &dto.SupportUntil, &dto.RelayQuotaBytes, &dto.Status, &dto.Notes, &dto.CreatedAt,
		&dto.AgentsUsed)
	if err != nil {
		return dto, "", err
	}
	dto.LicenseKeyMasked = auth.MaskLicenseKey(suffix)
	dto.KeyRevealable = len(enc) > 0
	if dto.Modules == nil {
		dto.Modules = []string{}
	}
	return dto, "", nil
}

func (s *Server) ensureTenantLicense(ctx context.Context, tenantID string, seatsHint int) (productLicenseDTO, string, error) {
	dto, plain, err := s.loadTenantLicense(ctx, tenantID)
	if err == nil {
		return dto, plain, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return dto, "", err
	}
	plain = auth.GenerateLicenseKey()
	seats := seatsHint
	if seats <= 0 {
		_ = s.Store.DB.QueryRow(ctx, `SELECT COUNT(*)::int FROM agents WHERE tenant_id=$1::uuid AND status<>'revoked' AND enrolled_at IS NOT NULL`, tenantID).Scan(&seats)
		if seats < 60 {
			seats = 60
		}
	}
	var org, tname, tslug string
	_ = s.Store.DB.QueryRow(ctx, `SELECT COALESCE(name,''), COALESCE(slug,'') FROM tenants WHERE id=$1::uuid`, tenantID).Scan(&org, &tslug)
	tname = org
	enc, sealErr := s.sealLicenseKey(tenantID, plain)
	if sealErr != nil {
		return dto, "", sealErr
	}
	err = s.Store.DB.QueryRow(ctx, `
		INSERT INTO tenant_licenses (tenant_id, license_key_hash, license_key_suffix, license_key_enc, organization, agent_seats, modules)
		VALUES ($1::uuid, $2, $3, $4, $5, $6, ARRAY['network','inventory','users','helpdesk','dataguard']::text[])
		ON CONFLICT (tenant_id) DO NOTHING
		RETURNING id::text, created_at`,
		tenantID, auth.HashToken(plain), auth.LicenseKeySuffix(plain), enc, org, seats).Scan(&dto.ID, &dto.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		// concurrent insert won — re-read without creating
		return s.loadTenantLicense(ctx, tenantID)
	}
	if err != nil {
		return dto, "", err
	}
	dto.TenantID = tenantID
	dto.TenantName = tname
	dto.TenantSlug = tslug
	dto.Organization = org
	dto.AgentSeats = seats
	dto.Modules = []string{"network", "inventory", "users", "helpdesk", "dataguard"}
	dto.Status = "active"
	dto.LicenseKey = plain
	dto.KeyRevealable = true
	dto.LicenseKeyMasked = auth.MaskLicenseKey(auth.LicenseKeySuffix(plain))
	_ = s.Store.DB.QueryRow(ctx, `SELECT COUNT(*)::int FROM agents WHERE tenant_id=$1::uuid AND status<>'revoked' AND enrolled_at IS NOT NULL`, tenantID).Scan(&dto.AgentsUsed)
	return dto, plain, nil
}

func (s *Server) handleProductLicenseList(w http.ResponseWriter, r *http.Request) {
	// Ensure every tenant has a license row (lazy bootstrap).
	trows, err := s.Store.DB.Query(r.Context(), `SELECT id::text FROM tenants ORDER BY name`)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	var tids []string
	for trows.Next() {
		var id string
		if err := trows.Scan(&id); err != nil {
			trows.Close()
			s.internalErr(w, r, err)
			return
		}
		tids = append(tids, id)
	}
	trows.Close()
	for _, id := range tids {
		if _, _, err := s.ensureTenantLicense(r.Context(), id, 0); err != nil {
			s.internalErr(w, r, err)
			return
		}
	}
	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT l.id::text, l.tenant_id::text, COALESCE(t.name,''), COALESCE(t.slug,''),
		       l.license_key_suffix, (l.license_key_enc IS NOT NULL AND length(l.license_key_enc) > 0),
		       l.issued_to_name, l.issued_to_email, l.organization,
		       l.agent_seats, COALESCE(l.modules, '{}'::text[]), l.support_until::text, l.relay_quota_bytes, l.status, l.notes, l.created_at,
		       (SELECT COUNT(*)::int FROM agents a WHERE a.tenant_id=l.tenant_id AND a.status<>'revoked' AND a.enrolled_at IS NOT NULL)
		FROM tenant_licenses l
		JOIN tenants t ON t.id=l.tenant_id
		ORDER BY t.name`)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()
	out := []productLicenseDTO{}
	for rows.Next() {
		var d productLicenseDTO
		var suffix string
		if err := rows.Scan(&d.ID, &d.TenantID, &d.TenantName, &d.TenantSlug, &suffix, &d.KeyRevealable,
			&d.IssuedToName, &d.IssuedToEmail, &d.Organization, &d.AgentSeats, &d.Modules,
			&d.SupportUntil, &d.RelayQuotaBytes, &d.Status, &d.Notes, &d.CreatedAt, &d.AgentsUsed); err != nil {
			s.internalErr(w, r, err)
			return
		}
		d.LicenseKeyMasked = auth.MaskLicenseKey(suffix)
		if d.Modules == nil {
			d.Modules = []string{}
		}
		out = append(out, d)
	}
	writeJSON(w, 200, map[string]any{"items": out})
}

func (s *Server) handleProductLicenseGet(w http.ResponseWriter, r *http.Request) {
	tenantID := chi.URLParam(r, "id")
	if tenantID == "" {
		tenantID = strings.TrimSpace(r.URL.Query().Get("tenant_id"))
	}
	if tenantID == "" {
		writeErr(w, 400, "tenant_required", "Podaj tenant_id.")
		return
	}
	dto, _, err := s.ensureTenantLicense(r.Context(), tenantID, 0)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	writeJSON(w, 200, dto)
}

func (s *Server) handleAbout(w http.ResponseWriter, r *http.Request) {
	u := current(r).User
	about := map[string]any{
		"product":        "Ar-Net Control Panel",
		"server_version": s.Version,
		"license":        nil,
	}
	tenantID := strings.TrimSpace(u.TenantID)
	if q := strings.TrimSpace(r.URL.Query().Get("tenant_id")); q != "" && (u.Role == "admin" || u.Role == "operator") {
		tenantID = q
	}
	if tenantID != "" {
		dto, _, err := s.ensureTenantLicense(r.Context(), tenantID, 0)
		if err == nil {
			about["license"] = dto
		}
	} else if u.Role == "admin" || u.Role == "operator" {
		var used, seats int
		_ = s.Store.DB.QueryRow(r.Context(), `
			SELECT COALESCE((SELECT COUNT(*) FROM agents WHERE status<>'revoked' AND enrolled_at IS NOT NULL),0)::int,
			       COALESCE((SELECT SUM(agent_seats) FROM tenant_licenses WHERE status='active'),0)::int`).Scan(&used, &seats)
		about["agents_used"] = used
		about["agent_seats_total"] = seats
	}
	writeJSON(w, 200, about)
}

func (s *Server) handleProductLicenseUpsert(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TenantID      string   `json:"tenant_id"`
		IssuedToName  string   `json:"issued_to_name"`
		IssuedToEmail string   `json:"issued_to_email"`
		Organization  string   `json:"organization"`
		AgentSeats    *int     `json:"agent_seats"`
		Modules       []string `json:"modules"`
		SupportUntil  *string  `json:"support_until"`
		RelayQuotaGB  *float64 `json:"relay_quota_gb"`
		Status        string   `json:"status"`
		Notes         string   `json:"notes"`
		RotateKey     bool     `json:"rotate_key"`
		TOTPCode      string   `json:"totp_code"`
	}
	if !decode(w, r, &req) {
		return
	}
	req.TenantID = strings.TrimSpace(req.TenantID)
	if req.TenantID == "" {
		req.TenantID = chi.URLParam(r, "id")
	}
	if !reUUID.MatchString(req.TenantID) {
		writeErr(w, 400, "bad_tenant", "Wybierz klienta.")
		return
	}
	if !s.reauth(w, r, req.TOTPCode) {
		return
	}
	dto, _, err := s.ensureTenantLicense(r.Context(), req.TenantID, 0)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	seats := dto.AgentSeats
	if req.AgentSeats != nil && *req.AgentSeats >= 0 {
		seats = *req.AgentSeats
	}
	status := dto.Status
	if req.Status == "active" || req.Status == "suspended" || req.Status == "expired" {
		status = req.Status
	}
	modules := dto.Modules
	if req.Modules != nil {
		modules = normalizeProductModules(req.Modules)
	}
	org := dto.Organization
	if strings.TrimSpace(req.Organization) != "" {
		org = strings.TrimSpace(req.Organization)
	}
	name := dto.IssuedToName
	if strings.TrimSpace(req.IssuedToName) != "" {
		name = strings.TrimSpace(req.IssuedToName)
	}
	email := dto.IssuedToEmail
	if strings.TrimSpace(req.IssuedToEmail) != "" {
		email = strings.TrimSpace(req.IssuedToEmail)
	}
	notes := dto.Notes
	if req.Notes != "" {
		notes = req.Notes
	}
	var support any
	if req.SupportUntil != nil && strings.TrimSpace(*req.SupportUntil) != "" {
		support = strings.TrimSpace(*req.SupportUntil)
	}
	relay := dto.RelayQuotaBytes
	if req.RelayQuotaGB != nil && *req.RelayQuotaGB >= 0 {
		relay = int64(*req.RelayQuotaGB * 1024 * 1024 * 1024)
	}
	var newPlain string
	err = s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		if req.RotateKey {
			newPlain = auth.GenerateLicenseKey()
			enc, sealErr := s.sealLicenseKey(req.TenantID, newPlain)
			if sealErr != nil {
				return audit.Entry{}, sealErr
			}
			if _, err := tx.Exec(r.Context(), `
				UPDATE tenant_licenses SET license_key_hash=$2, license_key_suffix=$3, license_key_enc=$4, updated_at=now()
				WHERE tenant_id=$1::uuid`, req.TenantID, auth.HashToken(newPlain), auth.LicenseKeySuffix(newPlain), enc); err != nil {
				return audit.Entry{}, err
			}
		}
		_, err := tx.Exec(r.Context(), `
			UPDATE tenant_licenses SET
			  issued_to_name=$2, issued_to_email=$3, organization=$4, agent_seats=$5, modules=$6,
			  support_until=COALESCE($7::date, support_until), relay_quota_bytes=$8, status=$9, notes=$10, updated_at=now()
			WHERE tenant_id=$1::uuid`,
			req.TenantID, name, email, org, seats, modules, support, relay, status, notes)
		return audit.Entry{Action: "tenant_license.upsert", ObjectType: "tenant", ObjectID: req.TenantID,
			Details: map[string]any{"seats": seats, "rotate_key": req.RotateKey, "status": status}}, err
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	dto, _, _ = s.ensureTenantLicense(r.Context(), req.TenantID, 0)
	if newPlain != "" {
		dto.LicenseKey = newPlain
		dto.KeyRevealable = true
	}
	writeJSON(w, 200, dto)
}

func (s *Server) handleProductLicenseReveal(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TOTPCode string `json:"totp_code"`
	}
	if r.Body != nil && r.ContentLength != 0 {
		if !decode(w, r, &req) {
			return
		}
	}
	if !s.reauth(w, r, req.TOTPCode) {
		return
	}
	tenantID := chi.URLParam(r, "id")
	if !reUUID.MatchString(tenantID) {
		writeErr(w, 400, "bad_tenant", "Wybierz klienta.")
		return
	}
	var enc []byte
	var suffix string
	err := s.Store.DB.QueryRow(r.Context(), `
		SELECT license_key_enc, license_key_suffix FROM tenant_licenses WHERE tenant_id=$1::uuid`, tenantID).Scan(&enc, &suffix)
	if errors.Is(err, pgx.ErrNoRows) {
		writeErr(w, 404, "not_found", "Brak licencji dla klienta.")
		return
	}
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	if len(enc) == 0 {
		writeErr(w, 409, "key_not_stored", "Klucz został wydany przed włączeniem podglądu. Użyj „Edytuj → Wygeneruj nowy klucz”, aby móc go ponownie podglądać.")
		return
	}
	plain, err := s.openLicenseKey(tenantID, enc)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	_ = s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		return audit.Entry{Action: "tenant_license.reveal", ObjectType: "tenant", ObjectID: tenantID,
			Details: map[string]any{"suffix": auth.LicenseKeySuffix(plain)}}, nil
	})
	writeJSON(w, 200, map[string]any{
		"tenant_id":          tenantID,
		"license_key":        plain,
		"license_key_masked": auth.MaskLicenseKey(suffix),
	})
}

func (s *Server) handleClientInstallerBundle(w http.ResponseWriter, r *http.Request) {
	tenantID := chi.URLParam(r, "id")
	if !reUUID.MatchString(tenantID) {
		writeErr(w, 400, "bad_tenant", "Nieprawidłowy klient.")
		return
	}
	dto, plain, err := s.ensureTenantLicense(r.Context(), tenantID, 0)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	pub := strings.TrimRight(s.Cfg.PublicURL, "/")
	if pub == "" {
		pub = "https://" + r.Host
	}
	agentURL := pub
	if strings.HasPrefix(agentURL, "https://") && !strings.Contains(agentURL, ":8443") {
		// Agent mTLS listener is typically :8443; strip default https path host and append.
		host := strings.TrimPrefix(agentURL, "https://")
		host = strings.Split(host, "/")[0]
		host = strings.Split(host, ":")[0]
		agentURL = "https://" + host + ":8443"
	}
	keyPlaceholder := plain
	keyFresh := plain != ""
	if keyPlaceholder == "" {
		keyPlaceholder = "AR-XXXXX-XXXXX-XXXXX-" + strings.TrimPrefix(dto.LicenseKeyMasked, "XXXXXX-XXXXX-XXXXX-")
	}
	cfg := map[string]any{
		"server_url":  agentURL,
		"license_key": keyPlaceholder,
		"tenant":      dto.TenantSlug,
	}
	note := "Użyj „Podgląd klucza”, aby zobaczyć pełny AR-… (wymaga sesji admina)."
	if !dto.KeyRevealable && !keyFresh {
		note = "Klucz wydany przed podglądem — rotate w Edytuj, aby zapisać kopię do podglądu."
	}
	writeJSON(w, 200, map[string]any{
		"tenant_id":    dto.TenantID,
		"tenant_slug":  dto.TenantSlug,
		"license":      dto,
		"agent_json":   cfg,
		"key_fresh":    keyFresh,
		"msi_command":  "msiexec /i ArNetAgent-latest-x64.msi /qn SERVER_URL=" + agentURL + " LICENSE_KEY=" + keyPlaceholder,
		"powershell":   "powershell -ExecutionPolicy Bypass -File .\\Install-ArNetAgent.ps1 -ServerUrl " + agentURL + " -LicenseKey " + keyPlaceholder,
		"package_hint": "Pobierz bazowy ZIP/MSI z panelu, zainstaluj z LICENSE_KEY tego klienta — host automatycznie trafia do tenanta.",
		"download_zip": "/api/v1/agent-packages/ArNetAgent-latest-win-x64.zip",
		"download_msi": "/api/v1/agent-packages/ArNetAgent-latest-x64.msi",
		"note":         note,
	})
}

func normalizeProductModules(in []string) []string {
	allowed := map[string]bool{"network": true, "inventory": true, "users": true, "helpdesk": true, "dataguard": true}
	seen := map[string]bool{}
	out := []string{}
	for _, m := range in {
		m = strings.ToLower(strings.TrimSpace(m))
		if allowed[m] && !seen[m] {
			seen[m] = true
			out = append(out, m)
		}
	}
	if len(out) == 0 {
		return []string{"network", "inventory", "users", "helpdesk", "dataguard"}
	}
	return out
}
