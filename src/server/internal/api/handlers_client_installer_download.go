package api

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"

	"github.com/ar-net/ar-net-panel/server/internal/agentpkg"
	"github.com/ar-net/ar-net-panel/server/internal/audit"
	"github.com/ar-net/ar-net-panel/server/internal/auth"
)

// agentURLForTenant returns the agent mTLS URL (:9443) derived from PublicURL / request host.
func (s *Server) agentURLForTenant(r *http.Request) string {
	pub := ""
	if s.Cfg != nil {
		pub = strings.TrimRight(s.Cfg.PublicURL, "/")
	}
	if pub == "" {
		pub = "https://" + r.Host
	}
	agentURL := pub
	hasAgentPort := strings.Contains(agentURL, ":9443") || strings.Contains(agentURL, ":8443")
	if strings.HasPrefix(agentURL, "https://") && !hasAgentPort {
		host := strings.TrimPrefix(agentURL, "https://")
		host = strings.Split(host, "/")[0]
		host = strings.Split(host, ":")[0]
		agentURL = "https://" + host + ":9443"
	}
	return agentURL
}

// openTenantLicensePlain returns the revealable product key or empty when not stored.
func (s *Server) openTenantLicensePlain(r *http.Request, tenantID string) (plain string, dto productLicenseDTO, err error) {
	dto, _, err = s.ensureTenantLicense(r.Context(), tenantID, 0)
	if err != nil {
		return "", dto, err
	}
	var enc []byte
	err = s.Store.DB.QueryRow(r.Context(), `
		SELECT license_key_enc FROM tenant_licenses WHERE tenant_id=$1::uuid`, tenantID).Scan(&enc)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", dto, err
	}
	if err != nil {
		return "", dto, err
	}
	if len(enc) == 0 {
		return "", dto, nil
	}
	plain, err = s.openLicenseKey(tenantID, enc)
	if err != nil {
		return "", dto, err
	}
	return plain, dto, nil
}

func (s *Server) personalizeInputForClient(r *http.Request, tenantID string) (agentpkg.PersonalizeInput, productLicenseDTO, error) {
	plain, dto, err := s.openTenantLicensePlain(r, tenantID)
	if err != nil {
		return agentpkg.PersonalizeInput{}, dto, err
	}
	if plain == "" {
		return agentpkg.PersonalizeInput{}, dto, errKeyNotStored
	}
	pin := ""
	if s.Cfg != nil {
		pin = s.Cfg.AgentServerPin
	}
	return agentpkg.PersonalizeInput{
		ServerURL:  s.agentURLForTenant(r),
		LicenseKey: plain,
		ServerPin:  pin,
		TenantSlug: dto.TenantSlug,
		TenantName: dto.TenantName,
	}, dto, nil
}

var errKeyNotStored = errors.New("license key not revealable")

func (s *Server) handleClientInstallerBundle(w http.ResponseWriter, r *http.Request) {
	tenantID := chi.URLParam(r, "id")
	if !reUUID.MatchString(tenantID) {
		writeErr(w, 400, "bad_tenant", "Nieprawidłowy klient.")
		return
	}
	dto, _, err := s.ensureTenantLicense(r.Context(), tenantID, 0)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	// Bundle JSON never returns the raw AR-… key (use reveal / download package instead).
	canPersonalize := dto.KeyRevealable
	agentURL := s.agentURLForTenant(r)
	cfg := map[string]any{
		"server_url":  agentURL,
		"license_key": dto.LicenseKeyMasked,
		"tenant":      dto.TenantSlug,
	}
	if s.Cfg != nil && s.Cfg.AgentServerPin != "" {
		cfg["server_pin"] = s.Cfg.AgentServerPin
	}
	note := "Paczki MSI/ZIP poniżej mają już wbudowany server_url i license_key tego klienta."
	if !canPersonalize {
		note = "Klucz wydany przed podglądem — rotate w Edytuj, aby zapisać kopię; bez tego nie da się zbudować spersonalizowanej paczki."
	}
	base := "/api/v1/clients/" + tenantID
	scanAvail := false
	if p, err := agentpkg.LatestScanServerMsi(s.agentDistDir()); err == nil && p != nil {
		scanAvail = true
	}
	writeJSON(w, 200, map[string]any{
		"tenant_id":            dto.TenantID,
		"tenant_slug":          dto.TenantSlug,
		"license":              dto,
		"agent_json":           cfg,
		"key_fresh":            false,
		"personalized":         canPersonalize,
		"msi_command":          "msiexec /i " + agentpkg.ClientPackageName(agentpkg.KindMsi, "latest", dto.TenantSlug) + " /qn",
		"scan_msi_command":     "msiexec /i " + agentpkg.ClientPackageName(agentpkg.KindScanMsi, "latest", dto.TenantSlug) + " /qn",
		"powershell":           "powershell -ExecutionPolicy Bypass -File .\\Install-Client.cmd",
		"package_hint":         "Pobierz spersonalizowany MSI lub ZIP — parametry podłączenia są już w pliku (nie trzeba podawać LICENSE_KEY ręcznie).",
		"download_zip":         base + "/agent-installer.zip",
		"download_msi":         base + "/agent-installer.msi",
		"download_scan_msi":    base + "/scan-server-installer.msi",
		"scan_server_available": scanAvail,
		"download_generic_zip": "/api/v1/agent-packages/ArNetAgent-latest-win-x64.zip",
		"download_generic_msi": "/api/v1/agent-packages/ArNetAgent-latest-x64.msi",
		"download_generic_scan_msi": "/api/v1/agent-packages/latest.scan.msi",
		"note":                 note,
	})
}

func (s *Server) handleClientInstallerDownloadZIP(w http.ResponseWriter, r *http.Request) {
	s.serveClientInstaller(w, r, agentpkg.KindZip)
}

func (s *Server) handleClientInstallerDownloadMSI(w http.ResponseWriter, r *http.Request) {
	s.serveClientInstaller(w, r, agentpkg.KindMsi)
}

func (s *Server) handleClientInstallerDownloadScanMSI(w http.ResponseWriter, r *http.Request) {
	s.serveClientInstaller(w, r, agentpkg.KindScanMsi)
}

func (s *Server) clientPackageCacheDir(tenantID string) string {
	root := "/var/lib/arnet/uploads"
	if s.Cfg != nil && strings.TrimSpace(s.Cfg.UploadDir) != "" {
		root = s.Cfg.UploadDir
	}
	return filepath.Join(root, "client-packages", tenantID)
}

func clientPackageCacheKey(in agentpkg.PersonalizeInput, kind, version string) string {
	sum := sha256.Sum256([]byte(strings.Join([]string{
		kind, version, in.ServerURL, in.LicenseKey, in.ServerPin, in.TenantSlug, in.AgentRole,
	}, "\x1e")))
	return hex.EncodeToString(sum[:8])
}

func (s *Server) serveClientInstaller(w http.ResponseWriter, r *http.Request, kind string) {
	tenantID := chi.URLParam(r, "id")
	if !reUUID.MatchString(tenantID) {
		writeErr(w, 400, "bad_tenant", "Nieprawidłowy klient.")
		return
	}
	in, dto, err := s.personalizeInputForClient(r, tenantID)
	if errors.Is(err, errKeyNotStored) {
		writeErr(w, 409, "key_not_stored", "Brak kopii klucza do spersonalizowanej paczki. Edytuj licencję → Wygeneruj nowy klucz.")
		return
	}
	if err != nil {
		s.internalErr(w, r, err)
		return
	}

	var (
		filename string
		ctype    string
		fallback bool
		version  string
		basePath string
		baseName string
	)

	switch kind {
	case agentpkg.KindZip:
		base, err := agentpkg.Latest(s.agentDistDir())
		if err != nil || base == nil {
			writeErr(w, 404, "not_found", "Brak bazowego ZIP agenta na serwerze (/opt/arnet/downloads).")
			return
		}
		version = base.Version
		basePath = base.Path
		filename = agentpkg.ClientPackageName(agentpkg.KindZip, version, dto.TenantSlug)
		ctype = "application/zip"
	case agentpkg.KindMsi:
		base, err := agentpkg.LatestMsi(s.agentDistDir())
		if err != nil || base == nil {
			writeErr(w, 404, "not_found", "Brak bazowego MSI agenta na serwerze (/opt/arnet/downloads).")
			return
		}
		version = base.Version
		basePath = base.Path
		baseName = base.Name
		filename = agentpkg.ClientPackageName(agentpkg.KindMsi, version, dto.TenantSlug)
		ctype = "application/x-msi"
	case agentpkg.KindScanMsi:
		in.AgentRole = "scan_server"
		base, err := agentpkg.LatestScanServerMsi(s.agentDistDir())
		if err != nil || base == nil {
			writeErr(w, 404, "not_found", "Brak bazowego MSI Scan Server na serwerze (/opt/arnet/downloads). Zbuduj ArNetScanServer-…-x64.msi.")
			return
		}
		version = base.Version
		basePath = base.Path
		baseName = base.Name
		filename = agentpkg.ClientPackageName(agentpkg.KindScanMsi, version, dto.TenantSlug)
		ctype = "application/x-msi"
	default:
		writeErr(w, 400, "bad_kind", "Nieobsługiwany format.")
		return
	}

	cacheDir := s.clientPackageCacheDir(tenantID)
	if err := os.MkdirAll(cacheDir, 0o750); err != nil {
		s.internalErr(w, r, err)
		return
	}
	cacheKey := clientPackageCacheKey(in, kind, version)
	cachePath := filepath.Join(cacheDir, cacheKey+"-"+filename)

	st, err := os.Stat(cachePath)
	needBuild := err != nil || !st.Mode().IsRegular() || st.Size() == 0
	if !needBuild {
		if bst, berr := os.Stat(basePath); berr == nil && bst.ModTime().After(st.ModTime()) {
			needBuild = true
		}
	}

	if needBuild {
		switch kind {
		case agentpkg.KindZip:
			if err := agentpkg.PersonalizeZIPFile(basePath, cachePath, in); err != nil {
				s.internalErr(w, r, err)
				return
			}
		case agentpkg.KindMsi, agentpkg.KindScanMsi:
			if err := agentpkg.PatchMSIFile(basePath, cachePath, in); err != nil {
				// Legacy MSI without LICENSE_KEY placeholder → ZIP with msiexec.cmd
				fallback = true
				filename = strings.TrimSuffix(agentpkg.ClientPackageName(kind, version, dto.TenantSlug), ".msi") + "-msi.zip"
				ctype = "application/zip"
				cachePath = filepath.Join(cacheDir, cacheKey+"-"+filename)
				if err2 := agentpkg.MSIFallbackZIPFile(basePath, cachePath, in, baseName); err2 != nil {
					s.internalErr(w, r, err2)
					return
				}
			}
		}
		st, err = os.Stat(cachePath)
		if err != nil {
			s.internalErr(w, r, err)
			return
		}
	}

	_ = s.Audit.Record(r.Context(), audit.Entry{
		ActorType: "user", ActorID: current(r).User.ID, IP: clientIP(r),
		Action: "agent_package.client_download", ObjectType: "tenant", ObjectID: tenantID, Result: "ok",
		Details: map[string]any{
			"kind": kind, "version": version, "filename": filename,
			"fallback_zip": fallback, "slug": dto.TenantSlug,
			"license_suffix": auth.LicenseKeySuffix(in.LicenseKey),
			"size":           st.Size(),
			"cached":        !needBuild,
		},
	})

	w.Header().Set("Content-Type", ctype)
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filename))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-ArNet-Package-Kind", kind)
	w.Header().Set("X-ArNet-Package-Version", version)
	w.Header().Set("X-ArNet-Package-Personalized", "1")
	if fallback {
		w.Header().Set("X-ArNet-Package-Fallback", "msi-cmd-zip")
	}
	w.Header().Set("Cache-Control", "no-store")
	// ServeFile uses Content-Length + Range from the on-disk cache — no RAM copy of the archive.
	http.ServeFile(w, r, cachePath)
}
