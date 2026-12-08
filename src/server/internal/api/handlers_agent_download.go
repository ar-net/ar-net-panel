package api

import (
	"net/http"
	"os"
	"strings"

	"github.com/go-chi/chi/v5"

	"github.com/ar-net/ar-net-panel/server/internal/agentpkg"
	"github.com/ar-net/ar-net-panel/server/internal/audit"
)

func (s *Server) agentDistDir() string {
	if s.Cfg != nil && s.Cfg.AgentDistDir != "" {
		return s.Cfg.AgentDistDir
	}
	return "/opt/arnet/downloads"
}

func (s *Server) caddyRootExists() bool {
	p := ""
	if s.Cfg != nil {
		p = s.Cfg.CaddyRootCrt
	}
	if p == "" {
		p = "/opt/arnet/caddy-local-root.crt"
	}
	st, err := os.Stat(p)
	return err == nil && !st.IsDir() && st.Size() > 0
}

func (s *Server) handleAgentPackages(w http.ResponseWriter, r *http.Request) {
	list, err := agentpkg.List(s.agentDistDir())
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	items := make([]map[string]any, 0, len(list))
	for _, p := range list {
		item := map[string]any{
			"name":         p.Name,
			"version":      p.Version,
			"kind":         p.Kind,
			"size":         p.Size,
			"sha256":       p.SHA256,
			"modified_at":  p.Modified,
			"has_ca":       true,
			"download_url": "/api/v1/agent-packages/" + p.Name,
		}
		if s.Cfg != nil && s.Cfg.AgentServerPin != "" {
			item["server_pin"] = s.Cfg.AgentServerPin
		}
		if s.caddyRootExists() {
			item["ca_url"] = "/api/v1/agent-packages/caddy-local-root.crt"
		}
		items = append(items, item)
	}
	writeJSON(w, 200, map[string]any{
		"items":        items,
		"server_pin":   s.Cfg.AgentServerPin,
		"ca_available": s.caddyRootExists(),
		"ca_url":       map[bool]string{true: "/api/v1/agent-packages/caddy-local-root.crt"}[s.caddyRootExists()],
		"note":         "ZIP: Install-ArNetAgent.ps1 + caddy-local-root.crt. MSI: instalacja do Program Files\\ArNet\\Agent z osadzonym CA (SERVER_URL, ENROLL_TOKEN, …). OTA używa tylko ZIP.",
	})
}

func (s *Server) handleAgentPackageDownload(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimSpace(chi.URLParam(r, "name"))
	if name == "caddy-local-root.crt" || name == "ca" {
		s.serveCaddyRoot(w, r)
		return
	}
	info, err := agentpkg.Resolve(s.agentDistDir(), name)
	if err != nil || info == nil {
		if name == "latest" {
			writeErr(w, 404, "not_found", "Brak paczki agenta na serwerze. Uruchom ponownie install.sh (katalog /opt/arnet/downloads).")
			return
		}
		writeErr(w, 404, "not_found", "Nie znaleziono paczki agenta.")
		return
	}
	_ = s.Audit.Record(r.Context(), audit.Entry{
		ActorType: "user", ActorID: current(r).User.ID, IP: clientIP(r),
		Action: "agent_package.download", ObjectType: "agent_package", ObjectID: info.Name, Result: "ok",
		Details: map[string]any{"size": info.Size, "sha256": info.SHA256, "version": info.Version, "kind": info.Kind},
	})
	ct := "application/octet-stream"
	switch info.Kind {
	case agentpkg.KindZip:
		ct = "application/zip"
	case agentpkg.KindMsi, agentpkg.KindScanMsi:
		ct = "application/x-msi"
	}
	w.Header().Set("Content-Type", ct)
	w.Header().Set("Content-Disposition", `attachment; filename="`+info.Name+`"`)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-ArNet-Package-SHA256", info.SHA256)
	w.Header().Set("X-ArNet-Package-Version", info.Version)
	w.Header().Set("X-ArNet-Package-Kind", info.Kind)
	w.Header().Set("Cache-Control", "no-store")
	http.ServeFile(w, r, info.Path)
}

func (s *Server) serveCaddyRoot(w http.ResponseWriter, r *http.Request) {
	p := "/opt/arnet/caddy-local-root.crt"
	if s.Cfg != nil && s.Cfg.CaddyRootCrt != "" {
		p = s.Cfg.CaddyRootCrt
	}
	if _, err := os.Stat(p); err != nil {
		writeErr(w, 404, "not_found", "Brak caddy-local-root.crt (TLS internal nieaktywny lub plik nie wyeksportowany).")
		return
	}
	_ = s.Audit.Record(r.Context(), audit.Entry{
		ActorType: "user", ActorID: current(r).User.ID, IP: clientIP(r),
		Action: "agent_package.download_ca", ObjectType: "tls_ca", ObjectID: "caddy-local-root", Result: "ok",
	})
	w.Header().Set("Content-Type", "application/x-x509-ca-cert")
	w.Header().Set("Content-Disposition", `attachment; filename="caddy-local-root.crt"`)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	http.ServeFile(w, r, p)
}
