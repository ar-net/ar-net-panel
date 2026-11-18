package api

import (
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/ar-net/ar-net-panel/server/internal/audit"
)

type agentPackageInfo struct {
	Name      string    `json:"name"`
	Size      int64     `json:"size"`
	Modified  time.Time `json:"modified_at"`
	HasCA     bool      `json:"has_ca_in_zip"` // informacyjnie — instalator oczekuje CA w paczce
	Download  string    `json:"download_url"`
	CAURL     string    `json:"ca_url,omitempty"`
	ServerPin string    `json:"server_pin,omitempty"`
}

func (s *Server) agentDistDir() string {
	if s.Cfg != nil && s.Cfg.AgentDistDir != "" {
		return s.Cfg.AgentDistDir
	}
	return "/opt/arnet/downloads"
}

func (s *Server) listAgentZips() ([]agentPackageInfo, error) {
	dir := s.agentDistDir()
	ents, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var out []agentPackageInfo
	for _, e := range ents {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if !strings.HasPrefix(name, "ArNetAgent-") || !strings.HasSuffix(name, "-win-x64.zip") {
			continue
		}
		if strings.Contains(name, "..") || strings.ContainsAny(name, `/\`) {
			continue
		}
		fi, err := e.Info()
		if err != nil {
			continue
		}
		info := agentPackageInfo{
			Name:     name,
			Size:     fi.Size(),
			Modified: fi.ModTime().UTC(),
			HasCA:    true, // paczki z install.sh zawsze mają CA; nie otwieramy ZIP przy liście
			Download: "/api/v1/agent-packages/" + name,
		}
		if s.Cfg != nil && s.Cfg.AgentServerPin != "" {
			info.ServerPin = s.Cfg.AgentServerPin
		}
		if s.caddyRootExists() {
			info.CAURL = "/api/v1/agent-packages/caddy-local-root.crt"
		}
		out = append(out, info)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Modified.Equal(out[j].Modified) {
			return out[i].Name > out[j].Name
		}
		return out[i].Modified.After(out[j].Modified)
	})
	return out, nil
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
	list, err := s.listAgentZips()
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{
		"items":      nz(list),
		"server_pin": s.Cfg.AgentServerPin,
		"ca_available": s.caddyRootExists(),
		"ca_url":     map[bool]string{true: "/api/v1/agent-packages/caddy-local-root.crt"}[s.caddyRootExists()],
		"note":       "Paczka win-x64 zawiera Install-ArNetAgent.ps1 oraz caddy-local-root.crt (TLS internal). Pobieranie wymaga zalogowania.",
	})
}

func (s *Server) handleAgentPackageDownload(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimSpace(chi.URLParam(r, "name"))
	if name == "caddy-local-root.crt" || name == "ca" {
		s.serveCaddyRoot(w, r)
		return
	}
	if name == "latest" {
		list, err := s.listAgentZips()
		if err != nil {
			s.internalErr(w, r, err)
			return
		}
		if len(list) == 0 {
			writeErr(w, 404, "not_found", "Brak paczki agenta na serwerze. Uruchom ponownie install.sh (katalog /opt/arnet/downloads).")
			return
		}
		name = list[0].Name
	}
	if !strings.HasPrefix(name, "ArNetAgent-") || !strings.HasSuffix(name, "-win-x64.zip") || strings.Contains(name, "..") || strings.ContainsAny(name, `/\`) {
		writeErr(w, 400, "bad_name", "Nieprawidłowa nazwa paczki.")
		return
	}
	dir := filepath.Clean(s.agentDistDir())
	path := filepath.Clean(filepath.Join(dir, name))
	if path != filepath.Join(dir, filepath.Base(name)) {
		writeErr(w, 400, "bad_name", "Nieprawidłowa ścieżka.")
		return
	}
	fi, err := os.Stat(path)
	if err != nil || fi.IsDir() {
		writeErr(w, 404, "not_found", "Nie znaleziono paczki agenta.")
		return
	}
	_ = s.Audit.Record(r.Context(), audit.Entry{
		ActorType: "user", ActorID: current(r).User.ID, IP: clientIP(r),
		Action: "agent_package.download", ObjectType: "agent_package", ObjectID: name, Result: "ok",
		Details: map[string]any{"size": fi.Size()},
	})
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	http.ServeFile(w, r, path)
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
