package api

import (
	"io/fs"
	"net/http"
	"path"
	"strings"
)

// spa serves embedded static assets; unknown paths fall back to index.html.
func (s *Server) spa() http.Handler {
	fileServer := http.FileServer(http.FS(s.Static))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeErr(w, 405, "method_not_allowed", "Metoda niedozwolona.")
			return
		}
		p := strings.TrimPrefix(path.Clean("/"+r.URL.Path), "/")
		if p == "" {
			p = "index.html"
		}
		// Pretty public docs URLs (no login) — map to static HTML.
		switch p {
		case "dokumentacja", "dokumentacja/":
			p = "dokumentacja.html"
		case "changelog", "changelog/":
			p = "changelog.html"
		}
		if st, err := fs.Stat(s.Static, p); err != nil || st.IsDir() {
			r2 := r.Clone(r.Context())
			r2.URL.Path = "/"
			w.Header().Set("Cache-Control", "no-cache")
			fileServer.ServeHTTP(w, r2)
			return
		}
		if strings.HasPrefix(p, "fonts/") {
			w.Header().Set("Cache-Control", "public, max-age=604800, immutable")
		} else {
			w.Header().Set("Cache-Control", "no-cache")
		}
		// Rewrite path so FileServer opens the resolved file (e.g. /dokumentacja → dokumentacja.html).
		// Do NOT serve the SPA shell as "/index.html" — net/http.FileServer redirects that to "./"
		// and browsers loop forever on GET /.
		servePath := "/" + p
		if p == "index.html" {
			servePath = "/"
		}
		rServe := r.Clone(r.Context())
		rServe.URL.Path = servePath
		fileServer.ServeHTTP(w, rServe)
	})
}
