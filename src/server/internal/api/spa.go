package api

import (
	"io/fs"
	"net/http"
	"path"
	"regexp"
	"strings"
)

var (
	reAppCSS = regexp.MustCompile(`href="/app\.css(?:\?[^"]*)?"`)
	reAppJS  = regexp.MustCompile(`src="/app\.js(?:\?[^"]*)?"`)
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
		case "sygnalista", "sygnalista/", "whistleblower", "whistleblower/":
			p = "sygnalista.html"
		case "baza-wiedzy", "baza-wiedzy/", "kb", "kb/":
			p = "baza-wiedzy.html"
		}
		if st, err := fs.Stat(s.Static, p); err != nil || st.IsDir() {
			r2 := r.Clone(r.Context())
			r2.URL.Path = "/"
			w.Header().Set("Cache-Control", "no-cache")
			fileServer.ServeHTTP(w, r2)
			return
		}
		// index.html: bust app.js/css cache with panel version query.
		if p == "index.html" {
			raw, err := fs.ReadFile(s.Static, "index.html")
			if err != nil {
				writeErr(w, 500, "spa_read", "Nie można wczytać panelu.")
				return
			}
			ver := strings.TrimSpace(s.Version)
			if ver == "" {
				ver = "dev"
			}
			html := string(raw)
			html = reAppCSS.ReplaceAllString(html, `href="/app.css?v=`+ver+`"`)
			html = reAppJS.ReplaceAllString(html, `src="/app.js?v=`+ver+`"`)
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Cache-Control", "no-cache")
			w.WriteHeader(200)
			_, _ = w.Write([]byte(html))
			return
		}
		if strings.HasPrefix(p, "fonts/") {
			w.Header().Set("Cache-Control", "public, max-age=604800, immutable")
		} else if (p == "app.js" || p == "app.css") && r.URL.Query().Get("v") != "" {
			// Versioned URL from index — safe to cache until next deploy.
			w.Header().Set("Cache-Control", "public, max-age=86400, immutable")
		} else {
			w.Header().Set("Cache-Control", "no-cache")
		}
		// Rewrite path so FileServer opens the resolved file (e.g. /dokumentacja → dokumentacja.html).
		// Do NOT serve the SPA shell as "/index.html" — net/http.FileServer redirects that to "./"
		// and browsers loop forever on GET /.
		servePath := "/" + p
		rServe := r.Clone(r.Context())
		rServe.URL.Path = servePath
		fileServer.ServeHTTP(w, rServe)
	})
}
