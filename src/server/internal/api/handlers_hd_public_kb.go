package api

import (
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
)

// handleHDPublicKBList returns published KB articles for the public knowledge portal.
// Optional ?tenant_id= scopes to a client; ?q= searches title/body/tags.
func (s *Server) handleHDPublicKBList(w http.ResponseWriter, r *http.Request) {
	tid := strings.TrimSpace(r.URL.Query().Get("tenant_id"))
	if tid != "" && !reUUID.MatchString(tid) {
		writeErr(w, 400, "bad_tenant", "Nieprawidłowy identyfikator klienta.")
		return
	}
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	args := []any{tid}
	// Global (NULL tenant) templates always visible; optional tenant_id narrows + keeps globals.
	where := "published = true AND ($1='' OR tenant_id IS NULL OR tenant_id=$1::uuid)"
	if q != "" {
		args = append(args, q)
		n := len(args)
		where += ` AND (title ILIKE '%'||$` + itoa(n) + `||'%'
			OR body_md ILIKE '%'||$` + itoa(n) + `||'%'
			OR EXISTS (SELECT 1 FROM unnest(COALESCE(tags, ARRAY[]::text[])) t WHERE t ILIKE '%'||$` + itoa(n) + `||'%'))`
	}
	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT id::text, COALESCE(tenant_id::text,''), title, tags, updated_at
		FROM hd_kb_articles WHERE `+where+`
		ORDER BY updated_at DESC LIMIT 100`, args...)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()
	var list []map[string]any
	for rows.Next() {
		var id, ten, title string
		var tags []string
		var updated time.Time
		if err := rows.Scan(&id, &ten, &title, &tags, &updated); err != nil {
			s.internalErr(w, r, err)
			return
		}
		list = append(list, map[string]any{
			"id": id, "tenant_id": ten, "title": title, "tags": tags, "updated_at": updated,
		})
	}
	writeJSON(w, 200, map[string]any{"articles": nz(list), "q": q})
}

// handleHDPublicKBGet returns one published KB article (Markdown body).
func (s *Server) handleHDPublicKBGet(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if !reUUID.MatchString(id) {
		writeErr(w, 404, "not_found", "Nie znaleziono artykułu.")
		return
	}
	var artID, tenID, title, bodyMD string
	var tags []string
	var updated time.Time
	err := s.Store.DB.QueryRow(r.Context(), `
		SELECT id::text, COALESCE(tenant_id::text,''), title, body_md, tags, updated_at
		FROM hd_kb_articles WHERE id=$1::uuid AND published=true`, id,
	).Scan(&artID, &tenID, &title, &bodyMD, &tags, &updated)
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{
		"id": artID, "tenant_id": tenID, "title": title, "body_md": bodyMD,
		"tags": tags, "updated_at": updated, "published": true,
	})
}
