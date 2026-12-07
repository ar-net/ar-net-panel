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
	catID := strings.TrimSpace(r.URL.Query().Get("category_id"))
	args := []any{tid}
	// Global (NULL tenant) templates always visible; optional tenant_id narrows + keeps globals.
	where := "a.published = true AND ($1='' OR a.tenant_id IS NULL OR a.tenant_id=$1::uuid)"
	if catID != "" && reUUID.MatchString(catID) {
		args = append(args, catID)
		where += ` AND a.category_id=$` + itoa(len(args)) + `::uuid`
	}
	if q != "" {
		args = append(args, q)
		n := len(args)
		where += ` AND (a.title ILIKE '%'||$` + itoa(n) + `||'%'
			OR a.body_md ILIKE '%'||$` + itoa(n) + `||'%'
			OR EXISTS (SELECT 1 FROM unnest(COALESCE(a.tags, ARRAY[]::text[])) t WHERE t ILIKE '%'||$` + itoa(n) + `||'%'))`
	}
	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT a.id::text, COALESCE(a.tenant_id::text,''), a.title, a.tags,
		       COALESCE(a.category_id::text,''), COALESCE(c.name,''), a.updated_at,
		       COALESCE((SELECT COUNT(*) FROM hd_kb_ratings r WHERE r.article_id=a.id AND r.helpful),0),
		       COALESCE((SELECT COUNT(*) FROM hd_kb_ratings r WHERE r.article_id=a.id AND NOT r.helpful),0)
		FROM hd_kb_articles a
		LEFT JOIN hd_kb_categories c ON c.id=a.category_id
		WHERE `+where+`
		ORDER BY a.updated_at DESC LIMIT 100`, args...)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()
	var list []map[string]any
	for rows.Next() {
		var id, ten, title, cat, catName string
		var tags []string
		var updated time.Time
		var yes, no int
		if err := rows.Scan(&id, &ten, &title, &tags, &cat, &catName, &updated, &yes, &no); err != nil {
			s.internalErr(w, r, err)
			return
		}
		list = append(list, map[string]any{
			"id": id, "tenant_id": ten, "title": title, "tags": tags,
			"category_id": cat, "category_name": catName, "updated_at": updated,
			"helpful_yes": yes, "helpful_no": no,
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
	var artID, tenID, title, bodyMD, cat, catName string
	var tags []string
	var updated time.Time
	err := s.Store.DB.QueryRow(r.Context(), `
		SELECT a.id::text, COALESCE(a.tenant_id::text,''), a.title, a.body_md, a.tags,
		       COALESCE(a.category_id::text,''), COALESCE(c.name,''), a.updated_at
		FROM hd_kb_articles a
		LEFT JOIN hd_kb_categories c ON c.id=a.category_id
		WHERE a.id=$1::uuid AND a.published=true`, id,
	).Scan(&artID, &tenID, &title, &bodyMD, &tags, &cat, &catName, &updated)
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	yes, no := s.kbRatingCounts(r, artID)
	writeJSON(w, 200, map[string]any{
		"id": artID, "tenant_id": tenID, "title": title, "body_md": bodyMD,
		"tags": tags, "category_id": cat, "category_name": catName,
		"helpful_yes": yes, "helpful_no": no,
		"updated_at": updated, "published": true,
	})
}
