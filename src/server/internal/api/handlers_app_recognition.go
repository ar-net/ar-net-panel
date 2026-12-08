package api

import (
	"encoding/json"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"

)

// handleUnclassifiedApps returns top activity apps that match no productivity rule.
// GET /activity/unclassified-apps?from&to&limit
func (s *Server) handleUnclassifiedApps(w http.ResponseWriter, r *http.Request) {
	tid, bid := requestScope(r)
	if strings.TrimSpace(tid) == "" {
		writeJSON(w, 200, map[string]any{
			"items": []any{}, "from": "", "to": "",
			"note": "Wybierz klienta — rozpoznawanie aplikacji wymaga scope tenanta.",
		})
		return
	}
	from, to := activityRange(r)
	limit := 50
	if v := r.URL.Query().Get("limit"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 && n <= 200 {
			limit = n
		}
	}
	where := `u.tenant_id=$1::uuid AND ($2='' OR a.branch_id=$2::uuid)
		  AND u.day >= $3::date AND u.day <= $4::date`
	args := []any{tid, bid, from, to}
	where, args = appendAccountFilter(r, "u.account", where, args)
	ag, args := withAgent(r, "u.agent_id", args)
	where += ag

	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT COALESCE(NULLIF(TRIM(u.display_name),''), NULLIF(TRIM(u.exe_name),''), '(nieznane)'),
			COALESCE(NULLIF(TRIM(u.exe_name),''), ''),
			SUM(u.active_ms)::bigint,
			COUNT(DISTINCT u.agent_id)::int,
			COUNT(DISTINCT NULLIF(TRIM(u.account),''))::int
		FROM activity_app_usage u
		LEFT JOIN agents a ON a.id=u.agent_id
		WHERE `+where+`
		GROUP BY 1, 2
		ORDER BY 3 DESC
		LIMIT 800`, args...)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()

	match := s.productivityMatcher(r.Context(), tid)
	type item struct {
		Label, ExeName   string
		ActiveMS        int64
		Hosts, Accounts int
	}
	var out []map[string]any
	for rows.Next() {
		var it item
		if err := rows.Scan(&it.Label, &it.ExeName, &it.ActiveMS, &it.Hosts, &it.Accounts); err != nil {
			s.internalErr(w, r, err)
			return
		}
		level, _ := match("app", it.Label)
		if level != "unclassified" && it.ExeName != "" && !strings.EqualFold(it.ExeName, it.Label) {
			level, _ = match("app", it.ExeName)
		}
		if level != "unclassified" {
			continue
		}
		suggest := suggestAppPattern(it.ExeName, it.Label)
		out = append(out, map[string]any{
			"label": it.Label, "exe_name": it.ExeName,
			"active_ms": it.ActiveMS, "hosts": it.Hosts, "accounts": it.Accounts,
			"kind": "app", "suggest_pattern": suggest,
		})
		if len(out) >= limit {
			break
		}
	}
	if out == nil {
		out = []map[string]any{}
	}
	writeJSON(w, 200, map[string]any{
		"items": out, "from": from.Format("2006-01-02"), "to": to.Format("2006-01-02"), "count": len(out),
	})
}

// handleUnclassifiedWebsites returns top WWW hosts with no productivity rule.
// GET /activity/unclassified-websites?from&to&limit
func (s *Server) handleUnclassifiedWebsites(w http.ResponseWriter, r *http.Request) {
	tid, bid := requestScope(r)
	if strings.TrimSpace(tid) == "" {
		writeJSON(w, 200, map[string]any{
			"items": []any{}, "from": "", "to": "",
			"note": "Wybierz klienta — rozpoznawanie WWW wymaga scope tenanta.",
		})
		return
	}
	from, to := activityRange(r)
	limit := 50
	if v := r.URL.Query().Get("limit"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 && n <= 200 {
			limit = n
		}
	}
	where := `w.tenant_id=$1::uuid AND ($2='' OR a.branch_id=$2::uuid)
		  AND w.day >= $3::date AND w.day <= $4::date`
	args := []any{tid, bid, from, to}
	where, args = appendAccountFilter(r, "w.account", where, args)
	ag, args := withAgent(r, "w.agent_id", args)
	where += ag

	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT lower(TRIM(w.host)),
			SUM(w.active_seconds)::bigint,
			SUM(w.visits)::bigint,
			COUNT(DISTINCT w.agent_id)::int,
			COUNT(DISTINCT NULLIF(TRIM(w.account),''))::int
		FROM activity_websites w
		LEFT JOIN agents a ON a.id=w.agent_id
		WHERE `+where+` AND TRIM(w.host) <> ''
		GROUP BY 1
		ORDER BY 2 DESC
		LIMIT 800`, args...)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()

	match := s.productivityMatcher(r.Context(), tid)
	var out []map[string]any
	for rows.Next() {
		var host string
		var activeSec, visits int64
		var hosts, accounts int
		if err := rows.Scan(&host, &activeSec, &visits, &hosts, &accounts); err != nil {
			s.internalErr(w, r, err)
			return
		}
		level, _ := match("website", host)
		if level != "unclassified" {
			continue
		}
		out = append(out, map[string]any{
			"label": host, "host": host,
			"active_ms": activeSec * 1000, "visits": visits,
			"hosts": hosts, "accounts": accounts,
			"kind": "website", "suggest_pattern": suggestWebsitePattern(host),
		})
		if len(out) >= limit {
			break
		}
	}
	if out == nil {
		out = []map[string]any{}
	}
	writeJSON(w, 200, map[string]any{
		"items": out, "from": from.Format("2006-01-02"), "to": to.Format("2006-01-02"), "count": len(out),
	})
}

// handleSoftwarePatternSuggest returns top inventory product names not covered by software_patterns.
// GET /assets/software-patterns/suggest?limit
func (s *Server) handleSoftwarePatternSuggest(w http.ResponseWriter, r *http.Request) {
	tid, _ := requestScope(r)
	if strings.TrimSpace(tid) == "" {
		writeJSON(w, 200, map[string]any{
			"suggestions": []any{},
			"note":        "Wybierz klienta — sugestie wzorców z inventory wymagają tenanta.",
		})
		return
	}
	limit := 40
	if v := r.URL.Query().Get("limit"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 && n <= 200 {
			limit = n
		}
	}

	patRows, err := s.Store.DB.Query(r.Context(), `
		SELECT COALESCE(product_regex,''), COALESCE(publisher_regex,'')
		FROM software_patterns
		WHERE tenant_id IS NULL OR tenant_id=$1::uuid`, tid)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer patRows.Close()
	type softPat struct {
		prodRe, pubRe *regexp.Regexp
		prodRaw, pubRaw string
	}
	var pats []softPat
	for patRows.Next() {
		var prod, pub string
		if patRows.Scan(&prod, &pub) != nil {
			continue
		}
		pats = append(pats, softPat{
			prodRe: compileSoftMatch(prod), pubRe: compileSoftMatch(pub),
			prodRaw: prod, pubRaw: pub,
		})
	}

	invRows, err := s.Store.DB.Query(r.Context(), `
		SELECT COALESCE(i.data->'software', '[]'::jsonb)
		FROM agents a
		JOIN LATERAL (
			SELECT data FROM agent_inventory WHERE agent_id=a.id ORDER BY collected_at DESC LIMIT 1
		) i ON true
		WHERE a.status<>'revoked' AND a.tenant_id=$1::uuid`, tid)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer invRows.Close()

	type agg struct {
		name, publisher string
		hosts           int
	}
	byKey := map[string]*agg{}
	for invRows.Next() {
		var raw []byte
		if invRows.Scan(&raw) != nil || len(raw) == 0 {
			continue
		}
		var apps []map[string]any
		if json.Unmarshal(raw, &apps) != nil {
			continue
		}
		seenOnHost := map[string]struct{}{}
		for _, app := range apps {
			name, _ := app["name"].(string)
			pub, _ := app["publisher"].(string)
			name = strings.TrimSpace(name)
			if name == "" || len(name) < 3 {
				continue
			}
			key := strings.ToLower(name)
			if _, ok := seenOnHost[key]; ok {
				continue
			}
			seenOnHost[key] = struct{}{}
			covered := false
			for _, p := range pats {
				if p.pubRaw != "" && !softMatch(p.pubRe, p.pubRaw, pub) {
					continue
				}
				if p.prodRaw != "" && softMatch(p.prodRe, p.prodRaw, name) {
					covered = true
					break
				}
				if p.prodRaw == "" && p.pubRaw != "" && softMatch(p.pubRe, p.pubRaw, pub) {
					covered = true
					break
				}
			}
			if covered {
				continue
			}
			a := byKey[key]
			if a == nil {
				a = &agg{name: name, publisher: pub}
				byKey[key] = a
			}
			a.hosts++
			if a.publisher == "" && pub != "" {
				a.publisher = pub
			}
		}
	}

	list := make([]*agg, 0, len(byKey))
	for _, a := range byKey {
		list = append(list, a)
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].hosts != list[j].hosts {
			return list[i].hosts > list[j].hosts
		}
		return strings.ToLower(list[i].name) < strings.ToLower(list[j].name)
	})
	if len(list) > limit {
		list = list[:limit]
	}
	out := make([]map[string]any, 0, len(list))
	for _, a := range list {
		prodRe := "(?i)" + regexp.QuoteMeta(shortProductToken(a.name))
		pubRe := ""
		if a.publisher != "" {
			pubRe = "(?i)" + regexp.QuoteMeta(shortPublisherToken(a.publisher))
		}
		out = append(out, map[string]any{
			"name": a.name, "publisher": a.publisher, "hosts": a.hosts,
			"suggest_name":       truncateRunes(a.name, 80),
			"suggest_product_re": prodRe,
			"suggest_publisher_re": pubRe,
			"suggest_category":   "unclassified",
		})
	}
	writeJSON(w, 200, map[string]any{"suggestions": out, "count": len(out)})
}

func suggestAppPattern(exe, label string) string {
	exe = strings.TrimSpace(exe)
	label = strings.TrimSpace(label)
	if exe != "" {
		base := exe
		if i := strings.LastIndex(strings.ToLower(base), ".exe"); i > 0 {
			base = base[:i]
		}
		base = strings.TrimSpace(base)
		if base != "" {
			return strings.ToLower(base)
		}
	}
	// Fall back to a compact token from display name.
	tok := shortProductToken(label)
	if tok != "" {
		return strings.ToLower(tok)
	}
	return strings.ToLower(label)
}

func suggestWebsitePattern(host string) string {
	host = strings.ToLower(strings.TrimSpace(host))
	host = strings.TrimPrefix(host, "www.")
	parts := strings.Split(host, ".")
	if len(parts) >= 2 {
		// Prefer registrable-ish domain (example.com) for broader match.
		return parts[len(parts)-2] + "." + parts[len(parts)-1]
	}
	return host
}

func shortProductToken(name string) string {
	name = strings.TrimSpace(name)
	if name == "" {
		return ""
	}
	// Prefer first alphanumeric run of length >= 3 (drops version noise).
	var b strings.Builder
	for _, r := range name {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			b.WriteRune(r)
			continue
		}
		if b.Len() >= 3 {
			break
		}
		b.Reset()
	}
	tok := b.String()
	if len(tok) >= 3 {
		return tok
	}
	fields := strings.FieldsFunc(name, func(r rune) bool {
		return !(unicode.IsLetter(r) || unicode.IsDigit(r))
	})
	if len(fields) > 0 && len(fields[0]) >= 2 {
		return fields[0]
	}
	return name
}

func shortPublisherToken(pub string) string {
	pub = strings.TrimSpace(pub)
	if pub == "" {
		return ""
	}
	fields := strings.Fields(pub)
	if len(fields) == 0 {
		return pub
	}
	// Skip common legal suffixes when possible.
	skip := map[string]struct{}{
		"inc": {}, "inc.": {}, "ltd": {}, "ltd.": {}, "llc": {}, "gmbh": {}, "sa": {}, "sp.": {}, "z": {}, "o.o.": {},
	}
	for _, f := range fields {
		low := strings.ToLower(strings.Trim(f, ".,"))
		if _, ok := skip[low]; ok {
			continue
		}
		if len(low) >= 2 {
			return f
		}
	}
	return fields[0]
}

func truncateRunes(s string, n int) string {
	if n <= 0 || s == "" {
		return s
	}
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n])
}
