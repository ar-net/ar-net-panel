package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/jackc/pgx/v5"

	"github.com/ar-net/ar-net-panel/server/internal/audit"
	"github.com/ar-net/ar-net-panel/server/internal/productivity"
	"github.com/ar-net/ar-net-panel/server/internal/store"
)

const maxBlockPageHTML = 100_000

func parseWebAllowListJSON(raw []byte) []string {
	if len(raw) == 0 {
		return []string{}
	}
	var list []string
	if json.Unmarshal(raw, &list) != nil {
		return []string{}
	}
	return cleanWebAllowList(list)
}

func cleanWebAllowList(in []string) []string {
	if len(in) == 0 {
		return []string{}
	}
	out := make([]string, 0, len(in))
	seen := map[string]struct{}{}
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" || len(s) > 253 {
			continue
		}
		k := strings.ToLower(s)
		if _, ok := seen[k]; ok {
			continue
		}
		seen[k] = struct{}{}
		out = append(out, s)
		if len(out) >= 500 {
			break
		}
	}
	return out
}

// cleanBlockPageHTML keeps admin-authored HTML (panel-style) with a hard size cap.
func cleanBlockPageHTML(s string) string {
	s = strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' || r == '\t' {
			return r
		}
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, s)
	if len([]rune(s)) > maxBlockPageHTML {
		s = string([]rune(s)[:maxBlockPageHTML])
	}
	return s
}

func activityPrintCost(ctx context.Context, s *Server, tenantID string) float64 {
	cost := 0.05
	if tenantID == "" {
		return cost
	}
	_ = s.Store.DB.QueryRow(ctx, `
		SELECT COALESCE(print_cost_per_page, 0.05) FROM activity_policies WHERE tenant_id=$1::uuid`, tenantID).Scan(&cost)
	if cost < 0 {
		cost = 0
	}
	return cost
}

func activityRange(r *http.Request) (from, to time.Time) {
	to = time.Now().UTC()
	from = to.Add(-24 * time.Hour)
	if v := strings.TrimSpace(r.URL.Query().Get("from")); v != "" {
		if t, err := time.Parse("2006-01-02", v); err == nil {
			from = t.UTC()
		}
	}
	if v := strings.TrimSpace(r.URL.Query().Get("to")); v != "" {
		if t, err := time.Parse("2006-01-02", v); err == nil {
			to = t.UTC().Add(24*time.Hour - time.Second)
		}
	}
	return from, to
}

// requestActivityAccounts merges client self-scope with optional ?account= filter
// (panel-style per Windows user). Operators may pass any account; client roles
// may only narrow within their WindowsAccounts mapping.
func requestActivityAccounts(r *http.Request) []string {
	scoped := activityAccounts(r)
	want := strings.TrimSpace(r.URL.Query().Get("account"))
	if want == "" {
		return scoped
	}
	if len(want) > 256 {
		want = want[:256]
	}
	if len(scoped) > 0 {
		if !accountAllowed(want, scoped) {
			return scoped
		}
		return []string{want}
	}
	return []string{want}
}

// appendAccountFilter adds Windows account predicate (self-scope and/or ?account=).
func appendAccountFilter(r *http.Request, col, where string, args []any) (string, []any) {
	accts := requestActivityAccounts(r)
	if len(accts) == 0 {
		return where, args
	}
	args = append(args, accts)
	where += ` AND ` + sqlAccountMatch(col, len(args))
	return where, args
}

// withAccount returns SQL and args for a Windows account filter.
// Empty clause when the caller is not limited to specific accounts.
func withAccount(r *http.Request, col string, base []any) (string, []any) {
	args := append([]any{}, base...)
	accts := requestActivityAccounts(r)
	if len(accts) == 0 {
		return "", args
	}
	args = append(args, accts)
	return ` AND ` + sqlAccountMatch(col, len(args)), args
}

// activityAgentID returns optional Computers→Users host filter (?agent_id=UUID).
func activityAgentID(r *http.Request) string {
	id := strings.TrimSpace(r.URL.Query().Get("agent_id"))
	if reUUID.MatchString(id) {
		return id
	}
	return ""
}

func withAgent(r *http.Request, col string, base []any) (string, []any) {
	args := append([]any{}, base...)
	id := activityAgentID(r)
	if id == "" {
		return "", args
	}
	args = append(args, id)
	return fmt.Sprintf(` AND %s=$%d::uuid`, col, len(args)), args
}

func (s *Server) handleActivitySummary(w http.ResponseWriter, r *http.Request) {
	tid, bid := requestScope(r)
	from, to := activityRange(r)
	var activeSec, idleSec int64
	sessClause, sessArgs := withAccount(r, "s.account", []any{tid, bid, from, to})
	agClause, sessArgs := withAgent(r, "s.agent_id", sessArgs)
	sessClause += agClause
	_ = s.Store.DB.QueryRow(r.Context(), `
		SELECT COALESCE(SUM(active_seconds),0), COALESCE(SUM(idle_seconds),0)
		FROM activity_sessions s
		WHERE ($1='' OR s.tenant_id=$1::uuid)
		  AND ($2='' OR EXISTS (SELECT 1 FROM agents ag WHERE ag.id=s.agent_id AND ag.branch_id=$2::uuid))
		  AND s.started_at >= $3 AND s.started_at <= $4`+sessClause, sessArgs...).Scan(&activeSec, &idleSec)

	topApps := []map[string]any{}
	appClause, appArgs := withAccount(r, "u.account", []any{tid, bid, from, to})
	agApp, appArgs := withAgent(r, "u.agent_id", appArgs)
	appClause += agApp
	q, err := s.Store.DB.Query(r.Context(), `
		SELECT exe_name, COALESCE(NULLIF(display_name,''), exe_name), SUM(active_ms)::bigint
		FROM activity_app_usage u
		WHERE ($1='' OR u.tenant_id=$1::uuid)
		  AND ($2='' OR EXISTS (SELECT 1 FROM agents ag WHERE ag.id=u.agent_id AND ag.branch_id=$2::uuid))
		  AND u.day >= $3::date AND u.day <= $4::date`+appClause+`
		GROUP BY 1,2 ORDER BY 3 DESC LIMIT 80`, appArgs...)
	if err == nil {
		defer q.Close()
		for q.Next() {
			var exe, name string
			var ms int64
			if q.Scan(&exe, &name, &ms) != nil {
				continue
			}
			if productivity.IsSystemNoise(exe) || productivity.IsSystemNoise(name) {
				continue
			}
			topApps = append(topApps, map[string]any{
				"exe_name": exe, "display_name": name, "active_ms": ms,
				"group": productivity.AppGroup(exe),
			})
			if len(topApps) >= 10 {
				break
			}
		}
	}
	topSites := []map[string]any{}
	webClause, webArgs := withAccount(r, "w.account", []any{tid, bid, from, to})
	agWeb, webArgs := withAgent(r, "w.agent_id", webArgs)
	webClause += agWeb
	q2, err := s.Store.DB.Query(r.Context(), `
		SELECT host, SUM(visits)::int, SUM(active_seconds)::int
		FROM activity_websites w
		WHERE ($1='' OR w.tenant_id=$1::uuid)
		  AND ($2='' OR EXISTS (SELECT 1 FROM agents ag WHERE ag.id=w.agent_id AND ag.branch_id=$2::uuid))
		  AND w.day >= $3::date AND w.day <= $4::date`+webClause+`
		GROUP BY 1 ORDER BY 2 DESC LIMIT 10`, webArgs...)
	if err == nil {
		defer q2.Close()
		for q2.Next() {
			var host string
			var visits, sec int
			if q2.Scan(&host, &visits, &sec) == nil {
				topSites = append(topSites, map[string]any{"host": host, "visits": visits, "active_seconds": sec})
			}
		}
	}
	var printJobs, printPages int64
	printClause, printArgs := withAccount(r, "p.account", []any{tid, bid, from, to})
	agPrint, printArgs := withAgent(r, "p.agent_id", printArgs)
	printClause += agPrint
	_ = s.Store.DB.QueryRow(r.Context(), `
		SELECT count(*), COALESCE(SUM(pages),0) FROM activity_prints p
		WHERE ($1='' OR p.tenant_id=$1::uuid)
		  AND ($2='' OR EXISTS (SELECT 1 FROM agents ag WHERE ag.id=p.agent_id AND ag.branch_id=$2::uuid))
		  AND p.observed_at >= $3 AND p.observed_at <= $4`+printClause, printArgs...).
		Scan(&printJobs, &printPages)
	printCost := activityPrintCost(r.Context(), s, tid)
	estCost := float64(printPages) * printCost

	byUser := []map[string]any{}
	uq, err := s.Store.DB.Query(r.Context(), `
		SELECT COALESCE(NULLIF(s.account,''), '(nieznane)'),
			COALESCE(SUM(s.active_seconds),0)::bigint, COALESCE(SUM(s.idle_seconds),0)::bigint,
			COALESCE(array_agg(DISTINCT a.id::text) FILTER (WHERE a.id IS NOT NULL), '{}'),
			COALESCE(array_agg(DISTINCT a.hostname) FILTER (WHERE a.hostname IS NOT NULL AND a.hostname<>''), '{}')
		FROM activity_sessions s LEFT JOIN agents a ON a.id=s.agent_id
		WHERE ($1='' OR s.tenant_id=$1::uuid)
		  AND ($2='' OR EXISTS (SELECT 1 FROM agents ag WHERE ag.id=s.agent_id AND ag.branch_id=$2::uuid))
		  AND s.started_at >= $3 AND s.started_at <= $4`+sessClause+`
		GROUP BY 1 ORDER BY 2 DESC LIMIT 100`, sessArgs...)
	if err == nil {
		defer uq.Close()
		type uRow struct {
			account          string
			active, idle     int64
			appMs            int64
			printJobs, pages int64
			agentIDs         []string
			hostnames        []string
		}
		umap := map[string]*uRow{}
		order := []string{}
		for uq.Next() {
			var account string
			var active, idle int64
			var agentIDs, hosts []string
			if uq.Scan(&account, &active, &idle, &agentIDs, &hosts) != nil {
				continue
			}
			umap[account] = &uRow{account: account, active: active, idle: idle, agentIDs: agentIDs, hostnames: hosts}
			order = append(order, account)
		}
		aq, err := s.Store.DB.Query(r.Context(), `
			SELECT COALESCE(NULLIF(account,''), '(nieznane)'), SUM(active_ms)::bigint
			FROM activity_app_usage u
			WHERE ($1='' OR u.tenant_id=$1::uuid)
			  AND ($2='' OR EXISTS (SELECT 1 FROM agents ag WHERE ag.id=u.agent_id AND ag.branch_id=$2::uuid))
			  AND u.day >= $3::date AND u.day <= $4::date`+appClause+`
			GROUP BY 1`, appArgs...)
		if err == nil {
			defer aq.Close()
			for aq.Next() {
				var account string
				var ms int64
				if aq.Scan(&account, &ms) != nil {
					continue
				}
				u := umap[account]
				if u == nil {
					u = &uRow{account: account}
					umap[account] = u
					order = append(order, account)
				}
				u.appMs = ms
			}
		}
		pq, err := s.Store.DB.Query(r.Context(), `
			SELECT COALESCE(NULLIF(account,''), '(nieznane)'), count(*), COALESCE(SUM(pages),0)
			FROM activity_prints p
			WHERE ($1='' OR p.tenant_id=$1::uuid)
			  AND ($2='' OR EXISTS (SELECT 1 FROM agents ag WHERE ag.id=p.agent_id AND ag.branch_id=$2::uuid))
			  AND p.observed_at >= $3 AND p.observed_at <= $4`+printClause+`
			GROUP BY 1`, printArgs...)
		if err == nil {
			defer pq.Close()
			for pq.Next() {
				var account string
				var jobs, pages int64
				if pq.Scan(&account, &jobs, &pages) != nil {
					continue
				}
				u := umap[account]
				if u == nil {
					u = &uRow{account: account}
					umap[account] = u
					order = append(order, account)
				}
				u.printJobs, u.pages = jobs, pages
			}
		}
		for _, account := range order {
			u := umap[account]
			row := map[string]any{
				"account":        u.account,
				"active_seconds": u.active, "idle_seconds": u.idle,
				"app_active_ms": u.appMs,
				"print_jobs":    u.printJobs, "print_pages": u.pages,
				"est_print_cost": float64(u.pages) * printCost,
			}
			if len(u.agentIDs) > 0 {
				row["agent_ids"] = u.agentIDs
				row["agent_id"] = u.agentIDs[0]
			}
			if len(u.hostnames) > 0 {
				row["hostnames"] = u.hostnames
				row["hostname"] = u.hostnames[0]
			}
			byUser = append(byUser, row)
		}
	}

	writeJSON(w, 200, map[string]any{
		"from": from, "to": to,
		"work":     map[string]any{"active_seconds": activeSec, "idle_seconds": idleSec},
		"top_apps": topApps, "top_websites": topSites,
		"by_user": byUser,
		"prints": map[string]any{
			"jobs": printJobs, "pages": printPages,
			"cost_per_page": printCost, "est_cost": estCost,
		},
	})
}

func (s *Server) handleActivityWorkTime(w http.ResponseWriter, r *http.Request) {
	tid, bid := requestScope(r)
	from, to := activityRange(r)
	where := `($1='' OR s.tenant_id=$1::uuid) AND ($2='' OR a.branch_id=$2::uuid)
		  AND s.started_at >= $3 AND s.started_at <= $4`
	args := []any{tid, bid, from, to}
	where, args = appendAccountFilter(r, "s.account", where, args)
	ag, args := withAgent(r, "s.agent_id", args)
	where += ag
	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT s.started_at, s.ended_at, s.account, s.active_seconds, s.idle_seconds,
			COALESCE(a.hostname,''), COALESCE(a.id::text,'')
		FROM activity_sessions s LEFT JOIN agents a ON a.id=s.agent_id
		WHERE `+where+`
		ORDER BY s.started_at DESC LIMIT 500`, args...)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()
	var list []map[string]any
	for rows.Next() {
		var start, end time.Time
		var account, host, agentID string
		var active, idle int
		if err := rows.Scan(&start, &end, &account, &active, &idle, &host, &agentID); err != nil {
			s.internalErr(w, r, err)
			return
		}
		list = append(list, map[string]any{
			"started_at": start, "ended_at": end, "account": account,
			"active_seconds": active, "idle_seconds": idle, "hostname": host, "agent_id": agentID,
		})
	}
	if list == nil {
		list = []map[string]any{}
	}
	writeJSON(w, 200, map[string]any{"sessions": list, "from": from, "to": to})
}

func (s *Server) handleActivityApps(w http.ResponseWriter, r *http.Request) {
	tid, bid := requestScope(r)
	from, to := activityRange(r)
	limit := 200
	if v := r.URL.Query().Get("limit"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 && n <= 1000 {
			limit = n
		}
	}
	where := `($1='' OR u.tenant_id=$1::uuid) AND ($2='' OR a.branch_id=$2::uuid)
		  AND u.day >= $3::date AND u.day <= $4::date`
	args := []any{tid, bid, from, to}
	where, args = appendAccountFilter(r, "u.account", where, args)
	ag, args := withAgent(r, "u.agent_id", args)
	where += ag
	fetchLimit := limit * 4
	if fetchLimit < 200 {
		fetchLimit = 200
	}
	if fetchLimit > 2000 {
		fetchLimit = 2000
	}
	args = append(args, fetchLimit)
	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT u.day, u.account, u.exe_name, u.display_name, u.active_ms, u.running_ms, u.elevated,
			COALESCE(a.hostname,''), COALESCE(a.id::text,'')
		FROM activity_app_usage u LEFT JOIN agents a ON a.id=u.agent_id
		WHERE `+where+`
		ORDER BY u.active_ms DESC LIMIT $`+strconv.Itoa(len(args)), args...)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()
	match := s.productivityMatcher(r.Context(), tid)
	var list []map[string]any
	for rows.Next() {
		var day time.Time
		var account, exe, name, host, agentID string
		var active, running int64
		var elev bool
		if err := rows.Scan(&day, &account, &exe, &name, &active, &running, &elev, &host, &agentID); err != nil {
			s.internalErr(w, r, err)
			return
		}
		if productivity.IsSystemNoise(exe) || productivity.IsSystemNoise(name) {
			continue
		}
		label := name
		if strings.TrimSpace(label) == "" {
			label = exe
		}
		level, category := match("app", label)
		list = append(list, map[string]any{
			"day": day.Format("2006-01-02"), "account": account, "exe_name": exe, "display_name": name,
			"active_ms": active, "running_ms": running, "elevated": elev, "hostname": host, "agent_id": agentID,
			"level": level, "category": category, "group": productivity.AppGroup(exe),
		})
		if len(list) >= limit {
			break
		}
	}
	if list == nil {
		list = []map[string]any{}
	}
	writeJSON(w, 200, map[string]any{"apps": list, "from": from, "to": to})
}

func (s *Server) handleActivityWebsites(w http.ResponseWriter, r *http.Request) {
	tid, bid := requestScope(r)
	from, to := activityRange(r)
	where := `($1='' OR w.tenant_id=$1::uuid) AND ($2='' OR a.branch_id=$2::uuid)
		  AND w.day >= $3::date AND w.day <= $4::date`
	args := []any{tid, bid, from, to}
	where, args = appendAccountFilter(r, "w.account", where, args)
	ag, args := withAgent(r, "w.agent_id", args)
	where += ag
	if host := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("host"))); host != "" {
		args = append(args, host)
		where += fmt.Sprintf(` AND lower(w.host)=$%d`, len(args))
	}
	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT w.day, w.account, w.host, w.visits, w.active_seconds, w.last_seen_at,
			COALESCE(w.last_title,''), COALESCE(w.last_url,''),
			COALESCE(a.hostname,''), COALESCE(a.id::text,'')
		FROM activity_websites w LEFT JOIN agents a ON a.id=w.agent_id
		WHERE `+where+`
		ORDER BY w.visits DESC LIMIT 500`, args...)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()
	match := s.productivityMatcher(r.Context(), tid)
	var list []map[string]any
	for rows.Next() {
		var day, last time.Time
		var account, host, title, url, hostname, agentID string
		var visits, sec int
		if err := rows.Scan(&day, &account, &host, &visits, &sec, &last, &title, &url, &hostname, &agentID); err != nil {
			s.internalErr(w, r, err)
			return
		}
		level, category := match("website", host)
		list = append(list, map[string]any{
			"day": day.Format("2006-01-02"), "account": account, "host": host,
			"visits": visits, "active_seconds": sec, "last_seen_at": last,
			"last_title": title, "last_url": url,
			"hostname": hostname, "agent_id": agentID,
			"level": level, "category": category,
		})
	}
	if list == nil {
		list = []map[string]any{}
	}
	writeJSON(w, 200, map[string]any{"websites": list, "from": from, "to": to})
}

func (s *Server) handleActivityWebsitePages(w http.ResponseWriter, r *http.Request) {
	tid, bid := requestScope(r)
	from, to := activityRange(r)
	where := `($1='' OR p.tenant_id=$1::uuid) AND ($2='' OR a.branch_id=$2::uuid)
		  AND p.day >= $3::date AND p.day <= $4::date`
	args := []any{tid, bid, from, to}
	where, args = appendAccountFilter(r, "p.account", where, args)
	ag, args := withAgent(r, "p.agent_id", args)
	where += ag
	if host := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("host"))); host != "" {
		args = append(args, host)
		where += fmt.Sprintf(` AND lower(p.host)=$%d`, len(args))
	}
	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT p.day, p.account, p.host, p.url, p.title, p.visits, p.active_seconds, p.last_seen_at,
			COALESCE(a.hostname,''), COALESCE(a.id::text,'')
		FROM activity_website_pages p LEFT JOIN agents a ON a.id=p.agent_id
		WHERE `+where+`
		ORDER BY p.visits DESC, p.last_seen_at DESC LIMIT 500`, args...)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()
	match := s.productivityMatcher(r.Context(), tid)
	var list []map[string]any
	for rows.Next() {
		var day, last time.Time
		var account, host, url, title, hostname, agentID string
		var visits, sec int
		if err := rows.Scan(&day, &account, &host, &url, &title, &visits, &sec, &last, &hostname, &agentID); err != nil {
			s.internalErr(w, r, err)
			return
		}
		level, category := match("website", host)
		list = append(list, map[string]any{
			"day": day.Format("2006-01-02"), "account": account, "host": host,
			"url": url, "title": title, "visits": visits, "active_seconds": sec,
			"last_seen_at": last, "hostname": hostname, "agent_id": agentID,
			"level": level, "category": category,
		})
	}
	if list == nil {
		list = []map[string]any{}
	}
	writeJSON(w, 200, map[string]any{"pages": list, "from": from, "to": to})
}

func (s *Server) handleActivityPrints(w http.ResponseWriter, r *http.Request) {
	tid, bid := requestScope(r)
	from, to := activityRange(r)
	cost := activityPrintCost(r.Context(), s, tid)
	where := `($1='' OR p.tenant_id=$1::uuid) AND ($2='' OR a.branch_id=$2::uuid)
		  AND p.observed_at >= $3 AND p.observed_at <= $4`
	args := []any{tid, bid, from, to}
	where, args = appendAccountFilter(r, "p.account", where, args)
	ag, args := withAgent(r, "p.agent_id", args)
	where += ag
	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT p.observed_at, p.account, p.printer, p.document_name, p.pages, p.job_status,
			COALESCE(a.hostname,''), COALESCE(a.id::text,''), COALESCE(p.tenant_id::text,'')
		FROM activity_prints p LEFT JOIN agents a ON a.id=p.agent_id
		WHERE `+where+`
		ORDER BY p.observed_at DESC LIMIT 500`, args...)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()
	costByTenant := map[string]float64{}
	if tid != "" {
		costByTenant[tid] = cost
	}
	var list []map[string]any
	var totalPages int64
	var totalCost float64
	for rows.Next() {
		var at time.Time
		var account, printer, doc, status, host, agentID, rowTid string
		var pages int
		if err := rows.Scan(&at, &account, &printer, &doc, &pages, &status, &host, &agentID, &rowTid); err != nil {
			s.internalErr(w, r, err)
			return
		}
		rowCost := cost
		if tid == "" && rowTid != "" {
			if c, ok := costByTenant[rowTid]; ok {
				rowCost = c
			} else {
				c := activityPrintCost(r.Context(), s, rowTid)
				costByTenant[rowTid] = c
				rowCost = c
			}
		}
		est := float64(pages) * rowCost
		totalPages += int64(pages)
		totalCost += est
		list = append(list, map[string]any{
			"observed_at": at, "account": account, "printer": printer, "document_name": doc,
			"pages": pages, "job_status": status, "hostname": host, "agent_id": agentID,
			"cost_per_page": rowCost, "est_cost": est,
		})
	}
	if list == nil {
		list = []map[string]any{}
	}
	writeJSON(w, 200, map[string]any{
		"prints": list, "from": from, "to": to,
		"cost_per_page": cost, "pages_total": totalPages, "est_cost_total": totalCost,
	})
}

func (s *Server) handleActivityBandwidth(w http.ResponseWriter, r *http.Request) {
	tid, bid := requestScope(r)
	from, to := activityRange(r)
	bwClause, bwArgs := withAccount(r, "b.account", []any{tid, bid, from, to})
	agBW, bwArgs := withAgent(r, "b.agent_id", bwArgs)
	bwClause += agBW
	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT b.day, b.account, b.bytes_in_local, b.bytes_out_local, b.bytes_in_internet, b.bytes_out_internet,
			COALESCE(a.hostname,''), COALESCE(a.id::text,'')
		FROM activity_bandwidth b LEFT JOIN agents a ON a.id=b.agent_id
		WHERE ($1='' OR b.tenant_id=$1::uuid) AND ($2='' OR a.branch_id=$2::uuid)
		  AND b.day >= $3::date AND b.day <= $4::date`+bwClause+`
		ORDER BY b.day DESC, (b.bytes_in_internet+b.bytes_out_internet) DESC LIMIT 500`, bwArgs...)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()
	var list []map[string]any
	for rows.Next() {
		var day time.Time
		var account, host, agentID string
		var inL, outL, inI, outI int64
		if err := rows.Scan(&day, &account, &inL, &outL, &inI, &outI, &host, &agentID); err != nil {
			s.internalErr(w, r, err)
			return
		}
		list = append(list, map[string]any{
			"day": day.Format("2006-01-02"), "account": account,
			"bytes_in_local": inL, "bytes_out_local": outL,
			"bytes_in_internet": inI, "bytes_out_internet": outI,
			"hostname": host, "agent_id": agentID,
		})
	}
	if list == nil {
		list = []map[string]any{}
	}
	tops := []map[string]any{}
	trows, terr := s.Store.DB.Query(r.Context(), `
		SELECT p.pid, p.name,
			SUM(p.bytes_in_local)::bigint, SUM(p.bytes_out_local)::bigint,
			SUM(p.bytes_in_internet)::bigint, SUM(p.bytes_out_internet)::bigint
		FROM activity_bandwidth_processes p
		LEFT JOIN agents a ON a.id=p.agent_id
		WHERE ($1='' OR p.tenant_id=$1::uuid) AND ($2='' OR a.branch_id=$2::uuid)
		  AND p.day >= $3::date AND p.day <= $4::date
		GROUP BY p.pid, p.name
		ORDER BY (SUM(p.bytes_in_internet)+SUM(p.bytes_out_internet)+SUM(p.bytes_in_local)+SUM(p.bytes_out_local)) DESC
		LIMIT 20`, tid, bid, from, to)
	if terr == nil {
		defer trows.Close()
		for trows.Next() {
			var pid int
			var name string
			var inL, outL, inI, outI int64
			if trows.Scan(&pid, &name, &inL, &outL, &inI, &outI) == nil {
				tops = append(tops, map[string]any{
					"pid": pid, "name": name, "exe": name,
					"bytes_in_local": inL, "bytes_out_local": outL,
					"bytes_in_internet": inI, "bytes_out_internet": outI,
				})
			}
		}
	}
	writeJSON(w, 200, map[string]any{"bandwidth": list, "top_processes": tops, "from": from, "to": to})
}

func (s *Server) handleActivityPolicyGet(w http.ResponseWriter, r *http.Request) {
	tid, _ := requestScope(r)
	if tid == "" {
		tid = strings.TrimSpace(r.URL.Query().Get("tenant_id"))
	}
	if tid == "" {
		writeErr(w, 400, "tenant_required", "Wybierz klienta.")
		return
	}
	var work, apps, sites, prints, bw, shots, emails, blockApps, blockSites, digest, tcpip, uiaTab bool
	var pacEnabled, mitmEnabled, webDenyDefault bool
	var idle, shotI int
	var cost float64
	var blockHTML string
	var webAllowRaw, bizHoursRaw []byte
	err := s.Store.DB.QueryRow(r.Context(), `
		SELECT work_time, apps, websites, prints, bandwidth,
			COALESCE(screenshots,false), COALESCE(emails,false),
			COALESCE(block_apps,false), COALESCE(block_websites,false),
			idle_break_minutes, COALESCE(screenshot_interval_min,15),
			COALESCE(print_cost_per_page,0.05), COALESCE(productivity_digest,false),
			COALESCE(block_page_html,''), COALESCE(tcpip_filter_enabled, true),
			COALESCE(pac_enabled, false), COALESCE(mitm_enabled, false),
			COALESCE(web_deny_default, false), COALESCE(web_allow_list, '[]'::jsonb),
			COALESCE(uia_active_tab_enabled, false),
			COALESCE(business_hours, '{"days":[1,2,3,4,5],"start_min":480,"end_min":1020}'::jsonb)
		FROM activity_policies WHERE tenant_id=$1::uuid`, tid).
		Scan(&work, &apps, &sites, &prints, &bw, &shots, &emails, &blockApps, &blockSites, &idle, &shotI, &cost, &digest, &blockHTML, &tcpip,
			&pacEnabled, &mitmEnabled, &webDenyDefault, &webAllowRaw, &uiaTab, &bizHoursRaw)
	if err != nil {
		writeJSON(w, 200, map[string]any{
			"tenant_id": tid, "work_time": true, "apps": true, "websites": true, "prints": true, "bandwidth": true,
			"screenshots": false, "emails": false, "block_apps": false, "block_websites": false,
			"idle_break_minutes": 5, "screenshot_interval_min": 15,
			"print_cost_per_page": 0.05, "productivity_digest": false, "block_page_html": "",
			"tcpip_filter_enabled": true, "defaults": true,
			"pac_enabled": false, "mitm_enabled": false, "web_deny_default": false, "web_allow_list": []string{},
			"uia_active_tab_enabled": false,
			"business_hours": DefaultBusinessHours(),
		})
		return
	}
	writeJSON(w, 200, map[string]any{
		"tenant_id": tid, "work_time": work, "apps": apps, "websites": sites, "prints": prints, "bandwidth": bw,
		"screenshots": shots, "emails": emails, "block_apps": blockApps, "block_websites": blockSites,
		"idle_break_minutes": idle, "screenshot_interval_min": shotI,
		"print_cost_per_page": cost, "productivity_digest": digest, "block_page_html": blockHTML,
		"tcpip_filter_enabled": tcpip, "uia_active_tab_enabled": uiaTab, "defaults": false,
		"pac_enabled": pacEnabled, "mitm_enabled": mitmEnabled, "web_deny_default": webDenyDefault,
		"web_allow_list": parseWebAllowListJSON(webAllowRaw),
		"business_hours": NormalizeBusinessHours(bizHoursRaw),
	})
}

func (s *Server) handleActivityPolicyPut(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TenantID              string   `json:"tenant_id"`
		WorkTime              *bool    `json:"work_time"`
		Apps                  *bool    `json:"apps"`
		Websites              *bool    `json:"websites"`
		Prints                *bool    `json:"prints"`
		Bandwidth             *bool    `json:"bandwidth"`
		Screenshots           *bool    `json:"screenshots"`
		Emails                *bool    `json:"emails"`
		BlockApps             *bool    `json:"block_apps"`
		BlockWebsites         *bool    `json:"block_websites"`
		TcpipFilterEnabled    *bool    `json:"tcpip_filter_enabled"`
		PacEnabled            *bool    `json:"pac_enabled"`
		MitmEnabled           *bool    `json:"mitm_enabled"`
		WebDenyDefault        *bool    `json:"web_deny_default"`
		WebAllowList          []string `json:"web_allow_list"`
		BlockPageHTML         *string  `json:"block_page_html"`
		IdleBreakMinutes      int      `json:"idle_break_minutes"`
		ScreenshotIntervalMin int      `json:"screenshot_interval_min"`
		PrintCostPerPage      *float64        `json:"print_cost_per_page"`
		ProductivityDigest    *bool           `json:"productivity_digest"`
		UiaActiveTabEnabled   *bool           `json:"uia_active_tab_enabled"`
		BusinessHours         json.RawMessage `json:"business_hours"`
		TOTPCode              string          `json:"totp_code"`
	}
	if !decode(w, r, &req) {
		return
	}
	if !s.reauth(w, r, req.TOTPCode) {
		return
	}
	tid, _ := requestScope(r)
	if tid != "" {
		req.TenantID = tid
	}
	if req.TenantID == "" {
		writeErr(w, 400, "tenant_required", "Wybierz klienta.")
		return
	}
	pick := func(p *bool, def bool) bool {
		if p == nil {
			return def
		}
		return *p
	}
	work := pick(req.WorkTime, true)
	apps := pick(req.Apps, true)
	sites := pick(req.Websites, true)
	prints := pick(req.Prints, true)
	bw := pick(req.Bandwidth, true)
	shots := pick(req.Screenshots, false)
	emails := pick(req.Emails, false)
	blockApps := pick(req.BlockApps, false)
	blockSites := pick(req.BlockWebsites, false)
	tcpip := pick(req.TcpipFilterEnabled, true)
	pacOn, mitmOn, webDeny := false, false, false
	webAllowJSON := []byte("[]")
	_ = s.Store.DB.QueryRow(r.Context(), `
		SELECT COALESCE(pac_enabled,false), COALESCE(mitm_enabled,false),
			COALESCE(web_deny_default,false), COALESCE(web_allow_list,'[]'::jsonb)
		FROM activity_policies WHERE tenant_id=$1::uuid`, req.TenantID).
		Scan(&pacOn, &mitmOn, &webDeny, &webAllowJSON)
	if req.PacEnabled != nil {
		pacOn = *req.PacEnabled
	}
	if req.MitmEnabled != nil {
		mitmOn = *req.MitmEnabled
	}
	if req.WebDenyDefault != nil {
		webDeny = *req.WebDenyDefault
	}
	if req.WebAllowList != nil {
		webAllowJSON, _ = json.Marshal(cleanWebAllowList(req.WebAllowList))
	}
	idle := req.IdleBreakMinutes
	if idle < 1 || idle > 120 {
		idle = 5
	}
	shotI := req.ScreenshotIntervalMin
	if shotI < 1 || shotI > 120 {
		shotI = 15
	}
	cost := 0.05
	if req.PrintCostPerPage != nil && *req.PrintCostPerPage >= 0 && *req.PrintCostPerPage <= 100 {
		cost = *req.PrintCostPerPage
	}
	digest := pick(req.ProductivityDigest, false)
	uiaTab := pick(req.UiaActiveTabEnabled, false)
	blockHTML := ""
	if req.BlockPageHTML != nil {
		blockHTML = cleanBlockPageHTML(*req.BlockPageHTML)
	} else {
		_ = s.Store.DB.QueryRow(r.Context(), `SELECT COALESCE(block_page_html,'') FROM activity_policies WHERE tenant_id=$1::uuid`, req.TenantID).Scan(&blockHTML)
	}
	bizHoursJSON := BusinessHoursJSON(nil)
	if len(req.BusinessHours) > 0 {
		bizHoursJSON = BusinessHoursJSON(req.BusinessHours)
	} else {
		var existing []byte
		if s.Store.DB.QueryRow(r.Context(), `
			SELECT COALESCE(business_hours, '{"days":[1,2,3,4,5],"start_min":480,"end_min":1020}'::jsonb)
			FROM activity_policies WHERE tenant_id=$1::uuid`, req.TenantID).Scan(&existing) == nil {
			bizHoursJSON = BusinessHoursJSON(existing)
		}
	}
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		_, err := tx.Exec(r.Context(), `
			INSERT INTO activity_policies (
				tenant_id, work_time, apps, websites, prints, bandwidth,
				screenshots, emails, block_apps, block_websites,
				idle_break_minutes, screenshot_interval_min,
				print_cost_per_page, productivity_digest, block_page_html, tcpip_filter_enabled,
				pac_enabled, mitm_enabled, web_deny_default, web_allow_list, uia_active_tab_enabled,
				business_hours, updated_at)
			VALUES ($1::uuid, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20::jsonb, $21, $22::jsonb, now())
			ON CONFLICT (tenant_id) DO UPDATE SET
				work_time=EXCLUDED.work_time, apps=EXCLUDED.apps, websites=EXCLUDED.websites,
				prints=EXCLUDED.prints, bandwidth=EXCLUDED.bandwidth,
				screenshots=EXCLUDED.screenshots, emails=EXCLUDED.emails,
				block_apps=EXCLUDED.block_apps, block_websites=EXCLUDED.block_websites,
				idle_break_minutes=EXCLUDED.idle_break_minutes,
				screenshot_interval_min=EXCLUDED.screenshot_interval_min,
				print_cost_per_page=EXCLUDED.print_cost_per_page,
				productivity_digest=EXCLUDED.productivity_digest,
				block_page_html=EXCLUDED.block_page_html,
				tcpip_filter_enabled=EXCLUDED.tcpip_filter_enabled,
				pac_enabled=EXCLUDED.pac_enabled, mitm_enabled=EXCLUDED.mitm_enabled,
				web_deny_default=EXCLUDED.web_deny_default, web_allow_list=EXCLUDED.web_allow_list,
				uia_active_tab_enabled=EXCLUDED.uia_active_tab_enabled,
				business_hours=EXCLUDED.business_hours,
				updated_at=now()`,
			req.TenantID, work, apps, sites, prints, bw, shots, emails, blockApps, blockSites, idle, shotI, cost, digest, blockHTML, tcpip,
			pacOn, mitmOn, webDeny, string(webAllowJSON), uiaTab, string(bizHoursJSON))
		return audit.Entry{Action: "activity.policy_put", ObjectType: "activity_policy", ObjectID: req.TenantID,
			Details: map[string]any{
				"work_time": work, "apps": apps, "websites": sites, "screenshots": shots, "tcpip_filter": tcpip,
				"pac_enabled": pacOn, "web_deny_default": webDeny, "web_allow_list_len": len(parseWebAllowListJSON(webAllowJSON)), "block_page_html_len": len(blockHTML),
				"business_hours": NormalizeBusinessHours(bizHoursJSON),
			}}, err
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// handleAgentActivityCollect queues collect_activity for one agent (Computers → Komendy).
func (s *Server) handleAgentActivityCollect(w http.ResponseWriter, r *http.Request) {
	s.enqueueAgentTypedCmd(w, r, "collect_activity", map[string]any{})
}

// handleActivityCollect queues signed collect_activity for active agents (scope: tenant/branch).
func (s *Server) handleActivityCollect(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TenantID string `json:"tenant_id"`
		TOTPCode string `json:"totp_code"`
	}
	if !decode(w, r, &req) {
		return
	}
	if !s.reauth(w, r, req.TOTPCode) {
		return
	}
	tid, bid := requestScope(r)
	if tid != "" {
		req.TenantID = tid
	}
	if strings.TrimSpace(req.TenantID) == "" {
		writeErr(w, 400, "bad_request", "Wybierz klienta (tenant_id) przed zbieraniem Activity.")
		return
	}
	uid := current(r).User.ID
	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT id::text, hostname FROM agents
		WHERE status='active'
		  AND tenant_id=$1::uuid
		  AND ($2='' OR branch_id=$2::uuid)
		ORDER BY hostname`, req.TenantID, bid)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()
	type ag struct{ id, host string }
	var agents []ag
	for rows.Next() {
		var a ag
		if rows.Scan(&a.id, &a.host) == nil {
			agents = append(agents, a)
		}
	}
	queued := 0
	var ids []string
	err = s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		for _, a := range agents {
			cmdID, e := store.EnqueueCommand(r.Context(), tx, s.CmdSigner, a.id, "collect_activity", map[string]any{}, time.Hour, &uid, &uid)
			if e != nil {
				return audit.Entry{}, e
			}
			queued++
			ids = append(ids, cmdID)
		}
		return audit.Entry{Action: "activity.collect", ObjectType: "command", ObjectID: "",
			Details: map[string]any{"queued": queued, "tenant_id": req.TenantID, "branch_id": bid}}, nil
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "queued": queued, "command_ids": ids})
}

// handleActivityAccountsList returns distinct Windows accounts seen in Activity
// (sessions / apps / websites) for the current scope — used by SPA user filter.
// Uses client self-scope only (not ?account=) so the picker stays complete.
func (s *Server) handleActivityAccountsList(w http.ResponseWriter, r *http.Request) {
	tid, bid := requestScope(r)
	from, to := activityRange(r)
	where := `($1='' OR x.tenant_id=$1::uuid)
		AND ($2='' OR EXISTS (SELECT 1 FROM agents ag WHERE ag.id=x.agent_id AND ag.branch_id=$2::uuid))
		AND x.day >= $3::date AND x.day <= $4::date`
	args := []any{tid, bid, from, to}
	if accts := activityAccounts(r); len(accts) > 0 {
		args = append(args, accts)
		where += ` AND ` + sqlAccountMatch("x.account", len(args))
	}
	ag, args := withAgent(r, "x.agent_id", args)
	where += ag
	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT COALESCE(NULLIF(trim(account),''), '(nieznane)') AS account,
			SUM(active_ms)::bigint AS ms FROM (
			SELECT u.account, u.agent_id, u.tenant_id, u.day, u.active_ms
			FROM activity_app_usage u
			UNION ALL
			SELECT w.account, w.agent_id, w.tenant_id, w.day, (w.active_seconds::bigint * 1000)
			FROM activity_websites w
			UNION ALL
			SELECT s.account, s.agent_id, s.tenant_id, s.started_at::date,
				(s.active_seconds::bigint * 1000)
			FROM activity_sessions s
		) x
		WHERE `+where+`
		GROUP BY 1
		ORDER BY ms DESC
		LIMIT 500`, args...)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()
	list := []map[string]any{}
	for rows.Next() {
		var account string
		var ms int64
		if rows.Scan(&account, &ms) != nil {
			continue
		}
		list = append(list, map[string]any{"account": account, "active_ms": ms})
	}
	writeJSON(w, 200, map[string]any{
		"accounts": list, "from": from, "to": to,
		"selected": strings.TrimSpace(r.URL.Query().Get("account")),
	})
}
