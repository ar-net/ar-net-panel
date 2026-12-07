package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"

	"github.com/ar-net/ar-net-panel/server/internal/audit"
	"github.com/ar-net/ar-net-panel/server/internal/productivity"
	"github.com/ar-net/ar-net-panel/server/internal/store"
)

func (s *Server) handleActivityBlocks(w http.ResponseWriter, r *http.Request) {
	tid, bid := requestScope(r)
	if tid == "" {
		tid = strings.TrimSpace(r.URL.Query().Get("tenant_id"))
	}
	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT id::text, tenant_id::text, COALESCE(branch_id::text,''), kind, pattern, action, enabled, created_at
		FROM activity_block_rules
		WHERE ($1='' OR tenant_id=$1::uuid)
		  AND ($2='' OR branch_id IS NULL OR branch_id=$2::uuid)
		ORDER BY kind, pattern LIMIT 500`, tid, bid)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()
	var list []map[string]any
	for rows.Next() {
		var id, tenantID, branchID, kind, pattern, action string
		var enabled bool
		var created time.Time
		if err := rows.Scan(&id, &tenantID, &branchID, &kind, &pattern, &action, &enabled, &created); err != nil {
			s.internalErr(w, r, err)
			return
		}
		list = append(list, map[string]any{
			"id": id, "tenant_id": tenantID, "branch_id": branchID,
			"kind": kind, "pattern": pattern, "action": action, "enabled": enabled, "created_at": created,
		})
	}
	if list == nil {
		list = []map[string]any{}
	}
	writeJSON(w, 200, map[string]any{"rules": list})
}

func (s *Server) handleActivityBlockCreate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TenantID string `json:"tenant_id"`
		BranchID string `json:"branch_id"`
		Kind     string `json:"kind"`
		Pattern  string `json:"pattern"`
		Action   string `json:"action"`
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
		if bid != "" {
			req.BranchID = bid
		}
	}
	req.Kind = strings.ToLower(strings.TrimSpace(req.Kind))
	req.Action = strings.ToLower(strings.TrimSpace(req.Action))
	req.Pattern = strings.TrimSpace(req.Pattern)
	if req.TenantID == "" || req.Pattern == "" || (req.Kind != "website" && req.Kind != "app") {
		writeErr(w, 400, "bad_request", "tenant_id, kind (website|app) i pattern wymagane.")
		return
	}
	if req.Action != "allow" {
		req.Action = "block"
	}
	var id string
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		err := tx.QueryRow(r.Context(), `
			INSERT INTO activity_block_rules (tenant_id, branch_id, kind, pattern, action)
			VALUES ($1::uuid, NULLIF($2,'')::uuid, $3, $4, $5) RETURNING id::text`,
			req.TenantID, req.BranchID, req.Kind, req.Pattern, req.Action).Scan(&id)
		return audit.Entry{Action: "activity.block_create", ObjectType: "activity_block_rule", ObjectID: id,
			Details: map[string]any{"kind": req.Kind, "pattern": req.Pattern}}, err
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "id": id})
}

func (s *Server) handleActivityBlockDelete(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	var req struct {
		TOTPCode string `json:"totp_code"`
	}
	_ = decode(w, r, &req)
	if !s.reauth(w, r, req.TOTPCode) {
		return
	}
	tid, _ := requestScope(r)
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		tag, err := tx.Exec(r.Context(), `
			DELETE FROM activity_block_rules
			WHERE id=$1::uuid AND ($2='' OR tenant_id=$2::uuid)`, id, tid)
		if err == nil && tag.RowsAffected() == 0 {
			err = store.ErrNotFound
		}
		return audit.Entry{Action: "activity.block_delete", ObjectType: "activity_block_rule", ObjectID: id}, err
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) handleProductivityCategories(w http.ResponseWriter, r *http.Request) {
	tid, _ := requestScope(r)
	if tid == "" {
		tid = strings.TrimSpace(r.URL.Query().Get("tenant_id"))
	}
	seeded := false
	if tid != "" {
		if ok, err := productivity.EnsureDefaults(r.Context(), s.Store.DB, tid); err != nil {
			s.internalErr(w, r, err)
			return
		} else {
			seeded = ok
		}
	}
	cats := []map[string]any{}
	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT id::text, tenant_id::text, name, level FROM productivity_categories
		WHERE ($1='' OR tenant_id=$1::uuid)
		ORDER BY CASE level WHEN 'productive' THEN 0 WHEN 'neutral' THEN 1 WHEN 'unproductive' THEN 2 ELSE 3 END, name`, tid)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()
	for rows.Next() {
		var id, tenantID, name, level string
		if rows.Scan(&id, &tenantID, &name, &level) == nil {
			examplesWWW := productivity.ExamplePatterns(name, "website", 10)
			examplesApp := productivity.ExamplePatterns(name, "app", 6)
			cats = append(cats, map[string]any{
				"id": id, "tenant_id": tenantID, "name": name, "level": level,
				"examples_website": examplesWWW, "examples_app": examplesApp,
			})
		}
	}
	// Prefer live rule patterns as examples when tenant already customized taxonomy.
	ruleExamples := map[string][]string{}
	rules := []map[string]any{}
	r2, err := s.Store.DB.Query(r.Context(), `
		SELECT r.id::text, r.tenant_id::text, r.category_id::text, c.name, c.level, r.kind, r.pattern
		FROM productivity_rules r JOIN productivity_categories c ON c.id=r.category_id
		WHERE ($1='' OR r.tenant_id=$1::uuid) ORDER BY c.name, r.kind, r.pattern LIMIT 2000`, tid)
	if err == nil {
		defer r2.Close()
		for r2.Next() {
			var id, tenantID, catID, catName, level, kind, pattern string
			if r2.Scan(&id, &tenantID, &catID, &catName, &level, &kind, &pattern) == nil {
				rules = append(rules, map[string]any{
					"id": id, "tenant_id": tenantID, "category_id": catID, "category": catName,
					"level": level, "kind": kind, "pattern": pattern,
				})
				if kind == "website" {
					key := catName
					if len(ruleExamples[key]) < 12 {
						ruleExamples[key] = append(ruleExamples[key], pattern)
					}
				}
			}
		}
	}
	for i := range cats {
		name, _ := cats[i]["name"].(string)
		if ex := ruleExamples[name]; len(ex) > 0 {
			cats[i]["examples_website"] = ex
		}
	}
	from, to := activityRange(r)
	score := s.productivityScore(r.Context(), tid, requestActivityAccounts(r), from, to)
	writeJSON(w, 200, map[string]any{
		"categories": cats, "rules": rules, "score": score, "defaults_seeded": seeded,
	})
}

// productivityMatcher returns a function matching app/website labels to (level, category name).
func (s *Server) productivityMatcher(ctx context.Context, tenantID string) func(kind, name string) (level, category string) {
	return productivity.Matcher(ctx, s.Store.DB, tenantID)
}

// productivityScore joins app/WWW usage with productivity rules (substring match),
// aggregated overall and per Windows account for [from,to] (default last 7 days).
func (s *Server) productivityScore(ctx context.Context, tenantID string, accounts []string, from, to time.Time) map[string]any {
	if to.IsZero() {
		to = time.Now().UTC()
	}
	if from.IsZero() || from.After(to) {
		from = to.Add(-7 * 24 * time.Hour)
	}
	emptyLevel := map[string]any{"productive": 0, "neutral": 0, "unproductive": 0, "unclassified": 0}
	out := map[string]any{
		"from":           from.Format("2006-01-02"),
		"to":             to.Format("2006-01-02"),
		"by_level":       emptyLevel,
		"productive_pct": 0.0,
		"total_ms":       0,
		"top":            []map[string]any{},
		"users":          []map[string]any{},
	}
	// Never mix rules×usage across tenants when Atlas scope is empty.
	if strings.TrimSpace(tenantID) == "" {
		out["note"] = "Wybierz klienta — score produktywności wymaga scope tenanta."
		return out
	}
	matchFull := s.productivityMatcher(ctx, tenantID)
	match := func(kind, name string) string {
		level, _ := matchFull(kind, name)
		return level
	}
	type topRow struct {
		label, level, kind string
		ms                 int64
	}
	type userAgg struct {
		byLevel map[string]int64
		tops    []topRow
	}
	users := map[string]*userAgg{}
	ensure := func(account string) *userAgg {
		account = strings.TrimSpace(account)
		if account == "" {
			account = "(nieznane)"
		}
		u := users[account]
		if u == nil {
			u = &userAgg{byLevel: map[string]int64{
				"productive": 0, "neutral": 0, "unproductive": 0, "unclassified": 0,
			}}
			users[account] = u
		}
		return u
	}
	add := func(account, kind, label string, ms int64) {
		if ms <= 0 {
			return
		}
		if len(accounts) > 0 && !accountAllowed(account, accounts) {
			return
		}
		lvl := match(kind, label)
		u := ensure(account)
		u.byLevel[lvl] += ms
		u.tops = append(u.tops, topRow{label: label, level: lvl, kind: kind, ms: ms})
	}
	aq, err := s.Store.DB.Query(ctx, `
		SELECT COALESCE(NULLIF(account,''), '(nieznane)'),
			COALESCE(NULLIF(display_name,''), exe_name), SUM(active_ms)::bigint
		FROM activity_app_usage
		WHERE day >= $2::date AND day <= $3::date AND tenant_id=$1::uuid
		GROUP BY 1, 2 ORDER BY 3 DESC LIMIT 2000`, tenantID, from, to)
	if err == nil {
		defer aq.Close()
		for aq.Next() {
			var account, name string
			var ms int64
			if aq.Scan(&account, &name, &ms) != nil {
				continue
			}
			add(account, "app", name, ms)
		}
	}
	wq, err := s.Store.DB.Query(ctx, `
		SELECT COALESCE(NULLIF(account,''), '(nieznane)'), host, SUM(active_seconds)::bigint*1000
		FROM activity_websites
		WHERE day >= $2::date AND day <= $3::date AND tenant_id=$1::uuid
		GROUP BY 1, 2 ORDER BY 3 DESC LIMIT 2000`, tenantID, from, to)
	if err == nil {
		defer wq.Close()
		for wq.Next() {
			var account, host string
			var ms int64
			if wq.Scan(&account, &host, &ms) != nil {
				continue
			}
			add(account, "website", host, ms)
		}
	}
	byLevel := map[string]int64{"productive": 0, "neutral": 0, "unproductive": 0, "unclassified": 0}
	var allTops []topRow
	userOut := make([]map[string]any, 0, len(users))
	for account, u := range users {
		var total int64
		for k, v := range u.byLevel {
			byLevel[k] += v
			total += v
		}
		pct := productivityPct(u.byLevel["productive"], total)
		sort.Slice(u.tops, func(i, j int) bool { return u.tops[i].ms > u.tops[j].ms })
		topOut := make([]map[string]any, 0, 8)
		for i, t := range u.tops {
			if i >= 8 {
				break
			}
			topOut = append(topOut, map[string]any{
				"label": t.label, "kind": t.kind, "level": t.level, "active_ms": t.ms,
			})
			allTops = append(allTops, t)
		}
		userOut = append(userOut, map[string]any{
			"account":        account,
			"by_level":       u.byLevel,
			"total_ms":       total,
			"productive_pct": pct,
			"top":            topOut,
		})
	}
	sort.Slice(userOut, func(i, j int) bool {
		return userOut[i]["total_ms"].(int64) > userOut[j]["total_ms"].(int64)
	})
	var total int64
	for _, v := range byLevel {
		total += v
	}
	pct := productivityPct(byLevel["productive"], total)
	sort.Slice(allTops, func(i, j int) bool { return allTops[i].ms > allTops[j].ms })
	topOut := make([]map[string]any, 0, 15)
	for i, t := range allTops {
		if i >= 15 {
			break
		}
		topOut = append(topOut, map[string]any{
			"label": t.label, "kind": t.kind, "level": t.level, "active_ms": t.ms,
		})
	}
	out["by_level"] = byLevel
	out["total_ms"] = total
	out["productive_pct"] = pct
	out["top"] = topOut
	out["users"] = userOut
	return out
}

func (s *Server) handleProductivityCategoryCreate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TenantID string `json:"tenant_id"`
		Name     string `json:"name"`
		Level    string `json:"level"`
		TOTPCode string `json:"totp_code"`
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
	req.Name = strings.TrimSpace(req.Name)
	req.Level = strings.ToLower(strings.TrimSpace(req.Level))
	if req.TenantID == "" || req.Name == "" {
		writeErr(w, 400, "bad_request", "tenant_id i name wymagane.")
		return
	}
	if req.Level != "productive" && req.Level != "unproductive" {
		req.Level = "neutral"
	}
	var id string
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		err := tx.QueryRow(r.Context(), `
			INSERT INTO productivity_categories (tenant_id, name, level)
			VALUES ($1::uuid, $2, $3)
			ON CONFLICT (tenant_id, name) DO UPDATE SET level=EXCLUDED.level
			RETURNING id::text`, req.TenantID, req.Name, req.Level).Scan(&id)
		return audit.Entry{Action: "productivity.category_put", ObjectType: "productivity_category", ObjectID: id}, err
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "id": id})
}

func (s *Server) handleProductivityRuleCreate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TenantID   string `json:"tenant_id"`
		CategoryID string `json:"category_id"`
		Kind       string `json:"kind"`
		Pattern    string `json:"pattern"`
		TOTPCode   string `json:"totp_code"`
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
	req.Kind = strings.ToLower(strings.TrimSpace(req.Kind))
	req.Pattern = strings.TrimSpace(req.Pattern)
	if req.TenantID == "" || req.CategoryID == "" || req.Pattern == "" || (req.Kind != "website" && req.Kind != "app") {
		writeErr(w, 400, "bad_request", "tenant_id, category_id, kind, pattern wymagane.")
		return
	}
	var id string
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		err := tx.QueryRow(r.Context(), `
			INSERT INTO productivity_rules (tenant_id, category_id, kind, pattern)
			VALUES ($1::uuid, $2::uuid, $3, $4) RETURNING id::text`,
			req.TenantID, req.CategoryID, req.Kind, req.Pattern).Scan(&id)
		return audit.Entry{Action: "productivity.rule_create", ObjectType: "productivity_rule", ObjectID: id}, err
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "id": id})
}

func (s *Server) handleProductivityRuleDelete(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	var req struct {
		TOTPCode string `json:"totp_code"`
	}
	_ = decode(w, r, &req)
	if !s.reauth(w, r, req.TOTPCode) {
		return
	}
	tid, _ := requestScope(r)
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		tag, err := tx.Exec(r.Context(), `
			DELETE FROM productivity_rules
			WHERE id=$1::uuid AND ($2='' OR tenant_id=$2::uuid)`, id, tid)
		if err == nil && tag.RowsAffected() == 0 {
			err = store.ErrNotFound
		}
		return audit.Entry{Action: "productivity.rule_delete", ObjectType: "productivity_rule", ObjectID: id}, err
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) handleActivityScreenshots(w http.ResponseWriter, r *http.Request) {
	tid, bid := requestScope(r)
	from, to := activityRange(r)
	shotClause, shotArgs := withAccount(r, "s.account", []any{tid, bid, from, to})
	agShot, shotArgs := withAgent(r, "s.agent_id", shotArgs)
	shotClause += agShot
	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT s.id, s.taken_at, s.account, s.width, s.height, s.content_type,
			encode(s.data, 'base64'), COALESCE(a.hostname,''), COALESCE(a.id::text,'')
		FROM activity_screenshots s LEFT JOIN agents a ON a.id=s.agent_id
		WHERE ($1='' OR s.tenant_id=$1::uuid) AND ($2='' OR a.branch_id=$2::uuid)
		  AND s.taken_at >= $3 AND s.taken_at <= $4`+shotClause+`
		ORDER BY s.taken_at DESC LIMIT 50`, shotArgs...)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()
	var list []map[string]any
	for rows.Next() {
		var id int64
		var at time.Time
		var account, ct, b64, host, agentID string
		var width, height int
		if err := rows.Scan(&id, &at, &account, &width, &height, &ct, &b64, &host, &agentID); err != nil {
			s.internalErr(w, r, err)
			return
		}
		list = append(list, map[string]any{
			"id": id, "taken_at": at, "account": account, "width": width, "height": height,
			"content_type": ct, "data_base64": b64, "hostname": host, "agent_id": agentID,
		})
	}
	if list == nil {
		list = []map[string]any{}
	}
	writeJSON(w, 200, map[string]any{"screenshots": list, "from": from, "to": to})
}

func (s *Server) handleActivityBlockViolations(w http.ResponseWriter, r *http.Request) {
	tid, bid := requestScope(r)
	from, to := activityRange(r)
	kind := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("kind")))
	args := []any{tid, bid, from, to}
	kindClause := ""
	if kind == "website" || kind == "app" || kind == "file_ext" || kind == "usb" {
		args = append(args, kind)
		kindClause = fmt.Sprintf(" AND v.kind=$%d", len(args))
	}
	accClause, args := withAccount(r, "v.account", args)
	agClause, args := withAgent(r, "v.agent_id", args)
	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT v.id, v.observed_at, v.account, v.kind, v.target, v.detail, v.url, v.count,
			COALESCE(a.hostname,''), COALESCE(a.id::text,'')
		FROM activity_block_violations v
		LEFT JOIN agents a ON a.id=v.agent_id
		WHERE ($1='' OR v.tenant_id=$1::uuid)
		  AND ($2='' OR a.branch_id=$2::uuid)
		  AND v.observed_at >= $3 AND v.observed_at <= $4`+kindClause+accClause+agClause+`
		ORDER BY v.observed_at DESC
		LIMIT 1000`, args...)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()
	var list []map[string]any
	for rows.Next() {
		var id int64
		var at time.Time
		var account, k, target, detail, url, host, agentID string
		var count int
		if err := rows.Scan(&id, &at, &account, &k, &target, &detail, &url, &count, &host, &agentID); err != nil {
			s.internalErr(w, r, err)
			return
		}
		list = append(list, map[string]any{
			"id": id, "observed_at": at, "account": account, "kind": k,
			"target": target, "detail": detail, "url": url, "count": count,
			"hostname": host, "agent_id": agentID,
		})
	}
	if list == nil {
		list = []map[string]any{}
	}
	writeJSON(w, 200, map[string]any{"violations": list, "from": from, "to": to, "kind": kind})
}

func (s *Server) handleActivityEmails(w http.ResponseWriter, r *http.Request) {
	tid, bid := requestScope(r)
	from, to := activityRange(r)
	mailClause, mailArgs := withAccount(r, "e.account", []any{tid, bid, from, to})
	agMail, mailArgs := withAgent(r, "e.agent_id", mailArgs)
	mailClause += agMail
	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT e.observed_at, e.account, e.direction, e.mail_from, e.mail_to, e.subject, e.message_id,
			COALESCE(a.hostname,''), COALESCE(a.id::text,'')
		FROM activity_emails e LEFT JOIN agents a ON a.id=e.agent_id
		WHERE ($1='' OR e.tenant_id=$1::uuid) AND ($2='' OR a.branch_id=$2::uuid)
		  AND e.observed_at >= $3 AND e.observed_at <= $4`+mailClause+`
		ORDER BY e.observed_at DESC LIMIT 500`, mailArgs...)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()
	var list []map[string]any
	for rows.Next() {
		var at time.Time
		var account, dir, fromA, toA, subj, mid, host, agentID string
		if err := rows.Scan(&at, &account, &dir, &fromA, &toA, &subj, &mid, &host, &agentID); err != nil {
			s.internalErr(w, r, err)
			return
		}
		list = append(list, map[string]any{
			"observed_at": at, "account": account, "direction": dir,
			"mail_from": fromA, "mail_to": toA, "subject": subj, "message_id": mid,
			"hostname": host, "agent_id": agentID,
		})
	}
	if list == nil {
		list = []map[string]any{}
	}
	writeJSON(w, 200, map[string]any{"emails": list, "from": from, "to": to})
}

func (s *Server) handleDataGuardFileEvents(w http.ResponseWriter, r *http.Request) {
	tid, bid := requestScope(r)
	from, to := activityRange(r)
	pathPrefix := strings.TrimSpace(r.URL.Query().Get("path_prefix"))
	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT e.observed_at, e.device_id, e.path, e.operation, e.bytes, e.account,
			COALESCE(a.hostname,''), COALESCE(a.id::text,'')
		FROM usb_file_events e LEFT JOIN agents a ON a.id=e.agent_id
		WHERE ($1='' OR e.tenant_id=$1::uuid) AND ($2='' OR a.branch_id=$2::uuid)
		  AND e.observed_at >= $3 AND e.observed_at <= $4
		  AND ($5='' OR e.path ILIKE $5 || '%')
		ORDER BY e.observed_at DESC LIMIT 500`, tid, bid, from, to, pathPrefix)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()
	var list []map[string]any
	for rows.Next() {
		var at time.Time
		var device, path, op, account, host, agentID string
		var bytes int64
		if err := rows.Scan(&at, &device, &path, &op, &bytes, &account, &host, &agentID); err != nil {
			s.internalErr(w, r, err)
			return
		}
		list = append(list, map[string]any{
			"observed_at": at, "device_id": device, "path": path, "operation": op,
			"bytes": bytes, "account": account, "hostname": host, "agent_id": agentID,
		})
	}
	if list == nil {
		list = []map[string]any{}
	}
	writeJSON(w, 200, map[string]any{"events": list, "from": from, "to": to, "path_prefix": pathPrefix})
}

func (s *Server) handleActivityBranchPolicyPut(w http.ResponseWriter, r *http.Request) {
	var req struct {
		BranchID              string   `json:"branch_id"`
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
		PrintCostPerPage      *float64 `json:"print_cost_per_page"`
		ProductivityDigest    *bool    `json:"productivity_digest"`
		TOTPCode              string   `json:"totp_code"`
	}
	if !decode(w, r, &req) {
		return
	}
	if !s.reauth(w, r, req.TOTPCode) {
		return
	}
	if req.BranchID == "" || req.TenantID == "" {
		writeErr(w, 400, "bad_request", "branch_id i tenant_id wymagane.")
		return
	}
	var branchTenant string
	if err := s.Store.DB.QueryRow(r.Context(), `SELECT tenant_id::text FROM branches WHERE id=$1::uuid`, req.BranchID).Scan(&branchTenant); err != nil {
		writeErr(w, 404, "not_found", "Oddział nie istnieje.")
		return
	}
	if branchTenant != req.TenantID {
		writeErr(w, 400, "bad_request", "Oddział nie należy do wybranego klienta.")
		return
	}
	if scopeTid, _ := requestScope(r); scopeTid != "" && scopeTid != req.TenantID {
		writeErr(w, 403, "forbidden", "Poza zakresem klienta.")
		return
	}
	b := func(p *bool, def bool) bool {
		if p == nil {
			return def
		}
		return *p
	}
	idle := req.IdleBreakMinutes
	if idle < 1 || idle > 120 {
		idle = 5
	}
	shotI := req.ScreenshotIntervalMin
	if shotI < 1 || shotI > 120 {
		shotI = 15
	}
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		cost := 0.05
		if req.PrintCostPerPage != nil && *req.PrintCostPerPage >= 0 && *req.PrintCostPerPage <= 100 {
			cost = *req.PrintCostPerPage
		}
		digest := b(req.ProductivityDigest, false)
		tcpip := b(req.TcpipFilterEnabled, true)
		pacOn, mitmOn, webDeny := false, false, false
		var webAllowJSON []byte
		_ = tx.QueryRow(r.Context(), `
			SELECT COALESCE(pac_enabled,false), COALESCE(mitm_enabled,false),
				COALESCE(web_deny_default,false), COALESCE(web_allow_list,'[]'::jsonb)
			FROM activity_branch_policies WHERE branch_id=$1::uuid`, req.BranchID).
			Scan(&pacOn, &mitmOn, &webDeny, &webAllowJSON)
		if len(webAllowJSON) == 0 {
			webAllowJSON = []byte("[]")
		}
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
		blockHTML := ""
		if req.BlockPageHTML != nil {
			blockHTML = cleanBlockPageHTML(*req.BlockPageHTML)
		} else {
			_ = tx.QueryRow(r.Context(), `SELECT COALESCE(block_page_html,'') FROM activity_branch_policies WHERE branch_id=$1::uuid`, req.BranchID).Scan(&blockHTML)
			if blockHTML == "" {
				_ = tx.QueryRow(r.Context(), `SELECT COALESCE(block_page_html,'') FROM activity_policies WHERE tenant_id=$1::uuid`, req.TenantID).Scan(&blockHTML)
			}
		}
		_, err := tx.Exec(r.Context(), `
			INSERT INTO activity_branch_policies (
				branch_id, tenant_id, work_time, apps, websites, prints, bandwidth,
				screenshots, emails, block_apps, block_websites, idle_break_minutes, screenshot_interval_min,
				print_cost_per_page, productivity_digest, block_page_html, tcpip_filter_enabled,
				pac_enabled, mitm_enabled, web_deny_default, web_allow_list, updated_at)
			VALUES ($1::uuid, $2::uuid, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21::jsonb, now())
			ON CONFLICT (branch_id) DO UPDATE SET
				work_time=EXCLUDED.work_time, apps=EXCLUDED.apps, websites=EXCLUDED.websites,
				prints=EXCLUDED.prints, bandwidth=EXCLUDED.bandwidth, screenshots=EXCLUDED.screenshots,
				emails=EXCLUDED.emails, block_apps=EXCLUDED.block_apps, block_websites=EXCLUDED.block_websites,
				idle_break_minutes=EXCLUDED.idle_break_minutes, screenshot_interval_min=EXCLUDED.screenshot_interval_min,
				print_cost_per_page=EXCLUDED.print_cost_per_page, productivity_digest=EXCLUDED.productivity_digest,
				block_page_html=EXCLUDED.block_page_html, tcpip_filter_enabled=EXCLUDED.tcpip_filter_enabled,
				pac_enabled=EXCLUDED.pac_enabled, mitm_enabled=EXCLUDED.mitm_enabled,
				web_deny_default=EXCLUDED.web_deny_default, web_allow_list=EXCLUDED.web_allow_list,
				updated_at=now()`,
			req.BranchID, req.TenantID,
			b(req.WorkTime, true), b(req.Apps, true), b(req.Websites, true), b(req.Prints, true), b(req.Bandwidth, true),
			b(req.Screenshots, false), b(req.Emails, false), b(req.BlockApps, false), b(req.BlockWebsites, false),
			idle, shotI, cost, digest, blockHTML, tcpip, pacOn, mitmOn, webDeny, string(webAllowJSON))
		return audit.Entry{Action: "activity.branch_policy_put", ObjectType: "activity_branch_policy", ObjectID: req.BranchID,
			Details: map[string]any{"tcpip_filter": tcpip}}, err
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}
