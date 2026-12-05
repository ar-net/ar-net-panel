package api

import (
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"

	"github.com/ar-net/ar-net-panel/server/internal/audit"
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
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		_, err := tx.Exec(r.Context(), `DELETE FROM activity_block_rules WHERE id=$1::uuid`, id)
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
	cats := []map[string]any{}
	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT id::text, tenant_id::text, name, level FROM productivity_categories
		WHERE ($1='' OR tenant_id=$1::uuid) ORDER BY name`, tid)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()
	for rows.Next() {
		var id, tenantID, name, level string
		if rows.Scan(&id, &tenantID, &name, &level) == nil {
			cats = append(cats, map[string]any{"id": id, "tenant_id": tenantID, "name": name, "level": level})
		}
	}
	rules := []map[string]any{}
	r2, err := s.Store.DB.Query(r.Context(), `
		SELECT r.id::text, r.tenant_id::text, r.category_id::text, c.name, c.level, r.kind, r.pattern
		FROM productivity_rules r JOIN productivity_categories c ON c.id=r.category_id
		WHERE ($1='' OR r.tenant_id=$1::uuid) ORDER BY c.name, r.pattern LIMIT 500`, tid)
	if err == nil {
		defer r2.Close()
		for r2.Next() {
			var id, tenantID, catID, catName, level, kind, pattern string
			if r2.Scan(&id, &tenantID, &catID, &catName, &level, &kind, &pattern) == nil {
				rules = append(rules, map[string]any{
					"id": id, "tenant_id": tenantID, "category_id": catID, "category": catName,
					"level": level, "kind": kind, "pattern": pattern,
				})
			}
		}
	}
	writeJSON(w, 200, map[string]any{"categories": cats, "rules": rules})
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
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		_, err := tx.Exec(r.Context(), `DELETE FROM productivity_rules WHERE id=$1::uuid`, id)
		return audit.Entry{Action: "productivity.rule_delete", ObjectType: "productivity_rule", ObjectID: id}, err
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) handleActivityScreenshots(w http.ResponseWriter, r *http.Request) {
	tid, _ := requestScope(r)
	from, to := activityRange(r)
	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT s.id, s.taken_at, s.account, s.width, s.height, s.content_type,
			encode(s.data, 'base64'), COALESCE(a.hostname,''), COALESCE(a.id::text,'')
		FROM activity_screenshots s LEFT JOIN agents a ON a.id=s.agent_id
		WHERE ($1='' OR s.tenant_id=$1::uuid) AND s.taken_at >= $2 AND s.taken_at <= $3
		ORDER BY s.taken_at DESC LIMIT 50`, tid, from, to)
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

func (s *Server) handleActivityEmails(w http.ResponseWriter, r *http.Request) {
	tid, _ := requestScope(r)
	from, to := activityRange(r)
	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT e.observed_at, e.account, e.direction, e.mail_from, e.mail_to, e.subject, e.message_id,
			COALESCE(a.hostname,''), COALESCE(a.id::text,'')
		FROM activity_emails e LEFT JOIN agents a ON a.id=e.agent_id
		WHERE ($1='' OR e.tenant_id=$1::uuid) AND e.observed_at >= $2 AND e.observed_at <= $3
		ORDER BY e.observed_at DESC LIMIT 500`, tid, from, to)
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
	tid, _ := requestScope(r)
	from, to := activityRange(r)
	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT e.observed_at, e.device_id, e.path, e.operation, e.bytes, e.account,
			COALESCE(a.hostname,''), COALESCE(a.id::text,'')
		FROM usb_file_events e LEFT JOIN agents a ON a.id=e.agent_id
		WHERE ($1='' OR e.tenant_id=$1::uuid) AND e.observed_at >= $2 AND e.observed_at <= $3
		ORDER BY e.observed_at DESC LIMIT 500`, tid, from, to)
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
	writeJSON(w, 200, map[string]any{"events": list, "from": from, "to": to})
}

func (s *Server) handleActivityBranchPolicyPut(w http.ResponseWriter, r *http.Request) {
	var req struct {
		BranchID              string `json:"branch_id"`
		TenantID              string `json:"tenant_id"`
		WorkTime              *bool  `json:"work_time"`
		Apps                  *bool  `json:"apps"`
		Websites              *bool  `json:"websites"`
		Prints                *bool  `json:"prints"`
		Bandwidth             *bool  `json:"bandwidth"`
		Screenshots           *bool  `json:"screenshots"`
		Emails                *bool  `json:"emails"`
		BlockApps             *bool  `json:"block_apps"`
		BlockWebsites         *bool  `json:"block_websites"`
		IdleBreakMinutes      int    `json:"idle_break_minutes"`
		ScreenshotIntervalMin int    `json:"screenshot_interval_min"`
		TOTPCode              string `json:"totp_code"`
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
		_, err := tx.Exec(r.Context(), `
			INSERT INTO activity_branch_policies (
				branch_id, tenant_id, work_time, apps, websites, prints, bandwidth,
				screenshots, emails, block_apps, block_websites, idle_break_minutes, screenshot_interval_min, updated_at)
			VALUES ($1::uuid, $2::uuid, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, now())
			ON CONFLICT (branch_id) DO UPDATE SET
				work_time=EXCLUDED.work_time, apps=EXCLUDED.apps, websites=EXCLUDED.websites,
				prints=EXCLUDED.prints, bandwidth=EXCLUDED.bandwidth, screenshots=EXCLUDED.screenshots,
				emails=EXCLUDED.emails, block_apps=EXCLUDED.block_apps, block_websites=EXCLUDED.block_websites,
				idle_break_minutes=EXCLUDED.idle_break_minutes, screenshot_interval_min=EXCLUDED.screenshot_interval_min,
				updated_at=now()`,
			req.BranchID, req.TenantID,
			b(req.WorkTime, true), b(req.Apps, true), b(req.Websites, true), b(req.Prints, true), b(req.Bandwidth, true),
			b(req.Screenshots, false), b(req.Emails, false), b(req.BlockApps, false), b(req.BlockWebsites, false),
			idle, shotI)
		return audit.Entry{Action: "activity.branch_policy_put", ObjectType: "activity_branch_policy", ObjectID: req.BranchID}, err
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}
