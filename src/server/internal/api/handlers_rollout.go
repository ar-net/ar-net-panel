package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"

	"github.com/ar-net/ar-net-panel/server/internal/agentupdate"
	"github.com/ar-net/ar-net-panel/server/internal/audit"
	"github.com/ar-net/ar-net-panel/server/internal/notify"
	"github.com/ar-net/ar-net-panel/server/internal/reports"
	"github.com/ar-net/ar-net-panel/server/internal/store"
)

// planWindowStart returns Europe/Warsaw start of the service window, or zero (= deliver now)
// when the window has already begun or cannot be parsed.
func planWindowStart(date, startHHMM string) time.Time {
	date = strings.TrimSpace(date)
	startHHMM = strings.TrimSpace(startHHMM)
	if date == "" || startHHMM == "" {
		return time.Time{}
	}
	loc, err := time.LoadLocation("Europe/Warsaw")
	if err != nil {
		loc = time.FixedZone("CET", 3600)
	}
	if len(startHHMM) > 5 {
		startHHMM = startHHMM[:5]
	}
	t, err := time.ParseInLocation("2006-01-02 15:04", date+" "+startHHMM, loc)
	if err != nil {
		return time.Time{}
	}
	if !t.After(time.Now().In(loc)) {
		return time.Time{} // window already open — deliver immediately
	}
	return t.UTC()
}

func (s *Server) handleRolloutList(w http.ResponseWriter, r *http.Request) {
	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT ro.id::text, ro.stage, ro.target_percent, ro.status, ro.previous_version, ro.created_at, rel.version,
			(SELECT count(*) FROM agent_rollout_results x WHERE x.rollout_id=ro.id),
			(SELECT count(*) FROM agent_rollout_results x WHERE x.rollout_id=ro.id AND x.status='failed')
		FROM agent_rollouts ro JOIN agent_releases rel ON rel.id=ro.release_id
		ORDER BY ro.created_at DESC LIMIT 100`)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()
	var list []map[string]any
	for rows.Next() {
		var id, stage, status, prev, ver string
		var pct, total, failed int
		var created time.Time
		if err := rows.Scan(&id, &stage, &pct, &status, &prev, &created, &ver, &total, &failed); err != nil {
			s.internalErr(w, r, err)
			return
		}
		list = append(list, map[string]any{
			"id": id, "stage": stage, "target_percent": pct, "status": status, "previous_version": prev,
			"created_at": created, "version": ver, "agents": total, "failed": failed,
		})
	}
	if list == nil {
		list = []map[string]any{}
	}
	writeJSON(w, 200, map[string]any{"rollouts": list})
}

func (s *Server) handleRolloutCreate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ReleaseID     string   `json:"release_id"`
		Stage         string   `json:"stage"`
		TargetPercent int      `json:"target_percent"`
		AgentIDs      []string `json:"agent_ids"`
		FailThreshold int      `json:"fail_threshold_percent"`
		Note          string   `json:"note"`
		TOTPCode      string   `json:"totp_code"`
		Start         bool     `json:"start"`
	}
	if !decode(w, r, &req) {
		return
	}
	if !s.reauth(w, r, req.TOTPCode) {
		return
	}
	if !reUUID.MatchString(req.ReleaseID) {
		writeErr(w, 400, "bad_release", "Nieprawidłowy release_id.")
		return
	}
	if req.Stage == "" {
		req.Stage = "canary"
	}
	id, err := agentupdate.CreateRollout(r.Context(), s.Store.DB, req.ReleaseID, req.Stage, req.TargetPercent, req.AgentIDs, req.FailThreshold, req.Note, current(r).User.ID)
	if err != nil {
		writeErr(w, 400, "rollout_create_failed", err.Error())
		return
	}
	_ = s.Audit.Record(r.Context(), audit.Entry{ActorType: "user", ActorID: current(r).User.ID, Action: "agent.rollout_create", ObjectType: "agent_rollout", ObjectID: id, Result: "ok",
		Details: map[string]any{"stage": req.Stage, "release_id": req.ReleaseID}})
	if req.Start {
		if err := agentupdate.StartRollout(r.Context(), s.Store.DB, s.CmdSigner, s.agentDistDir(), id, current(r).User.ID); err != nil {
			writeErr(w, 409, "rollout_start_failed", err.Error())
			return
		}
	}
	writeJSON(w, 201, map[string]any{"ok": true, "id": id})
}

func (s *Server) handleRolloutAction(action string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := chi.URLParam(r, "id")
		var req struct {
			TOTPCode string `json:"totp_code"`
		}
		if !decode(w, r, &req) {
			return
		}
		if !reUUID.MatchString(id) {
			writeErr(w, 404, "not_found", "Nie znaleziono rolloutu.")
			return
		}
		if !s.reauth(w, r, req.TOTPCode) {
			return
		}
		uid := current(r).User.ID
		var err error
		switch action {
		case "start":
			err = agentupdate.StartRollout(r.Context(), s.Store.DB, s.CmdSigner, s.agentDistDir(), id, uid)
		case "rollback":
			err = agentupdate.Rollback(r.Context(), s.Store.DB, s.CmdSigner, s.agentDistDir(), id, uid)
		case "evaluate":
			paused, e := agentupdate.EvaluateFailThreshold(r.Context(), s.Store.DB, id)
			if e != nil {
				err = e
			} else {
				writeJSON(w, 200, map[string]any{"ok": true, "paused": paused})
				return
			}
		default:
			writeErr(w, 400, "bad_action", "Nieznana akcja.")
			return
		}
		if err != nil {
			writeErr(w, 409, "rollout_action_failed", err.Error())
			return
		}
		_ = s.Audit.Record(r.Context(), audit.Entry{ActorType: "user", ActorID: uid, Action: "agent.rollout_" + action, ObjectType: "agent_rollout", ObjectID: id, Result: "ok"})
		writeJSON(w, 200, map[string]any{"ok": true})
	}
}

func (s *Server) handleUpdateScheduleList(w http.ResponseWriter, r *http.Request) {
	tid, _ := requestScope(r)
	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT id::text, name, cron_expr, mode, kb_filter, allow_reboot, window_start::text, window_end::text, enabled, last_run_at
		FROM update_schedules WHERE ($1 = '' OR tenant_id = $1::uuid) ORDER BY created_at DESC LIMIT 100`, tid)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()
	var list []map[string]any
	for rows.Next() {
		var id, name, cron, mode, filter, ws, we string
		var reboot, enabled bool
		var last *time.Time
		if err := rows.Scan(&id, &name, &cron, &mode, &filter, &reboot, &ws, &we, &enabled, &last); err != nil {
			s.internalErr(w, r, err)
			return
		}
		list = append(list, map[string]any{
			"id": id, "name": name, "cron_expr": cron, "mode": mode, "kb_filter": filter,
			"allow_reboot": reboot, "window_start": ws, "window_end": we, "enabled": enabled, "last_run_at": last,
		})
	}
	if list == nil {
		list = []map[string]any{}
	}
	writeJSON(w, 200, map[string]any{"schedules": list})
}

func (s *Server) handleUpdateScheduleCreate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name        string   `json:"name"`
		CronExpr    string   `json:"cron_expr"`
		Mode        string   `json:"mode"`
		KBFilter    string   `json:"kb_filter"`
		AgentIDs    []string `json:"agent_ids"`
		AllowReboot bool     `json:"allow_reboot"`
		WindowStart string   `json:"window_start"`
		WindowEnd   string   `json:"window_end"`
		TOTPCode    string   `json:"totp_code"`
	}
	if !decode(w, r, &req) {
		return
	}
	if !s.reauth(w, r, req.TOTPCode) {
		return
	}
	if req.Mode == "" {
		req.Mode = "scan"
	}
	if req.CronExpr == "" {
		req.CronExpr = "0 20 * * 1-5"
	}
	if req.WindowStart == "" {
		req.WindowStart = MaintenanceStart
	}
	if req.WindowEnd == "" {
		req.WindowEnd = MaintenanceEnd
	}
	uid := current(r).User.ID
	scopeTid, _ := requestScope(r)
	var id string
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		tenant := scopeTid
		if tenant == "" {
			if err := tx.QueryRow(r.Context(), `SELECT id::text FROM tenants WHERE slug='default'`).Scan(&tenant); err != nil {
				return audit.Entry{}, err
			}
		}
		err := tx.QueryRow(r.Context(), `INSERT INTO update_schedules
			(tenant_id, name, cron_expr, mode, kb_filter, agent_ids, allow_reboot, window_start, window_end, created_by)
			VALUES ($1::uuid,$2,$3,$4,$5,$6::uuid[],$7,$8::time,$9::time,$10::uuid) RETURNING id::text`,
			tenant, req.Name, req.CronExpr, req.Mode, req.KBFilter, req.AgentIDs, req.AllowReboot, req.WindowStart, req.WindowEnd, uid).Scan(&id)
		return audit.Entry{Action: "updates.schedule_create", ObjectType: "update_schedule", ObjectID: id, Details: map[string]any{"mode": req.Mode}}, err
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 201, map[string]any{"ok": true, "id": id})
}

func (s *Server) handleUpdateSchedulePatch(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	var req struct {
		Name        *string `json:"name"`
		CronExpr    *string `json:"cron_expr"`
		Mode        *string `json:"mode"`
		KBFilter    *string `json:"kb_filter"`
		AllowReboot *bool   `json:"allow_reboot"`
		WindowStart *string `json:"window_start"`
		WindowEnd   *string `json:"window_end"`
		Enabled     *bool   `json:"enabled"`
		TOTPCode    string  `json:"totp_code"`
	}
	if !decode(w, r, &req) || !reUUID.MatchString(id) {
		if !reUUID.MatchString(id) {
			writeErr(w, 404, "not_found", "Nie znaleziono harmonogramu.")
		}
		return
	}
	if !s.reauth(w, r, req.TOTPCode) {
		return
	}
	tid, _ := requestScope(r)
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		var name, cron, mode, filter, ws, we string
		var reboot, enabled bool
		err := tx.QueryRow(r.Context(), `
			SELECT name, cron_expr, mode, kb_filter, allow_reboot, window_start::text, window_end::text, enabled
			FROM update_schedules WHERE id=$1::uuid AND ($2='' OR tenant_id=$2::uuid)`, id, tid).
			Scan(&name, &cron, &mode, &filter, &reboot, &ws, &we, &enabled)
		if err != nil {
			return audit.Entry{}, err
		}
		if req.Name != nil {
			name = strings.TrimSpace(*req.Name)
		}
		if req.CronExpr != nil && strings.TrimSpace(*req.CronExpr) != "" {
			cron = strings.TrimSpace(*req.CronExpr)
		}
		if req.Mode != nil && (*req.Mode == "scan" || *req.Mode == "install") {
			mode = *req.Mode
		}
		if req.KBFilter != nil {
			filter = strings.TrimSpace(*req.KBFilter)
		}
		if req.AllowReboot != nil {
			reboot = *req.AllowReboot
		}
		if req.WindowStart != nil && *req.WindowStart != "" {
			ws = *req.WindowStart
		}
		if req.WindowEnd != nil && *req.WindowEnd != "" {
			we = *req.WindowEnd
		}
		if req.Enabled != nil {
			enabled = *req.Enabled
		}
		_, err = tx.Exec(r.Context(), `
			UPDATE update_schedules SET name=$2, cron_expr=$3, mode=$4, kb_filter=$5,
				allow_reboot=$6, window_start=$7::time, window_end=$8::time, enabled=$9
			WHERE id=$1::uuid`, id, name, cron, mode, filter, reboot, ws, we, enabled)
		return audit.Entry{Action: "updates.schedule_patch", ObjectType: "update_schedule", ObjectID: id,
			Details: map[string]any{"enabled": enabled, "mode": mode}}, err
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (s *Server) handleUpdateScheduleDelete(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	var req struct {
		TOTPCode string `json:"totp_code"`
	}
	_ = decode(w, r, &req)
	if !reUUID.MatchString(id) {
		writeErr(w, 404, "not_found", "Nie znaleziono harmonogramu.")
		return
	}
	if !s.reauth(w, r, req.TOTPCode) {
		return
	}
	tid, _ := requestScope(r)
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		tag, err := tx.Exec(r.Context(), `
			DELETE FROM update_schedules WHERE id=$1::uuid AND ($2='' OR tenant_id=$2::uuid)`, id, tid)
		if err != nil {
			return audit.Entry{}, err
		}
		if tag.RowsAffected() == 0 {
			return audit.Entry{}, store.ErrNotFound
		}
		return audit.Entry{Action: "updates.schedule_delete", ObjectType: "update_schedule", ObjectID: id}, nil
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (s *Server) handleUpdatePlanDispatch(w http.ResponseWriter, r *http.Request) {
	// After confirm, queue signed wu_scan / wu_install for each agent in the plan.
	id := chi.URLParam(r, "id")
	var req struct {
		TOTPCode string `json:"totp_code"`
	}
	if !decode(w, r, &req) {
		return
	}
	if !reUUID.MatchString(id) {
		writeErr(w, 404, "not_found", "Nie znaleziono planu.")
		return
	}
	if !s.reauth(w, r, req.TOTPCode) {
		return
	}
	uid := current(r).User.ID
	var queued int
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		var mode, filter string
		var agents []string
		var status string
		var allowReboot bool
		var windowDate, windowStart string
		if err := tx.QueryRow(r.Context(), `SELECT mode, kb_filter, agent_ids::text[], status, allow_reboot, window_date::text, window_start::text
			FROM update_plans WHERE id=$1::uuid FOR UPDATE`, id).
			Scan(&mode, &filter, &agents, &status, &allowReboot, &windowDate, &windowStart); err != nil {
			return audit.Entry{}, err
		}
		if status != "scheduled" && status != "pending_confirm" {
			return audit.Entry{}, pgx.ErrNoRows
		}
		cmdType := "wu_scan"
		if mode == "install" {
			cmdType = "wu_install"
		}
		nb := planWindowStart(windowDate, windowStart)
		for _, agentID := range agents {
			payload := map[string]any{"plan_id": id, "kb_filter": filter, "allow_reboot": allowReboot, "mode": mode}
			if _, err := store.EnqueueCommandAt(r.Context(), tx, s.CmdSigner, agentID, cmdType, payload, nb, 6*time.Hour, &uid, &uid); err != nil {
				return audit.Entry{}, err
			}
			queued++
		}
		if _, err := tx.Exec(r.Context(), `UPDATE update_plans SET status='running' WHERE id=$1::uuid`, id); err != nil {
			return audit.Entry{}, err
		}
		return audit.Entry{Action: "updates.plan_dispatch", ObjectType: "update_plan", ObjectID: id, Details: map[string]any{"queued": queued, "type": cmdType}}, nil
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "queued": queued})
}

func parseReportTimeParams(r *http.Request, fromStr, toStr, branchID string, networkMapID ...string) reports.Params {
	_, scopeBranch := requestScope(r)
	p := reports.Params{BranchID: strings.TrimSpace(branchID)}
	if p.BranchID == "" {
		p.BranchID = scopeBranch
	}
	if len(networkMapID) > 0 {
		p.NetworkMapID = strings.TrimSpace(networkMapID[0])
	}
	if q := strings.TrimSpace(r.URL.Query().Get("network_map_id")); q != "" && p.NetworkMapID == "" {
		p.NetworkMapID = q
	}
	if t, err := time.Parse("2006-01-02", strings.TrimSpace(fromStr)); err == nil {
		p.From = time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, time.UTC)
	}
	if t, err := time.Parse("2006-01-02", strings.TrimSpace(toStr)); err == nil {
		p.To = time.Date(t.Year(), t.Month(), t.Day(), 23, 59, 59, int(time.Second-time.Nanosecond), time.UTC)
	}
	return p
}

// resolveReportAccounts merges client self-scope with optional report account filter.
func resolveReportAccounts(r *http.Request, account string) []string {
	scoped := activityAccounts(r)
	want := strings.TrimSpace(account)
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

func (s *Server) handleReportCreate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Kind         string `json:"kind"`
		Format       string `json:"format"`
		TenantID     string `json:"tenant_id"`
		From         string `json:"from"`
		To           string `json:"to"`
		BranchID     string `json:"branch_id"`
		NetworkMapID string `json:"network_map_id"`
		Account      string `json:"account"`
	}
	if !decode(w, r, &req) {
		return
	}
	if !reports.ValidKind(req.Kind) {
		writeErr(w, 400, "bad_kind", "Nieznany typ raportu.")
		return
	}
	if req.Format == "" {
		req.Format = "csv"
	}
	if req.Format != "csv" && req.Format != "pdf" && req.Format != "json" {
		writeErr(w, 400, "bad_format", "format: csv|pdf|json")
		return
	}
	scopeTid, _ := requestScope(r)
	if scopeTid != "" {
		req.TenantID = scopeTid
	}
	if req.TenantID == "" && len(activityAccounts(r)) > 0 {
		// Client self-scope always needs a tenant; fall back to user's tenant.
		if tid := strings.TrimSpace(current(r).User.TenantID); tid != "" {
			req.TenantID = tid
		}
	}
	// empty tenant_id = MSP all-tenants report (Build filters with '')
	rp := parseReportTimeParams(r, req.From, req.To, req.BranchID, req.NetworkMapID)
	reportAccounts := resolveReportAccounts(r, req.Account)
	if req.Format == "json" {
		// Live HTML preview — no report_jobs row (format CHECK is csv|pdf only).
		rows, err := reports.CollectRows(r.Context(), s.Store.DB, req.Kind, req.TenantID, rp, reportAccounts...)
		if err != nil {
			writeErr(w, 500, "report_failed", err.Error())
			return
		}
		headers := []string{}
		body := rows
		if len(rows) > 0 {
			headers = rows[0]
			body = rows[1:]
		}
		acctLabel := strings.TrimSpace(req.Account)
		if acctLabel == "" {
			acctLabel = "Wszyscy użytkownicy"
		}
		fromLabel, toLabel := rp.Window(30)
		writeJSON(w, 200, map[string]any{
			"kind":         req.Kind,
			"title":        reports.KindTitle(req.Kind),
			"from":         fromLabel.Format("2006-01-02"),
			"to":           toLabel.Format("2006-01-02"),
			"account":      acctLabel,
			"generated_at": time.Now().UTC().Format(time.RFC3339),
			"headers":      headers,
			"rows":         body,
			"row_count":    len(body),
		})
		return
	}
	uid := current(r).User.ID
	var jobTenant any
	if strings.TrimSpace(req.TenantID) != "" {
		jobTenant = req.TenantID
	}
	paramsJSON, _ := json.Marshal(map[string]any{
		"from": req.From, "to": req.To, "branch_id": rp.BranchID, "account": strings.TrimSpace(req.Account),
	})
	var jobID string
	err := s.Store.DB.QueryRow(r.Context(), `INSERT INTO report_jobs (tenant_id, kind, format, params, requested_by) VALUES ($1::uuid,$2,$3,$4::jsonb,$5::uuid) RETURNING id::text`,
		jobTenant, req.Kind, req.Format, paramsJSON, uid).Scan(&jobID)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	path, err := reports.Build(r.Context(), s.Store.DB, "/tmp/arnet-reports", req.Kind, req.Format, req.TenantID, rp, reportAccounts...)
	if err != nil {
		_, _ = s.Store.DB.Exec(r.Context(), `UPDATE report_jobs SET status='failed', error=$2, finished_at=now() WHERE id=$1::uuid`, jobID, err.Error())
		writeErr(w, 500, "report_failed", err.Error())
		return
	}
	_, _ = s.Store.DB.Exec(r.Context(), `UPDATE report_jobs SET status='succeeded', result_path=$2, finished_at=now() WHERE id=$1::uuid`, jobID, path)
	ctype := "text/csv; charset=utf-8"
	if req.Format == "pdf" {
		ctype = "application/pdf"
	}
	w.Header().Set("Content-Type", ctype)
	w.Header().Set("Content-Disposition", `attachment; filename="`+req.Kind+`.`+req.Format+`"`)
	http.ServeFile(w, r, path)
}

func (s *Server) handleReportSchedules(w http.ResponseWriter, r *http.Request) {
	tid, _ := requestScope(r)
	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT s.id::text, s.tenant_id::text, t.name, s.kind, s.format, s.cron_expr, COALESCE(s.channel_id::text,''), s.enabled, s.last_run_at, s.created_at
		FROM report_schedules s JOIN tenants t ON t.id=s.tenant_id
		WHERE ($1='' OR s.tenant_id=$1::uuid) ORDER BY t.name, s.kind`, tid)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()
	var list []map[string]any
	for rows.Next() {
		var id, tenantID, tenant, kind, format, cron, channelID string
		var enabled bool
		var lastRun, created *time.Time
		if err := rows.Scan(&id, &tenantID, &tenant, &kind, &format, &cron, &channelID, &enabled, &lastRun, &created); err != nil {
			s.internalErr(w, r, err)
			return
		}
		list = append(list, map[string]any{
			"id": id, "tenant_id": tenantID, "tenant": tenant, "kind": kind, "format": format,
			"cron_expr": cron, "channel_id": channelID, "enabled": enabled, "last_run_at": lastRun, "created_at": created,
		})
	}
	if list == nil {
		list = []map[string]any{}
	}
	writeJSON(w, 200, map[string]any{"schedules": list})
}

func (s *Server) handleReportScheduleCreate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TenantID  string `json:"tenant_id"`
		Kind      string `json:"kind"`
		Format    string `json:"format"`
		CronExpr  string `json:"cron_expr"`
		ChannelID string `json:"channel_id"`
	}
	if !decode(w, r, &req) {
		return
	}
	if !reports.ValidKind(req.Kind) {
		writeErr(w, 400, "bad_kind", "Nieznany typ raportu.")
		return
	}
	scopeTid, _ := requestScope(r)
	if scopeTid != "" {
		req.TenantID = scopeTid
	}
	if req.TenantID == "" {
		writeErr(w, 400, "tenant_required", "Wybierz klienta dla harmonogramu raportu.")
		return
	}
	if req.Format == "" {
		req.Format = "csv"
	}
	if req.Format != "csv" && req.Format != "pdf" {
		writeErr(w, 400, "bad_format", "format: csv|pdf")
		return
	}
	if req.CronExpr == "" {
		req.CronExpr = "0 7 * * 1"
	}
	var id string
	err := s.Store.DB.QueryRow(r.Context(), `
		INSERT INTO report_schedules (tenant_id, kind, format, cron_expr, channel_id)
		VALUES ($1::uuid,$2,$3,$4,NULLIF($5,'')::uuid) RETURNING id::text`,
		req.TenantID, req.Kind, req.Format, req.CronExpr, req.ChannelID).Scan(&id)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	writeJSON(w, 201, map[string]any{"ok": true, "id": id})
}

func (s *Server) handleReportScheduleDelete(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	tid, _ := requestScope(r)
	tag, err := s.Store.DB.Exec(r.Context(), `DELETE FROM report_schedules WHERE id=$1::uuid AND ($2='' OR tenant_id=$2::uuid)`, id, tid)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	if tag.RowsAffected() == 0 {
		writeErr(w, 404, "not_found", "Nie znaleziono harmonogramu.")
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) handleNotificationChannels(w http.ResponseWriter, r *http.Request) {
	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT id::text, kind, name, enabled, config_meta, created_at FROM notification_channels ORDER BY created_at DESC`)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()
	var list []map[string]any
	for rows.Next() {
		var id, kind, name string
		var enabled bool
		var meta json.RawMessage
		var created time.Time
		if err := rows.Scan(&id, &kind, &name, &enabled, &meta, &created); err != nil {
			s.internalErr(w, r, err)
			return
		}
		list = append(list, map[string]any{"id": id, "kind": kind, "name": name, "enabled": enabled, "config_meta": meta, "created_at": created})
	}
	if list == nil {
		list = []map[string]any{}
	}
	writeJSON(w, 200, map[string]any{"channels": list})
}

func (s *Server) handleNotificationChannelCreate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Kind     string          `json:"kind"`
		Name     string          `json:"name"`
		Config   json.RawMessage `json:"config"`
		Events   []string        `json:"events"`
		TOTPCode string          `json:"totp_code"`
	}
	if !decode(w, r, &req) {
		return
	}
	switch req.Kind {
	case "email", "smtp", "webhook", "teams", "slack", "sms_gateway", "snmp_trap":
	default:
		writeErr(w, 400, "bad_kind", "kind: email|webhook|teams|slack|sms_gateway|snmp_trap")
		return
	}
	if req.Kind == "smtp" {
		req.Kind = "email" // store canonical kind; AAD notify:email
	}
	if !s.reauth(w, r, req.TOTPCode) {
		return
	}
	if len(req.Config) == 0 {
		req.Config = json.RawMessage(`{}`)
	}
	enc, err := s.Box.Seal(req.Config, []byte("notify:"+req.Kind))
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	meta := map[string]any{"kind": req.Kind}
	switch req.Kind {
	case "email":
		var cfg struct {
			Host     string   `json:"host"`
			Port     int      `json:"port"`
			Username string   `json:"username"`
			From     string   `json:"from"`
			To       []string `json:"to"`
			TLS      bool     `json:"tls"`
		}
		_ = json.Unmarshal(req.Config, &cfg)
		meta["host"] = cfg.Host
		meta["port"] = cfg.Port
		meta["from"] = cfg.From
		meta["to_count"] = len(cfg.To)
		meta["tls"] = cfg.TLS
		meta["auth"] = cfg.Username != ""
	case "snmp_trap":
		var cfg struct {
			Host      string `json:"host"`
			Port      int    `json:"port"`
			Community string `json:"community"`
		}
		_ = json.Unmarshal(req.Config, &cfg)
		meta["host"] = cfg.Host
		meta["port"] = cfg.Port
		meta["community"] = cfg.Community
	default:
		var cfg struct {
			URL string `json:"url"`
		}
		_ = json.Unmarshal(req.Config, &cfg)
		meta["url"] = cfg.URL
	}
	metaJSON, _ := json.Marshal(meta)
	uid := current(r).User.ID
	var id string
	err = s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		tenant, _ := requestScope(r)
		if tenant == "" {
			if err := tx.QueryRow(r.Context(), `SELECT id::text FROM tenants WHERE slug='default'`).Scan(&tenant); err != nil {
				return audit.Entry{}, err
			}
		}
		if err := tx.QueryRow(r.Context(), `INSERT INTO notification_channels (tenant_id, kind, name, config_enc, config_meta, created_by)
			VALUES ($1::uuid,$2,$3,$4,$5::jsonb,$6::uuid) RETURNING id::text`, tenant, req.Kind, req.Name, enc, metaJSON, uid).Scan(&id); err != nil {
			return audit.Entry{}, err
		}
		events := req.Events
		if len(events) == 0 {
			events = notify.DefaultSubscribeEvents
		}
		for _, ev := range events {
			if _, err := tx.Exec(r.Context(), `INSERT INTO notification_subscriptions (channel_id, event_type) VALUES ($1::uuid,$2) ON CONFLICT DO NOTHING`, id, ev); err != nil {
				return audit.Entry{}, err
			}
		}
		return audit.Entry{Action: "notify.channel_create", ObjectType: "notification_channel", ObjectID: id, Details: map[string]any{"kind": req.Kind, "name": req.Name}}, nil
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 201, map[string]any{"ok": true, "id": id})
}

func (s *Server) handleNotificationChannelDelete(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	var req struct {
		TOTPCode string `json:"totp_code"`
	}
	if !decode(w, r, &req) {
		return
	}
	if !s.reauth(w, r, req.TOTPCode) {
		return
	}
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		tag, err := tx.Exec(r.Context(), `DELETE FROM notification_channels WHERE id=$1::uuid`, id)
		if err != nil {
			return audit.Entry{}, err
		}
		if tag.RowsAffected() == 0 {
			return audit.Entry{}, store.ErrNotFound
		}
		return audit.Entry{Action: "notify.channel_delete", ObjectType: "notification_channel", ObjectID: id}, nil
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) handleNotificationChannelTest(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	var req struct {
		TOTPCode string `json:"totp_code"`
	}
	if !decode(w, r, &req) {
		return
	}
	if !s.reauth(w, r, req.TOTPCode) {
		return
	}
	if s.Notify == nil {
		writeErr(w, 500, "notify_unavailable", "Dispatcher powiadomień niedostępny.")
		return
	}
	ev := notify.Event{
		Type:     "report_ready",
		Severity: "info",
		Title:    "Test powiadomienia Ar-Net Control Panel",
		Details:  map[string]any{"test": true, "message": "Jeśli otrzymujesz tę wiadomość, kanał SMTP/webhook działa."},
		At:       time.Now().UTC(),
	}
	if err := s.Notify.DeliverToChannel(r.Context(), id, ev); err != nil {
		writeErr(w, 502, "notify_failed", err.Error())
		return
	}
	_ = s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		return audit.Entry{Action: "notify.channel_test", ObjectType: "notification_channel", ObjectID: id}, nil
	})
	writeJSON(w, 200, map[string]any{"ok": true})
}
