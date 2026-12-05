package agentapi

import (
	"context"
	"encoding/base64"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// handleActivity accepts an hourly activity batch from the agent (Users/SmartTime + compat extras).
func (h *Handler) handleActivity(w http.ResponseWriter, r *http.Request) {
	a := current(r)
	var req struct {
		CollectedAt string `json:"collected_at"`
		Account     string `json:"account"`
		Sessions    []struct {
			StartedAt     string `json:"started_at"`
			EndedAt       string `json:"ended_at"`
			ActiveSeconds int    `json:"active_seconds"`
			IdleSeconds   int    `json:"idle_seconds"`
		} `json:"sessions"`
		Apps []struct {
			Day         string `json:"day"`
			ExeName     string `json:"exe_name"`
			DisplayName string `json:"display_name"`
			ActiveMs    int64  `json:"active_ms"`
			RunningMs   int64  `json:"running_ms"`
			Elevated    bool   `json:"elevated"`
		} `json:"apps"`
		Websites []struct {
			Day           string `json:"day"`
			Host          string `json:"host"`
			Visits        int    `json:"visits"`
			ActiveSeconds int    `json:"active_seconds"`
			LastSeenAt    string `json:"last_seen_at"`
			LastTitle     string `json:"last_title"`
			LastUrl       string `json:"last_url"`
		} `json:"websites"`
		Prints []struct {
			ObservedAt   string `json:"observed_at"`
			Printer      string `json:"printer"`
			DocumentName string `json:"document_name"`
			Pages        int    `json:"pages"`
			JobStatus    string `json:"job_status"`
		} `json:"prints"`
		Bandwidth *struct {
			Day              string `json:"day"`
			BytesInLocal     int64  `json:"bytes_in_local"`
			BytesOutLocal    int64  `json:"bytes_out_local"`
			BytesInInternet  int64  `json:"bytes_in_internet"`
			BytesOutInternet int64  `json:"bytes_out_internet"`
		} `json:"bandwidth"`
		Screenshots []struct {
			TakenAt     string `json:"taken_at"`
			Account     string `json:"account"`
			Width       int    `json:"width"`
			Height      int    `json:"height"`
			ContentType string `json:"content_type"`
			DataBase64  string `json:"data_base64"`
		} `json:"screenshots"`
		Emails []struct {
			ObservedAt string `json:"observed_at"`
			Account    string `json:"account"`
			Direction  string `json:"direction"`
			MailFrom   string `json:"mail_from"`
			MailTo     string `json:"mail_to"`
			Subject    string `json:"subject"`
			MessageID  string `json:"message_id"`
		} `json:"emails"`
		UsbFiles []struct {
			ObservedAt string `json:"observed_at"`
			DeviceID   string `json:"device_id"`
			Path       string `json:"path"`
			Operation  string `json:"operation"`
			Bytes      int64  `json:"bytes"`
			Account    string `json:"account"`
		} `json:"usb_files"`
	}
	if !decode(w, r, &req, 12<<20) {
		return
	}
	account := cleanText(req.Account, 120)
	tid := a.TenantID
	err := pgx.BeginFunc(r.Context(), h.DB, func(tx pgx.Tx) error {
		for _, s := range req.Sessions {
			start, e1 := parseTime(s.StartedAt)
			end, e2 := parseTime(s.EndedAt)
			if e1 != nil || e2 != nil || end.Before(start) {
				continue
			}
			if s.ActiveSeconds < 0 {
				s.ActiveSeconds = 0
			}
			if s.IdleSeconds < 0 {
				s.IdleSeconds = 0
			}
			if _, err := tx.Exec(r.Context(), `
				INSERT INTO activity_sessions (agent_id, tenant_id, account, started_at, ended_at, active_seconds, idle_seconds)
				VALUES ($1::uuid, NULLIF($2,'')::uuid, $3, $4, $5, $6, $7)
				ON CONFLICT (agent_id, account, started_at) DO UPDATE SET
					ended_at=EXCLUDED.ended_at,
					active_seconds=GREATEST(activity_sessions.active_seconds, EXCLUDED.active_seconds),
					idle_seconds=GREATEST(activity_sessions.idle_seconds, EXCLUDED.idle_seconds)`,
				a.ID, tid, account, start, end, s.ActiveSeconds, s.IdleSeconds); err != nil {
				return err
			}
		}
		for _, app := range req.Apps {
			day := strings.TrimSpace(app.Day)
			if day == "" || app.ExeName == "" {
				continue
			}
			if _, err := tx.Exec(r.Context(), `
				INSERT INTO activity_app_usage (agent_id, tenant_id, day, account, exe_name, display_name, active_ms, running_ms, elevated)
				VALUES ($1::uuid, NULLIF($2,'')::uuid, $3::date, $4, $5, $6, $7, $8, $9)
				ON CONFLICT (agent_id, day, account, exe_name) DO UPDATE SET
					display_name=COALESCE(NULLIF(EXCLUDED.display_name,''), activity_app_usage.display_name),
					active_ms=activity_app_usage.active_ms + EXCLUDED.active_ms,
					running_ms=activity_app_usage.running_ms + EXCLUDED.running_ms,
					elevated=activity_app_usage.elevated OR EXCLUDED.elevated`,
				a.ID, tid, day, account, cleanText(app.ExeName, 180), cleanText(app.DisplayName, 180),
				max0(app.ActiveMs), max0(app.RunningMs), app.Elevated); err != nil {
				return err
			}
		}
		for _, site := range req.Websites {
			day := strings.TrimSpace(site.Day)
			host := strings.ToLower(cleanText(site.Host, 253))
			if day == "" || host == "" {
				continue
			}
			last, _ := parseTime(site.LastSeenAt)
			if last.IsZero() {
				last = time.Now().UTC()
			}
			title := cleanText(site.LastTitle, 180)
			url := cleanText(site.LastUrl, 500)
			if _, err := tx.Exec(r.Context(), `
				INSERT INTO activity_websites (agent_id, tenant_id, day, account, host, visits, active_seconds, last_seen_at, last_title, last_url)
				VALUES ($1::uuid, NULLIF($2,'')::uuid, $3::date, $4, $5, $6, $7, $8, $9, $10)
				ON CONFLICT (agent_id, day, account, host) DO UPDATE SET
					visits=activity_websites.visits + EXCLUDED.visits,
					active_seconds=activity_websites.active_seconds + EXCLUDED.active_seconds,
					last_seen_at=GREATEST(activity_websites.last_seen_at, EXCLUDED.last_seen_at),
					last_title=COALESCE(NULLIF(EXCLUDED.last_title,''), activity_websites.last_title),
					last_url=COALESCE(NULLIF(EXCLUDED.last_url,''), activity_websites.last_url)`,
				a.ID, tid, day, account, host, max0i(site.Visits), max0i(site.ActiveSeconds), last, title, url); err != nil {
				return err
			}
		}
		for _, p := range req.Prints {
			at, err := parseTime(p.ObservedAt)
			if err != nil {
				at = time.Now().UTC()
			}
			if _, err := tx.Exec(r.Context(), `
				INSERT INTO activity_prints (observed_at, agent_id, tenant_id, account, printer, document_name, pages, job_status)
				VALUES ($1, $2::uuid, NULLIF($3,'')::uuid, $4, $5, $6, $7, $8)`,
				at, a.ID, tid, account, cleanText(p.Printer, 120), cleanText(p.DocumentName, 200),
				max0i(p.Pages), cleanText(p.JobStatus, 40)); err != nil {
				return err
			}
		}
		if req.Bandwidth != nil && strings.TrimSpace(req.Bandwidth.Day) != "" {
			b := req.Bandwidth
			if _, err := tx.Exec(r.Context(), `
				INSERT INTO activity_bandwidth (agent_id, tenant_id, day, account, bytes_in_local, bytes_out_local, bytes_in_internet, bytes_out_internet)
				VALUES ($1::uuid, NULLIF($2,'')::uuid, $3::date, $4, $5, $6, $7, $8)
				ON CONFLICT (agent_id, day, account) DO UPDATE SET
					bytes_in_local=activity_bandwidth.bytes_in_local + EXCLUDED.bytes_in_local,
					bytes_out_local=activity_bandwidth.bytes_out_local + EXCLUDED.bytes_out_local,
					bytes_in_internet=activity_bandwidth.bytes_in_internet + EXCLUDED.bytes_in_internet,
					bytes_out_internet=activity_bandwidth.bytes_out_internet + EXCLUDED.bytes_out_internet`,
				a.ID, tid, strings.TrimSpace(b.Day), account,
				max0(b.BytesInLocal), max0(b.BytesOutLocal), max0(b.BytesInInternet), max0(b.BytesOutInternet)); err != nil {
				return err
			}
		}
		for _, sh := range req.Screenshots {
			raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(sh.DataBase64))
			if err != nil || len(raw) == 0 || len(raw) > 1_200_000 {
				continue
			}
			at, err := parseTime(sh.TakenAt)
			if err != nil {
				at = time.Now().UTC()
			}
			ct := cleanText(sh.ContentType, 40)
			if ct == "" {
				ct = "image/jpeg"
			}
			acc := cleanText(sh.Account, 120)
			if acc == "" {
				acc = account
			}
			if _, err := tx.Exec(r.Context(), `
				INSERT INTO activity_screenshots (taken_at, agent_id, tenant_id, account, width, height, content_type, data)
				VALUES ($1, $2::uuid, NULLIF($3,'')::uuid, $4, $5, $6, $7, $8)`,
				at, a.ID, tid, acc, max0i(sh.Width), max0i(sh.Height), ct, raw); err != nil {
				return err
			}
		}
		for _, em := range req.Emails {
			at, err := parseTime(em.ObservedAt)
			if err != nil {
				at = time.Now().UTC()
			}
			dir := strings.ToLower(cleanText(em.Direction, 8))
			if dir != "in" && dir != "out" {
				dir = "out"
			}
			acc := cleanText(em.Account, 120)
			if acc == "" {
				acc = account
			}
			if _, err := tx.Exec(r.Context(), `
				INSERT INTO activity_emails (observed_at, agent_id, tenant_id, account, direction, mail_from, mail_to, subject, message_id)
				VALUES ($1, $2::uuid, NULLIF($3,'')::uuid, $4, $5, $6, $7, $8, $9)`,
				at, a.ID, tid, acc, dir,
				cleanText(em.MailFrom, 200), cleanText(em.MailTo, 400),
				cleanText(em.Subject, 300), cleanText(em.MessageID, 200)); err != nil {
				return err
			}
		}
		for _, uf := range req.UsbFiles {
			at, err := parseTime(uf.ObservedAt)
			if err != nil {
				at = time.Now().UTC()
			}
			op := strings.ToLower(cleanText(uf.Operation, 16))
			switch op {
			case "create", "modify", "delete", "rename", "read", "write":
			default:
				op = "write"
			}
			acc := cleanText(uf.Account, 120)
			if acc == "" {
				acc = account
			}
			if _, err := tx.Exec(r.Context(), `
				INSERT INTO usb_file_events (observed_at, agent_id, tenant_id, device_id, path, operation, bytes, account)
				VALUES ($1, $2::uuid, NULLIF($3,'')::uuid, $4, $5, $6, $7, $8)`,
				at, a.ID, tid, cleanText(uf.DeviceID, 40), cleanText(uf.Path, 400),
				op, max0(uf.Bytes), acc); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		internalErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

func parseTime(s string) (time.Time, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}, errBadTime
	}
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t.UTC(), nil
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return time.Time{}, err
	}
	return t.UTC(), nil
}

var errBadTime = errString("bad_time")

type errString string

func (e errString) Error() string { return string(e) }

func max0(v int64) int64 {
	if v < 0 {
		return 0
	}
	return v
}
func max0i(v int) int {
	if v < 0 {
		return 0
	}
	return v
}

func loadActivityPolicyForAgent(ctx context.Context, db interface {
	QueryRow(context.Context, string, ...any) pgx.Row
	Query(context.Context, string, ...any) (pgx.Rows, error)
}, agentID, tenantID string) map[string]any {
	out := map[string]any{
		"work_time": true, "apps": true, "websites": true, "prints": true, "bandwidth": true,
		"screenshots": false, "emails": false, "block_apps": false, "block_websites": false,
		"idle_break_minutes": 5, "screenshot_interval_min": 15,
		"block_rules": []any{},
	}
	if tenantID == "" {
		return out
	}
	var branchID string
	_ = db.QueryRow(ctx, `SELECT COALESCE(branch_id::text,'') FROM agents WHERE id=$1::uuid`, agentID).Scan(&branchID)

	var work, apps, sites, prints, bw, shots, emails, blockApps, blockSites bool
	var idle, shotInterval int
	loaded := false
	if branchID != "" {
		err := db.QueryRow(ctx, `
			SELECT work_time, apps, websites, prints, bandwidth, screenshots, emails, block_apps, block_websites,
				idle_break_minutes, screenshot_interval_min
			FROM activity_branch_policies WHERE branch_id=$1::uuid`, branchID).
			Scan(&work, &apps, &sites, &prints, &bw, &shots, &emails, &blockApps, &blockSites, &idle, &shotInterval)
		loaded = err == nil
	}
	if !loaded {
		err := db.QueryRow(ctx, `
			SELECT work_time, apps, websites, prints, bandwidth,
				COALESCE(screenshots,false), COALESCE(emails,false),
				COALESCE(block_apps,false), COALESCE(block_websites,false),
				idle_break_minutes, COALESCE(screenshot_interval_min,15)
			FROM activity_policies WHERE tenant_id=$1::uuid`, tenantID).
			Scan(&work, &apps, &sites, &prints, &bw, &shots, &emails, &blockApps, &blockSites, &idle, &shotInterval)
		if err != nil {
			work, apps, sites, prints, bw = true, true, true, true, true
			idle, shotInterval = 5, 15
		}
	}
	out = map[string]any{
		"work_time": work, "apps": apps, "websites": sites, "prints": prints, "bandwidth": bw,
		"screenshots": shots, "emails": emails, "block_apps": blockApps, "block_websites": blockSites,
		"idle_break_minutes": idle, "screenshot_interval_min": shotInterval,
	}

	rules := []any{}
	rows, qerr := db.Query(ctx, `
		SELECT kind, pattern, action FROM activity_block_rules
		WHERE tenant_id=$1::uuid AND enabled
		  AND (branch_id IS NULL OR branch_id=NULLIF($2,'')::uuid)
		ORDER BY CASE WHEN branch_id IS NOT NULL THEN 0 ELSE 1 END, kind, pattern
		LIMIT 500`, tenantID, branchID)
	if qerr == nil {
		defer rows.Close()
		for rows.Next() {
			var kind, pattern, action string
			if rows.Scan(&kind, &pattern, &action) == nil {
				rules = append(rules, map[string]any{"kind": kind, "pattern": pattern, "action": action})
			}
		}
	}
	out["block_rules"] = rules
	return out
}
