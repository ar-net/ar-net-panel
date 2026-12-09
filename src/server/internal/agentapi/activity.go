package agentapi

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/ar-net/ar-net-panel/server/internal/store"
	"github.com/ar-net/ar-net-panel/server/internal/webfilter"
)

// handleActivity accepts an hourly activity batch from the agent (Users/SmartTime + compat extras).
func (h *Handler) handleActivity(w http.ResponseWriter, r *http.Request) {
	a := current(r)
	var req struct {
		CollectedAt  string `json:"collected_at"`
		Account      string `json:"account"`
		ActiveURL    string `json:"active_url"`
		ActiveTitle  string `json:"active_title"`
		Sessions    []struct {
			StartedAt     string `json:"started_at"`
			EndedAt       string `json:"ended_at"`
			ActiveSeconds int    `json:"active_seconds"`
			IdleSeconds   int    `json:"idle_seconds"`
		} `json:"sessions"`
		Apps []struct {
			Day         string `json:"day"`
			Account     string `json:"account"`
			ExeName     string `json:"exe_name"`
			DisplayName string `json:"display_name"`
			ActiveMs    int64  `json:"active_ms"`
			RunningMs   int64  `json:"running_ms"`
			Elevated    bool   `json:"elevated"`
		} `json:"apps"`
		Websites []struct {
			Day           string `json:"day"`
			Account       string `json:"account"`
			Host          string `json:"host"`
			Visits        int    `json:"visits"`
			ActiveSeconds int    `json:"active_seconds"`
			LastSeenAt    string `json:"last_seen_at"`
			LastTitle     string `json:"last_title"`
			LastUrl       string `json:"last_url"`
			ActiveTitle   string `json:"active_title"`
			ActiveURL     string `json:"active_url"`
		} `json:"websites"`
		WebsitePages []struct {
			Day           string `json:"day"`
			Account       string `json:"account"`
			Host          string `json:"host"`
			URL           string `json:"url"`
			Title         string `json:"title"`
			Visits        int    `json:"visits"`
			ActiveSeconds int    `json:"active_seconds"`
			LastSeenAt    string `json:"last_seen_at"`
			ActiveTitle   string `json:"active_title"`
			ActiveURL     string `json:"active_url"`
		} `json:"website_pages"`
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
			TopProcesses      []struct {
				Pid              int    `json:"pid"`
				Name             string `json:"name"`
				BytesInLocal     int64  `json:"bytes_in_local"`
				BytesOutLocal    int64  `json:"bytes_out_local"`
				BytesInInternet  int64  `json:"bytes_in_internet"`
				BytesOutInternet int64  `json:"bytes_out_internet"`
			} `json:"top_processes"`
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
		BlockViolations []struct {
			ObservedAt string `json:"observed_at"`
			Kind       string `json:"kind"`
			Target     string `json:"target"`
			Detail     string `json:"detail"`
			URL        string `json:"url"`
			Account    string `json:"account"`
			Count      int    `json:"count"`
		} `json:"block_violations"`
	}
	if !decode(w, r, &req, 12<<20) {
		return
	}
	account := cleanWindowsAccount(req.Account, 120)
	tid := a.TenantID
	batchActiveURL := cleanText(req.ActiveURL, 2000)
	batchActiveTitle := cleanText(req.ActiveTitle, 500)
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
			appAcct := cleanWindowsAccount(app.Account, 120)
			if appAcct == "" {
				appAcct = account
			}
			if appAcct == "" {
				continue // refuse unattributed app rows (shows as "(nieznane)" in SPA)
			}
			if _, err := tx.Exec(r.Context(), `
				INSERT INTO activity_app_usage (agent_id, tenant_id, day, account, exe_name, display_name, active_ms, running_ms, elevated)
				VALUES ($1::uuid, NULLIF($2,'')::uuid, $3::date, $4, $5, $6, $7, $8, $9)
				ON CONFLICT (agent_id, day, account, exe_name) DO UPDATE SET
					display_name=COALESCE(NULLIF(EXCLUDED.display_name,''), activity_app_usage.display_name),
					active_ms=activity_app_usage.active_ms + EXCLUDED.active_ms,
					running_ms=activity_app_usage.running_ms + EXCLUDED.running_ms,
					elevated=activity_app_usage.elevated OR EXCLUDED.elevated`,
				a.ID, tid, day, appAcct, cleanText(app.ExeName, 180), cleanText(app.DisplayName, 180),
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
			siteAcct := cleanWindowsAccount(site.Account, 120)
			if siteAcct == "" {
				siteAcct = account
			}
			if siteAcct == "" {
				continue // no "(nieznane)" WWW from machine-wide DNS
			}
			last, _ := parseTime(site.LastSeenAt)
			if last.IsZero() {
				last = time.Now().UTC()
			}
			title := cleanText(site.LastTitle, 180)
			url := cleanText(site.LastUrl, 500)
			siteActiveTitle := cleanText(site.ActiveTitle, 500)
			siteActiveURL := cleanText(site.ActiveURL, 2000)
			if siteActiveURL == "" && batchActiveURL != "" {
				siteActiveURL = batchActiveURL
				siteActiveTitle = batchActiveTitle
			}
			if _, err := tx.Exec(r.Context(), `
				INSERT INTO activity_websites (agent_id, tenant_id, day, account, host, visits, active_seconds, last_seen_at, last_title, last_url, active_title, active_url)
				VALUES ($1::uuid, NULLIF($2,'')::uuid, $3::date, $4, $5, $6, $7, $8, $9, $10, $11, $12)
				ON CONFLICT (agent_id, day, account, host) DO UPDATE SET
					visits=activity_websites.visits + EXCLUDED.visits,
					active_seconds=activity_websites.active_seconds + EXCLUDED.active_seconds,
					last_seen_at=GREATEST(activity_websites.last_seen_at, EXCLUDED.last_seen_at),
					last_title=COALESCE(NULLIF(EXCLUDED.last_title,''), activity_websites.last_title),
					last_url=COALESCE(NULLIF(EXCLUDED.last_url,''), activity_websites.last_url),
					active_title=COALESCE(NULLIF(EXCLUDED.active_title,''), activity_websites.active_title),
					active_url=COALESCE(NULLIF(EXCLUDED.active_url,''), activity_websites.active_url)`,
				a.ID, tid, day, siteAcct, host, max0i(site.Visits), max0i(site.ActiveSeconds), last, title, url, siteActiveTitle, siteActiveURL); err != nil {
				if strings.Contains(err.Error(), "active_url") || strings.Contains(err.Error(), "active_title") {
					if _, err = tx.Exec(r.Context(), `
						INSERT INTO activity_websites (agent_id, tenant_id, day, account, host, visits, active_seconds, last_seen_at, last_title, last_url)
						VALUES ($1::uuid, NULLIF($2,'')::uuid, $3::date, $4, $5, $6, $7, $8, $9, $10)
						ON CONFLICT (agent_id, day, account, host) DO UPDATE SET
							visits=activity_websites.visits + EXCLUDED.visits,
							active_seconds=activity_websites.active_seconds + EXCLUDED.active_seconds,
							last_seen_at=GREATEST(activity_websites.last_seen_at, EXCLUDED.last_seen_at),
							last_title=COALESCE(NULLIF(EXCLUDED.last_title,''), activity_websites.last_title),
							last_url=COALESCE(NULLIF(EXCLUDED.last_url,''), activity_websites.last_url)`,
						a.ID, tid, day, siteAcct, host, max0i(site.Visits), max0i(site.ActiveSeconds), last, title, url); err != nil {
						return err
					}
				} else {
					return err
				}
			}
		}
		for _, page := range req.WebsitePages {
			day := strings.TrimSpace(page.Day)
			host := strings.ToLower(cleanText(page.Host, 253))
			url := cleanText(page.URL, 500)
			if day == "" || host == "" || url == "" {
				continue
			}
			pageAcct := cleanWindowsAccount(page.Account, 120)
			if pageAcct == "" {
				pageAcct = account
			}
			if pageAcct == "" {
				continue
			}
			last, _ := parseTime(page.LastSeenAt)
			if last.IsZero() {
				last = time.Now().UTC()
			}
			title := cleanText(page.Title, 180)
			pageActiveTitle := cleanText(page.ActiveTitle, 500)
			pageActiveURL := cleanText(page.ActiveURL, 2000)
			if pageActiveURL == "" && batchActiveURL != "" && strings.EqualFold(url, batchActiveURL) {
				pageActiveURL = batchActiveURL
				pageActiveTitle = batchActiveTitle
			}
			if _, err := tx.Exec(r.Context(), `
				INSERT INTO activity_website_pages (agent_id, tenant_id, day, account, host, url, title, visits, active_seconds, last_seen_at, active_title, active_url)
				VALUES ($1::uuid, NULLIF($2,'')::uuid, $3::date, $4, $5, $6, $7, $8, $9, $10, $11, $12)
				ON CONFLICT (agent_id, day, account, url) DO UPDATE SET
					visits=activity_website_pages.visits + EXCLUDED.visits,
					active_seconds=activity_website_pages.active_seconds + EXCLUDED.active_seconds,
					last_seen_at=GREATEST(activity_website_pages.last_seen_at, EXCLUDED.last_seen_at),
					title=COALESCE(NULLIF(EXCLUDED.title,''), activity_website_pages.title),
					host=EXCLUDED.host,
					active_title=COALESCE(NULLIF(EXCLUDED.active_title,''), activity_website_pages.active_title),
					active_url=COALESCE(NULLIF(EXCLUDED.active_url,''), activity_website_pages.active_url)`,
				a.ID, tid, day, pageAcct, host, url, title, max0i(page.Visits), max0i(page.ActiveSeconds), last, pageActiveTitle, pageActiveURL); err != nil {
				if strings.Contains(err.Error(), "activity_website_pages") || strings.Contains(err.Error(), "active_url") {
					if _, err = tx.Exec(r.Context(), `
						INSERT INTO activity_website_pages (agent_id, tenant_id, day, account, host, url, title, visits, active_seconds, last_seen_at)
						VALUES ($1::uuid, NULLIF($2,'')::uuid, $3::date, $4, $5, $6, $7, $8, $9, $10)
						ON CONFLICT (agent_id, day, account, url) DO UPDATE SET
							visits=activity_website_pages.visits + EXCLUDED.visits,
							active_seconds=activity_website_pages.active_seconds + EXCLUDED.active_seconds,
							last_seen_at=GREATEST(activity_website_pages.last_seen_at, EXCLUDED.last_seen_at),
							title=COALESCE(NULLIF(EXCLUDED.title,''), activity_website_pages.title),
							host=EXCLUDED.host`,
						a.ID, tid, day, pageAcct, host, url, title, max0i(page.Visits), max0i(page.ActiveSeconds), last); err != nil {
						if strings.Contains(err.Error(), "activity_website_pages") {
							continue
						}
						return err
					}
					continue
				}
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
			for _, tp := range b.TopProcesses {
				if tp.Pid <= 0 {
					continue
				}
				name := cleanText(tp.Name, 120)
				if name == "" {
					name = fmt.Sprintf("pid:%d", tp.Pid)
				}
				if _, err := tx.Exec(r.Context(), `
					INSERT INTO activity_bandwidth_processes (
						agent_id, tenant_id, day, pid, name,
						bytes_in_local, bytes_out_local, bytes_in_internet, bytes_out_internet)
					VALUES ($1::uuid, NULLIF($2,'')::uuid, $3::date, $4, $5, $6, $7, $8, $9)
					ON CONFLICT (agent_id, day, pid) DO UPDATE SET
						name=EXCLUDED.name,
						bytes_in_local=activity_bandwidth_processes.bytes_in_local + EXCLUDED.bytes_in_local,
						bytes_out_local=activity_bandwidth_processes.bytes_out_local + EXCLUDED.bytes_out_local,
						bytes_in_internet=activity_bandwidth_processes.bytes_in_internet + EXCLUDED.bytes_in_internet,
						bytes_out_internet=activity_bandwidth_processes.bytes_out_internet + EXCLUDED.bytes_out_internet`,
					a.ID, tid, strings.TrimSpace(b.Day), tp.Pid, name,
					max0(tp.BytesInLocal), max0(tp.BytesOutLocal), max0(tp.BytesInInternet), max0(tp.BytesOutInternet)); err != nil {
					// Table may be missing before migrate — ignore soft.
					_ = err
				}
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
			acc := cleanWindowsAccount(sh.Account, 120)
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
			acc := cleanWindowsAccount(em.Account, 120)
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
			acc := cleanWindowsAccount(uf.Account, 120)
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
		for _, bv := range req.BlockViolations {
			at, err := parseTime(bv.ObservedAt)
			if err != nil {
				at = time.Now().UTC()
			}
			kind := strings.ToLower(cleanText(bv.Kind, 16))
			switch kind {
			case "website", "app", "file_ext", "usb":
			default:
				continue
			}
			acc := cleanWindowsAccount(bv.Account, 120)
			if acc == "" {
				acc = account
			}
			cnt := bv.Count
			if cnt < 1 {
				cnt = 1
			}
			if cnt > 10_000 {
				cnt = 10_000
			}
			if _, err := tx.Exec(r.Context(), `
				INSERT INTO activity_block_violations (observed_at, agent_id, tenant_id, account, kind, target, detail, url, count)
				VALUES ($1, $2::uuid, NULLIF($3,'')::uuid, $4, $5, $6, $7, $8, $9)`,
				at, a.ID, tid, acc, kind,
				cleanText(bv.Target, 253), cleanText(bv.Detail, 400), cleanText(bv.URL, 500), cnt); err != nil {
				// Older servers without migration 00035 — skip quietly.
				if strings.Contains(err.Error(), "activity_block_violations") {
					continue
				}
				return err
			}
		}
		if batchActiveURL != "" || batchActiveTitle != "" {
			if _, err := tx.Exec(r.Context(), `
				UPDATE agents SET
					active_url=CASE WHEN $2<>'' THEN $2 ELSE active_url END,
					active_title=CASE WHEN $3<>'' THEN $3 ELSE active_title END,
					active_tab_at=now()
				WHERE id=$1::uuid`, a.ID, batchActiveURL, batchActiveTitle); err != nil {
				if !strings.Contains(err.Error(), "active_url") && !strings.Contains(err.Error(), "active_title") {
					return err
				}
			}
		}
		return nil
	})
	if err != nil {
		internalErr(w, r, err)
		return
	}
	if account != "" && len(req.Sessions) > 0 {
		h.enqueueLogonDataGuardACLs(r.Context(), a.ID, a.TenantID, account)
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// enqueueLogonDataGuardACLs pushes apply_dataguard_acls when ACLs marked apply_on_logon
// match the Windows account that just reported a session (Wave 8 thin per-SID logon slice),
// plus Package 3 per-principal device-class policy.
func (h *Handler) enqueueLogonDataGuardACLs(ctx context.Context, agentID, tenantID, account string) {
	if h.CmdSigner == nil || tenantID == "" || account == "" {
		return
	}
	rows, err := h.DB.Query(ctx, `
		SELECT principal_type, principal, can_read, can_write, can_execute, scope,
		       COALESCE(path_prefix,''), COALESCE(deny_paths,'[]'::jsonb)
		FROM dataguard_acls
		WHERE tenant_id=$1::uuid AND apply_on_logon
		  AND (agent_id IS NULL OR agent_id=$3::uuid)
		  AND (
		    lower(principal) = lower($2)
		    OR lower(principal) LIKE '%\\' || lower($2)
		    OR lower($2) LIKE '%\\' || lower(principal)
		  )
		ORDER BY created_at DESC LIMIT 50`, tenantID, account, agentID)
	if err != nil {
		return
	}
	defer rows.Close()
	var acls []map[string]any
	denyWrite := false
	var pathPrefixes, denyPaths []string
	for rows.Next() {
		var pType, principal, scope, pathPrefix string
		var canRead, canWrite, canExec bool
		var denyRaw []byte
		if rows.Scan(&pType, &principal, &canRead, &canWrite, &canExec, &scope, &pathPrefix, &denyRaw) != nil {
			continue
		}
		var denyList []string
		_ = json.Unmarshal(denyRaw, &denyList)
		acls = append(acls, map[string]any{
			"principal_type": pType, "principal": principal,
			"can_read": canRead, "can_write": canWrite, "can_execute": canExec, "scope": scope,
			"path_prefix": pathPrefix, "deny_paths": denyList,
		})
		if !canWrite && (scope == "" || scope == "removable" || scope == "all") {
			denyWrite = true
		}
		if pp := strings.TrimSpace(pathPrefix); pp != "" {
			pathPrefixes = append(pathPrefixes, pp)
		}
		for _, d := range denyList {
			if d = strings.TrimSpace(d); d != "" {
				denyPaths = append(denyPaths, d)
			}
		}
	}

	payload := map[string]any{
		"acls": acls, "deny_write_removable": denyWrite,
		"path_prefixes": pathPrefixes, "deny_paths": denyPaths,
		"trigger": "logon", "account": account, "scope": "principal",
	}
	// Merge matching device-class policy for this principal (Package 3).
	var bt, serial, irda, b1394, imaging, wpd, cd, denyRem bool
	var principal, sid string
	err = h.DB.QueryRow(ctx, `
		SELECT principal, COALESCE(principal_sid,''),
		       block_bluetooth, block_serial, block_irda, block_1394,
		       block_imaging, block_wpd, block_cd_dvd, deny_write_removable
		FROM dataguard_device_policy_principals
		WHERE tenant_id=$1::uuid
		  AND (
		    lower(principal) = lower($2)
		    OR lower(principal) LIKE '%\\' || lower($2)
		    OR lower($2) LIKE '%\\' || lower(principal)
		    OR (principal_sid <> '' AND lower(principal_sid)=lower($2))
		  )
		ORDER BY updated_at DESC LIMIT 1`, tenantID, account).Scan(
		&principal, &sid, &bt, &serial, &irda, &b1394, &imaging, &wpd, &cd, &denyRem)
	if err == nil {
		payload["principal"] = principal
		payload["principal_sid"] = sid
		payload["block_bluetooth"] = bt
		payload["block_serial"] = serial
		payload["block_irda"] = irda
		payload["block_1394"] = b1394
		payload["block_imaging"] = imaging
		payload["block_wpd"] = wpd
		payload["block_cd_dvd"] = cd
		if denyRem {
			payload["deny_write_removable"] = true
		}
	} else if len(acls) == 0 {
		return
	}

	_ = pgx.BeginFunc(ctx, h.DB, func(tx pgx.Tx) error {
		_, e := store.EnqueueCommand(ctx, tx, h.CmdSigner, agentID, "apply_dataguard_acls", payload, 2*time.Hour, nil, nil)
		return e
	})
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

func parseWebAllowList(raw []byte) []string {
	if len(raw) == 0 {
		return []string{}
	}
	var list []string
	if json.Unmarshal(raw, &list) != nil {
		return []string{}
	}
	out := make([]string, 0, len(list))
	for _, s := range list {
		s = strings.TrimSpace(s)
		if s != "" {
			out = append(out, s)
		}
	}
	return out
}

func loadActivityPolicyForAgent(ctx context.Context, db interface {
	QueryRow(context.Context, string, ...any) pgx.Row
	Query(context.Context, string, ...any) (pgx.Rows, error)
}, agentID, tenantID string) map[string]any {
	out := map[string]any{
		"work_time": true, "apps": true, "websites": true, "prints": true, "bandwidth": true,
		"screenshots": false, "emails": false, "block_apps": false, "block_websites": false,
		"uia_active_tab_enabled": false,
		"idle_break_minutes": 5, "screenshot_interval_min": 15,
		"block_page_html": "", "block_rules": []any{},
	}
	if tenantID == "" {
		return out
	}
	var branchID string
	_ = db.QueryRow(ctx, `SELECT COALESCE(branch_id::text,'') FROM agents WHERE id=$1::uuid`, agentID).Scan(&branchID)

	var work, apps, sites, prints, bw, shots, emails, blockApps, blockSites, tcpipFilter, uiaTab bool
	var pacEnabled, mitmEnabled, webDenyDefault bool
	var idle, shotInterval int
	var blockHTML string
	var webAllowRaw []byte
	tcpipFilter = true
	loaded := false
	if branchID != "" {
		err := db.QueryRow(ctx, `
			SELECT work_time, apps, websites, prints, bandwidth, screenshots, emails, block_apps, block_websites,
				idle_break_minutes, screenshot_interval_min, COALESCE(block_page_html,''),
				COALESCE(tcpip_filter_enabled, true),
				COALESCE(pac_enabled, false), COALESCE(mitm_enabled, false),
				COALESCE(web_deny_default, false), COALESCE(web_allow_list, '[]'::jsonb),
				COALESCE(uia_active_tab_enabled, false)
			FROM activity_branch_policies WHERE branch_id=$1::uuid`, branchID).
			Scan(&work, &apps, &sites, &prints, &bw, &shots, &emails, &blockApps, &blockSites, &idle, &shotInterval, &blockHTML, &tcpipFilter,
				&pacEnabled, &mitmEnabled, &webDenyDefault, &webAllowRaw, &uiaTab)
		loaded = err == nil
	}
	if !loaded {
		err := db.QueryRow(ctx, `
			SELECT work_time, apps, websites, prints, bandwidth,
				COALESCE(screenshots,false), COALESCE(emails,false),
				COALESCE(block_apps,false), COALESCE(block_websites,false),
				idle_break_minutes, COALESCE(screenshot_interval_min,15),
				COALESCE(block_page_html,''), COALESCE(tcpip_filter_enabled, true),
				COALESCE(pac_enabled, false), COALESCE(mitm_enabled, false),
				COALESCE(web_deny_default, false), COALESCE(web_allow_list, '[]'::jsonb),
				COALESCE(uia_active_tab_enabled, false)
			FROM activity_policies WHERE tenant_id=$1::uuid`, tenantID).
			Scan(&work, &apps, &sites, &prints, &bw, &shots, &emails, &blockApps, &blockSites, &idle, &shotInterval, &blockHTML, &tcpipFilter,
				&pacEnabled, &mitmEnabled, &webDenyDefault, &webAllowRaw, &uiaTab)
		if err != nil {
			work, apps, sites, prints, bw = true, true, true, true, true
			idle, shotInterval = 5, 15
			blockHTML = ""
			tcpipFilter = true
		}
	}
	out = map[string]any{
		"work_time": work, "apps": apps, "websites": sites, "prints": prints, "bandwidth": bw,
		"screenshots": shots, "emails": emails, "block_apps": blockApps, "block_websites": blockSites,
		"idle_break_minutes": idle, "screenshot_interval_min": shotInterval,
		"block_page_html": blockHTML,
		"tcpip_filter_enabled": tcpipFilter,
		"pac_enabled":          pacEnabled,
		"mitm_enabled":         mitmEnabled,
		"web_deny_default":     webDenyDefault,
		"web_allow_list":       parseWebAllowList(webAllowRaw),
		"uia_active_tab_enabled": uiaTab,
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
	// Heartbeat carries static (+ allow) WWW rules only. Huge dynamic feeds (CERT)
	// sync via GET /agent/v1/webfilter/dynamic so admin wildcards are never truncated.
	rules = append(rules, expandWebFilterLists(ctx, db, tenantID, branchID, "static")...)
	if len(rules) > webfilter.MaxPatternsToAgent+500 {
		rules = rules[:webfilter.MaxPatternsToAgent+500]
	}
	out["block_rules"] = rules
	out["dynamic_revision"] = dynamicWebFilterRevision(ctx, db, tenantID, branchID)
	out["dynamic_enabled"] = out["dynamic_revision"] != ""

	// Auto-enable enforcement when website/app rules (or expanded filter lists) exist.
	// Admins often add block lists without flipping the Activity toggle — without this
	// the agent clears hosts and never starts the block page server.
	if !blockSites {
		for _, r := range rules {
			m, ok := r.(map[string]any)
			if !ok {
				continue
			}
			kind, _ := m["kind"].(string)
			if strings.EqualFold(kind, "website") {
				blockSites = true
				out["block_websites"] = true
				break
			}
		}
	}
	if !blockSites {
		if rev, _ := out["dynamic_revision"].(string); rev != "" {
			blockSites = true
			out["block_websites"] = true
		}
	}
	if webDenyDefault {
		blockSites = true
		out["block_websites"] = true
	}
	if !blockApps {
		for _, r := range rules {
			m, ok := r.(map[string]any)
			if !ok {
				continue
			}
			kind, _ := m["kind"].(string)
			if strings.EqualFold(kind, "app") {
				blockApps = true
				out["block_apps"] = true
				break
			}
		}
	}

	// Merge global Options (panel_options) into agent policy.
	var optRaw []byte
	if err := db.QueryRow(ctx, `SELECT data FROM panel_options WHERE id=1`).Scan(&optRaw); err == nil && len(optRaw) > 0 {
		var opts map[string]any
		if json.Unmarshal(optRaw, &opts) == nil {
			if ua, ok := opts["user_activity"].(map[string]any); ok {
				if ln, ok := ua["local_networks"]; ok {
					out["local_networks"] = ln
				}
				if pp, ok := ua["proxy_ports"].(string); ok {
					out["proxy_ports"] = pp
				}
			}
			if bm, ok := opts["block_messages"].(map[string]any); ok {
				if msg, ok := bm["app_message"].(string); ok && msg != "" {
					out["block_app_message"] = msg
				}
				if msg, ok := bm["dataguard_message"].(string); ok && msg != "" {
					out["block_dataguard_message"] = msg
				}
				if msg, ok := bm["file_ext_message"].(string); ok && msg != "" {
					out["block_file_ext_message"] = msg
				}
				// Tenant block_page_html wins; else global website_html.
				if cur, _ := out["block_page_html"].(string); strings.TrimSpace(cur) == "" {
					if html, ok := bm["website_html"].(string); ok && strings.TrimSpace(html) != "" {
						out["block_page_html"] = html
					}
				}
			}
			if inv, ok := opts["inventory"].(map[string]any); ok {
				if ep, ok := inv["exclude_paths"]; ok {
					out["inventory_exclude_paths"] = ep
				}
			}
			if ui, ok := opts["agent_ui"].(map[string]any); ok {
				out["agent_ui"] = ui
			} else {
				// Defaults: tray always visible + monitoring notice on.
				out["agent_ui"] = map[string]any{
					"tray_mode":               "always",
					"show_tray":               true,
					"minimize_to_tray":        true,
					"show_monitoring_notice":  true,
					"notice_text_pl":          "Ta stacja jest monitorowana przez Ar-Net Control Panel. Aktywność, WWW, aplikacje, USB i zdalny dostęp mogą być rejestrowane.",
					"allow_mute_notice":       false,
					"show_remote_balloon":     true,
					"show_block_toasts":       true,
				}
			}
		}
	}
	return out
}

// expandWebFilterLists flattens enabled WWW lists into agent block_rules.
// mode: "static" (heartbeat), "dynamic" (dedicated sync), or "" (both — tests/legacy).
// Outside an optional schedule window, block lists are skipped (allow lists stay active).
func expandWebFilterLists(ctx context.Context, db interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
}, tenantID, branchID, mode string) []any {
	mode = strings.ToLower(strings.TrimSpace(mode))
	rows, err := db.Query(ctx, `
		SELECT list_type, action, patterns_text, cached_patterns,
			schedule_enabled, schedule_days, schedule_start_min, schedule_end_min
		FROM activity_web_filter_lists
		WHERE tenant_id=$1::uuid AND enabled
		  AND (branch_id IS NULL OR branch_id=NULLIF($2,'')::uuid)
		ORDER BY CASE WHEN action='allow' THEN 0 ELSE 1 END,
			CASE WHEN lower(list_type)='static' THEN 0 ELSE 1 END,
			CASE WHEN branch_id IS NOT NULL THEN 0 ELSE 1 END,
			name
		LIMIT 200`, tenantID, branchID)
	if err != nil {
		return nil
	}
	defer rows.Close()

	loc, err := time.LoadLocation("Europe/Warsaw")
	if err != nil {
		loc = time.Local
	}
	now := time.Now()
	out := make([]any, 0, 256)
	seen := make(map[string]struct{}, 256)
	maxN := webfilter.MaxPatternsToAgent
	if mode == "dynamic" {
		maxN = webfilter.MaxPatternsPerList
	}
	for rows.Next() {
		var listType, action, patternsText, cached string
		var schedEnabled bool
		var days string
		var startMin, endMin int
		if rows.Scan(&listType, &action, &patternsText, &cached, &schedEnabled, &days, &startMin, &endMin) != nil {
			continue
		}
		lt := strings.ToLower(strings.TrimSpace(listType))
		if mode == "static" && lt == "dynamic" && action != "allow" {
			continue
		}
		if mode == "dynamic" && lt != "dynamic" {
			continue
		}
		if action != "allow" {
			action = "block"
		}
		// Schedule gates block lists only (hours when the site is blocked).
		if action == "block" && !webfilter.InSchedule(schedEnabled, days, startMin, endMin, now, loc) {
			continue
		}
		patterns := webfilter.ExpandActivePatterns(listType, patternsText, cached)
		for _, p := range patterns {
			key := action + "|" + strings.ToLower(p)
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}
			out = append(out, map[string]any{"kind": "website", "pattern": p, "action": action})
			if len(out) >= maxN {
				return out
			}
		}
	}
	return out
}

func dynamicWebFilterRevision(ctx context.Context, db interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
}, tenantID, branchID string) string {
	rows, err := db.Query(ctx, `
		SELECT COALESCE(content_hash,''), COALESCE(cached_patterns,''),
			schedule_enabled, schedule_days, schedule_start_min, schedule_end_min, action
		FROM activity_web_filter_lists
		WHERE tenant_id=$1::uuid AND enabled AND lower(list_type)='dynamic'
		  AND (branch_id IS NULL OR branch_id=NULLIF($2,'')::uuid)`, tenantID, branchID)
	if err != nil {
		return ""
	}
	defer rows.Close()
	loc, err := time.LoadLocation("Europe/Warsaw")
	if err != nil {
		loc = time.Local
	}
	now := time.Now()
	h := sha256.New()
	anyActive := false
	for rows.Next() {
		var hash, cached, days, action string
		var schedEnabled bool
		var startMin, endMin int
		if rows.Scan(&hash, &cached, &schedEnabled, &days, &startMin, &endMin, &action) != nil {
			continue
		}
		if action != "allow" {
			action = "block"
		}
		if action == "block" && !webfilter.InSchedule(schedEnabled, days, startMin, endMin, now, loc) {
			continue
		}
		anyActive = true
		if hash == "" {
			sum := sha256.Sum256([]byte(cached))
			hash = hex.EncodeToString(sum[:])
		}
		// Include schedule identity so admin edits to the window bump revision
		// even when CERT content_hash is unchanged.
		_, _ = h.Write([]byte(fmt.Sprintf("%s|%s|%t|%s|%d|%d\n", hash, action, schedEnabled, days, startMin, endMin)))
	}
	if !anyActive {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
}

// handleWebFilterDynamic returns the full enabled dynamic WWW pattern set for this agent’s tenant.
// Used so CERT-scale lists do not compete with static admin rules in the heartbeat payload.
func (h *Handler) handleWebFilterDynamic(w http.ResponseWriter, r *http.Request) {
	a := current(r)
	if a == nil || a.TenantID == "" {
		writeErr(w, 401, "unauthorized", "Wymagany agent z tenantem.")
		return
	}
	var branchID string
	_ = h.DB.QueryRow(r.Context(), `SELECT COALESCE(branch_id::text,'') FROM agents WHERE id=$1::uuid`, a.ID).Scan(&branchID)
	rev := dynamicWebFilterRevision(r.Context(), h.DB, a.TenantID, branchID)
	if ifNone := strings.TrimSpace(r.Header.Get("If-None-Match")); ifNone != "" && rev != "" && ifNone == rev {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	rules := expandWebFilterLists(r.Context(), h.DB, a.TenantID, branchID, "dynamic")
	patterns := make([]map[string]any, 0, len(rules))
	for _, r0 := range rules {
		m, ok := r0.(map[string]any)
		if !ok {
			continue
		}
		patterns = append(patterns, m)
	}
	if rev != "" {
		w.Header().Set("ETag", rev)
	}
	writeJSON(w, 200, map[string]any{
		"revision": rev,
		"patterns": patterns,
		"count":    len(patterns),
	})
}
