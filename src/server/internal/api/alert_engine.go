package api

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/ar-net/ar-net-panel/server/internal/notify"
	"github.com/ar-net/ar-net-panel/server/internal/reports"
	"github.com/ar-net/ar-net-panel/server/internal/store"
)

// RunAlertNotify delivers notifications for recent open alerts / network check downs / USB events.
func (s *Server) RunAlertNotify(ctx context.Context) (int, error) {
	if s.Notify == nil {
		return 0, nil
	}
	n := 0
	n += s.notifyOpenAlerts(ctx)
	n += s.notifyNetworkCheckDown(ctx)
	n += s.notifyUSBEvents(ctx)
	n += s.notifyMissingKB(ctx)
	n += s.notifyBackupRPO(ctx)
	n += s.notifyProductivityDigest(ctx)
	n += s.notifyLiveMetricThresholds(ctx)
	n += s.processAlertFireState(ctx)
	return n, nil
}

// notifyLiveMetricThresholds raises WMI load alerts from heartbeat live_*_pct.
// alert_rules.threshold is percent (default 90 when 0). Dedupes open alerts for 30 minutes.
func (s *Server) notifyLiveMetricThresholds(ctx context.Context) int {
	type metric struct {
		event, col, label string
	}
	metrics := []metric{
		{"live_cpu_high", "live_cpu_pct", "CPU"},
		{"live_mem_high", "live_mem_pct", "RAM"},
		{"live_disk_high", "live_disk_pct", "dysk"},
	}
	n := 0
	for _, m := range metrics {
		rows, err := s.Store.DB.Query(ctx, `
			SELECT g.id::text, g.hostname, COALESCE(g.tenant_id::text,''), COALESCE(`+m.col+`, 0)
			FROM agents g
			WHERE g.status = 'active'
			  AND `+m.col+` IS NOT NULL
			  AND g.last_heartbeat_at > now() - interval '5 minutes'`)
		if err != nil {
			continue
		}
		for rows.Next() {
			var agentID, host, tid string
			var pct float64
			if rows.Scan(&agentID, &host, &tid, &pct) != nil {
				continue
			}
			pctI := int(pct + 0.5)
			threshold := s.liveMetricThreshold(ctx, m.event, tid)
			if pctI < threshold {
				continue
			}
			title := fmt.Sprintf("%s · %s ≥ %d%% (teraz %d%%)", host, m.label, threshold, pctI)
			det := map[string]any{
				"agent_id": agentID, "hostname": host, "metric": m.col,
				"value": pctI, "count": pctI, "threshold": threshold,
			}
			if tid != "" {
				_, _ = s.Store.DB.Exec(ctx, `
					INSERT INTO alerts (tenant_id, agent_id, kind, severity, title, details)
					SELECT $1::uuid, $2::uuid, $3, 'warning', $4, $5::jsonb
					WHERE NOT EXISTS (
						SELECT 1 FROM alerts
						WHERE agent_id=$2::uuid AND kind=$3 AND status<>'closed'
						  AND created_at > now() - interval '30 minutes'
					)`, tid, agentID, m.event, title, mustJSONMap(det))
			}
			if s.Notify != nil {
				s.Notify.Send(ctx, notify.Event{
					Type: m.event, Severity: "warning", Title: title, TenantID: tid,
					Details: det, At: time.Now().UTC(),
				})
				s.dispatchAlertRules(ctx, m.event, tid, "warning", title, det)
			}
			n++
		}
		rows.Close()
	}
	return n
}

func (s *Server) liveMetricThreshold(ctx context.Context, eventType, tenantID string) int {
	var th int
	_ = s.Store.DB.QueryRow(ctx, `
		SELECT COALESCE(NULLIF(threshold,0), 90)
		FROM alert_rules
		WHERE enabled AND event_type=$1
		  AND (tenant_id IS NULL OR ($2<>'' AND tenant_id=$2::uuid))
		ORDER BY CASE WHEN tenant_id IS NULL THEN 1 ELSE 0 END
		LIMIT 1`, eventType, tenantID).Scan(&th)
	if th <= 0 {
		return 90
	}
	if th > 100 {
		return 100
	}
	return th
}

// notifyProductivityDigest sends a daily productivity alert (work time + top apps)
// for tenants with productivity_digest enabled on activity_policies. Runs after 07:00 Europe/Warsaw.
func (s *Server) notifyProductivityDigest(ctx context.Context) int {
	if s.Notify == nil {
		return 0
	}
	loc, err := time.LoadLocation("Europe/Warsaw")
	if err != nil {
		loc = time.FixedZone("CET", 3600)
	}
	now := time.Now().In(loc)
	if now.Hour() < 7 {
		return 0
	}
	rows, err := s.Store.DB.Query(ctx, `
		SELECT p.tenant_id::text, t.name
		FROM activity_policies p JOIN tenants t ON t.id=p.tenant_id
		WHERE COALESCE(p.productivity_digest, false) = true`)
	if err != nil {
		return 0
	}
	defer rows.Close()
	n := 0
	day := now.Format("2006-01-02")
	from := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, loc).Add(-24 * time.Hour).UTC()
	to := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, loc).UTC()
	for rows.Next() {
		var tid, tname string
		if rows.Scan(&tid, &tname) != nil {
			continue
		}
		var last *time.Time
		_ = s.Store.DB.QueryRow(ctx, `SELECT last_sent_at FROM productivity_digest_state WHERE tenant_id=$1::uuid`, tid).Scan(&last)
		if last != nil && last.In(loc).Format("2006-01-02") == day {
			continue
		}
		var active, idle int64
		_ = s.Store.DB.QueryRow(ctx, `
			SELECT COALESCE(SUM(active_seconds),0), COALESCE(SUM(idle_seconds),0)
			FROM activity_sessions WHERE tenant_id=$1::uuid AND started_at >= $2 AND started_at < $3`,
			tid, from, to).Scan(&active, &idle)
		top := ""
		q, qerr := s.Store.DB.Query(ctx, `
			SELECT COALESCE(NULLIF(display_name,''), exe_name), SUM(active_ms)::bigint
			FROM activity_app_usage WHERE tenant_id=$1::uuid AND day >= $2::date AND day < $3::date
			GROUP BY 1 ORDER BY 2 DESC LIMIT 5`, tid, from, to)
		if qerr == nil {
			parts := []string{}
			for q.Next() {
				var name string
				var ms int64
				if q.Scan(&name, &ms) == nil {
					parts = append(parts, fmt.Sprintf("%s (%dh)", name, ms/3600000))
				}
			}
			q.Close()
			top = strings.Join(parts, ", ")
		}
		topUsers := ""
		uq, uerr := s.Store.DB.Query(ctx, `
			SELECT COALESCE(NULLIF(account,''), '(brak)'), COALESCE(SUM(active_seconds),0)::bigint
			FROM activity_sessions WHERE tenant_id=$1::uuid AND started_at >= $2 AND started_at < $3
			GROUP BY 1 ORDER BY 2 DESC LIMIT 5`, tid, from, to)
		if uerr == nil {
			parts := []string{}
			for uq.Next() {
				var acct string
				var sec int64
				if uq.Scan(&acct, &sec) == nil {
					parts = append(parts, fmt.Sprintf("%s (%dh)", acct, sec/3600))
				}
			}
			uq.Close()
			topUsers = strings.Join(parts, ", ")
		}
		title := fmt.Sprintf("Produktywność dzienna — %s", tname)
		details := map[string]any{
			"active_seconds": active, "idle_seconds": idle, "top_apps": top, "top_accounts": topUsers,
			"period": from.Format(time.RFC3339) + " … " + to.Format(time.RFC3339),
		}
		_, _ = s.Store.DB.Exec(ctx, `
			INSERT INTO alerts (tenant_id, kind, severity, title, details)
			VALUES ($1::uuid, 'productivity_daily', 'info', $2, $3::jsonb)`,
			tid, title, mustJSONMap(details))
		s.Notify.Send(ctx, notify.Event{
			Type: "productivity_daily", Severity: "info", Title: title, TenantID: tid, Details: details, At: time.Now().UTC(),
		})
		_, _ = s.Store.DB.Exec(ctx, `
			INSERT INTO productivity_digest_state (tenant_id, last_sent_at) VALUES ($1::uuid, now())
			ON CONFLICT (tenant_id) DO UPDATE SET last_sent_at=now()`, tid)
		n++
	}
	return n
}

func (s *Server) notifyOpenAlerts(ctx context.Context) int {
	rows, err := s.Store.DB.Query(ctx, `
		SELECT a.id::text, a.kind, a.severity, a.title, COALESCE(a.tenant_id::text,''), COALESCE(g.hostname,''), a.details
		FROM alerts a LEFT JOIN agents g ON g.id=a.agent_id
		WHERE a.status<>'closed' AND a.created_at > now() - interval '10 minutes'
		  AND COALESCE(a.details->>'notified','') <> '1'
		LIMIT 50`)
	if err != nil {
		slog.Warn("alert notify query", "err", err)
		return 0
	}
	defer rows.Close()
	n := 0
	for rows.Next() {
		var id, kind, sev, title, tid, host string
		var details []byte
		if err := rows.Scan(&id, &kind, &sev, &title, &tid, &host, &details); err != nil {
			continue
		}
		evType := kind
		switch kind {
		case "usb":
			evType = "usb_connect"
		}
		det := map[string]any{"alert_id": id, "host": host}
		_ = json.Unmarshal(details, &det)
		s.Notify.Send(ctx, notify.Event{Type: evType, Severity: sev, Title: title, TenantID: tid, Details: det, At: time.Now().UTC()})
		s.dispatchAlertRules(ctx, evType, tid, sev, title, det)
		_, _ = s.Store.DB.Exec(ctx, `UPDATE alerts SET details = COALESCE(details,'{}'::jsonb) || '{"notified":"1"}'::jsonb WHERE id=$1::uuid`, id)
		n++
	}
	return n
}

func (s *Server) notifyNetworkCheckDown(ctx context.Context) int {
	rows, err := s.Store.DB.Query(ctx, `
		SELECT a.id::text, a.severity, a.title, COALESCE(s.tenant_id::text,''), COALESCE(host(d.ip),''),
		       COALESCE(a.site_id::text,''), COALESCE(a.device_id::text,'')
		FROM network_alerts a
		JOIN network_sites s ON s.id=a.site_id
		LEFT JOIN network_devices d ON d.id=a.device_id
		WHERE a.status='open' AND a.created_at > now() - interval '10 minutes'
		  AND COALESCE(a.details->>'notified','') <> '1'
		LIMIT 50`)
	if err != nil {
		return 0
	}
	defer rows.Close()
	n := 0
	for rows.Next() {
		var id, sev, title, tid, ip, siteID, deviceID string
		if err := rows.Scan(&id, &sev, &title, &tid, &ip, &siteID, &deviceID); err != nil {
			continue
		}
		det := map[string]any{"network_alert_id": id, "ip": ip, "site_id": siteID, "device_id": deviceID}
		s.Notify.Send(ctx, notify.Event{Type: "check_down", Severity: sev, Title: title, TenantID: tid, Details: det, At: time.Now().UTC()})
		s.Notify.Send(ctx, notify.Event{Type: "network_down", Severity: sev, Title: title, TenantID: tid, Details: det, At: time.Now().UTC()})
		s.dispatchAlertRules(ctx, "check_down", tid, sev, title, det)
		s.dispatchAlertRules(ctx, "network_down", tid, sev, title, det)
		_, _ = s.Store.DB.Exec(ctx, `UPDATE network_alerts SET details = COALESCE(details,'{}'::jsonb) || '{"notified":"1"}'::jsonb WHERE id=$1::uuid`, id)
		n++
	}
	return n
}

func (s *Server) notifyUSBEvents(ctx context.Context) int {
	rows, err := s.Store.DB.Query(ctx, `
		SELECT e.id, COALESCE(e.tenant_id::text,''), COALESCE(a.hostname,''), e.device_name, e.device_id, e.action
		FROM usb_events e LEFT JOIN agents a ON a.id=e.agent_id
		WHERE e.observed_at > now() - interval '10 minutes'
		  AND COALESCE(e.details->>'notified','') <> '1'
		ORDER BY e.id DESC LIMIT 50`)
	if err != nil {
		return 0
	}
	defer rows.Close()
	n := 0
	for rows.Next() {
		var id int64
		var tid, host, dname, did, action string
		if err := rows.Scan(&id, &tid, &host, &dname, &did, &action); err != nil {
			continue
		}
		title := fmt.Sprintf("USB %s: %s @ %s", action, firstNonEmpty(dname, did), host)
		det := map[string]any{"usb_event_id": id, "host": host, "device": firstNonEmpty(dname, did)}
		s.Notify.Send(ctx, notify.Event{
			Type: "usb_connect", Severity: "info", Title: title, TenantID: tid,
			Details: det, At: time.Now().UTC(),
		})
		// Legacy subscription key
		s.Notify.Send(ctx, notify.Event{
			Type: "usb", Severity: "info", Title: title, TenantID: tid,
			Details: det, At: time.Now().UTC(),
		})
		s.dispatchAlertRules(ctx, "usb_connect", tid, "info", title, det)
		_, _ = s.Store.DB.Exec(ctx, `UPDATE usb_events SET details = COALESCE(details,'{}'::jsonb) || '{"notified":"1"}'::jsonb WHERE id=$1`, id)
		n++
	}
	return n
}

func (s *Server) notifyMissingKB(ctx context.Context) int {
	// one digest per tenant for critical missing KB newly detected (+ compliance posture)
	rows, err := s.Store.DB.Query(ctx, `
		SELECT COALESCE(g.tenant_id::text,''),
			count(*)::int,
			count(DISTINCT p.agent_id)::int,
			COALESCE(array_agg(DISTINCT g.hostname ORDER BY g.hostname), '{}')
		FROM patch_status p JOIN agents g ON g.id=p.agent_id
		WHERE NOT p.installed AND lower(p.severity) IN ('critical','important')
		  AND p.detected_at > now() - interval '15 minutes'
		  AND g.status<>'revoked'
		GROUP BY g.tenant_id`)
	if err != nil {
		return 0
	}
	defer rows.Close()
	n := 0
	for rows.Next() {
		var tid string
		var cnt, hosts int
		var hostnames []string
		if err := rows.Scan(&tid, &cnt, &hosts, &hostnames); err != nil || cnt == 0 {
			continue
		}
		if len(hostnames) > 8 {
			hostnames = hostnames[:8]
		}
		title := fmt.Sprintf("Brakujące krytyczne KB: %d na %d host(ach)", cnt, hosts)
		det := map[string]any{"count": cnt, "hosts": hosts, "hostnames": hostnames}
		s.Notify.Send(ctx, notify.Event{
			Type: "missing_kb", Severity: "warning",
			Title: title, TenantID: tid,
			Details: det, At: time.Now().UTC(),
		})
		s.dispatchAlertRules(ctx, "missing_kb", tid, "warning", title, det)
		// Alias for alert_rules subscribed as patch_critical.
		s.Notify.Send(ctx, notify.Event{
			Type: "patch_critical", Severity: "warning",
			Title: title, TenantID: tid,
			Details: det, At: time.Now().UTC(),
		})
		s.dispatchAlertRules(ctx, "patch_critical", tid, "warning", title, det)
		n++
	}
	return n
}

// dispatchAlertRules applies explicit alert_rules (event→email / create_alert) for a tenant.
func (s *Server) dispatchAlertRules(ctx context.Context, eventType, tenantID, sev, title string, details map[string]any) {
	if s.Notify == nil {
		return
	}
	rows, err := s.Store.DB.Query(ctx, `
		SELECT id::text, actions, COALESCE(channel_id::text,''), threshold, COALESCE(quiet_hours, '{}'::jsonb),
		       COALESCE(match_oid_prefix,''), COALESCE(delay_sec,0), COALESCE(repeat_every_min,0),
		       COALESCE(on_end,false), COALESCE(email_subject_tpl,''), COALESCE(email_body_html,''),
		       COALESCE(name,''),
		       COALESCE(network_map_id::text,''), COALESCE(site_id::text,''), COALESCE(device_id::text,''),
		       COALESCE(inherit_children,true)
		FROM alert_rules
		WHERE enabled AND event_type=$1
		  AND (tenant_id IS NULL OR ($2<>'' AND tenant_id=$2::uuid))`, eventType, tenantID)
	if err != nil {
		return
	}
	defer rows.Close()
	trapOID := ""
	if details != nil {
		if v, ok := details["oid"].(string); ok {
			trapOID = v
		}
	}
	for rows.Next() {
		var id, channelID, oidPrefix, subjTpl, bodyHTML, ruleName string
		var ruleMapID, ruleSiteID, ruleDeviceID string
		var actionsRaw, quietRaw []byte
		var threshold, delaySec, repeatMin int
		var onEnd, inheritChildren bool
		if err := rows.Scan(&id, &actionsRaw, &channelID, &threshold, &quietRaw, &oidPrefix,
			&delaySec, &repeatMin, &onEnd, &subjTpl, &bodyHTML, &ruleName,
			&ruleMapID, &ruleSiteID, &ruleDeviceID, &inheritChildren); err != nil {
			continue
		}
		if !s.alertRuleScopeMatches(ctx, ruleMapID, ruleSiteID, ruleDeviceID, inheritChildren, details) {
			continue
		}
		if eventType == "snmp_trap" {
			oidPrefix = strings.TrimSpace(oidPrefix)
			if oidPrefix != "" && trapOID != "" &&
				!strings.HasPrefix(trapOID, oidPrefix) && !strings.Contains(trapOID, oidPrefix) {
				continue
			}
		}
		inQuiet := quietHoursActive(quietRaw, time.Now())
		if threshold > 0 {
			cnt := 0
			if details != nil {
				switch v := details["count"].(type) {
				case int:
					cnt = v
				case float64:
					cnt = int(v)
				}
			}
			if cnt > 0 && cnt < threshold {
				continue
			}
		}
		var actions []string
		_ = json.Unmarshal(actionsRaw, &actions)
		wantNotify, wantAlert := false, false
		var wantRestartService, wantRunCommand, wantReboot, wantShutdown, wantEventLog, wantServiceCtrl bool
		var wantWriteFile, wantSNMPTrap, wantDesktopNotify, wantSMS bool
		for _, a := range actions {
			switch strings.ToLower(strings.TrimSpace(a)) {
			case "email", "webhook", "teams", "notify":
				wantNotify = true
			case "create_alert", "alert":
				wantAlert = true
			case "restart_service":
				wantRestartService = true
			case "service_control", "start_service", "stop_service":
				wantServiceCtrl = true
			case "run_command":
				wantRunCommand = true
			case "write_to_file":
				wantWriteFile = true
			case "send_snmp_trap":
				wantSNMPTrap = true
			case "desktop_notify":
				wantDesktopNotify = true
			case "sms":
				wantSMS = true
			case "reboot_host", "reboot":
				wantReboot = true
			case "shutdown_host", "shutdown":
				wantShutdown = true
			case "write_event_log", "event_log":
				wantEventLog = true
			}
		}
		detCopy := cloneDetails(details)
		detCopy["severity"] = sev
		detCopy["title"] = title
		fp := alertFingerprint(eventType, title, details)

		// Track active condition for delay / repeat / on_end.
		if delaySec > 0 || repeatMin > 0 || onEnd {
			var pending any
			if delaySec > 0 {
				pending = time.Now().UTC().Add(time.Duration(delaySec) * time.Second)
			}
			_, _ = s.Store.DB.Exec(ctx, `
				INSERT INTO alert_rule_fire_state
				  (rule_id, fingerprint, tenant_id, first_seen_at, last_seen_at, pending_until, active, details)
				VALUES ($1::uuid, $2, NULLIF($3,'')::uuid, now(), now(), $4, true, $5::jsonb)
				ON CONFLICT (rule_id, fingerprint) DO UPDATE SET
				  last_seen_at=now(), active=true,
				  pending_until=COALESCE(alert_rule_fire_state.pending_until, EXCLUDED.pending_until),
				  details=EXCLUDED.details,
				  tenant_id=COALESCE(EXCLUDED.tenant_id, alert_rule_fire_state.tenant_id)`,
				id, fp, tenantID, pending, mustJSONMap(detCopy))
		}

		// Delayed notify: wait for processAlertFireState; still allow create_alert immediately if no delay.
		deferNotify := delaySec > 0
		if wantAlert && tenantID != "" && !deferNotify {
			_, _ = s.Store.DB.Exec(ctx, `
				INSERT INTO alerts (tenant_id, kind, severity, title, details)
				SELECT $1::uuid, $2, $3, $4, $5::jsonb
				WHERE NOT EXISTS (
					SELECT 1 FROM alerts WHERE tenant_id=$1::uuid AND kind=$2 AND status<>'closed'
					  AND title=$4 AND created_at > now() - interval '30 minutes'
				)`, tenantID, eventType, sev, title, mustJSONMap(details))
		}
		// Quiet hours suppress outbound notify/SMS/desktop; create_alert + corrective still run.
		if wantNotify && !inQuiet && !deferNotify {
			evDetails := details
			if subjTpl != "" || bodyHTML != "" {
				evDetails = cloneDetails(details)
				if subjTpl != "" {
					evDetails["email_subject_tpl"] = subjTpl
				}
				if bodyHTML != "" {
					evDetails["email_body_html"] = bodyHTML
				}
				evDetails["rule"] = ruleName
				evDetails["message"] = title
			}
			ev := notify.Event{Type: eventType, Severity: sev, Title: title, TenantID: tenantID, Details: evDetails, At: time.Now().UTC()}
			if channelID != "" {
				s.Notify.SendToChannel(ctx, channelID, ev)
			} else {
				s.Notify.Send(ctx, ev)
			}
			if delaySec == 0 && (repeatMin > 0 || onEnd) {
				_, _ = s.Store.DB.Exec(ctx, `
					UPDATE alert_rule_fire_state SET last_fired_at=now()
					WHERE rule_id=$1::uuid AND fingerprint=$2`, id, fp)
			}
		}
		if wantSMS && !inQuiet && !deferNotify {
			s.sendSMSAlert(ctx, tenantID, title, id)
		}
		if wantWriteFile {
			s.writeAlertToFile(ctx, tenantID, eventType, sev, title, details, id)
		}
		if wantSNMPTrap && !inQuiet && !deferNotify {
			s.sendSNMPTrapAlert(ctx, tenantID, eventType, title, details, id)
		}
		if wantDesktopNotify && !inQuiet && !deferNotify {
			s.queueDesktopNotify(ctx, tenantID, eventType, sev, title, details, id)
		}
		if wantRestartService || wantRunCommand || wantReboot || wantShutdown || wantEventLog || wantServiceCtrl {
			s.enqueueCorrective(ctx, details, wantRestartService, wantRunCommand, wantReboot, wantShutdown, wantEventLog, wantServiceCtrl)
		}
		_ = onEnd
		_ = ruleName
	}
}

// alertRuleScopeMatches applies Atlas→map→site→host scoping.
// Tenant-wide rules (no map/site/device) always match. Narrower scopes require
// matching IDs in details; map scope also matches map members when inherit_children.
func (s *Server) alertRuleScopeMatches(ctx context.Context, ruleMapID, ruleSiteID, ruleDeviceID string, inherit bool, details map[string]any) bool {
	ruleMapID = strings.TrimSpace(ruleMapID)
	ruleSiteID = strings.TrimSpace(ruleSiteID)
	ruleDeviceID = strings.TrimSpace(ruleDeviceID)
	if ruleMapID == "" && ruleSiteID == "" && ruleDeviceID == "" {
		return true
	}
	evDevice := detailString(details, "device_id")
	evSite := detailString(details, "site_id")
	if ruleDeviceID != "" {
		return ruleDeviceID == evDevice
	}
	if ruleSiteID != "" {
		if ruleSiteID == evSite {
			return true
		}
		if !inherit || evDevice == "" {
			return false
		}
		var ok bool
		_ = s.Store.DB.QueryRow(ctx, `
			SELECT true FROM network_devices WHERE id=$1::uuid AND site_id=$2::uuid`, evDevice, ruleSiteID).Scan(&ok)
		return ok
	}
	if ruleMapID == "" {
		return true
	}
	if evDevice == "" && evSite == "" {
		return false
	}
	if evDevice != "" {
		var ok bool
		err := s.Store.DB.QueryRow(ctx, `
			SELECT true FROM network_map_members WHERE map_id=$1::uuid AND device_id=$2::uuid`, ruleMapID, evDevice).Scan(&ok)
		if err == nil && ok {
			return true
		}
	}
	if !inherit {
		return false
	}
	// Inherit: site on same branch as the map, or device on such a site.
	if evSite != "" {
		var ok bool
		err := s.Store.DB.QueryRow(ctx, `
			SELECT true FROM network_maps m
			JOIN network_sites s ON s.id=$2::uuid
			WHERE m.id=$1::uuid
			  AND (m.branch_id IS NULL OR s.branch_id IS NULL OR m.branch_id=s.branch_id)`,
			ruleMapID, evSite).Scan(&ok)
		if err == nil && ok {
			return true
		}
	}
	if evDevice != "" {
		var ok bool
		err := s.Store.DB.QueryRow(ctx, `
			SELECT true FROM network_map_members WHERE map_id=$1::uuid AND device_id=$2::uuid
			UNION ALL
			SELECT true FROM network_maps m
			JOIN network_devices d ON d.id=$2::uuid
			JOIN network_sites s ON s.id=d.site_id
			WHERE m.id=$1::uuid
			  AND (m.branch_id IS NULL OR s.branch_id IS NULL OR m.branch_id=s.branch_id)
			LIMIT 1`, ruleMapID, evDevice).Scan(&ok)
		return err == nil && ok
	}
	return false
}

func detailString(details map[string]any, key string) string {
	if details == nil {
		return ""
	}
	v, ok := details[key]
	if !ok || v == nil {
		return ""
	}
	switch t := v.(type) {
	case string:
		return strings.TrimSpace(t)
	default:
		return strings.TrimSpace(fmt.Sprint(t))
	}
}

// enqueueCorrective queues signed agent commands from alert_rules actions (corrective set).
func (s *Server) enqueueCorrective(ctx context.Context, details map[string]any, restart, run, reboot, shutdown, eventLog, serviceCtrl bool) {
	if s.CmdSigner == nil || s.Store == nil || details == nil {
		return
	}
	agentID, _ := details["agent_id"].(string)
	if strings.TrimSpace(agentID) == "" {
		slog.Debug("corrective skipped: no agent_id in details")
		return
	}
	tx, err := s.Store.DB.Begin(ctx)
	if err != nil {
		return
	}
	defer tx.Rollback(ctx)

	if restart {
		svc, _ := details["service"].(string)
		svc = strings.TrimSpace(svc)
		if svc == "" {
			svc = "Spooler"
		}
		if _, err := store.EnqueueCommand(ctx, tx, s.CmdSigner, agentID, "restart_service",
			map[string]any{"service": svc}, 30*time.Minute, nil, nil); err != nil {
			slog.Warn("corrective restart_service enqueue", "agent", agentID, "err", err)
		}
	}
	if run {
		path, _ := details["path"].(string)
		path = strings.TrimSpace(path)
		if path == "" {
			slog.Debug("corrective run_command skipped: no path")
		} else {
			args, _ := details["args"].(string)
			payload := map[string]any{"path": path, "args": args, "timeout_sec": 120}
			if _, err := store.EnqueueCommand(ctx, tx, s.CmdSigner, agentID, "run_command",
				payload, 30*time.Minute, nil, nil); err != nil {
				slog.Warn("corrective run_command enqueue", "agent", agentID, "err", err)
			}
		}
	}
	if reboot {
		if _, err := store.EnqueueCommand(ctx, tx, s.CmdSigner, agentID, "reboot_host",
			map[string]any{"force": true, "timeout_sec": 30, "comment": "Ar-Net alert corrective"}, 30*time.Minute, nil, nil); err != nil {
			slog.Warn("corrective reboot_host enqueue", "agent", agentID, "err", err)
		}
	}
	if shutdown {
		if _, err := store.EnqueueCommand(ctx, tx, s.CmdSigner, agentID, "shutdown_host",
			map[string]any{"force": true, "timeout_sec": 60, "comment": "Ar-Net alert corrective"}, 30*time.Minute, nil, nil); err != nil {
			slog.Warn("corrective shutdown_host enqueue", "agent", agentID, "err", err)
		}
	}
	if serviceCtrl {
		svc, _ := details["service"].(string)
		svc = strings.TrimSpace(svc)
		if svc == "" {
			svc = "Spooler"
		}
		action, _ := details["service_action"].(string)
		action = strings.ToLower(strings.TrimSpace(action))
		if action == "" {
			action = "restart"
		}
		if _, err := store.EnqueueCommand(ctx, tx, s.CmdSigner, agentID, "service_control",
			map[string]any{"service": svc, "action": action}, 30*time.Minute, nil, nil); err != nil {
			slog.Warn("corrective service_control enqueue", "agent", agentID, "err", err)
		}
	}
	if eventLog {
		msg, _ := details["message"].(string)
		if strings.TrimSpace(msg) == "" {
			if t, ok := details["title"].(string); ok {
				msg = t
			}
		}
		if strings.TrimSpace(msg) == "" {
			msg = "Ar-Net alert"
		}
		typ, _ := details["event_type"].(string)
		if typ == "" {
			typ = "Warning"
		}
		if _, err := store.EnqueueCommand(ctx, tx, s.CmdSigner, agentID, "write_event_log",
			map[string]any{"source": "ArNetAgent", "log": "Application", "message": msg, "type": typ, "event_id": 4000},
			30*time.Minute, nil, nil); err != nil {
			slog.Warn("corrective write_event_log enqueue", "agent", agentID, "err", err)
		}
	}
	_ = tx.Commit(ctx)
}

// sendSMSAlert dispatches an SMS notification via the tenant's configured sms_gateway channel.
func (s *Server) sendSMSAlert(ctx context.Context, tenantID, title, ruleID string) {
	var gatewayURL, extraCfg string
	err := s.Store.DB.QueryRow(ctx, `
		SELECT COALESCE(gateway_url,''), COALESCE(config::text,'{}')
		FROM notification_channels
		WHERE kind='sms_gateway' AND enabled AND ($1='' OR tenant_id=$1::uuid)
		ORDER BY created_at LIMIT 1`, tenantID,
	).Scan(&gatewayURL, &extraCfg)
	if err != nil || gatewayURL == "" {
		slog.Debug("sendSMSAlert: no sms_gateway channel configured", "tenant", tenantID)
		return
	}
	body := map[string]any{"message": title, "rule_id": ruleID}
	b, _ := json.Marshal(body)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, gatewayURL, strings.NewReader(string(b)))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	success := err == nil && resp != nil && resp.StatusCode < 400
	if resp != nil {
		resp.Body.Close()
	}
	_, _ = s.Store.DB.Exec(ctx, `
		INSERT INTO alert_action_log (rule_id, tenant_id, action, target, success, detail)
		VALUES (NULLIF($1,'')::uuid, NULLIF($2,'')::uuid, 'sms', $3, $4, $5)`,
		ruleID, tenantID, gatewayURL, success, fmt.Sprintf("title=%q", title))
}

// writeAlertToFile appends a formatted alert line to the configured log file.
func (s *Server) writeAlertToFile(ctx context.Context, tenantID, eventType, sev, title string, details map[string]any, ruleID string) {
	logPath := "/var/log/arnet-alerts.log"
	if s.Cfg != nil && s.Cfg.AlertLogFile != "" {
		logPath = s.Cfg.AlertLogFile
	}
	line := fmt.Sprintf("%s [%s] %s: %s\n", time.Now().UTC().Format(time.RFC3339), strings.ToUpper(sev), eventType, title)
	err := appendToFile(logPath, line)
	success := err == nil
	_, _ = s.Store.DB.Exec(ctx, `
		INSERT INTO alert_action_log (rule_id, tenant_id, action, target, success, detail)
		VALUES (NULLIF($1,'')::uuid, NULLIF($2,'')::uuid, 'write_to_file', $3, $4, $5)`,
		ruleID, tenantID, logPath, success, line)
}

func appendToFile(path, line string) error {
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0640)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.WriteString(line)
	return err
}

// sendSNMPTrapAlert sends a minimal SNMPv2c trap to the configured trap destination.
func (s *Server) sendSNMPTrapAlert(ctx context.Context, tenantID, eventType, title string, details map[string]any, ruleID string) {
	var trapDst string
	_ = s.Store.DB.QueryRow(ctx, `
		SELECT COALESCE(config->>'trap_host','')
		FROM notification_channels
		WHERE kind='snmp_trap' AND enabled AND ($1='' OR tenant_id=$1::uuid)
		ORDER BY created_at LIMIT 1`, tenantID,
	).Scan(&trapDst)
	if trapDst == "" {
		slog.Debug("sendSNMPTrapAlert: no snmp_trap channel configured", "tenant", tenantID)
		return
	}
	host, port, err := net.SplitHostPort(trapDst)
	if err != nil {
		host = trapDst
		port = "162"
	}
	// Build a minimal SNMPv2c trap PDU (OID 1.3.6.1.4.1.99999.1 = ArNet enterprise stub).
	// We send a simple UDP packet: community="public", sysUpTime, trapOID, eventType string.
	conn, err := net.DialTimeout("udp", net.JoinHostPort(host, port), 2*time.Second)
	success := false
	detail := ""
	if err == nil {
		pdu := buildSNMPv2cTrapPDU("public", eventType, title)
		_, werr := conn.Write(pdu)
		success = werr == nil
		conn.Close()
		detail = fmt.Sprintf("dst=%s:%s event=%s", host, port, eventType)
	} else {
		detail = "dial error: " + err.Error()
	}
	_, _ = s.Store.DB.Exec(ctx, `
		INSERT INTO alert_action_log (rule_id, tenant_id, action, target, success, detail)
		VALUES (NULLIF($1,'')::uuid, NULLIF($2,'')::uuid, 'send_snmp_trap', $3, $4, $5)`,
		ruleID, tenantID, trapDst, success, detail)
}

// buildSNMPv2cTrapPDU builds a minimal ASN.1 BER-encoded SNMPv2c trap PDU.
// This is a stub encoding — suitable for simple interop tests; not full RFC 3416.
func buildSNMPv2cTrapPDU(community, eventType, title string) []byte {
	// A real implementation would use an SNMP library. This builds an approximation.
	// Enterprise OID: 1.3.6.1.4.1.99999.1.{hash of eventType}
	msg := []byte{0x30} // SEQUENCE
	inner := []byte{}
	// version = 1 (SNMPv2c = INTEGER 1)
	inner = append(inner, 0x02, 0x01, 0x01)
	// community
	inner = append(inner, 0x04, byte(len(community)))
	inner = append(inner, []byte(community)...)
	// trap PDU tag 0xa7
	pdu := []byte{0xa7}
	pduBody := []byte{}
	// request-id = 0
	pduBody = append(pduBody, 0x02, 0x01, 0x00)
	// error-status = 0
	pduBody = append(pduBody, 0x02, 0x01, 0x00)
	// error-index = 0
	pduBody = append(pduBody, 0x02, 0x01, 0x00)
	// varbindlist: sysUpTime + trapOID + notification string
	vb := []byte{}
	// OctetString with concatenated title+eventType as a stub varbind value
	payload := fmt.Sprintf("%s: %s", eventType, title)
	if len(payload) > 128 {
		payload = payload[:128]
	}
	vb = append(vb, 0x04, byte(len(payload)))
	vb = append(vb, []byte(payload)...)
	varbindlist := []byte{0x30, byte(len(vb) + 2)}
	varbindlist = append(varbindlist, 0x30, byte(len(vb)))
	varbindlist = append(varbindlist, vb...)
	pduBody = append(pduBody, varbindlist...)
	pdu = append(pdu, byte(len(pduBody)))
	pdu = append(pdu, pduBody...)
	inner = append(inner, pdu...)
	msg = append(msg, byte(len(inner)))
	msg = append(msg, inner...)
	return msg
}

// queueDesktopNotify pushes a tray balloon message to the agent via agent_notify_queue.
func (s *Server) queueDesktopNotify(ctx context.Context, tenantID, eventType, sev, title string, details map[string]any, ruleID string) {
	agentID, _ := details["agent_id"].(string)
	if agentID == "" {
		// Broadcast to all active agents for this tenant.
		rows, err := s.Store.DB.Query(ctx, `SELECT id::text FROM agents WHERE status='active' AND ($1='' OR tenant_id=$1::uuid)`, tenantID)
		if err != nil {
			return
		}
		var ids []string
		for rows.Next() {
			var id string
			if rows.Scan(&id) == nil {
				ids = append(ids, id)
			}
		}
		rows.Close()
		for _, aid := range ids {
			s.insertNotifyQueue(ctx, aid, tenantID, "tray_balloon", eventType+" — "+sev, title, ruleID)
		}
		return
	}
	s.insertNotifyQueue(ctx, agentID, tenantID, "tray_balloon", eventType+" — "+sev, title, ruleID)
}

func (s *Server) insertNotifyQueue(ctx context.Context, agentID, tenantID, kind, title, body, ruleID string) {
	_, _ = s.Store.DB.Exec(ctx, `
		INSERT INTO agent_notify_queue (agent_id, tenant_id, kind, title, body)
		VALUES ($1::uuid, NULLIF($2,'')::uuid, $3, $4, $5)`,
		agentID, tenantID, kind, trunc(title, 128), trunc(body, 500))
	// Also enqueue signed desktop_notify so agents ≥0.12 deliver via command path (tray balloon).
	if s.CmdSigner != nil && agentID != "" {
		tx, err := s.Store.DB.Begin(ctx)
		if err == nil {
			if _, err := store.EnqueueCommand(ctx, tx, s.CmdSigner, agentID, "desktop_notify",
				map[string]any{"title": trunc(title, 128), "body": trunc(body, 500)}, 30*time.Minute, nil, nil); err != nil {
				slog.Debug("desktop_notify enqueue", "agent", agentID, "err", err)
			}
			_ = tx.Commit(ctx)
		}
	}
	_, _ = s.Store.DB.Exec(ctx, `
		INSERT INTO alert_action_log (rule_id, tenant_id, action, target, success, detail)
		VALUES (NULLIF($1,'')::uuid, NULLIF($2,'')::uuid, 'desktop_notify', $3, true, '')`,
		ruleID, tenantID, agentID)
}

// notifyServiceChanges detects Windows service snapshot differences and fires alerts.
func (s *Server) notifyServiceChanges(ctx context.Context) int {
	type row struct {
		agentID  string
		hostname string
		tenantID string
		snapshot []byte
	}
	rows, err := s.Store.DB.Query(ctx, `
		SELECT a.id::text, a.hostname, COALESCE(a.tenant_id::text,''),
		       COALESCE(s.snapshot,'[]'::jsonb)::text
		FROM agents a
		LEFT JOIN agent_service_snapshots s ON s.agent_id=a.id
		WHERE a.status='active' AND a.last_heartbeat_at > now() - interval '10 minutes'`)
	if err != nil {
		return 0
	}
	var agents []row
	for rows.Next() {
		var r row
		if rows.Scan(&r.agentID, &r.hostname, &r.tenantID, &r.snapshot) == nil {
			agents = append(agents, r)
		}
	}
	rows.Close()

	n := 0
	for _, ag := range agents {
		// Get current services_snapshot from latest inventory.
		var currentJSON string
		err := s.Store.DB.QueryRow(ctx, `
			SELECT COALESCE(inventory->'services_snapshot','[]'::jsonb)::text
			FROM agents WHERE id=$1::uuid`, ag.agentID).Scan(&currentJSON)
		if err != nil || currentJSON == "" || currentJSON == "null" {
			continue
		}

		oldServices := parseServiceSnapshot(ag.snapshot)
		newServices := parseServiceSnapshot([]byte(currentJSON))

		changed := detectServiceChanges(oldServices, newServices)
		if len(changed) > 0 {
			for _, ch := range changed {
				title := fmt.Sprintf("%s · usługa %s: %s→%s", ag.hostname, ch.Name, ch.OldStatus, ch.NewStatus)
				det := map[string]any{
					"agent_id": ag.agentID, "hostname": ag.hostname,
					"service": ch.Name, "old_status": ch.OldStatus, "new_status": ch.NewStatus,
				}
				if ag.tenantID != "" {
					_, _ = s.Store.DB.Exec(ctx, `
						INSERT INTO alerts (tenant_id, agent_id, kind, severity, title, details)
						VALUES ($1::uuid, $2::uuid, 'service_changed', 'info', $3, $4::jsonb)
						ON CONFLICT DO NOTHING`,
						ag.tenantID, ag.agentID, title, mustJSONMap(det))
				}
				if s.Notify != nil {
					s.Notify.Send(ctx, notify.Event{
						Type: "service_changed", Severity: "info", Title: title,
						TenantID: ag.tenantID, Details: det, At: time.Now().UTC(),
					})
					s.dispatchAlertRules(ctx, "service_changed", ag.tenantID, "info", title, det)
				}
				n++
			}
			// Update snapshot.
			_, _ = s.Store.DB.Exec(ctx, `
				INSERT INTO agent_service_snapshots (agent_id, snapshot, updated_at)
				VALUES ($1::uuid, $2::jsonb, now())
				ON CONFLICT (agent_id) DO UPDATE SET snapshot=EXCLUDED.snapshot, updated_at=now()`,
				ag.agentID, []byte(currentJSON))
		} else if string(ag.snapshot) == "" || string(ag.snapshot) == "[]" {
			// First run — store baseline.
			_, _ = s.Store.DB.Exec(ctx, `
				INSERT INTO agent_service_snapshots (agent_id, snapshot, updated_at)
				VALUES ($1::uuid, $2::jsonb, now())
				ON CONFLICT (agent_id) DO UPDATE SET snapshot=EXCLUDED.snapshot, updated_at=now()`,
				ag.agentID, []byte(currentJSON))
		}
	}
	return n
}

type serviceRecord struct {
	Name      string
	OldStatus string
	NewStatus string
}

func parseServiceSnapshot(data []byte) map[string]string {
	m := map[string]string{}
	var arr []map[string]any
	if json.Unmarshal(data, &arr) != nil {
		return m
	}
	for _, svc := range arr {
		name, _ := svc["name"].(string)
		status, _ := svc["status"].(string)
		if name != "" {
			m[name] = status
		}
	}
	return m
}

func detectServiceChanges(old, cur map[string]string) []serviceRecord {
	var changes []serviceRecord
	for name, newSt := range cur {
		oldSt, existed := old[name]
		if !existed {
			continue // new services don't fire (avoid noise on first heartbeat after restart)
		}
		if oldSt != newSt {
			changes = append(changes, serviceRecord{Name: name, OldStatus: oldSt, NewStatus: newSt})
		}
	}
	return changes
}

// notifyInventoryChanges fires alert events for SW additions and HW changes.
func (s *Server) notifyInventoryChanges(ctx context.Context) int {
	rows, err := s.Store.DB.Query(ctx, `
		SELECT ic.id, a.id::text, a.hostname, COALESCE(a.tenant_id::text,''),
		       ic.kind, ic.field, ic.old_value, ic.new_value, ic.created_at
		FROM inventory_changes ic
		JOIN agents a ON a.id=ic.agent_id
		WHERE ic.created_at > now() - interval '15 minutes'
		  AND ic.kind IN ('sw_added','sw_removed','hw_changed','sw_changed')
		  AND NOT EXISTS (
		    SELECT 1 FROM alerts
		    WHERE kind IN ('inventory_sw_added','inventory_hw_changed')
		      AND (details->>'change_id')::text = ic.id::text
		      AND created_at > now() - interval '30 minutes'
		  )
		LIMIT 200`)
	if err != nil {
		return 0
	}
	defer rows.Close()
	n := 0
	for rows.Next() {
		var id int64
		var agentID, hostname, tenantID, kind, field, oldVal, newVal string
		var createdAt time.Time
		if err := rows.Scan(&id, &agentID, &hostname, &tenantID, &kind, &field, &oldVal, &newVal, &createdAt); err != nil {
			continue
		}
		alertKind := "inventory_hw_changed"
		if kind == "sw_added" || kind == "sw_removed" || kind == "sw_changed" {
			alertKind = "inventory_sw_added"
		}
		title := fmt.Sprintf("%s · %s: %s", hostname, kind, field)
		if newVal != "" {
			title += " → " + trunc(newVal, 60)
		}
		det := map[string]any{
			"agent_id": agentID, "hostname": hostname,
			"kind": kind, "field": field,
			"old_value": oldVal, "new_value": newVal,
			"change_id": fmt.Sprintf("%d", id),
		}
		if tenantID != "" {
			_, _ = s.Store.DB.Exec(ctx, `
				INSERT INTO alerts (tenant_id, agent_id, kind, severity, title, details)
				VALUES ($1::uuid, $2::uuid, $3, 'info', $4, $5::jsonb)`,
				tenantID, agentID, alertKind, title, mustJSONMap(det))
		}
		if s.Notify != nil {
			s.Notify.Send(ctx, notify.Event{
				Type: alertKind, Severity: "info", Title: title,
				TenantID: tenantID, Details: det, At: createdAt,
			})
			s.dispatchAlertRules(ctx, alertKind, tenantID, "info", title, det)
		}
		n++
	}
	return n
}

func mustJSONMap(m map[string]any) []byte {
	if m == nil {
		return []byte("{}")
	}
	b, err := json.Marshal(m)
	if err != nil {
		return []byte("{}")
	}
	return b
}

func firstNonEmpty(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return a
	}
	return b
}

// RunReportSchedules builds due cyclic reports and emails them when channel is set.
// cron_expr MVP: "0 H * * D" (minute hour dow) — runs when local Warsaw hour matches and last_run is older than 20h.
func (s *Server) RunReportSchedules(ctx context.Context) (int, error) {
	loc, err := time.LoadLocation("Europe/Warsaw")
	if err != nil {
		loc = time.FixedZone("CET", 3600)
	}
	now := time.Now().In(loc)
	rows, err := s.Store.DB.Query(ctx, `
		SELECT id::text, tenant_id::text, kind, format, cron_expr, COALESCE(channel_id::text,''), last_run_at
		FROM report_schedules WHERE enabled`)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	n := 0
	for rows.Next() {
		var id, tid, kind, format, cron, channelID string
		var last *time.Time
		if err := rows.Scan(&id, &tid, &kind, &format, &cron, &channelID, &last); err != nil {
			continue
		}
		if last != nil && time.Since(*last) < 20*time.Hour {
			continue
		}
		if !cronDue(cron, now) {
			continue
		}
		path, err := reports.Build(ctx, s.Store.DB, "/tmp/arnet-reports", kind, format, tid, reports.Params{})
		if err != nil {
			slog.Warn("report schedule build", "id", id, "err", err)
			continue
		}
		_, _ = s.Store.DB.Exec(ctx, `UPDATE report_schedules SET last_run_at=now() WHERE id=$1::uuid`, id)
		if channelID != "" && s.Notify != nil {
			details := map[string]any{"kind": kind, "format": format, "schedule_id": id, "path": path}
			if raw, rerr := os.ReadFile(path); rerr == nil {
				const maxInline = 64 << 10
				if len(raw) > maxInline {
					raw = raw[:maxInline]
				}
				if format == "csv" || format == "txt" {
					details["content"] = string(raw)
				} else {
					details["bytes"] = len(raw)
					details["note"] = "Plik binarny (PDF) — treść nie jest inline; pobierz raport z panelu."
				}
			}
			s.Notify.SendToChannel(ctx, channelID, notify.Event{
				Type: "report_ready", Severity: "info", Title: "Raport cykliczny: " + kind, TenantID: tid,
				Details: details, At: time.Now().UTC(),
			})
		}
		n++
	}
	return n, nil
}

func cronDue(expr string, now time.Time) bool {
	parts := strings.Fields(expr)
	if len(parts) < 5 {
		return now.Hour() == 7 && now.Weekday() == time.Monday
	}
	// minute hour * * dow
	wantH := -1
	fmt.Sscanf(parts[1], "%d", &wantH)
	if wantH >= 0 && now.Hour() != wantH {
		return false
	}
	if parts[4] != "*" {
		var dow int
		if _, err := fmt.Sscanf(parts[4], "%d", &dow); err == nil {
			// cron: 0=Sun .. 6=Sat; Go: Sunday=0
			if int(now.Weekday()) != dow {
				return false
			}
		}
	}
	return true
}
