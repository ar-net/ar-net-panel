package api

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/ar-net/ar-net-panel/server/internal/notify"
)

// processAlertFireState flushes delayed / repeating alert_rule dispatches and on_end clears.
func (s *Server) processAlertFireState(ctx context.Context) int {
	if s.Notify == nil || s.Store == nil {
		return 0
	}
	n := 0
	n += s.flushPendingAlertFires(ctx)
	n += s.flushAlertOnEnd(ctx)
	return n
}

func (s *Server) flushPendingAlertFires(ctx context.Context) int {
	rows, err := s.Store.DB.Query(ctx, `
		SELECT fs.rule_id::text, fs.fingerprint, COALESCE(fs.tenant_id::text,''),
		       fs.details, r.actions, COALESCE(r.channel_id::text,''),
		       COALESCE(r.repeat_every_min,0), COALESCE(r.on_end,false),
		       COALESCE(r.email_subject_tpl,''), COALESCE(r.email_body_html,''),
		       COALESCE(r.event_type,''), COALESCE(r.name,''),
		       fs.last_fired_at, fs.active
		FROM alert_rule_fire_state fs
		JOIN alert_rules r ON r.id = fs.rule_id
		WHERE r.enabled
		  AND (
		    (fs.pending_until IS NOT NULL AND fs.pending_until <= now() AND fs.active)
		    OR (fs.active AND COALESCE(r.repeat_every_min,0) > 0
		        AND fs.last_fired_at IS NOT NULL
		        AND fs.last_fired_at <= now() - make_interval(mins => COALESCE(r.repeat_every_min,0)))
		  )
		LIMIT 200`)
	if err != nil {
		return 0
	}
	defer rows.Close()
	n := 0
	for rows.Next() {
		var ruleID, fp, tid, channelID, subjTpl, bodyHTML, eventType, ruleName string
		var actionsRaw, detailsRaw []byte
		var repeatMin int
		var onEnd, active bool
		var lastFired *time.Time
		if rows.Scan(&ruleID, &fp, &tid, &detailsRaw, &actionsRaw, &channelID, &repeatMin, &onEnd,
			&subjTpl, &bodyHTML, &eventType, &ruleName, &lastFired, &active) != nil {
			continue
		}
		var details map[string]any
		_ = json.Unmarshal(detailsRaw, &details)
		if details == nil {
			details = map[string]any{}
		}
		sev, _ := details["severity"].(string)
		if sev == "" {
			sev = "warning"
		}
		title, _ := details["title"].(string)
		if title == "" {
			title = ruleName
			if title == "" {
				title = eventType
			}
		}
		s.fireAlertRuleNow(ctx, ruleID, channelID, actionsRaw, tid, sev, title, eventType, details, subjTpl, bodyHTML)
		_, _ = s.Store.DB.Exec(ctx, `
			UPDATE alert_rule_fire_state
			SET pending_until=NULL, last_fired_at=now(), last_seen_at=now()
			WHERE rule_id=$1::uuid AND fingerprint=$2`, ruleID, fp)
		n++
		_ = onEnd
		_ = active
		_ = lastFired
	}
	return n
}

func (s *Server) flushAlertOnEnd(ctx context.Context) int {
	rows, err := s.Store.DB.Query(ctx, `
		SELECT fs.rule_id::text, fs.fingerprint, COALESCE(fs.tenant_id::text,''),
		       fs.details, r.actions, COALESCE(r.channel_id::text,''),
		       COALESCE(r.email_subject_tpl,''), COALESCE(r.email_body_html,''),
		       COALESCE(r.event_type,''), COALESCE(r.name,'')
		FROM alert_rule_fire_state fs
		JOIN alert_rules r ON r.id = fs.rule_id
		WHERE r.enabled AND r.on_end AND fs.active
		  AND fs.last_seen_at < now() - interval '10 minutes'
		LIMIT 100`)
	if err != nil {
		return 0
	}
	defer rows.Close()
	n := 0
	for rows.Next() {
		var ruleID, fp, tid, channelID, subjTpl, bodyHTML, eventType, ruleName string
		var actionsRaw, detailsRaw []byte
		if rows.Scan(&ruleID, &fp, &tid, &detailsRaw, &actionsRaw, &channelID, &subjTpl, &bodyHTML, &eventType, &ruleName) != nil {
			continue
		}
		var details map[string]any
		_ = json.Unmarshal(detailsRaw, &details)
		if details == nil {
			details = map[string]any{}
		}
		title, _ := details["title"].(string)
		if title == "" {
			title = ruleName
		}
		title = title + " — koniec zdarzenia"
		details["on_end"] = true
		s.fireAlertRuleNow(ctx, ruleID, channelID, actionsRaw, tid, "info", title, eventType, details, subjTpl, bodyHTML)
		_, _ = s.Store.DB.Exec(ctx, `
			UPDATE alert_rule_fire_state SET active=false, pending_until=NULL
			WHERE rule_id=$1::uuid AND fingerprint=$2`, ruleID, fp)
		n++
	}
	return n
}

// fireAlertRuleNow executes notify/create_alert for one rule (shared by delay flush + immediate path).
func (s *Server) fireAlertRuleNow(ctx context.Context, ruleID, channelID string, actionsRaw []byte,
	tenantID, sev, title, eventType string, details map[string]any, subjTpl, bodyHTML string) {

	var actions []string
	_ = json.Unmarshal(actionsRaw, &actions)
	wantNotify, wantAlert := false, false
	for _, a := range actions {
		switch strings.ToLower(strings.TrimSpace(a)) {
		case "email", "webhook", "teams", "notify":
			wantNotify = true
		case "create_alert", "alert":
			wantAlert = true
		}
	}
	if wantAlert && tenantID != "" {
		_, _ = s.Store.DB.Exec(ctx, `
			INSERT INTO alerts (tenant_id, kind, severity, title, details)
			SELECT $1::uuid, $2, $3, $4, $5::jsonb
			WHERE NOT EXISTS (
				SELECT 1 FROM alerts WHERE tenant_id=$1::uuid AND kind=$2 AND status<>'closed'
				  AND title=$4 AND created_at > now() - interval '30 minutes'
			)`, tenantID, eventType, sev, title, mustJSONMap(details))
	}
	if wantNotify && s.Notify != nil {
		ev := notify.Event{
			Type: eventType, Severity: sev, Title: title, TenantID: tenantID,
			Details: details, At: time.Now().UTC(),
		}
		if subjTpl != "" || bodyHTML != "" {
			ev.Details = cloneDetails(details)
			if subjTpl != "" {
				ev.Details["email_subject_tpl"] = subjTpl
			}
			if bodyHTML != "" {
				ev.Details["email_body_html"] = bodyHTML
			}
			ev.Details["rule"] = ruleID
			if host, _ := details["host"].(string); host != "" {
				ev.Details["host"] = host
			}
			ev.Details["message"] = title
		}
		if channelID != "" {
			s.Notify.SendToChannel(ctx, channelID, ev)
		} else {
			s.Notify.Send(ctx, ev)
		}
	}
}

func cloneDetails(in map[string]any) map[string]any {
	out := make(map[string]any, len(in)+4)
	for k, v := range in {
		out[k] = v
	}
	return out
}

func alertFingerprint(eventType, title string, details map[string]any) string {
	host, _ := details["host"].(string)
	agent, _ := details["agent_id"].(string)
	oid, _ := details["oid"].(string)
	return fmt.Sprintf("%s|%s|%s|%s|%s", eventType, title, host, agent, oid)
}
