package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"

	"github.com/ar-net/ar-net-panel/server/internal/audit"
	"github.com/ar-net/ar-net-panel/server/internal/notify"
	"github.com/ar-net/ar-net-panel/server/internal/store"
)

func (s *Server) handleAlertRules(w http.ResponseWriter, r *http.Request) {
	tid, _ := requestScope(r)
	rows, err := s.Store.DB.Query(r.Context(), `
		SELECT r.id::text, COALESCE(r.tenant_id::text,''), COALESCE(t.name,''), r.name, r.event_type,
		       r.actions, COALESCE(r.channel_id::text,''), r.threshold, r.enabled, r.created_at,
		       COALESCE(r.quiet_hours, '{}'::jsonb), COALESCE(r.match_oid_prefix,''),
		       COALESCE(r.delay_sec,0), COALESCE(r.repeat_every_min,0), COALESCE(r.on_end,false),
		       COALESCE(r.email_subject_tpl,''), COALESCE(r.email_body_html,''),
		       COALESCE(r.network_map_id::text,''), COALESCE(r.site_id::text,''), COALESCE(r.device_id::text,''),
		       COALESCE(r.inherit_children,true)
		FROM alert_rules r
		LEFT JOIN tenants t ON t.id=r.tenant_id
		WHERE ($1='' OR r.tenant_id IS NULL OR r.tenant_id=$1::uuid)
		ORDER BY r.event_type, r.name`, tid)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	defer rows.Close()
	var list []map[string]any
	for rows.Next() {
		var id, tenantID, tenant, name, evType, channelID, oidPrefix, subjTpl, bodyHTML string
		var mapID, siteID, deviceID string
		var actions, quietRaw []byte
		var threshold, delaySec, repeatMin int
		var enabled, onEnd, inherit bool
		var created time.Time
		if err := rows.Scan(&id, &tenantID, &tenant, &name, &evType, &actions, &channelID, &threshold, &enabled, &created, &quietRaw, &oidPrefix,
			&delaySec, &repeatMin, &onEnd, &subjTpl, &bodyHTML, &mapID, &siteID, &deviceID, &inherit); err != nil {
			s.internalErr(w, r, err)
			return
		}
		var acts any = []any{}
		_ = json.Unmarshal(actions, &acts)
		var quiet any = map[string]any{}
		_ = json.Unmarshal(quietRaw, &quiet)
		list = append(list, map[string]any{
			"id": id, "tenant_id": tenantID, "tenant": tenant, "name": name,
			"event_type": evType, "actions": acts, "channel_id": channelID,
			"threshold": threshold, "enabled": enabled, "created_at": created,
			"quiet_hours": quiet, "match_oid_prefix": oidPrefix,
			"delay_sec": delaySec, "repeat_every_min": repeatMin, "on_end": onEnd,
			"email_subject_tpl": subjTpl, "email_body_html": bodyHTML,
			"network_map_id": mapID, "site_id": siteID, "device_id": deviceID, "inherit_children": inherit,
		})
	}
	if list == nil {
		list = []map[string]any{}
	}
	writeJSON(w, 200, map[string]any{"rules": list, "event_types": notify.KnownEventTypes})
}

func (s *Server) handleAlertRuleCreate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TenantID         string         `json:"tenant_id"`
		Name             string         `json:"name"`
		EventType        string         `json:"event_type"`
		Actions          []string       `json:"actions"`
		ChannelID        string         `json:"channel_id"`
		Threshold        int            `json:"threshold"`
		QuietHours       map[string]any `json:"quiet_hours"`
		MatchOIDPrefix   string         `json:"match_oid_prefix"`
		DelaySec         int            `json:"delay_sec"`
		RepeatEveryMin   int            `json:"repeat_every_min"`
		OnEnd            bool           `json:"on_end"`
		EmailSubjectTpl  string         `json:"email_subject_tpl"`
		EmailBodyHTML    string         `json:"email_body_html"`
		NetworkMapID     string         `json:"network_map_id"`
		SiteID           string         `json:"site_id"`
		DeviceID         string         `json:"device_id"`
		InheritChildren  *bool          `json:"inherit_children"`
		TOTPCode         string         `json:"totp_code"`
	}
	if !decode(w, r, &req) {
		return
	}
	if !s.reauth(w, r, req.TOTPCode) {
		return
	}
	scopeTid, _ := requestScope(r)
	if scopeTid != "" {
		req.TenantID = scopeTid
	}
	req.EventType = notify.NormalizeEventType(req.EventType)
	if req.EventType == "usb" {
		req.EventType = "usb_connect"
	}
	allowed := map[string]bool{
		"agent_offline": true, "check_down": true, "missing_kb": true,
		"usb_connect": true, "wu_failed": true, "network_down": true, "patch_critical": true,
		"backup_rpo": true, "productivity_daily": true, "report_ready": true,
		"live_cpu_high": true, "live_mem_high": true, "live_disk_high": true,
		"block_violation": true, "snmp_trap": true,
	}
	if !allowed[req.EventType] {
		writeErr(w, 400, "bad_event_type", "Nieobsługiwany typ zdarzenia.")
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" {
		req.Name = req.EventType
	}
	if len(req.Actions) == 0 {
		req.Actions = []string{"create_alert", "email"}
	}
	acts, _ := json.Marshal(req.Actions)
	quiet := []byte("{}")
	if req.QuietHours != nil {
		if b, err := json.Marshal(req.QuietHours); err == nil {
			quiet = b
		}
	}
	oidPrefix := cleanText(req.MatchOIDPrefix, 256)
	inherit := true
	if req.InheritChildren != nil {
		inherit = *req.InheritChildren
	}
	var id string
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		err := tx.QueryRow(r.Context(), `
			INSERT INTO alert_rules (tenant_id, name, event_type, actions, channel_id, threshold, quiet_hours, match_oid_prefix,
			  delay_sec, repeat_every_min, on_end, email_subject_tpl, email_body_html,
			  network_map_id, site_id, device_id, inherit_children)
			VALUES (NULLIF($1,'')::uuid, $2, $3, $4::jsonb, NULLIF($5,'')::uuid, $6, $7::jsonb, $8,
			  $9, $10, $11, $12, $13,
			  NULLIF($14,'')::uuid, NULLIF($15,'')::uuid, NULLIF($16,'')::uuid, $17)
			RETURNING id::text`,
			req.TenantID, req.Name, req.EventType, acts, req.ChannelID, req.Threshold, quiet, oidPrefix,
			req.DelaySec, req.RepeatEveryMin, req.OnEnd, cleanText(req.EmailSubjectTpl, 500), cleanText(req.EmailBodyHTML, 20000),
			strings.TrimSpace(req.NetworkMapID), strings.TrimSpace(req.SiteID), strings.TrimSpace(req.DeviceID), inherit).Scan(&id)
		return audit.Entry{Action: "alert_rule.create", ObjectType: "alert_rule", ObjectID: id,
			Details: map[string]any{"event_type": req.EventType, "name": req.Name, "match_oid_prefix": oidPrefix,
				"network_map_id": req.NetworkMapID, "site_id": req.SiteID, "device_id": req.DeviceID}}, err
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 201, map[string]any{"ok": true, "id": id})
}

func (s *Server) handleAlertRulePatch(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if !reUUID.MatchString(id) {
		writeErr(w, 404, "not_found", "Nie znaleziono reguły.")
		return
	}
	var req struct {
		Name            *string        `json:"name"`
		Actions         []string       `json:"actions"`
		ChannelID       *string        `json:"channel_id"`
		Threshold       *int           `json:"threshold"`
		Enabled         *bool          `json:"enabled"`
		QuietHours      map[string]any `json:"quiet_hours"`
		ClearQuiet      bool           `json:"clear_quiet_hours"`
		DelaySec        *int           `json:"delay_sec"`
		RepeatEveryMin  *int           `json:"repeat_every_min"`
		OnEnd           *bool          `json:"on_end"`
		EmailSubjectTpl *string        `json:"email_subject_tpl"`
		EmailBodyHTML   *string        `json:"email_body_html"`
		NetworkMapID    *string        `json:"network_map_id"`
		SiteID          *string        `json:"site_id"`
		DeviceID        *string        `json:"device_id"`
		InheritChildren *bool          `json:"inherit_children"`
		TOTPCode        string         `json:"totp_code"`
	}
	if !decode(w, r, &req) || !s.reauth(w, r, req.TOTPCode) {
		return
	}
	tid, _ := requestScope(r)
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		var exists bool
		if e := tx.QueryRow(r.Context(), `
			SELECT true FROM alert_rules WHERE id=$1::uuid AND ($2='' OR tenant_id IS NULL OR tenant_id=$2::uuid)`,
			id, tid).Scan(&exists); e != nil || !exists {
			return audit.Entry{}, store.ErrNotFound
		}
		if req.Name != nil {
			name := strings.TrimSpace(*req.Name)
			if name != "" {
				if _, e := tx.Exec(r.Context(), `UPDATE alert_rules SET name=$2 WHERE id=$1::uuid`, id, name); e != nil {
					return audit.Entry{}, e
				}
			}
		}
		if req.Actions != nil {
			acts, _ := json.Marshal(req.Actions)
			if _, e := tx.Exec(r.Context(), `UPDATE alert_rules SET actions=$2::jsonb WHERE id=$1::uuid`, id, acts); e != nil {
				return audit.Entry{}, e
			}
		}
		if req.ChannelID != nil {
			if _, e := tx.Exec(r.Context(), `UPDATE alert_rules SET channel_id=NULLIF($2,'')::uuid WHERE id=$1::uuid`, id, strings.TrimSpace(*req.ChannelID)); e != nil {
				return audit.Entry{}, e
			}
		}
		if req.Threshold != nil {
			if _, e := tx.Exec(r.Context(), `UPDATE alert_rules SET threshold=$2 WHERE id=$1::uuid`, id, *req.Threshold); e != nil {
				return audit.Entry{}, e
			}
		}
		if req.Enabled != nil {
			if _, e := tx.Exec(r.Context(), `UPDATE alert_rules SET enabled=$2 WHERE id=$1::uuid`, id, *req.Enabled); e != nil {
				return audit.Entry{}, e
			}
		}
		if req.ClearQuiet {
			if _, e := tx.Exec(r.Context(), `UPDATE alert_rules SET quiet_hours='{}'::jsonb WHERE id=$1::uuid`, id); e != nil {
				return audit.Entry{}, e
			}
		} else if req.QuietHours != nil {
			quiet, _ := json.Marshal(req.QuietHours)
			if _, e := tx.Exec(r.Context(), `UPDATE alert_rules SET quiet_hours=$2::jsonb WHERE id=$1::uuid`, id, quiet); e != nil {
				return audit.Entry{}, e
			}
		}
		if req.DelaySec != nil {
			if _, e := tx.Exec(r.Context(), `UPDATE alert_rules SET delay_sec=$2 WHERE id=$1::uuid`, id, *req.DelaySec); e != nil {
				return audit.Entry{}, e
			}
		}
		if req.RepeatEveryMin != nil {
			if _, e := tx.Exec(r.Context(), `UPDATE alert_rules SET repeat_every_min=$2 WHERE id=$1::uuid`, id, *req.RepeatEveryMin); e != nil {
				return audit.Entry{}, e
			}
		}
		if req.OnEnd != nil {
			if _, e := tx.Exec(r.Context(), `UPDATE alert_rules SET on_end=$2 WHERE id=$1::uuid`, id, *req.OnEnd); e != nil {
				return audit.Entry{}, e
			}
		}
		if req.EmailSubjectTpl != nil {
			if _, e := tx.Exec(r.Context(), `UPDATE alert_rules SET email_subject_tpl=$2 WHERE id=$1::uuid`, id, cleanText(*req.EmailSubjectTpl, 500)); e != nil {
				return audit.Entry{}, e
			}
		}
		if req.EmailBodyHTML != nil {
			if _, e := tx.Exec(r.Context(), `UPDATE alert_rules SET email_body_html=$2 WHERE id=$1::uuid`, id, cleanText(*req.EmailBodyHTML, 20000)); e != nil {
				return audit.Entry{}, e
			}
		}
		if req.NetworkMapID != nil {
			if _, e := tx.Exec(r.Context(), `UPDATE alert_rules SET network_map_id=NULLIF($2,'')::uuid WHERE id=$1::uuid`, id, strings.TrimSpace(*req.NetworkMapID)); e != nil {
				return audit.Entry{}, e
			}
		}
		if req.SiteID != nil {
			if _, e := tx.Exec(r.Context(), `UPDATE alert_rules SET site_id=NULLIF($2,'')::uuid WHERE id=$1::uuid`, id, strings.TrimSpace(*req.SiteID)); e != nil {
				return audit.Entry{}, e
			}
		}
		if req.DeviceID != nil {
			if _, e := tx.Exec(r.Context(), `UPDATE alert_rules SET device_id=NULLIF($2,'')::uuid WHERE id=$1::uuid`, id, strings.TrimSpace(*req.DeviceID)); e != nil {
				return audit.Entry{}, e
			}
		}
		if req.InheritChildren != nil {
			if _, e := tx.Exec(r.Context(), `UPDATE alert_rules SET inherit_children=$2 WHERE id=$1::uuid`, id, *req.InheritChildren); e != nil {
				return audit.Entry{}, e
			}
		}
		return audit.Entry{Action: "alert_rule.patch", ObjectType: "alert_rule", ObjectID: id}, nil
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "id": id})
}

func (s *Server) handleAlertRuleDelete(w http.ResponseWriter, r *http.Request) {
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
			DELETE FROM alert_rules WHERE id=$1::uuid AND ($2='' OR tenant_id IS NULL OR tenant_id=$2::uuid)`, id, tid)
		if err != nil {
			return audit.Entry{}, err
		}
		if tag.RowsAffected() == 0 {
			return audit.Entry{}, store.ErrNotFound
		}
		return audit.Entry{Action: "alert_rule.delete", ObjectType: "alert_rule", ObjectID: id}, nil
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}
