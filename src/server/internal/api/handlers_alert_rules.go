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
		       COALESCE(r.quiet_hours, '{}'::jsonb), COALESCE(r.match_oid_prefix,'')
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
		var id, tenantID, tenant, name, evType, channelID, oidPrefix string
		var actions, quietRaw []byte
		var threshold int
		var enabled bool
		var created time.Time
		if err := rows.Scan(&id, &tenantID, &tenant, &name, &evType, &actions, &channelID, &threshold, &enabled, &created, &quietRaw, &oidPrefix); err != nil {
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
		})
	}
	if list == nil {
		list = []map[string]any{}
	}
	writeJSON(w, 200, map[string]any{"rules": list, "event_types": notify.KnownEventTypes})
}

func (s *Server) handleAlertRuleCreate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TenantID        string         `json:"tenant_id"`
		Name            string         `json:"name"`
		EventType       string         `json:"event_type"`
		Actions         []string       `json:"actions"`
		ChannelID       string         `json:"channel_id"`
		Threshold       int            `json:"threshold"`
		QuietHours      map[string]any `json:"quiet_hours"`
		MatchOIDPrefix  string         `json:"match_oid_prefix"`
		TOTPCode        string         `json:"totp_code"`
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
	var id string
	err := s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		err := tx.QueryRow(r.Context(), `
			INSERT INTO alert_rules (tenant_id, name, event_type, actions, channel_id, threshold, quiet_hours, match_oid_prefix)
			VALUES (NULLIF($1,'')::uuid, $2, $3, $4::jsonb, NULLIF($5,'')::uuid, $6, $7::jsonb, $8)
			RETURNING id::text`,
			req.TenantID, req.Name, req.EventType, acts, req.ChannelID, req.Threshold, quiet, oidPrefix).Scan(&id)
		return audit.Entry{Action: "alert_rule.create", ObjectType: "alert_rule", ObjectID: id,
			Details: map[string]any{"event_type": req.EventType, "name": req.Name, "match_oid_prefix": oidPrefix}}, err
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
		Name       *string        `json:"name"`
		Actions    []string       `json:"actions"`
		ChannelID  *string        `json:"channel_id"`
		Threshold  *int           `json:"threshold"`
		Enabled    *bool          `json:"enabled"`
		QuietHours map[string]any `json:"quiet_hours"`
		ClearQuiet bool           `json:"clear_quiet_hours"`
		TOTPCode   string         `json:"totp_code"`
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
