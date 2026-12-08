package notify

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ar-net/ar-net-panel/server/internal/secretbox"
)

// Dispatcher loads notification_subscriptions and delivers events.
type Dispatcher struct {
	DB  *pgxpool.Pool
	Box *secretbox.Box
}

// Send looks up enabled channels subscribed to ev.Type (optionally scoped by tenant) and delivers.
func (d *Dispatcher) Send(ctx context.Context, ev Event) {
	if d == nil || d.DB == nil || ev.Type == "" {
		return
	}
	if ev.At.IsZero() {
		ev.At = time.Now().UTC()
	}
	rows, err := d.DB.Query(ctx, `
		SELECT c.id::text, c.kind, c.config_enc, COALESCE(c.tenant_id::text,'')
		FROM notification_subscriptions s
		JOIN notification_channels c ON c.id=s.channel_id
		WHERE s.event_type=$1 AND c.enabled
		  AND ($2='' OR c.tenant_id IS NULL OR c.tenant_id=$2::uuid)`, ev.Type, ev.TenantID)
	if err != nil {
		slog.Warn("notify query", "err", err, "type", ev.Type)
		return
	}
	defer rows.Close()
	for rows.Next() {
		var id, kind string
		var enc []byte
		var channelTenant string
		if err := rows.Scan(&id, &kind, &enc, &channelTenant); err != nil {
			continue
		}
		if err := d.deliver(ctx, kind, enc, ev); err != nil {
			slog.Warn("notify deliver", "channel", id, "kind", kind, "err", err)
		}
	}
}

// SendToChannel delivers to one explicit notification channel (alert_rules / report schedules).
func (d *Dispatcher) SendToChannel(ctx context.Context, channelID string, ev Event) {
	if err := d.DeliverToChannel(ctx, channelID, ev); err != nil {
		slog.Warn("notify deliver", "channel", channelID, "err", err)
	}
}

// DeliverToChannel is like SendToChannel but returns the delivery error (for test-send UI).
func (d *Dispatcher) DeliverToChannel(ctx context.Context, channelID string, ev Event) error {
	if d == nil || d.DB == nil || channelID == "" {
		return fmt.Errorf("notify: missing dispatcher or channel")
	}
	if ev.At.IsZero() {
		ev.At = time.Now().UTC()
	}
	var kind string
	var enc []byte
	err := d.DB.QueryRow(ctx, `
		SELECT kind, config_enc FROM notification_channels WHERE id=$1::uuid AND enabled`, channelID).Scan(&kind, &enc)
	if err != nil {
		return fmt.Errorf("notify channel: %w", err)
	}
	return d.deliver(ctx, kind, enc, ev)
}

func (d *Dispatcher) deliver(ctx context.Context, kind string, enc []byte, ev Event) error {
	if d.Box == nil {
		return fmt.Errorf("notify: no secret box")
	}
	plain, err := openChannelConfig(d.Box, kind, enc)
	if err != nil {
		return err
	}
	subject := ev.Title
	if subject == "" {
		subject = ev.Type
	}
	body := fmt.Sprintf("%s\nseverity: %s\ntype: %s\nat: %s\n", subject, ev.Severity, ev.Type, ev.At.Format(time.RFC3339))
	if len(ev.Details) > 0 {
		b, _ := json.MarshalIndent(ev.Details, "", "  ")
		body += string(b) + "\n"
	}
	// Optional per-event HTML / subject templates ({{host}}, {{rule}}, {{message}}, {{type}}, {{severity}}).
	subjTpl, _ := ev.Details["email_subject_tpl"].(string)
	bodyHTMLTpl, _ := ev.Details["email_body_html"].(string)
	if strings.TrimSpace(subjTpl) != "" {
		subject = renderAlertTemplate(subjTpl, ev)
	}
	htmlBody := ""
	if strings.TrimSpace(bodyHTMLTpl) != "" {
		htmlBody = renderAlertTemplate(bodyHTMLTpl, ev)
	}
	switch kind {
	case "email", "smtp": // smtp = legacy DB kind; new channels seal with notify:email
		var cfg EmailConfig
		if err := json.Unmarshal(plain, &cfg); err != nil {
			return err
		}
		if htmlBody != "" {
			cfg.HTMLBody = htmlBody
		}
		return SendEmail(ctx, cfg, "[Ar-Net] "+subject, body)
	case "webhook", "slack", "sms_gateway":
		var cfg WebhookConfig
		if err := json.Unmarshal(plain, &cfg); err != nil {
			return err
		}
		if cfg.URL == "" {
			// sms_gateway / slack may store host as url alias
			var alt struct {
				URL  string `json:"url"`
				Host string `json:"host"`
			}
			_ = json.Unmarshal(plain, &alt)
			cfg.URL = alt.URL
			if cfg.URL == "" {
				cfg.URL = alt.Host
			}
		}
		return SendWebhook(ctx, cfg, ev)
	case "teams":
		var cfg TeamsConfig
		if err := json.Unmarshal(plain, &cfg); err != nil {
			return err
		}
		return SendTeams(ctx, cfg, ev)
	default:
		return fmt.Errorf("unknown channel kind %q", kind)
	}
}

// openChannelConfig decrypts config_enc trying primary and legacy AAD tags (email↔smtp).
func openChannelConfig(box *secretbox.Box, kind string, enc []byte) ([]byte, error) {
	candidates := []string{"notify:" + kind}
	switch kind {
	case "email":
		candidates = append(candidates, "notify:smtp")
	case "smtp":
		candidates = append(candidates, "notify:email")
	case "slack", "sms_gateway":
		candidates = append(candidates, "notify:webhook")
	}
	var last error
	for _, aad := range candidates {
		plain, err := box.Open(enc, []byte(aad))
		if err == nil {
			return plain, nil
		}
		last = err
	}
	if last == nil {
		last = fmt.Errorf("notify: empty ciphertext")
	}
	return nil, last
}

// KnownEventTypes documents subscription / alert_rule keys used by the panel.
var KnownEventTypes = []string{
	"agent_offline", "check_down", "network_down", "missing_kb", "wu_failed",
	"usb_connect", "usb", "backup_rpo", "patch_critical",
	"live_cpu_high", "live_mem_high", "live_disk_high",
	"productivity_daily", "report_ready",
	"block_violation", "snmp_trap",
	"hd_sla_escalation",
}

// HostUnavailableEmailEvents are agent-offline / check-down / network-down keys.
// Panel alerts and non-email channels may still use them; e-mail is opt-in only
// (not in DefaultSubscribeEvents; baseline SMTP seed does not create these rules).
var HostUnavailableEmailEvents = []string{
	"agent_offline", "check_down", "network_down",
}

// IsHostUnavailableEmailEvent reports whether t is a host-down / offline event key
// (including aliases normalized by NormalizeEventType).
func IsHostUnavailableEmailEvent(t string) bool {
	switch NormalizeEventType(t) {
	case "agent_offline", "check_down", "network_down":
		return true
	default:
		return false
	}
}

// DefaultSubscribeEvents are attached when a channel is created without an explicit list.
// Host-unavailable events are omitted so new e-mail channels do not spam host-down mail.
var DefaultSubscribeEvents = []string{
	"missing_kb", "wu_failed",
	"usb_connect", "usb", "backup_rpo", "patch_critical",
	"live_cpu_high", "live_mem_high", "live_disk_high",
	"productivity_daily", "report_ready",
}

func renderAlertTemplate(tpl string, ev Event) string {
	host, _ := ev.Details["host"].(string)
	rule, _ := ev.Details["rule"].(string)
	msg, _ := ev.Details["message"].(string)
	if msg == "" {
		msg = ev.Title
	}
	repl := map[string]string{
		"{{host}}":     host,
		"{{rule}}":     rule,
		"{{message}}":  msg,
		"{{type}}":     ev.Type,
		"{{severity}}": ev.Severity,
		"{{title}}":    ev.Title,
	}
	out := tpl
	for k, v := range repl {
		out = strings.ReplaceAll(out, k, v)
	}
	return out
}

// NormalizeEventType maps UI aliases to stored keys.
func NormalizeEventType(s string) string {
	s = strings.TrimSpace(strings.ToLower(s))
	switch s {
	case "network_check_down", "check_fail":
		return "check_down"
	case "usb_event", "usb":
		return "usb_connect"
	default:
		return s
	}
}
