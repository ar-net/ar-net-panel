package notify

import (
	"fmt"
	htmlpkg "html"
	"sort"
	"strings"
	"time"
)

// EmailBodies holds multipart plain + HTML content for an alert/report notification.
type EmailBodies struct {
	Plain string
	HTML  string
}

var detailLabelPL = map[string]string{
	"hostname": "Host", "host": "Host", "agent_id": "Agent",
	"metric": "Metryka", "value": "Wartość", "threshold": "Próg",
	"count": "Próbki", "path": "Ścieżka", "kind": "Rodzaj",
	"format": "Format", "schedule_id": "Harmonogram", "bytes": "Rozmiar (B)",
	"note": "Uwaga", "content": "Treść", "message": "Komunikat",
	"rule": "Reguła", "device": "Urządzenie", "site": "Lokalizacja",
	"check": "Check", "ip": "IP", "os": "System",
}

var eventTitlePL = map[string]string{
	"live_cpu_high":   "Wysokie obciążenie CPU",
	"live_mem_high":   "Wysokie zużycie pamięci",
	"live_disk_high":  "Mało wolnego miejsca na dysku",
	"agent_offline":   "Agent niedostępny",
	"check_down":      "Check sieciowy nieudany",
	"network_down":    "Sieć / urządzenie niedostępne",
	"missing_kb":      "Brakujące aktualizacje",
	"wu_failed":       "Błąd Windows Update",
	"usb_connect":     "Podłączenie USB",
	"backup_rpo":      "Przekroczone RPO kopii",
	"patch_critical":  "Krytyczna aktualizacja",
	"report_ready":    "Raport cykliczny",
	"productivity_daily": "Raport produktywności",
	"block_violation": "Naruszenie blokady",
	"snmp_trap":       "Pułapka SNMP",
	"hd_sla_escalation": "Eskalacja SLA HelpDesk",
}

var severityPL = map[string]string{
	"critical": "krytyczny", "error": "błąd", "warning": "ostrzeżenie",
	"warn": "ostrzeżenie", "info": "informacja", "ok": "OK",
}

// BuildEmailBodies creates a professional plain + HTML message (Axence-like layout).
// Custom HTML templates (email_body_html) still override via deliver().
func BuildEmailBodies(ev Event) EmailBodies {
	title := strings.TrimSpace(ev.Title)
	if title == "" {
		title = ev.Type
	}
	sev := strings.TrimSpace(ev.Severity)
	if sev == "" {
		sev = "info"
	}
	sevLabel := severityPL[strings.ToLower(sev)]
	if sevLabel == "" {
		sevLabel = sev
	}
	typeLabel := eventTitlePL[NormalizeEventType(ev.Type)]
	if typeLabel == "" {
		typeLabel = ev.Type
	}
	at := ev.At
	if at.IsZero() {
		at = time.Now().UTC()
	}
	atLocal := at.In(time.FixedZone("CET", 3600)).Format("02.01.2006 15:04:05")
	if loc, err := time.LoadLocation("Europe/Warsaw"); err == nil {
		atLocal = at.In(loc).Format("02.01.2006 15:04:05")
	}

	intro := fmt.Sprintf("Wiadomość z systemu Ar-Net: %s.", title)
	if NormalizeEventType(ev.Type) == "report_ready" {
		intro = fmt.Sprintf("W załączniku / treści znajduje się raport wygenerowany %s przez Ar-Net.", atLocal)
	}

	rows := [][2]string{
		{"Tytuł", title},
		{"Opis", typeLabel},
		{"Ważność", sevLabel},
		{"Typ zdarzenia", ev.Type},
		{"Czas", atLocal + " (Europe/Warsaw)"},
	}
	host := detailString(ev.Details, "hostname", "host")
	if host != "" {
		rows = append(rows, [2]string{"Host", host})
	}

	skip := map[string]bool{
		"email_subject_tpl": true, "email_body_html": true,
		"hostname": true, "host": true,
	}
	keys := make([]string, 0, len(ev.Details))
	for k := range ev.Details {
		if skip[k] || strings.HasPrefix(k, "email_") {
			continue
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		v := ev.Details[k]
		if v == nil {
			continue
		}
		label := detailLabelPL[k]
		if label == "" {
			label = k
		}
		val := formatDetailValue(k, v)
		if val == "" {
			continue
		}
		// Avoid dumping huge CSV inline in the summary box — truncate.
		if k == "content" && len(val) > 500 {
			val = val[:500] + "…"
		}
		rows = append(rows, [2]string{label, val})
	}

	var plain strings.Builder
	plain.WriteString(intro + "\n\n")
	for _, r := range rows {
		plain.WriteString(r[0] + ": " + r[1] + "\n")
	}
	plain.WriteString("\nWiadomość została wygenerowana automatycznie przez system Ar-Net.\n")

	var hb strings.Builder
	hb.WriteString(`<!DOCTYPE html><html lang="pl"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">`)
	hb.WriteString(`<title>` + htmlpkg.EscapeString(title) + `</title></head><body style="margin:0;padding:0;background:#f5f5f5;font-family:Segoe UI,Arial,sans-serif;color:#222;">`)
	hb.WriteString(`<table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="background:#f5f5f5;padding:24px 12px;"><tr><td align="center">`)
	hb.WriteString(`<table role="presentation" width="600" cellspacing="0" cellpadding="0" style="max-width:600px;width:100%;background:#ffffff;border:1px solid #ddd;border-radius:4px;">`)
	bar := severityColor(sev)
	hb.WriteString(`<tr><td style="background:` + bar + `;height:6px;font-size:0;line-height:0;">&nbsp;</td></tr>`)
	hb.WriteString(`<tr><td style="padding:20px 24px 8px;font-size:15px;line-height:1.45;">`)
	hb.WriteString(`<p style="margin:0 0 16px;">` + htmlpkg.EscapeString(intro) + `</p>`)
	hb.WriteString(`<table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="background:#f7f7f7;border:1px solid #d0d0d0;border-radius:3px;">`)
	for i, r := range rows {
		border := ""
		if i < len(rows)-1 {
			border = "border-bottom:1px solid #e4e4e4;"
		}
		hb.WriteString(`<tr><td style="padding:10px 14px;` + border + `vertical-align:top;width:32%;font-size:13px;color:#555;font-weight:600;">`)
		hb.WriteString(htmlpkg.EscapeString(r[0]))
		hb.WriteString(`</td><td style="padding:10px 14px;` + border + `vertical-align:top;font-size:13px;color:#111;">`)
		hb.WriteString(htmlpkg.EscapeString(r[1]))
		hb.WriteString(`</td></tr>`)
	}
	hb.WriteString(`</table>`)
	hb.WriteString(`<p style="margin:18px 0 0;font-size:12px;color:#888;">Wiadomość została wygenerowana automatycznie przez system Ar-Net.</p>`)
	hb.WriteString(`</td></tr></table></td></tr></table></body></html>`)

	return EmailBodies{Plain: plain.String(), HTML: hb.String()}
}

func severityColor(sev string) string {
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case "critical", "error":
		return "#c62828"
	case "warning", "warn":
		return "#ef6c00"
	case "ok":
		return "#2e7d32"
	default:
		return "#1565c0"
	}
}

func detailString(d map[string]any, keys ...string) string {
	if d == nil {
		return ""
	}
	for _, k := range keys {
		if v, ok := d[k]; ok && v != nil {
			s := strings.TrimSpace(fmt.Sprint(v))
			if s != "" && s != "<nil>" {
				return s
			}
		}
	}
	return ""
}

func formatDetailValue(key string, v any) string {
	switch t := v.(type) {
	case string:
		return strings.TrimSpace(t)
	case float64:
		if key == "value" || key == "threshold" || strings.Contains(key, "pct") {
			if t == float64(int64(t)) {
				return fmt.Sprintf("%.0f%%", t)
			}
			return fmt.Sprintf("%.1f%%", t)
		}
		if t == float64(int64(t)) {
			return fmt.Sprintf("%.0f", t)
		}
		return fmt.Sprintf("%.2f", t)
	case int:
		if key == "value" || key == "threshold" {
			return fmt.Sprintf("%d%%", t)
		}
		return fmt.Sprintf("%d", t)
	case int64:
		return fmt.Sprintf("%d", t)
	case bool:
		if t {
			return "tak"
		}
		return "nie"
	case map[string]any, []any:
		// skip nested blobs in summary
		return ""
	default:
		s := strings.TrimSpace(fmt.Sprint(v))
		if s == "" || s == "<nil>" {
			return ""
		}
		return s
	}
}
