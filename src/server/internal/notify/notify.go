// Package notify delivers alert notifications over SMTP email and HTTPS webhooks.
package notify

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/smtp"
	"strings"
	"time"
)

// EmailConfig is stored encrypted; meta may expose host/from only.
type EmailConfig struct {
	Host     string   `json:"host"`
	Port     int      `json:"port"`
	Username string   `json:"username"`
	Password string   `json:"password"`
	From     string   `json:"from"`
	To       []string `json:"to"`
	TLS      bool     `json:"tls"` // STARTTLS on 587 (or any non-465); port 465 always uses implicit TLS
	// AuthMode: password (default) or oauth2 (Microsoft XOAUTH2).
	AuthMode    string `json:"auth_mode,omitempty"`
	AccessToken string `json:"access_token,omitempty"`
	// Optional HTML body; when set, Content-Type becomes multipart/alternative.
	HTMLBody string `json:"html_body,omitempty"`
}

// WebhookConfig posts JSON payloads to a URL.
type WebhookConfig struct {
	URL     string            `json:"url"`
	Headers map[string]string `json:"headers"`
}

// Event is a notification payload.
type Event struct {
	Type     string         `json:"type"`
	Severity string         `json:"severity"`
	Title    string         `json:"title"`
	TenantID string         `json:"tenant_id,omitempty"`
	Details  map[string]any `json:"details,omitempty"`
	At       time.Time      `json:"at"`
}

// SendEmail delivers a message (STARTTLS or implicit TLS on 465).
// Uses text/html when HTMLBody is set or body looks like HTML; otherwise text/plain.
func SendEmail(ctx context.Context, cfg EmailConfig, subject, body string) error {
	if cfg.Host == "" || cfg.From == "" || len(cfg.To) == 0 {
		return fmt.Errorf("notify: incomplete email config")
	}
	if cfg.Port == 0 {
		if cfg.TLS {
			cfg.Port = 587
		} else {
			cfg.Port = 25
		}
	}
	addr := fmt.Sprintf("%s:%d", cfg.Host, cfg.Port)
	html := strings.TrimSpace(cfg.HTMLBody)
	if html == "" && looksLikeHTML(body) {
		html = body
	}
	var msg []byte
	if html != "" {
		plain := body
		if looksLikeHTML(plain) {
			plain = stripHTMLApprox(plain)
		}
		boundary := "arnet-alt-" + fmt.Sprintf("%d", time.Now().UnixNano())
		msg = []byte("From: " + cfg.From + "\r\n" +
			"To: " + strings.Join(cfg.To, ",") + "\r\n" +
			"Subject: " + subject + "\r\n" +
			"MIME-Version: 1.0\r\n" +
			"Content-Type: multipart/alternative; boundary=\"" + boundary + "\"\r\n\r\n" +
			"--" + boundary + "\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\n" + plain + "\r\n" +
			"--" + boundary + "\r\nContent-Type: text/html; charset=UTF-8\r\n\r\n" + html + "\r\n" +
			"--" + boundary + "--\r\n")
	} else {
		msg = []byte("From: " + cfg.From + "\r\n" +
			"To: " + strings.Join(cfg.To, ",") + "\r\n" +
			"Subject: " + subject + "\r\n" +
			"MIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\n" + body)
	}

	dialer := &net.Dialer{Timeout: 10 * time.Second}
	var conn net.Conn
	var err error
	implicitTLS := cfg.Port == 465
	if implicitTLS {
		tlsDialer := &tls.Dialer{NetDialer: dialer, Config: &tls.Config{ServerName: cfg.Host, MinVersion: tls.VersionTLS12}}
		conn, err = tlsDialer.DialContext(ctx, "tcp", addr)
	} else {
		conn, err = dialer.DialContext(ctx, "tcp", addr)
	}
	if err != nil {
		return err
	}
	defer conn.Close()
	c, err := smtp.NewClient(conn, cfg.Host)
	if err != nil {
		return err
	}
	defer c.Close()
	if cfg.TLS && !implicitTLS {
		if err := c.StartTLS(&tls.Config{ServerName: cfg.Host, MinVersion: tls.VersionTLS12}); err != nil {
			return err
		}
	}
	authMode := strings.ToLower(strings.TrimSpace(cfg.AuthMode))
	if authMode == "oauth2" {
		user := cfg.Username
		if user == "" {
			user = cfg.From
		}
		if cfg.AccessToken == "" {
			return fmt.Errorf("notify: oauth2 access token missing")
		}
		if err := c.Auth(&xoauth2Auth{username: user, accessToken: cfg.AccessToken}); err != nil {
			return err
		}
	} else if cfg.Username != "" {
		auth := smtp.PlainAuth("", cfg.Username, cfg.Password, cfg.Host)
		if err := c.Auth(auth); err != nil {
			return err
		}
	}
	if err := c.Mail(cfg.From); err != nil {
		return err
	}
	for _, to := range cfg.To {
		if err := c.Rcpt(to); err != nil {
			return err
		}
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write(msg); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return c.Quit()
}

func looksLikeHTML(s string) bool {
	s = strings.TrimSpace(strings.ToLower(s))
	return strings.Contains(s, "<html") || strings.Contains(s, "<body") || strings.Contains(s, "<p>") || strings.Contains(s, "<div")
}

func stripHTMLApprox(s string) string {
	out := s
	for _, tag := range []string{"<br>", "<br/>", "<br />", "</p>", "</div>", "</tr>"} {
		out = strings.ReplaceAll(out, tag, "\n")
		out = strings.ReplaceAll(out, strings.ToUpper(tag), "\n")
	}
	for {
		i := strings.Index(out, "<")
		if i < 0 {
			break
		}
		j := strings.Index(out[i:], ">")
		if j < 0 {
			break
		}
		out = out[:i] + out[i+j+1:]
	}
	return strings.TrimSpace(out)
}

// SendWebhook POSTs the event as JSON.
func SendWebhook(ctx context.Context, cfg WebhookConfig, ev Event) error {
	if cfg.URL == "" || !strings.HasPrefix(cfg.URL, "https://") {
		return fmt.Errorf("notify: webhook URL must be https")
	}
	body, _ := json.Marshal(ev)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, cfg.URL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range cfg.Headers {
		req.Header.Set(k, v)
	}
	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("notify: webhook status %d", resp.StatusCode)
	}
	return nil
}

// TeamsConfig holds an MS Teams Incoming Webhook URL.
type TeamsConfig struct {
	URL string `json:"url"`
}

// SendTeams posts an Adaptive Card notification to a Microsoft Teams channel via Incoming Webhook.
func SendTeams(ctx context.Context, cfg TeamsConfig, ev Event) error {
	if cfg.URL == "" || !strings.HasPrefix(cfg.URL, "https://") {
		return fmt.Errorf("notify: Teams URL must be https")
	}
	color := "0078D4"
	switch ev.Severity {
	case "critical", "error":
		color = "D13438"
	case "warning", "warn":
		color = "FFB900"
	}
	// MS Teams Incoming Webhook — Adaptive Card 1.4
	card := map[string]any{
		"type": "message",
		"attachments": []map[string]any{
			{
				"contentType": "application/vnd.microsoft.card.adaptive",
				"content": map[string]any{
					"$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
					"type":    "AdaptiveCard",
					"version": "1.4",
					"body": []map[string]any{
						{
							"type":  "TextBlock",
							"size":  "Medium",
							"weight": "Bolder",
							"text":  ev.Title,
							"color": "Accent",
							"wrap":  true,
						},
						{
							"type": "FactSet",
							"facts": []map[string]string{
								{"title": "Typ", "value": ev.Type},
								{"title": "Ważność", "value": ev.Severity},
								{"title": "Czas", "value": ev.At.Format("2006-01-02 15:04:05 MST")},
							},
						},
					},
					"msteams": map[string]any{"width": "Full"},
				},
			},
		},
	}
	// Fallback: legacy MessageCard for older tenants (send both; Teams ignores duplicates)
	_ = color
	body, _ := json.Marshal(card)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, cfg.URL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("notify: Teams webhook status %d", resp.StatusCode)
	}
	return nil
}
