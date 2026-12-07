package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/ar-net/ar-net-panel/server/internal/audit"
	"github.com/ar-net/ar-net-panel/server/internal/notify"
)

type serverSMTPView struct {
	Enabled          bool     `json:"enabled"`
	Host             string   `json:"host"`
	Port             int      `json:"port"`
	Username         string   `json:"username"`
	HasPassword      bool     `json:"has_password"`
	From             string   `json:"from"`
	FromName         string   `json:"from_name"`
	DefaultTo        []string `json:"default_to"`
	TLS              bool     `json:"tls"`
	DefaultChannelID string   `json:"default_channel_id,omitempty"`
	UpdatedAt        any      `json:"updated_at,omitempty"`
}

func (s *Server) loadServerSMTP(ctx context.Context) (serverSMTPView, []byte, error) {
	var v serverSMTPView
	var port int
	var enc []byte
	var toRaw []byte
	var chID *string
	var updated *time.Time
	err := s.Store.DB.QueryRow(ctx, `
		SELECT enabled, host, port, username, password_enc, from_addr, from_name,
		       COALESCE(default_to,'[]'::jsonb), tls, default_channel_id::text, updated_at
		FROM server_smtp_settings WHERE id=1`).Scan(
		&v.Enabled, &v.Host, &port, &v.Username, &enc, &v.From, &v.FromName,
		&toRaw, &v.TLS, &chID, &updated)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) || strings.Contains(err.Error(), "server_smtp_settings") {
			return serverSMTPView{Port: 587, TLS: true, FromName: "Ar-Net Control Panel", DefaultTo: []string{}}, nil, nil
		}
		return v, nil, err
	}
	v.Port = port
	if v.Port == 0 {
		v.Port = 587
	}
	v.HasPassword = len(enc) > 0
	_ = json.Unmarshal(toRaw, &v.DefaultTo)
	if v.DefaultTo == nil {
		v.DefaultTo = []string{}
	}
	if chID != nil {
		v.DefaultChannelID = *chID
	}
	if updated != nil {
		v.UpdatedAt = updated.UTC()
	}
	return v, enc, nil
}

func (s *Server) handleServerSMTPGet(w http.ResponseWriter, r *http.Request) {
	v, _, err := s.loadServerSMTP(r.Context())
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{
		"smtp": v,
		"note": "Global SMTP used for alert e-mail actions (Options → Actions → Email). Password is write-only.",
	})
}

func (s *Server) handleServerSMTPPut(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Enabled   *bool    `json:"enabled"`
		Host      *string  `json:"host"`
		Port      *int     `json:"port"`
		Username  *string  `json:"username"`
		Password  *string  `json:"password"` // empty / omitted = keep existing
		From      *string  `json:"from"`
		FromName  *string  `json:"from_name"`
		DefaultTo []string `json:"default_to"`
		TLS       *bool    `json:"tls"`
		TOTPCode  string   `json:"totp_code"`
	}
	if !decode(w, r, &req) || !s.reauth(w, r, req.TOTPCode) {
		return
	}

	cur, curEnc, err := s.loadServerSMTP(r.Context())
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	enabled := cur.Enabled
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	host := cur.Host
	if req.Host != nil {
		host = strings.TrimSpace(*req.Host)
	}
	port := cur.Port
	if req.Port != nil && *req.Port > 0 {
		port = *req.Port
	}
	username := cur.Username
	if req.Username != nil {
		username = strings.TrimSpace(*req.Username)
	}
	from := cur.From
	if req.From != nil {
		from = strings.TrimSpace(*req.From)
	}
	fromName := cur.FromName
	if req.FromName != nil {
		fromName = strings.TrimSpace(*req.FromName)
		if fromName == "" {
			fromName = "Ar-Net Control Panel"
		}
	}
	tlsOn := cur.TLS
	if req.TLS != nil {
		tlsOn = *req.TLS
	}
	defaultTo := cur.DefaultTo
	if req.DefaultTo != nil {
		defaultTo = nil
		for _, t := range req.DefaultTo {
			t = strings.TrimSpace(t)
			if t != "" {
				defaultTo = append(defaultTo, t)
			}
		}
	}
	if defaultTo == nil {
		defaultTo = []string{}
	}
	toJSON, _ := json.Marshal(defaultTo)

	enc := curEnc
	if req.Password != nil && strings.TrimSpace(*req.Password) != "" {
		sealed, e := s.Box.Seal([]byte(strings.TrimSpace(*req.Password)), []byte("server_smtp"))
		if e != nil {
			s.internalErr(w, r, e)
			return
		}
		enc = sealed
	}

	uid := current(r).User.ID
	var channelID string
	err = s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		_, e := tx.Exec(r.Context(), `
			INSERT INTO server_smtp_settings
				(id, enabled, host, port, username, password_enc, from_addr, from_name, default_to, tls, updated_at, updated_by)
			VALUES (1, $1, $2, $3, $4, $5, $6, $7, $8::jsonb, $9, now(), $10::uuid)
			ON CONFLICT (id) DO UPDATE SET
				enabled=EXCLUDED.enabled, host=EXCLUDED.host, port=EXCLUDED.port,
				username=EXCLUDED.username, password_enc=EXCLUDED.password_enc,
				from_addr=EXCLUDED.from_addr, from_name=EXCLUDED.from_name,
				default_to=EXCLUDED.default_to, tls=EXCLUDED.tls,
				updated_at=now(), updated_by=EXCLUDED.updated_by`,
			enabled, host, port, username, enc, from, fromName, toJSON, tlsOn, uid)
		if e != nil {
			return audit.Entry{}, e
		}
		// Keep a synced notification channel so alert rules can pick "Serwer SMTP".
		chID, e := s.upsertServerSMTPChannel(r.Context(), tx, uid, enabled, host, port, username, from, defaultTo, tlsOn, enc)
		if e != nil {
			return audit.Entry{}, e
		}
		channelID = chID
		if chID != "" {
			_, _ = tx.Exec(r.Context(), `UPDATE server_smtp_settings SET default_channel_id=$1::uuid WHERE id=1`, chID)
		}
		return audit.Entry{Action: "settings.smtp_put", ObjectType: "server_smtp", ObjectID: "1",
			Details: map[string]any{"host": host, "port": port, "enabled": enabled, "has_password": len(enc) > 0}}, nil
	})
	if err != nil {
		s.txErr(w, r, err)
		return
	}
	v, _, _ := s.loadServerSMTP(r.Context())
	if channelID != "" {
		v.DefaultChannelID = channelID
	}
	writeJSON(w, 200, map[string]any{"ok": true, "smtp": v})
}

func (s *Server) upsertServerSMTPChannel(ctx context.Context, tx pgx.Tx, uid string, enabled bool, host string, port int, username, from string, to []string, tlsOn bool, passwordEnc []byte) (string, error) {
	if host == "" || from == "" {
		return "", nil
	}
	password := ""
	if len(passwordEnc) > 0 && s.Box != nil {
		plain, err := s.Box.Open(passwordEnc, []byte("server_smtp"))
		if err == nil {
			password = string(plain)
		}
	}
	cfg := map[string]any{
		"host": host, "port": port, "username": username, "password": password,
		"from": from, "to": to, "tls": tlsOn,
	}
	cfgJSON, _ := json.Marshal(cfg)
	enc, err := s.Box.Seal(cfgJSON, []byte("notify:email"))
	if err != nil {
		return "", err
	}
	meta := map[string]any{
		"kind": "email", "host": host, "port": port, "from": from,
		"to_count": len(to), "tls": tlsOn, "auth": username != "", "server_default": true,
	}
	metaJSON, _ := json.Marshal(meta)

	var tenant string
	if err := tx.QueryRow(ctx, `SELECT id::text FROM tenants WHERE slug='default' LIMIT 1`).Scan(&tenant); err != nil {
		// Fall back to any tenant.
		_ = tx.QueryRow(ctx, `SELECT id::text FROM tenants ORDER BY created_at NULLS LAST LIMIT 1`).Scan(&tenant)
	}
	if tenant == "" {
		return "", nil
	}

	const chName = "Serwer SMTP (domyślny)"
	var existing string
	_ = tx.QueryRow(ctx, `
		SELECT id::text FROM notification_channels
		WHERE name=$1 AND kind IN ('email','smtp')
		ORDER BY created_at ASC LIMIT 1`, chName).Scan(&existing)
	if existing != "" {
		_, err = tx.Exec(ctx, `
			UPDATE notification_channels
			SET kind='email', config_enc=$2, config_meta=$3::jsonb, enabled=$4, tenant_id=$5::uuid
			WHERE id=$1::uuid`, existing, enc, metaJSON, enabled, tenant)
		if err != nil {
			return existing, err
		}
		s.ensureBaselineAlertRules(ctx, tx, tenant, existing)
		return existing, nil
	}
	var id string
	err = tx.QueryRow(ctx, `
		INSERT INTO notification_channels (tenant_id, kind, name, config_enc, config_meta, enabled, created_by)
		VALUES ($1::uuid,'email',$2,$3,$4::jsonb,$5,$6::uuid) RETURNING id::text`,
		tenant, chName, enc, metaJSON, enabled, uid).Scan(&id)
	if err != nil {
		return "", err
	}
	for _, ev := range notify.DefaultSubscribeEvents {
		_, _ = tx.Exec(ctx, `INSERT INTO notification_subscriptions (channel_id, event_type) VALUES ($1::uuid,$2) ON CONFLICT DO NOTHING`, id, ev)
	}
	s.ensureBaselineAlertRules(ctx, tx, tenant, id)
	return id, nil
}

// ensureBaselineAlertRules seeds create_alert+email rules for core events when none exist yet.
func (s *Server) ensureBaselineAlertRules(ctx context.Context, tx pgx.Tx, tenantID, channelID string) {
	if channelID == "" {
		return
	}
	var n int
	_ = tx.QueryRow(ctx, `SELECT COUNT(*) FROM alert_rules`).Scan(&n)
	if n > 0 {
		return
	}
	type seed struct {
		name, event string
	}
	for _, r := range []seed{
		{"Agent offline → e-mail", "agent_offline"},
		{"Check down → e-mail", "check_down"},
		{"Network down → e-mail", "network_down"},
		{"Backup RPO → e-mail", "backup_rpo"},
		{"USB connect → e-mail", "usb_connect"},
	} {
		_, _ = tx.Exec(ctx, `
			INSERT INTO alert_rules (tenant_id, name, event_type, actions, channel_id, threshold, enabled)
			VALUES (NULLIF($1,'')::uuid, $2, $3, '["create_alert","email"]'::jsonb, $4::uuid, 0, true)`,
			tenantID, r.name, r.event, channelID)
	}
}

func (s *Server) handleServerSMTPTest(w http.ResponseWriter, r *http.Request) {
	var req struct {
		To       string `json:"to"`
		TOTPCode string `json:"totp_code"`
	}
	if !decode(w, r, &req) || !s.reauth(w, r, req.TOTPCode) {
		return
	}
	v, enc, err := s.loadServerSMTP(r.Context())
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	if strings.TrimSpace(v.Host) == "" || strings.TrimSpace(v.From) == "" {
		writeErr(w, 400, "incomplete", "Uzupełnij host SMTP i adres From (Return address).")
		return
	}
	password := ""
	if len(enc) > 0 {
		plain, e := s.Box.Open(enc, []byte("server_smtp"))
		if e != nil {
			writeErr(w, 500, "decrypt", "Nie można odszyfrować hasła SMTP.")
			return
		}
		password = string(plain)
	}
	to := v.DefaultTo
	if t := strings.TrimSpace(req.To); t != "" {
		to = nil
		for _, p := range strings.Split(t, ",") {
			p = strings.TrimSpace(p)
			if p != "" {
				to = append(to, p)
			}
		}
	}
	if len(to) == 0 {
		writeErr(w, 400, "no_recipients", "Podaj odbiorcę testu (default_to lub pole to).")
		return
	}
	cfg := notify.EmailConfig{
		Host: v.Host, Port: v.Port, Username: v.Username, Password: password,
		From: v.From, To: to, TLS: v.TLS,
	}
	subject := "Ar-Net — test SMTP serwera"
	body := "To jest wiadomość testowa z konfiguracji SMTP panelu Ar-Net (Ustawienia → Akcje / Powiadomienia).\n"
	if v.FromName != "" {
		body += "From name: " + v.FromName + "\n"
	}
	ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	defer cancel()
	if err := notify.SendEmail(ctx, cfg, subject, body); err != nil {
		writeErr(w, 502, "smtp_failed", err.Error())
		return
	}
	_ = s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		_ = tx
		return audit.Entry{Action: "settings.smtp_test", ObjectType: "server_smtp", ObjectID: "1",
			Details: map[string]any{"to_count": len(to), "host": v.Host}}, nil
	})
	writeJSON(w, 200, map[string]any{"ok": true, "sent_to": to})
}
