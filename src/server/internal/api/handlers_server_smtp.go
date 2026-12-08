package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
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
	AuthMode         string   `json:"auth_mode"`
	OAuthTenant      string   `json:"oauth_tenant,omitempty"`
	OAuthClientID    string   `json:"oauth_client_id,omitempty"`
	HasOAuthSecret   bool     `json:"has_oauth_client_secret"`
	HasOAuthRefresh  bool     `json:"has_oauth_refresh_token"`
	HasOAuthAccess   bool     `json:"has_oauth_access_token"`
	DefaultChannelID string   `json:"default_channel_id,omitempty"`
	UpdatedAt        any      `json:"updated_at,omitempty"`
}

type serverSMTPSecrets struct {
	PasswordEnc      []byte
	OAuthSecretEnc   []byte
	OAuthRefreshEnc  []byte
	OAuthAccessEnc   []byte
	OAuthAccessExp   *time.Time
}

func (s *Server) loadServerSMTP(ctx context.Context) (serverSMTPView, []byte, error) {
	v, sec, err := s.loadServerSMTPFull(ctx)
	if err != nil {
		return v, nil, err
	}
	return v, sec.PasswordEnc, nil
}

func (s *Server) loadServerSMTPFull(ctx context.Context) (serverSMTPView, serverSMTPSecrets, error) {
	var v serverSMTPView
	var sec serverSMTPSecrets
	var port int
	var toRaw []byte
	var chID *string
	var updated *time.Time
	err := s.Store.DB.QueryRow(ctx, `
		SELECT enabled, host, port, username, password_enc, from_addr, from_name,
		       COALESCE(default_to,'[]'::jsonb), tls, default_channel_id::text, updated_at,
		       COALESCE(auth_mode,'password'), COALESCE(oauth_tenant,''), COALESCE(oauth_client_id,''),
		       oauth_client_secret_enc, oauth_refresh_token_enc, oauth_access_token_enc, oauth_access_expires_at
		FROM server_smtp_settings WHERE id=1`).Scan(
		&v.Enabled, &v.Host, &port, &v.Username, &sec.PasswordEnc, &v.From, &v.FromName,
		&toRaw, &v.TLS, &chID, &updated,
		&v.AuthMode, &v.OAuthTenant, &v.OAuthClientID,
		&sec.OAuthSecretEnc, &sec.OAuthRefreshEnc, &sec.OAuthAccessEnc, &sec.OAuthAccessExp)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) || strings.Contains(err.Error(), "server_smtp_settings") || strings.Contains(err.Error(), "auth_mode") {
			return serverSMTPView{Port: 587, TLS: true, AuthMode: "password", FromName: "Ar-Net Control Panel", DefaultTo: []string{}}, sec, nil
		}
		return v, sec, err
	}
	v.Port = port
	if v.Port == 0 {
		v.Port = 587
	}
	if v.AuthMode == "" {
		v.AuthMode = "password"
	}
	v.HasPassword = len(sec.PasswordEnc) > 0
	v.HasOAuthSecret = len(sec.OAuthSecretEnc) > 0
	v.HasOAuthRefresh = len(sec.OAuthRefreshEnc) > 0
	v.HasOAuthAccess = len(sec.OAuthAccessEnc) > 0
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
	return v, sec, nil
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
		Enabled            *bool    `json:"enabled"`
		Host               *string  `json:"host"`
		Port               *int     `json:"port"`
		Username           *string  `json:"username"`
		Password           *string  `json:"password"` // empty / omitted = keep existing
		From               *string  `json:"from"`
		FromName           *string  `json:"from_name"`
		DefaultTo          []string `json:"default_to"`
		TLS                *bool    `json:"tls"`
		AuthMode           *string  `json:"auth_mode"`
		OAuthTenant        *string  `json:"oauth_tenant"`
		OAuthClientID      *string  `json:"oauth_client_id"`
		OAuthClientSecret  *string  `json:"oauth_client_secret"`
		OAuthRefreshToken  *string  `json:"oauth_refresh_token"`
		TOTPCode           string   `json:"totp_code"`
	}
	if !decode(w, r, &req) || !s.reauth(w, r, req.TOTPCode) {
		return
	}

	cur, curSec, err := s.loadServerSMTPFull(r.Context())
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	curEnc := curSec.PasswordEnc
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
	authMode := cur.AuthMode
	if authMode == "" {
		authMode = "password"
	}
	if req.AuthMode != nil {
		am := strings.ToLower(strings.TrimSpace(*req.AuthMode))
		if am == "oauth2" || am == "password" {
			authMode = am
		}
	}
	oauthTenant := cur.OAuthTenant
	if req.OAuthTenant != nil {
		oauthTenant = strings.TrimSpace(*req.OAuthTenant)
	}
	oauthClientID := cur.OAuthClientID
	if req.OAuthClientID != nil {
		oauthClientID = strings.TrimSpace(*req.OAuthClientID)
	}
	oauthSecretEnc := curSec.OAuthSecretEnc
	if req.OAuthClientSecret != nil && strings.TrimSpace(*req.OAuthClientSecret) != "" {
		sealed, e := s.Box.Seal([]byte(strings.TrimSpace(*req.OAuthClientSecret)), []byte("server_smtp_oauth_secret"))
		if e != nil {
			s.internalErr(w, r, e)
			return
		}
		oauthSecretEnc = sealed
	}
	oauthRefreshEnc := curSec.OAuthRefreshEnc
	if req.OAuthRefreshToken != nil && strings.TrimSpace(*req.OAuthRefreshToken) != "" {
		sealed, e := s.Box.Seal([]byte(strings.TrimSpace(*req.OAuthRefreshToken)), []byte("server_smtp_oauth_refresh"))
		if e != nil {
			s.internalErr(w, r, e)
			return
		}
		oauthRefreshEnc = sealed
	}

	uid := current(r).User.ID
	var channelID string
	err = s.txAudit(r, func(tx pgx.Tx) (audit.Entry, error) {
		_, e := tx.Exec(r.Context(), `
			INSERT INTO server_smtp_settings
				(id, enabled, host, port, username, password_enc, from_addr, from_name, default_to, tls,
				 auth_mode, oauth_tenant, oauth_client_id, oauth_client_secret_enc, oauth_refresh_token_enc,
				 updated_at, updated_by)
			VALUES (1, $1, $2, $3, $4, $5, $6, $7, $8::jsonb, $9,
			        $10, $11, $12, $13, $14, now(), $15::uuid)
			ON CONFLICT (id) DO UPDATE SET
				enabled=EXCLUDED.enabled, host=EXCLUDED.host, port=EXCLUDED.port,
				username=EXCLUDED.username, password_enc=EXCLUDED.password_enc,
				from_addr=EXCLUDED.from_addr, from_name=EXCLUDED.from_name,
				default_to=EXCLUDED.default_to, tls=EXCLUDED.tls,
				auth_mode=EXCLUDED.auth_mode, oauth_tenant=EXCLUDED.oauth_tenant,
				oauth_client_id=EXCLUDED.oauth_client_id,
				oauth_client_secret_enc=EXCLUDED.oauth_client_secret_enc,
				oauth_refresh_token_enc=EXCLUDED.oauth_refresh_token_enc,
				updated_at=now(), updated_by=EXCLUDED.updated_by`,
			enabled, host, port, username, enc, from, fromName, toJSON, tlsOn,
			authMode, oauthTenant, oauthClientID, oauthSecretEnc, oauthRefreshEnc, uid)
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
	// Host-unavailable (agent_offline / check_down / network_down) is intentionally
	// omitted — those e-mails are opt-in via #/powiadomienia (see notify.HostUnavailableEmailEvents).
	for _, r := range []seed{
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
	v, sec, err := s.loadServerSMTPFull(r.Context())
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	if strings.TrimSpace(v.Host) == "" || strings.TrimSpace(v.From) == "" {
		writeErr(w, 400, "incomplete", "Uzupełnij host SMTP i adres From (Return address).")
		return
	}
	password := ""
	if len(sec.PasswordEnc) > 0 {
		plain, e := s.Box.Open(sec.PasswordEnc, []byte("server_smtp"))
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
		From: v.From, To: to, TLS: v.TLS, AuthMode: v.AuthMode,
	}
	ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	defer cancel()
	if strings.EqualFold(v.AuthMode, "oauth2") {
		access, err := s.resolveSMTPAccessToken(ctx, v, sec)
		if err != nil {
			writeErr(w, 502, "oauth2_failed", err.Error())
			return
		}
		cfg.AccessToken = access
		cfg.AuthMode = "oauth2"
	}
	subject := "Ar-Net — test SMTP serwera"
	body := "To jest wiadomość testowa z konfiguracji SMTP panelu Ar-Net (Ustawienia → Akcje / Powiadomienia).\n"
	if v.FromName != "" {
		body += "From name: " + v.FromName + "\n"
	}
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

func (s *Server) resolveSMTPAccessToken(ctx context.Context, v serverSMTPView, sec serverSMTPSecrets) (string, error) {
	if len(sec.OAuthAccessEnc) > 0 && sec.OAuthAccessExp != nil && sec.OAuthAccessExp.After(time.Now().UTC().Add(2*time.Minute)) {
		plain, err := s.Box.Open(sec.OAuthAccessEnc, []byte("server_smtp_oauth_access"))
		if err == nil && len(plain) > 0 {
			return string(plain), nil
		}
	}
	if len(sec.OAuthRefreshEnc) == 0 {
		return "", errors.New("brak oauth_refresh_token — wklej refresh token w ustawieniach SMTP")
	}
	refresh, err := s.Box.Open(sec.OAuthRefreshEnc, []byte("server_smtp_oauth_refresh"))
	if err != nil {
		return "", err
	}
	secret := ""
	if len(sec.OAuthSecretEnc) > 0 {
		if plain, e := s.Box.Open(sec.OAuthSecretEnc, []byte("server_smtp_oauth_secret")); e == nil {
			secret = string(plain)
		}
	}
	access, exp, err := notify.RefreshMicrosoftToken(ctx, v.OAuthTenant, v.OAuthClientID, secret, string(refresh))
	if err != nil {
		return "", err
	}
	if sealed, e := s.Box.Seal([]byte(access), []byte("server_smtp_oauth_access")); e == nil {
		_, _ = s.Store.DB.Exec(ctx, `
			UPDATE server_smtp_settings
			SET oauth_access_token_enc=$1, oauth_access_expires_at=$2, updated_at=now()
			WHERE id=1`, sealed, exp)
	}
	return access, nil
}

func (s *Server) panelLoginURL(r *http.Request) string {
	if s.Cfg != nil {
		if u := strings.TrimRight(strings.TrimSpace(s.Cfg.PublicURL), "/"); u != "" {
			return u + "/"
		}
	}
	host := strings.TrimSpace(r.Host)
	if host == "" {
		return "/"
	}
	scheme := "https"
	if xf := strings.ToLower(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto"))); xf == "http" || xf == "https" {
		scheme = xf
	} else if r.TLS == nil {
		scheme = "http"
	}
	return scheme + "://" + host + "/"
}

// sendAccountCredentialsEmail delivers login + one-time password via global server SMTP.
// kind: "create" (default) or "reset". Returns (false, nil) when SMTP is off; (false, err) on send failure.
func (s *Server) sendAccountCredentialsEmail(ctx context.Context, r *http.Request, toEmail, displayName, password, role, tenantHint, kind string) (bool, error) {
	toEmail = strings.TrimSpace(strings.ToLower(toEmail))
	if toEmail == "" || password == "" {
		return false, errors.New("brak adresu e-mail lub hasła")
	}
	v, sec, err := s.loadServerSMTPFull(ctx)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return false, nil
		}
		return false, err
	}
	if !v.Enabled || strings.TrimSpace(v.Host) == "" || strings.TrimSpace(v.From) == "" {
		return false, nil
	}
	passPlain := ""
	if len(sec.PasswordEnc) > 0 {
		p, e := s.Box.Open(sec.PasswordEnc, []byte("server_smtp"))
		if e != nil {
			return false, e
		}
		passPlain = string(p)
	}
	cfg := notify.EmailConfig{
		Host: v.Host, Port: v.Port, Username: v.Username, Password: passPlain,
		From: v.From, To: []string{toEmail}, TLS: v.TLS, AuthMode: v.AuthMode,
	}
	sendCtx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	if strings.EqualFold(v.AuthMode, "oauth2") {
		access, e := s.resolveSMTPAccessToken(sendCtx, v, sec)
		if e != nil {
			return false, e
		}
		cfg.AccessToken = access
		cfg.AuthMode = "oauth2"
	} else if passPlain == "" {
		return false, nil
	}

	loginURL := s.panelLoginURL(r)
	who := strings.TrimSpace(displayName)
	if who == "" {
		who = toEmail
	}
	rolePL := "użytkownika"
	switch strings.ToLower(strings.TrimSpace(role)) {
	case "client":
		rolePL = "administratora klienta"
	case "admin":
		rolePL = "administratora"
	case "operator":
		rolePL = "operatora"
	case "readonly", "viewer":
		rolePL = "przeglądającego"
	}
	isReset := strings.EqualFold(strings.TrimSpace(kind), "reset")
	subject := "Ar-Net — dane logowania do panelu"
	if isReset {
		subject = "Ar-Net — zresetowane hasło do panelu"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Witaj %s,\n\n", who)
	if isReset {
		fmt.Fprintf(&b, "Administrator zresetował hasło do Twojego konta %s w panelu Ar-Net.\n\n", rolePL)
	} else {
		fmt.Fprintf(&b, "Utworzono dla Ciebie konto %s w panelu Ar-Net.\n\n", rolePL)
	}
	if strings.TrimSpace(tenantHint) != "" {
		fmt.Fprintf(&b, "Organizacja / kontekst: %s\n\n", strings.TrimSpace(tenantHint))
	}
	fmt.Fprintf(&b, "Adres panelu: %s\n", loginURL)
	fmt.Fprintf(&b, "Login (e-mail): %s\n", toEmail)
	fmt.Fprintf(&b, "Hasło jednorazowe: %s\n\n", password)
	b.WriteString("Przy logowaniu system poprosi o zmianę hasła oraz (dla ról wymagających) konfigurację MFA.\n")
	b.WriteString("Nie udostępniaj tego hasła osobom trzecim. Jeśli nie spodziewałeś/aś się tej wiadomości, skontaktuj się z administratorem.\n\n")
	b.WriteString("— Ar-Net\n")

	if err := notify.SendEmail(sendCtx, cfg, subject, b.String()); err != nil {
		return false, err
	}
	return true, nil
}
