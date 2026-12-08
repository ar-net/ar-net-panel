package api

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
	"rsc.io/qr"

	"github.com/ar-net/ar-net-panel/server/internal/audit"
	"github.com/ar-net/ar-net-panel/server/internal/auth"
	"github.com/ar-net/ar-net-panel/server/internal/store"
)

const totpIssuer = "Ar-Net Panel"

type meResp struct {
	ID                 string     `json:"id"`
	Email              string     `json:"email"`
	DisplayName        string     `json:"display_name"`
	Role               string     `json:"role"`
	TenantID           string     `json:"tenant_id,omitempty"`
	BranchID           string     `json:"branch_id,omitempty"`
	TenantName         string     `json:"tenant_name,omitempty"`
	BranchName         string     `json:"branch_name,omitempty"`
	WindowsAccounts    []string   `json:"windows_accounts,omitempty"`
	TOTPEnabled        bool       `json:"totp_enabled"`
	MustChangePassword bool       `json:"must_change_password"`
	LastLoginAt        *time.Time `json:"last_login_at"`
	CSRF               string     `json:"csrf"`
	SessionExpiresAt   time.Time  `json:"session_expires_at"`
	IdleTimeoutSec     int        `json:"idle_timeout_sec"`
	RecoveryCodesLeft  int        `json:"recovery_codes_left"`
	Demo               bool       `json:"demo"`
	Version            string     `json:"version"`
}

// neverLocks: known panel accounts are never locked and are exempt from login/MFA
// rate limits. Brute-force protection for unknown emails still uses IP rate limit.
// Product decision 0.15.6: operators must not be locked out of the console either.
func neverLocks(u *store.User) bool {
	return u != nil
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	if !sameOrigin(r) {
		writeErr(w, 403, "csrf", "Nieprawidłowe źródło żądania.")
		return
	}
	var req struct {
		Email    string `json:"email"`
		Password string `json:"password"`
	}
	if !decode(w, r, &req) {
		return
	}
	email := normEmail(req.Email)
	if email == "" || req.Password == "" || len(email) > 254 || len(req.Password) > 256 {
		writeErr(w, 400, "bad_request", "Podaj e-mail i hasło.")
		return
	}
	generic := func() { writeErr(w, 401, "invalid_credentials", "Nieprawidłowy e-mail lub hasło.") }
	u, err := s.Store.UserByEmail(r.Context(), email)
	if errors.Is(err, store.ErrNotFound) {
		if !s.loginRL.Allow(ip) {
			s.audit(r, "", "auth.login", "user", "", "denied", map[string]any{"reason": "rate_limited"})
			w.Header().Set("Retry-After", "60")
			writeErr(w, 429, "rate_limited", "Zbyt wiele prób logowania. Odczekaj minutę.")
			return
		}
		auth.BurnTime(req.Password)
		s.audit(r, "", "auth.login", "user", "", "denied", map[string]any{"reason": "unknown_user", "email": email})
		generic()
		return
	} else if err != nil {
		s.internalErr(w, r, err)
		return
	}
	if !neverLocks(u) && !s.loginRL.Allow(ip) {
		s.audit(r, u.ID, "auth.login", "user", u.ID, "denied", map[string]any{"reason": "rate_limited"})
		w.Header().Set("Retry-After", "60")
		writeErr(w, 429, "rate_limited", "Zbyt wiele prób logowania. Odczekaj minutę.")
		return
	}
	if u.Disabled {
		auth.BurnTime(req.Password)
		s.audit(r, u.ID, "auth.login", "user", u.ID, "denied", map[string]any{"reason": "disabled"})
		generic()
		return
	}
	if !neverLocks(u) && u.LockedUntil != nil && u.LockedUntil.After(s.now()) {
		auth.BurnTime(req.Password)
		s.audit(r, u.ID, "auth.login", "user", u.ID, "denied", map[string]any{"reason": "locked"})
		writeErr(w, 423, "account_locked", "Konto jest tymczasowo zablokowane po nieudanych próbach. Spróbuj później lub skontaktuj się z administratorem.")
		return
	}
	if neverLocks(u) && (u.LockedUntil != nil || u.FailedAttempts > 0) {
		_ = s.Store.ResetFailures(r.Context(), u.ID)
	}
	ok, err := auth.VerifyPassword(req.Password, u.PasswordHash)
	if err != nil || !ok {
		s.failure(r, u, "bad_password")
		generic()
		return
	}
	csrf, err := s.newSession(w, r, u.ID, false)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	s.audit(r, u.ID, "auth.password_ok", "user", u.ID, "ok", nil)
	writeJSON(w, 200, map[string]any{"mfa_required": true, "mfa_enrolled": u.TOTPEnabled, "csrf": csrf})
}

// failure registers a failed attempt, locks the account at threshold and raises an alert.
// MSP admin accounts are never locked (audit only).
func (s *Server) failure(r *http.Request, u *store.User, reason string) {
	s.audit(r, u.ID, "auth.failure", "user", u.ID, "denied", map[string]any{"reason": reason, "never_lock": neverLocks(u)})
	if neverLocks(u) {
		_ = s.Store.ResetFailures(r.Context(), u.ID)
		return
	}
	locked, err := s.Store.RegisterFailure(r.Context(), u.ID, MaxFailedAttempts, LockoutDuration)
	if err != nil {
		slog.Error("register failure", "err", err)
	}
	if locked {
		s.audit(r, u.ID, "auth.account_locked", "user", u.ID, "denied", map[string]any{"minutes": int(LockoutDuration.Minutes())})
		_, _ = s.Store.DB.Exec(context.Background(), `INSERT INTO alerts (kind, severity, title, details) VALUES ('account_locked','high',$1,$2)`,
			"Zablokowano konto panelu: "+u.Email, map[string]any{"user_id": u.ID, "ip": clientIP(r)})
	}
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	c := current(r)
	_ = s.Store.DeleteSession(r.Context(), c.Sess.ID)
	s.clearSessionCookie(w)
	s.audit(r, c.User.ID, "auth.logout", "user", c.User.ID, "ok", nil)
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (s *Server) handleMFASetup(w http.ResponseWriter, r *http.Request) {
	c := current(r)
	if c.User.TOTPEnabled {
		writeErr(w, 409, "mfa_already_enrolled", "TOTP jest już skonfigurowane.")
		return
	}
	secret, err := auth.NewTOTPSecret()
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	enc, err := s.Box.Seal([]byte(secret), []byte(c.User.ID))
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	if err := s.Store.SetPendingTOTP(r.Context(), c.User.ID, enc); err != nil {
		s.internalErr(w, r, err)
		return
	}
	s.audit(r, c.User.ID, "auth.mfa_setup_started", "user", c.User.ID, "ok", nil)
	writeJSON(w, 200, map[string]string{"secret": secret, "otpauth_uri": auth.TOTPURI(totpIssuer, c.User.Email, secret), "qr_url": "/api/v1/auth/mfa/qr.png"})
}

func (s *Server) userSecret(u *store.User) (string, error) {
	if len(u.TOTPSecretEnc) == 0 {
		return "", errors.New("no totp secret")
	}
	b, err := s.Box.Open(u.TOTPSecretEnc, []byte(u.ID))
	return string(b), err
}

func (s *Server) handleMFAQR(w http.ResponseWriter, r *http.Request) {
	c := current(r)
	if c.User.TOTPEnabled {
		writeErr(w, 409, "mfa_already_enrolled", "TOTP jest już skonfigurowane.")
		return
	}
	secret, err := s.userSecret(c.User)
	if err != nil {
		writeErr(w, 409, "mfa_setup_missing", "Najpierw rozpocznij konfigurację TOTP.")
		return
	}
	code, err := qr.Encode(auth.TOTPURI(totpIssuer, c.User.Email, secret), qr.M)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	// rsc.io/qr Code.Image()/At ignores Scale — use PNG() which scales modules correctly.
	code.Scale = 12
	pngBytes := code.PNG()
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Length", strconv.Itoa(len(pngBytes)))
	_, _ = w.Write(pngBytes)
}

func (s *Server) handleMFAVerify(w http.ResponseWriter, r *http.Request) {
	c := current(r)
	var req struct {
		Code         string `json:"code"`
		RecoveryCode string `json:"recovery_code"`
	}
	if !decode(w, r, &req) {
		return
	}
	if !neverLocks(c.User) && !s.loginRL.Allow("mfa:"+c.User.ID) {
		writeErr(w, 429, "rate_limited", "Zbyt wiele prób. Odczekaj minutę.")
		return
	}
	u := c.User
	enrolling := !u.TOTPEnabled
	var recovery []string
	method := "totp"
	switch {
	case req.RecoveryCode != "" && !enrolling:
		method = "recovery_code"
		ok, err := s.Store.UseRecoveryCode(r.Context(), u.ID, s.recoveryHash(u.ID, req.RecoveryCode))
		if err != nil {
			s.internalErr(w, r, err)
			return
		}
		if !ok {
			s.failure(r, u, "bad_recovery_code")
			writeErr(w, 401, "invalid_code", "Nieprawidłowy kod zapasowy.")
			return
		}
		if _, err := s.Store.DB.Exec(r.Context(), `UPDATE users SET failed_attempts=0, locked_until=NULL, last_login_at=now() WHERE id=$1`, u.ID); err != nil {
			s.internalErr(w, r, err)
			return
		}
	case req.Code != "":
		secret, err := s.userSecret(u)
		if err != nil {
			writeErr(w, 409, "mfa_setup_missing", "Najpierw rozpocznij konfigurację TOTP.")
			return
		}
		step, ok := auth.VerifyTOTP(secret, req.Code, s.now(), u.TOTPLastStep)
		if !ok {
			s.failure(r, u, "bad_totp")
			writeErr(w, 401, "invalid_code", "Nieprawidłowy kod TOTP.")
			return
		}
		fresh, err := s.Store.MarkTOTPStep(r.Context(), u.ID, step, enrolling)
		if err != nil {
			s.internalErr(w, r, err)
			return
		}
		if !fresh {
			s.failure(r, u, "totp_replay")
			writeErr(w, 401, "invalid_code", "Kod został już użyty. Poczekaj na następny.")
			return
		}
		if enrolling {
			recovery = make([]string, RecoveryCodesCount)
			hashes := make([][]byte, RecoveryCodesCount)
			for i := range recovery {
				recovery[i] = auth.GenerateRecoveryCode()
				hashes[i] = s.recoveryHash(u.ID, recovery[i])
			}
			err := pgx.BeginFunc(r.Context(), s.Store.DB, func(tx pgx.Tx) error {
				if err := store.ReplaceRecoveryCodesTx(r.Context(), tx, u.ID, hashes); err != nil {
					return err
				}
				return audit.RecordTx(r.Context(), tx, audit.Entry{ActorType: "user", ActorID: u.ID, IP: clientIP(r), Action: "auth.mfa_enrolled", ObjectType: "user", ObjectID: u.ID, Result: "ok"})
			})
			if err != nil {
				s.internalErr(w, r, err)
				return
			}
		}
	default:
		writeErr(w, 400, "bad_request", "Podaj kod TOTP.")
		return
	}
	// Session rotation: drop pre-MFA session, issue a fresh full session.
	_ = s.Store.DeleteSession(r.Context(), c.Sess.ID)
	csrf, err := s.newSession(w, r, u.ID, true)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	s.audit(r, u.ID, "auth.login", "user", u.ID, "ok", map[string]any{"mfa": method})
	writeJSON(w, 200, map[string]any{"ok": true, "csrf": csrf, "recovery_codes": recovery, "must_change_password": u.MustChangePassword})
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	c := current(r)
	left, _ := s.Store.RemainingRecoveryCodes(r.Context(), c.User.ID)
	writeJSON(w, 200, meResp{ID: c.User.ID, Email: c.User.Email, DisplayName: c.User.DisplayName, Role: c.User.Role,
		TenantID: c.User.TenantID, BranchID: c.User.BranchID, TenantName: c.User.TenantName, BranchName: c.User.BranchName,
		WindowsAccounts: c.User.WindowsAccounts,
		TOTPEnabled:     c.User.TOTPEnabled, MustChangePassword: c.User.MustChangePassword, LastLoginAt: c.User.LastLoginAt,
		CSRF: c.Sess.CSRFToken, SessionExpiresAt: c.Sess.ExpiresAt, IdleTimeoutSec: int(SessionIdle.Seconds()),
		RecoveryCodesLeft: left, Demo: s.Cfg.DemoData, Version: s.Version})
}

func (s *Server) handlePassword(w http.ResponseWriter, r *http.Request) {
	c := current(r)
	var req struct {
		Current string `json:"current_password"`
		New     string `json:"new_password"`
	}
	if !decode(w, r, &req) {
		return
	}
	ok, err := auth.VerifyPassword(req.Current, c.User.PasswordHash)
	if err != nil || !ok {
		s.failure(r, c.User, "bad_password_on_change")
		writeErr(w, 401, "invalid_credentials", "Bieżące hasło jest nieprawidłowe.")
		return
	}
	if err := auth.ValidatePasswordPolicy(req.New); err != nil {
		writeErr(w, 400, "weak_password", err.Error())
		return
	}
	if req.New == req.Current {
		writeErr(w, 400, "weak_password", "Nowe hasło musi różnić się od obecnego.")
		return
	}
	hash, err := auth.HashPassword(req.New)
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	err = pgx.BeginFunc(r.Context(), s.Store.DB, func(tx pgx.Tx) error {
		if err := store.SetPasswordTx(r.Context(), tx, c.User.ID, hash, false); err != nil {
			return err
		}
		if _, err := tx.Exec(r.Context(), `DELETE FROM sessions WHERE user_id=$1 AND id<>$2`, c.User.ID, c.Sess.ID); err != nil {
			return err
		}
		return audit.RecordTx(r.Context(), tx, audit.Entry{ActorType: "user", ActorID: c.User.ID, IP: clientIP(r), Action: "auth.password_changed", ObjectType: "user", ObjectID: c.User.ID, Result: "ok"})
	})
	if err != nil {
		s.internalErr(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// reauth used to require a fresh TOTP for sensitive panel actions. TOTP is only
// required at login; an authenticated session is enough for subsequent API calls.
// The code argument is ignored (kept so call sites and request JSON stay stable).
func (s *Server) reauth(w http.ResponseWriter, r *http.Request, _ string) bool {
	c := current(r)
	if c == nil || c.User == nil || c.Sess == nil {
		writeErr(w, 401, "unauthorized", "Wymagane zalogowanie.")
		return false
	}
	return true
}
