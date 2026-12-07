package api

import (
	"context"
	"crypto/subtle"
	"errors"
	"net/http"
	"net/url"
	"time"

	"github.com/ar-net/ar-net-panel/server/internal/auth"
	"github.com/ar-net/ar-net-panel/server/internal/ipallow"
	"github.com/ar-net/ar-net-panel/server/internal/store"
)

type sessCtxKey struct{}

type sessCtx struct {
	Sess *store.Session
	User *store.User
}

func current(r *http.Request) *sessCtx {
	c, _ := r.Context().Value(sessCtxKey{}).(*sessCtx)
	return c
}

func (s *Server) cookieName() string {
	if s.Cfg.CookieInsecure {
		return "arnet_session"
	}
	return "__Host-arnet_session"
}

func (s *Server) setSessionCookie(w http.ResponseWriter, token string, expires time.Time) {
	http.SetCookie(w, &http.Cookie{Name: s.cookieName(), Value: token, Path: "/", Expires: expires,
		HttpOnly: true, Secure: !s.Cfg.CookieInsecure, SameSite: http.SameSiteStrictMode})
}

func (s *Server) clearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{Name: s.cookieName(), Value: "", Path: "/", MaxAge: -1,
		HttpOnly: true, Secure: !s.Cfg.CookieInsecure, SameSite: http.SameSiteStrictMode})
}

// newSession creates a session and sets the cookie. Returns csrf token.
func (s *Server) newSession(w http.ResponseWriter, r *http.Request, userID string, mfa bool) (string, error) {
	tok := auth.RandomToken(32)
	csrf := auth.RandomToken(24)
	ttl := PreMFASessionTTL
	if mfa {
		ttl = SessionAbsolute
	}
	exp := s.now().Add(ttl)
	if err := s.Store.CreateSession(r.Context(), userID, auth.HashToken(tok), csrf, ipallow.FromContext(r.Context()), r.UserAgent(), exp, mfa); err != nil {
		return "", err
	}
	s.setSessionCookie(w, tok, exp)
	return csrf, nil
}

// withSession loads the session. full=true requires MFA-verified session; full=false requires pre-MFA session.
func (s *Server) withSession(full bool) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			c, err := r.Cookie(s.cookieName())
			if err != nil || c.Value == "" || len(c.Value) > 128 {
				writeErr(w, 401, "unauthenticated", "Zaloguj się.")
				return
			}
			sess, err := s.Store.SessionByToken(r.Context(), auth.HashToken(c.Value))
			if errors.Is(err, store.ErrNotFound) {
				s.clearSessionCookie(w)
				writeErr(w, 401, "unauthenticated", "Sesja wygasła. Zaloguj się ponownie.")
				return
			} else if err != nil {
				s.internalErr(w, r, err)
				return
			}
			if s.now().Sub(sess.LastSeenAt) > SessionIdle {
				_ = s.Store.DeleteSession(r.Context(), sess.ID)
				s.clearSessionCookie(w)
				writeErr(w, 401, "session_idle", "Sesja wygasła z powodu bezczynności.")
				return
			}
			if full && !sess.MFAVerified {
				writeErr(w, 401, "mfa_required", "Wymagane potwierdzenie kodem TOTP.")
				return
			}
			if !full && sess.MFAVerified && r.URL.Path != "/api/v1/auth/logout" {
				writeErr(w, 400, "already_verified", "Sesja jest już zweryfikowana.")
				return
			}
			u, err := s.Store.UserByID(r.Context(), sess.UserID)
			if err != nil {
				s.internalErr(w, r, err)
				return
			}
			if u.Disabled || (neverLocks(u) == false && u.LockedUntil != nil && u.LockedUntil.After(s.now())) {
				_ = s.Store.DeleteSession(r.Context(), sess.ID)
				s.clearSessionCookie(w)
				writeErr(w, 401, "unauthenticated", "Konto jest wyłączone lub zablokowane.")
				return
			}
			if neverLocks(u) && (u.LockedUntil != nil || u.FailedAttempts > 0) {
				_ = s.Store.ResetFailures(r.Context(), u.ID)
			}
			_ = s.Store.TouchSession(r.Context(), sess.ID)
			ctx := context.WithValue(r.Context(), sessCtxKey{}, &sessCtx{Sess: sess, User: u})
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// csrf enforces the synchronizer token for state-changing methods.
func (s *Server) csrf(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet, http.MethodHead, http.MethodOptions:
			next.ServeHTTP(w, r)
			return
		}
		c := current(r)
		tok := r.Header.Get("X-CSRF-Token")
		if c == nil || tok == "" || subtle.ConstantTimeCompare([]byte(tok), []byte(c.Sess.CSRFToken)) != 1 || !sameOrigin(r) {
			writeErr(w, 403, "csrf", "Nieprawidłowy token CSRF.")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// sameOrigin checks Origin / Sec-Fetch-Site when present (defence in depth with SameSite=Strict).
func sameOrigin(r *http.Request) bool {
	if sfs := r.Header.Get("Sec-Fetch-Site"); sfs != "" && sfs != "same-origin" && sfs != "none" {
		return false
	}
	if o := r.Header.Get("Origin"); o != "" {
		u, err := url.Parse(o)
		if err != nil || u.Host != r.Host {
			return false
		}
	}
	return true
}

func (s *Server) passwordGate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if c := current(r); c != nil && c.User.MustChangePassword {
			writeErr(w, 403, "password_change_required", "Przed dalszą pracą ustaw nowe hasło.")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func requireRole(role string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			c := current(r)
			if c == nil || !auth.HasRole(c.User.Role, role) {
				writeErr(w, 403, "forbidden", "Brak uprawnień.")
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// requireHelpdeskPortalWriter allows operators (and above) or tenant client users to open/update own tickets.
func requireHelpdeskPortalWriter(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c := current(r)
		if c == nil || c.User == nil {
			writeErr(w, 403, "forbidden", "Brak uprawnień.")
			return
		}
		if auth.HasRole(c.User.Role, auth.RoleOperator) || auth.IsClientRole(c.User.Role) {
			next.ServeHTTP(w, r)
			return
		}
		writeErr(w, 403, "forbidden", "Brak uprawnień.")
	})
}
