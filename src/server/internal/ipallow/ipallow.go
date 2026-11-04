// Package ipallow implements a fail-closed CIDR allowlist middleware.
package ipallow

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// ParseCIDRs parses a comma/space separated list of CIDRs or single IPs.
func ParseCIDRs(s string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, f := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' || r == '\t' || r == ';' }) {
		p, err := ParseCIDR(f)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, nil
}

// ParseCIDR parses one CIDR or IP (IP becomes /32 or /128). Returned prefix is masked.
func ParseCIDR(s string) (netip.Prefix, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return netip.Prefix{}, fmt.Errorf("pusty adres")
	}
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, fmt.Errorf("nieprawidłowy CIDR %q", s)
		}
		if p.Addr().Is4In6() {
			p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
		}
		return p.Masked(), nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("nieprawidłowy adres IP %q", s)
	}
	a = a.Unmap()
	return netip.PrefixFrom(a, a.BitLen()), nil
}

// Matcher holds an immutable set of prefixes.
type Matcher struct{ prefixes []netip.Prefix }

// NewMatcher builds a matcher.
func NewMatcher(p []netip.Prefix) *Matcher {
	return &Matcher{prefixes: append([]netip.Prefix(nil), p...)}
}

// Len returns number of prefixes.
func (m *Matcher) Len() int {
	if m == nil {
		return 0
	}
	return len(m.prefixes)
}

// Contains reports whether addr is inside any prefix. Empty/nil matcher contains nothing (fail-closed).
func (m *Matcher) Contains(addr netip.Addr) bool {
	if m == nil || !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	for _, p := range m.prefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// ClientIP extracts the client address. Forwarding headers (X-Real-IP, then the
// right-most X-Forwarded-For entry) are honoured only when the direct peer is a trusted proxy.
func ClientIP(r *http.Request, trusted *Matcher) netip.Addr {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	peer, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}
	}
	peer = peer.Unmap()
	if !trusted.Contains(peer) {
		return peer
	}
	if xr := strings.TrimSpace(r.Header.Get("X-Real-IP")); xr != "" {
		if a, err := netip.ParseAddr(xr); err == nil {
			return a.Unmap()
		}
		return netip.Addr{}
	}
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		parts := strings.Split(xff, ",")
		if a, err := netip.ParseAddr(strings.TrimSpace(parts[len(parts)-1])); err == nil {
			return a.Unmap()
		}
		return netip.Addr{}
	}
	return peer
}

// Loader returns the current allowlist (e.g. from the database).
type Loader func(ctx context.Context) ([]netip.Prefix, error)

// Guard caches a Loader result for TTL and denies on any error or empty list.
type Guard struct {
	load    Loader
	ttl     time.Duration
	trusted *Matcher
	now     func() time.Time
	OnDeny  func(r *http.Request, ip netip.Addr, reason string)

	mu      sync.Mutex
	cached  *Matcher
	loadErr error
	loaded  time.Time
}

// NewGuard creates a guard. trusted = proxies allowed to set forwarding headers.
func NewGuard(load Loader, ttl time.Duration, trusted *Matcher) *Guard {
	return &Guard{load: load, ttl: ttl, trusted: trusted, now: time.Now}
}

// Invalidate forces reload on the next request (call after allowlist changes).
func (g *Guard) Invalidate() {
	g.mu.Lock()
	g.loaded = time.Time{}
	g.mu.Unlock()
}

func (g *Guard) current(ctx context.Context) (*Matcher, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.loaded.IsZero() && g.now().Sub(g.loaded) < g.ttl {
		return g.cached, g.loadErr
	}
	p, err := g.load(ctx)
	g.loaded = g.now()
	if err != nil {
		g.cached, g.loadErr = nil, err
		return nil, err
	}
	g.cached, g.loadErr = NewMatcher(p), nil
	return g.cached, nil
}

// Allowed evaluates a request. Fail-closed: errors, empty list or unparsable IP => false.
func (g *Guard) Allowed(r *http.Request) (bool, netip.Addr, string) {
	ip := ClientIP(r, g.trusted)
	if !ip.IsValid() {
		return false, ip, "invalid_client_ip"
	}
	m, err := g.current(r.Context())
	if err != nil {
		slog.Error("ip allowlist load failed (fail-closed)", "err", err)
		return false, ip, "allowlist_unavailable"
	}
	if m.Len() == 0 {
		return false, ip, "allowlist_empty"
	}
	if !m.Contains(ip) {
		return false, ip, "ip_not_allowed"
	}
	return true, ip, ""
}

// Middleware rejects non-allowlisted clients with 403 JSON.
func (g *Guard) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ok, ip, reason := g.Allowed(r)
		if !ok {
			if g.OnDeny != nil {
				g.OnDeny(r, ip, reason)
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]string{"code": "ip_not_allowed", "message": "Dostęp z tego adresu IP jest zablokowany."}})
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, ip)))
	})
}

type ctxKey struct{}

// FromContext returns the client IP stored by Middleware.
func FromContext(ctx context.Context) netip.Addr {
	ip, _ := ctx.Value(ctxKey{}).(netip.Addr)
	return ip
}

// WithIP stores an IP in context (for handlers not behind Middleware, e.g. tests).
func WithIP(ctx context.Context, ip netip.Addr) context.Context {
	return context.WithValue(ctx, ctxKey{}, ip)
}
