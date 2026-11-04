package ipallow

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"
)

func mustM(t *testing.T, s string) *Matcher {
	t.Helper()
	p, err := ParseCIDRs(s)
	if err != nil {
		t.Fatal(err)
	}
	return NewMatcher(p)
}

func TestParse(t *testing.T) {
	p, err := ParseCIDRs("1.2.3.4, 10.0.0.0/8;2001:db8::/32 ::ffff:192.168.1.1 192.168.5.7/24")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"1.2.3.4/32", "10.0.0.0/8", "2001:db8::/32", "192.168.1.1/32", "192.168.5.0/24"}
	if len(p) != len(want) {
		t.Fatalf("got %v", p)
	}
	for i := range want {
		if p[i].String() != want[i] {
			t.Errorf("%d: %s != %s", i, p[i], want[i])
		}
	}
	for _, bad := range []string{"1.2.3", "10.0.0.0/33", "abc", "::1/129"} {
		if _, err := ParseCIDR(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if _, err := ParseCIDR(" "); err == nil {
		t.Error("empty accepted")
	}
	if p, _ := ParseCIDR("::ffff:10.0.0.0/104"); p.String() != "10.0.0.0/8" {
		t.Errorf("4in6 prefix: %s", p)
	}
}

func TestMatcherEdges(t *testing.T) {
	m := mustM(t, "10.0.0.0/8,192.168.1.0/31,2001:db8::/126")
	cases := map[string]bool{
		"10.0.0.0": true, "10.255.255.255": true, "11.0.0.0": false, "9.255.255.255": false,
		"192.168.1.0": true, "192.168.1.1": true, "192.168.1.2": false,
		"2001:db8::3": true, "2001:db8::4": false, "::ffff:10.1.1.1": true, "::1": false,
	}
	for ip, want := range cases {
		if got := m.Contains(netip.MustParseAddr(ip)); got != want {
			t.Errorf("%s: got %v want %v", ip, got, want)
		}
	}
	var nilM *Matcher
	if nilM.Contains(netip.MustParseAddr("1.1.1.1")) || NewMatcher(nil).Contains(netip.MustParseAddr("1.1.1.1")) || m.Contains(netip.Addr{}) {
		t.Error("empty/nil/invalid must not match")
	}
}

func TestClientIPTrust(t *testing.T) {
	trusted := mustM(t, "127.0.0.1,172.30.57.10")
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "8.8.8.8:1234"
	r.Header.Set("X-Real-IP", "10.0.0.1")
	r.Header.Set("X-Forwarded-For", "10.0.0.2")
	if ClientIP(r, trusted).String() != "8.8.8.8" {
		t.Error("untrusted peer must not be able to spoof headers")
	}
	r.RemoteAddr = "172.30.57.10:5555"
	if ClientIP(r, trusted).String() != "10.0.0.1" {
		t.Error("X-Real-IP from trusted proxy")
	}
	r.Header.Del("X-Real-IP")
	r.Header.Set("X-Forwarded-For", "6.6.6.6, 10.0.0.2")
	if ClientIP(r, trusted).String() != "10.0.0.2" {
		t.Error("right-most XFF from trusted proxy")
	}
	r.Header.Set("X-Forwarded-For", "garbage")
	if ClientIP(r, trusted).IsValid() {
		t.Error("garbage XFF must be invalid")
	}
	r.Header.Del("X-Forwarded-For")
	r.Header.Set("X-Real-IP", "garbage")
	if ClientIP(r, trusted).IsValid() {
		t.Error("garbage X-Real-IP must be invalid")
	}
	r.Header.Del("X-Real-IP")
	if ClientIP(r, trusted).String() != "172.30.57.10" {
		t.Error("no headers -> peer")
	}
	r.RemoteAddr = "[::1]:80"
	if ClientIP(r, trusted).String() != "::1" {
		t.Error("ipv6 peer")
	}
	r.RemoteAddr = "nonsense"
	if ClientIP(r, trusted).IsValid() {
		t.Error("bad remote addr")
	}
}

func TestGuardFailClosedAndCache(t *testing.T) {
	calls := 0
	var list []netip.Prefix
	var loadErr error
	g := NewGuard(func(ctx context.Context) ([]netip.Prefix, error) { calls++; return list, loadErr }, 30*time.Second, NewMatcher(nil))
	now := time.Unix(0, 0)
	g.now = func() time.Time { return now }
	denied := ""
	g.OnDeny = func(r *http.Request, ip netip.Addr, reason string) { denied = reason }
	h := g.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !FromContext(r.Context()).IsValid() {
			t.Error("ip missing in ctx")
		}
		w.WriteHeader(204)
	}))
	do := func(remote string) int {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = remote
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	if do("1.2.3.4:1") != 403 || denied != "allowlist_empty" {
		t.Fatalf("empty list must deny, reason=%s", denied)
	}
	list = []netip.Prefix{netip.MustParsePrefix("1.2.3.0/24")}
	if do("1.2.3.4:1") != 403 {
		t.Fatal("cache should still hold empty list")
	}
	g.Invalidate()
	if do("1.2.3.4:1") != 204 {
		t.Fatal("allowed ip denied")
	}
	if do("5.5.5.5:1") != 403 || denied != "ip_not_allowed" {
		t.Fatal("foreign ip allowed")
	}
	if calls != 2 {
		t.Fatalf("calls=%d", calls)
	}
	loadErr = errors.New("db down")
	now = now.Add(31 * time.Second)
	if do("1.2.3.4:1") != 403 || denied != "allowlist_unavailable" {
		t.Fatal("db error must fail closed")
	}
	if do("bad") != 403 || denied != "invalid_client_ip" {
		t.Fatal("bad ip")
	}
	if WithIP(context.Background(), netip.MustParseAddr("1.1.1.1")) == nil {
		t.Fatal()
	}
}
