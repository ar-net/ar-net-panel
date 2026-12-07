package api

// Integration / e2e tests against a real PostgreSQL.
// Run: ARNET_TEST_DSN=postgres://arnet_app:pw@host/db ARNET_TEST_MIGRATE_DSN=postgres://owner:pw@host/db go test ./internal/api/
import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/ar-net/ar-net-panel/server/internal/auth"
	"github.com/ar-net/ar-net-panel/server/internal/config"
	"github.com/ar-net/ar-net-panel/server/internal/secretbox"
	"github.com/ar-net/ar-net-panel/server/internal/store"
	"github.com/ar-net/ar-net-panel/server/web"
)

type tclient struct {
	t       *testing.T
	h       http.Handler
	ip      string
	cookies map[string]string
	csrf    string
}

func (c *tclient) do(method, path string, body any, hdr map[string]string) (int, map[string]any) {
	c.t.Helper()
	var rd *bytes.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	} else {
		rd = bytes.NewReader(nil)
	}
	r := httptest.NewRequest(method, path, rd)
	r.RemoteAddr = c.ip + ":40000"
	r.Header.Set("Content-Type", "application/json")
	for k, v := range c.cookies {
		r.AddCookie(&http.Cookie{Name: k, Value: v})
	}
	if c.csrf != "" && method != "GET" {
		r.Header.Set("X-CSRF-Token", c.csrf)
	}
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	c.h.ServeHTTP(w, r)
	for _, ck := range w.Result().Cookies() {
		if ck.MaxAge < 0 {
			delete(c.cookies, ck.Name)
		} else {
			c.cookies[ck.Name] = ck.Value
		}
	}
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out
}

func errCode(m map[string]any) string {
	if e, ok := m["error"].(map[string]any); ok {
		return fmt.Sprint(e["code"])
	}
	return ""
}

func setup(t *testing.T) (*Server, *store.Store) {
	dsn := os.Getenv("ARNET_TEST_DSN")
	if dsn == "" {
		t.Skip("ARNET_TEST_DSN not set — skipping PostgreSQL e2e tests")
	}
	mdsn := os.Getenv("ARNET_TEST_MIGRATE_DSN")
	if mdsn == "" {
		mdsn = dsn
	}
	ctx := context.Background()
	if _, err := store.Migrate(ctx, mdsn, ""); err != nil {
		t.Fatal(err)
	}
	pool, err := store.Connect(ctx, dsn, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	st := &store.Store{DB: pool}
	key := bytes.Repeat([]byte{9}, 32)
	box, _ := secretbox.New(key)
	cfg := &config.Config{MasterKey: key, TrustedProxies: nil, HealthAllowedFrom: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}}
	s := New(cfg, st, box, web.Static(), "test")
	// ensure 127.0.0.0/8 allowed for panel and agent
	for _, sc := range []string{"panel", "agent"} {
		if _, err := pool.Exec(ctx, `INSERT INTO ip_allowlist (scope,cidr,description) VALUES ($1::allow_scope,'127.0.0.0/8','test') ON CONFLICT DO NOTHING`, sc); err != nil {
			t.Fatal(err)
		}
	}
	return s, st
}

func createUser(t *testing.T, st *store.Store, role string) (email, pw string) {
	email = fmt.Sprintf("e2e-%d@test.local", time.Now().UnixNano())
	pw = auth.GeneratePassword(20)
	h, _ := auth.HashPassword(pw)
	tx, _ := st.DB.Begin(context.Background())
	if _, err := store.CreateUserTx(context.Background(), tx, email, "E2E", role, h, "", ""); err != nil {
		t.Fatal(err)
	}
	_ = tx.Commit(context.Background())
	return
}

func TestE2E(t *testing.T) {
	s, st := setup(t)
	ctx := context.Background()
	h := s.PanelHandler()
	clock := time.Now()
	s.now = func() time.Time { return clock }
	email, pw := createUser(t, st, "admin")

	// 1) IP outside allowlist => 403 everywhere (static and API)
	out := &tclient{t: t, h: h, ip: "203.0.113.99", cookies: map[string]string{}}
	for _, p := range []string{"/", "/api/v1/me", "/app.js"} {
		if code, _ := out.do("GET", p, nil, nil); code != 403 {
			t.Fatalf("foreign IP %s => %d, want 403", p, code)
		}
	}
	if code, _ := out.do("POST", "/api/v1/auth/login", map[string]string{"email": email, "password": pw}, nil); code != 403 {
		t.Fatal("foreign IP login must be 403")
	}
	// spoofed X-Forwarded-For from untrusted peer is ignored
	if code, _ := out.do("GET", "/api/v1/me", nil, map[string]string{"X-Forwarded-For": "127.0.0.1", "X-Real-IP": "127.0.0.1"}); code != 403 {
		t.Fatal("XFF spoof must not bypass allowlist")
	}

	c := &tclient{t: t, h: h, ip: "127.0.0.1", cookies: map[string]string{}}
	if code, _ := c.do("GET", "/", nil, nil); code != 200 {
		t.Fatalf("index => %d", code)
	}
	// healthz loopback only, no forwarded headers
	if code, _ := c.do("GET", "/healthz", nil, nil); code != 200 {
		t.Fatalf("healthz => %d", code)
	}
	if code, _ := c.do("GET", "/healthz", nil, map[string]string{"X-Forwarded-For": "1.1.1.1"}); code != 404 {
		t.Fatal("proxied healthz must be hidden")
	}

	// 2) wrong password => 401; cross-origin login => 403
	if code, _ := c.do("POST", "/api/v1/auth/login", map[string]string{"email": email, "password": "Wrong-Password-1"}, nil); code != 401 {
		t.Fatal("bad password")
	}
	if code, _ := c.do("POST", "/api/v1/auth/login", map[string]string{"email": email, "password": pw}, map[string]string{"Origin": "https://evil.example"}); code != 403 {
		t.Fatal("cross-origin login must be rejected")
	}
	s.loginRL = auth.NewRateLimiter(100, time.Minute)

	// 3) login without TOTP => no access
	code, body := c.do("POST", "/api/v1/auth/login", map[string]string{"email": email, "password": pw}, nil)
	if code != 200 || body["mfa_enrolled"] != false {
		t.Fatalf("login => %d %v", code, body)
	}
	c.csrf = body["csrf"].(string)
	if code, b := c.do("GET", "/api/v1/me", nil, nil); code != 401 || errCode(b) != "mfa_required" {
		t.Fatalf("pre-MFA /me => %d %v", code, b)
	}
	if code, _ := c.do("GET", "/api/v1/dashboard/overview", nil, nil); code != 401 {
		t.Fatal("pre-MFA dashboard must be denied")
	}
	// CSRF required on pre-MFA endpoints
	saved := c.csrf
	c.csrf = ""
	if code, b := c.do("POST", "/api/v1/auth/mfa/setup", nil, nil); code != 403 || errCode(b) != "csrf" {
		t.Fatalf("missing csrf => %d", code)
	}
	c.csrf = saved
	code, body = c.do("POST", "/api/v1/auth/mfa/setup", nil, nil)
	if code != 200 {
		t.Fatalf("mfa setup => %d %v", code, body)
	}
	secret := body["secret"].(string)
	if code, _ := c.do("GET", "/api/v1/auth/mfa/qr.png", nil, nil); code != 200 {
		t.Fatal("qr")
	}
	if code, _ := c.do("POST", "/api/v1/auth/mfa/verify", map[string]string{"code": "000000"}, nil); code != 401 {
		t.Fatal("bad totp accepted")
	}
	totp := func() string { cd, _ := auth.TOTPCode(secret, auth.TOTPStep(clock)); return cd }
	oldCookie := c.cookies["__Host-arnet_session"]
	code, body = c.do("POST", "/api/v1/auth/mfa/verify", map[string]string{"code": totp()}, nil)
	if code != 200 {
		t.Fatalf("verify => %d %v", code, body)
	}
	if c.cookies["__Host-arnet_session"] == oldCookie {
		t.Fatal("session not rotated after MFA")
	}
	codes := body["recovery_codes"].([]any)
	if len(codes) != RecoveryCodesCount {
		t.Fatal("recovery codes")
	}
	c.csrf = body["csrf"].(string)

	// 4) must change password gate
	if code, b := c.do("GET", "/api/v1/dashboard/overview", nil, nil); code != 403 || errCode(b) != "password_change_required" {
		t.Fatalf("password gate => %d", code)
	}
	newPw := "Nowe-Haslo-2026!x"
	if code, b := c.do("POST", "/api/v1/auth/password", map[string]string{"current_password": pw, "new_password": "weak"}, nil); code != 400 {
		t.Fatalf("weak pw => %d %v", code, b)
	}
	if code, b := c.do("POST", "/api/v1/auth/password", map[string]string{"current_password": pw, "new_password": newPw}, nil); code != 200 {
		t.Fatalf("change pw => %d %v", code, b)
	}
	if code, b := c.do("GET", "/api/v1/dashboard/overview", nil, nil); code != 200 || b["demo"] != false {
		t.Fatalf("overview => %d %v", code, b)
	}
	if code, b := c.do("GET", "/api/v1/me", nil, nil); code != 200 || b["role"] != "admin" {
		t.Fatalf("me => %d", code)
	}

	// 5) allowlist mutations need admin session only (TOTP is login-only)
	if code, b := c.do("POST", "/api/v1/settings/ip-allowlist", map[string]string{"scope": "panel", "cidr": "0.0.0.0/0"}, nil); code != 400 {
		t.Fatalf("world-open accepted => %d %v", code, b)
	}
	code, body = c.do("POST", "/api/v1/settings/ip-allowlist", map[string]string{"scope": "panel", "cidr": "198.51.100.7/24", "description": "e2e"}, nil)
	if code != 201 || body["cidr"] != "198.51.100.0/24" {
		t.Fatalf("allow add => %d %v", code, body)
	}
	newID := body["id"].(string)
	if code, b := c.do("DELETE", "/api/v1/settings/ip-allowlist/"+newID, map[string]any{}, nil); code != 200 {
		t.Fatalf("allow delete => %d %v", code, b)
	}
	// anti-lockout: deleting the rule covering own IP is refused
	var selfID string
	_ = st.DB.QueryRow(ctx, `SELECT id::text FROM ip_allowlist WHERE scope='panel' AND cidr='127.0.0.0/8'`).Scan(&selfID)
	if code, b := c.do("DELETE", "/api/v1/settings/ip-allowlist/"+selfID, map[string]any{}, nil); code != 409 && !strings.Contains(fmt.Sprint(b), "would_lock_out") {
		// 409 unless another rule (e.g. 127.0.0.1/32 bootstrap) still covers us
		var n int
		_ = st.DB.QueryRow(ctx, `SELECT count(*) FROM ip_allowlist WHERE scope='panel' AND '127.0.0.1'::inet <<= cidr`).Scan(&n)
		if n == 0 {
			t.Fatalf("lockout delete => %d %v", code, b)
		}
	}

	// readonly role cannot reach admin endpoints
	roEmail, roPw := createUser(t, st, "readonly")
	_ = roEmail
	_ = roPw

	// 6) audit_log is append-only for the app role
	if _, err := st.DB.Exec(ctx, `UPDATE audit_log SET result='denied' WHERE seq=(SELECT min(seq) FROM audit_log)`); err == nil {
		t.Fatal("UPDATE on audit_log must fail")
	}
	if _, err := st.DB.Exec(ctx, `DELETE FROM audit_log`); err == nil {
		t.Fatal("DELETE on audit_log must fail")
	}
	if _, err := st.DB.Exec(ctx, `TRUNCATE audit_log`); err == nil {
		t.Fatal("TRUNCATE on audit_log must fail")
	}
	if code, b := c.do("GET", "/api/v1/audit/verify", nil, nil); code != 200 || b["ok"] != true {
		t.Fatalf("audit verify => %d %v", code, b)
	}
	if code, b := c.do("GET", "/api/v1/audit?limit=5", nil, nil); code != 200 || len(b["items"].([]any)) == 0 {
		t.Fatalf("audit list => %d", code)
	}
	if code, _ := c.do("GET", "/api/v1/audit/export", nil, nil); code != 200 {
		t.Fatal("audit export")
	}
	if code, _ := c.do("GET", "/api/v1/users", nil, nil); code != 200 {
		t.Fatal("users")
	}
	if code, _ := c.do("GET", "/api/v1/system/info", nil, nil); code != 200 {
		t.Fatal("system info")
	}
	clock = clock.Add(31 * time.Second)
	code, body = c.do("POST", "/api/v1/users", map[string]string{"email": fmt.Sprintf("op-%d@test.local", clock.UnixNano()), "role": "operator", "totp_code": totp()}, nil)
	if code != 201 || body["one_time_password"] == "" {
		t.Fatalf("user create => %d %v", code, body)
	}

	// 7) idle timeout
	clock = clock.Add(SessionIdle + time.Minute)
	if code, b := c.do("GET", "/api/v1/me", nil, nil); code != 401 || errCode(b) != "session_idle" {
		t.Fatalf("idle => %d %v", code, b)
	}
	clock = time.Now()

	// 8) recovery code login (admin) + lockout after 5 failures on operator
	// (MSP admin role never locks — break-glass; lockout is tested on operator).
	c2 := &tclient{t: t, h: h, ip: "127.0.0.2", cookies: map[string]string{}}
	code, body = c2.do("POST", "/api/v1/auth/login", map[string]string{"email": email, "password": newPw}, nil)
	if code != 200 || body["mfa_enrolled"] != true {
		t.Fatalf("relogin => %d %v", code, body)
	}
	c2.csrf = body["csrf"].(string)
	if code, b := c2.do("POST", "/api/v1/auth/mfa/verify", map[string]string{"recovery_code": codes[0].(string)}, nil); code != 200 {
		t.Fatalf("recovery login => %d %v", code, b)
	}
	opEmail, opPw := createUser(t, st, "operator")
	_, _ = st.DB.Exec(ctx, `UPDATE users SET must_change_password=false, totp_enabled=true WHERE email=$1`, opEmail)
	c3 := &tclient{t: t, h: h, ip: "127.0.0.3", cookies: map[string]string{}}
	for i := 0; i < MaxFailedAttempts; i++ {
		c3.do("POST", "/api/v1/auth/login", map[string]string{"email": opEmail, "password": "Bad-Password-123"}, nil)
	}
	if code, b := c3.do("POST", "/api/v1/auth/login", map[string]string{"email": opEmail, "password": opPw}, nil); code != 423 {
		t.Fatalf("lockout => %d %v", code, b)
	}
	// admin is never locked even after many bad passwords
	cAdmin := &tclient{t: t, h: h, ip: "127.0.0.4", cookies: map[string]string{}}
	for i := 0; i < MaxFailedAttempts+2; i++ {
		cAdmin.do("POST", "/api/v1/auth/login", map[string]string{"email": email, "password": "Bad-Password-123"}, nil)
	}
	if code, b := cAdmin.do("POST", "/api/v1/auth/login", map[string]string{"email": email, "password": newPw}, nil); code != 200 {
		t.Fatalf("admin never-lock => %d %v", code, b)
	}

	// 9) RBAC: readonly user blocked from admin endpoints (simulate verified session directly)
	ro, _ := st.UserByEmail(ctx, roEmail)
	_, _ = st.DB.Exec(ctx, `UPDATE users SET must_change_password=false WHERE id=$1`, ro.ID)
	tok := auth.RandomToken(32)
	_ = st.CreateSession(ctx, ro.ID, auth.HashToken(tok), "csrf-ro", netip.MustParseAddr("127.0.0.1"), "test", time.Now().Add(time.Hour), true)
	c4 := &tclient{t: t, h: h, ip: "127.0.0.1", cookies: map[string]string{"__Host-arnet_session": tok}, csrf: "csrf-ro"}
	if code, _ := c4.do("GET", "/api/v1/dashboard/overview", nil, nil); code != 200 {
		t.Fatal("readonly overview")
	}
	for _, p := range []string{"/api/v1/settings/ip-allowlist", "/api/v1/users", "/api/v1/audit"} {
		if code, _ := c4.do("GET", p, nil, nil); code != 403 {
			t.Fatalf("readonly %s => %d", p, code)
		}
	}
	if code, _ := c4.do("POST", "/api/v1/auth/logout", nil, nil); code != 200 {
		t.Fatal("logout")
	}
	if code, _ := c4.do("GET", "/api/v1/me", nil, nil); code != 401 {
		t.Fatal("after logout")
	}

	// 10) agent API: allowlisted without client cert => 401, foreign => 403
	ah := s.AgentHandler()
	a := &tclient{t: t, h: ah, ip: "127.0.0.1", cookies: map[string]string{}}
	if code, _ := a.do("POST", "/agent/v1/heartbeat", map[string]string{}, nil); code != 401 {
		t.Fatalf("agent without cert => %d", code)
	}
	a.ip = "192.0.2.1"
	if code, _ := a.do("POST", "/agent/v1/heartbeat", map[string]string{}, nil); code != 403 {
		t.Fatal("agent foreign")
	}
}

func TestOperationsFlow(t *testing.T) {
	s, st := setup(t)
	ctx := context.Background()
	if _, err := st.SeedDemo(ctx, time.Now()); err != nil {
		t.Fatal(err)
	}
	if again, err := st.SeedDemo(ctx, time.Now()); err != nil || again {
		t.Fatal("seed must be idempotent")
	}
	clock := time.Now()
	s.now = func() time.Time { return clock }
	h := s.PanelHandler()
	mk := func(role string) (*tclient, func() string, string) {
		email, _ := createUser(t, st, role)
		u, _ := st.UserByEmail(ctx, email)
		secret, _ := auth.NewTOTPSecret()
		enc, _ := s.Box.Seal([]byte(secret), []byte(u.ID))
		_, _ = st.DB.Exec(ctx, `UPDATE users SET must_change_password=false, totp_enabled=true, totp_secret_enc=$2 WHERE id=$1`, u.ID, enc)
		tok := auth.RandomToken(32)
		_ = st.CreateSession(ctx, u.ID, auth.HashToken(tok), "csrf-"+u.ID, netip.Addr{}, "t", time.Now().Add(time.Hour), true)
		c := &tclient{t: t, h: h, ip: "127.0.0.1", cookies: map[string]string{"__Host-arnet_session": tok}, csrf: "csrf-" + u.ID}
		code := func() string { cd, _ := auth.TOTPCode(secret, auth.TOTPStep(clock)); return cd }
		return c, code, u.ID
	}
	adm1, code1, _ := mk("admin")
	adm2, code2, _ := mk("admin")
	op, _, _ := mk("operator")
	ro, _, _ := mk("readonly")
	tick := func() { clock = clock.Add(31 * time.Second) }

	code, b := ro.do("GET", "/api/v1/dashboard/overview", nil, nil)
	if code != 200 || len(b["hosts"].([]any)) < 8 || b["agents_outdated"].(float64) == 0 {
		t.Fatalf("overview %d %v", code, b["agents_outdated"])
	}
	code, b = ro.do("GET", "/api/v1/agents", nil, nil)
	if code != 200 || b["tokens"] != nil {
		t.Fatal("readonly must not see tokens")
	}
	agents := b["agents"].([]any)
	tenants := b["tenants"].([]any)
	// dedicated agents so repeated runs never depend on demo-agent state
	newAgent := func(n int) string {
		var id string
		if err := st.DB.QueryRow(ctx, `INSERT INTO agents (tenant_id, hostname, agent_version, status, last_heartbeat_at) VALUES ($1, $2, '1.0.0', 'active', now()) RETURNING id::text`,
			tenants[0].(map[string]any)["id"], fmt.Sprintf("E2E-%d-%d", time.Now().UnixNano(), n)).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	agentID := newAgent(0)
	code, b = ro.do("GET", "/api/v1/security-events?hours=168&event_id=4625", nil, nil)
	if code != 200 || b["total"].(float64) < 100 || len(b["top_sources"].([]any)) == 0 {
		t.Fatalf("events %d %v", code, b["total"])
	}
	code, b = ro.do("GET", "/api/v1/alerts", nil, nil)
	alertID := b["items"].([]any)[0].(map[string]any)["id"].(string)
	if code, _ := ro.do("POST", "/api/v1/alerts/"+alertID+"/ack", map[string]string{}, nil); code != 403 {
		t.Fatal("readonly ack")
	}
	if code, b := op.do("POST", "/api/v1/alerts/"+alertID+"/ack", map[string]string{}, nil); code != 200 {
		t.Fatalf("ack %d %v", code, b)
	}
	if code, _ := op.do("POST", "/api/v1/alerts/"+alertID+"/close", map[string]string{}, nil); code != 200 {
		t.Fatal("close")
	}
	for _, p := range []string{"/api/v1/backups/jobs", "/api/v1/patches", "/api/v1/updates/plans", "/api/v1/agent-updates", "/api/v1/restore/plans"} {
		if code, _ := ro.do("GET", p, nil, nil); code != 200 {
			t.Fatalf("%s => %d", p, code)
		}
	}
	// enrollment token + revoke agent (admin + TOTP)
	tick()
	code, b = adm1.do("POST", "/api/v1/enrollment-tokens", map[string]any{"tenant_id": tenants[0].(map[string]any)["id"], "description": "e2e", "ttl_hours": 24, "totp_code": code1()}, nil)
	if code != 201 || !strings.HasPrefix(b["token"].(string), "arnet-enr-") {
		t.Fatalf("token %d %v", code, b)
	}
	tick()
	if code, b := adm1.do("POST", "/api/v1/agents/"+agentID+"/revoke", map[string]string{"totp_code": code1(), "reason": "e2e"}, nil); code != 200 {
		t.Fatalf("revoke %d %v", code, b)
	}
	// nakivo write-only secret
	tick()
	if code, b := adm1.do("PUT", "/api/v1/settings/nakivo", map[string]string{"base_url": "http://x", "username": "svc", "totp_code": code1()}, nil); code != 400 {
		t.Fatalf("http nakivo accepted %d %v", code, b)
	}
	if code, b := adm1.do("PUT", "/api/v1/settings/nakivo", map[string]string{"base_url": "https://nakivo.local:4443", "username": "svc", "password": "S3cret!", "totp_code": code1()}, nil); code != 200 {
		t.Fatalf("nakivo %d %v", code, b)
	}
	code, b = adm1.do("GET", "/api/v1/settings/nakivo", nil, nil)
	if raw, _ := json.Marshal(b); code != 200 || strings.Contains(string(raw), "S3cret") || !strings.Contains(string(raw), `"secret_set":true`) {
		t.Fatalf("nakivo secret leaked or missing: %s", raw)
	}
	// update plan: dowolne poprawne okno (także dzienne) akceptowane; złe okno odrzucane
	day := clock.In(warsaw()).Format("2006-01-02")
	live := []string{}
	_ = agents
	live = append(live, newAgent(1), newAgent(2))
	if code, _ := op.do("POST", "/api/v1/updates/plans", map[string]any{"agent_ids": live, "mode": "install", "window_date": day, "window_start": "14:00", "window_end": "14:00"}, nil); code != 400 {
		t.Fatal("install with zero-length window accepted")
	}
	code, b = op.do("POST", "/api/v1/updates/plans", map[string]any{"agent_ids": live, "mode": "install", "window_date": day, "window_start": "14:00", "window_end": "16:00", "allow_reboot": true}, nil)
	if code != 201 {
		t.Fatalf("daytime plan %d %v", code, b)
	}
	code, b = op.do("POST", "/api/v1/updates/plans", map[string]any{"agent_ids": live, "mode": "install", "window_date": day, "window_start": "22:00", "window_end": "01:30", "allow_reboot": true}, nil)
	if code != 201 {
		t.Fatalf("plan %d %v", code, b)
	}
	planID := b["id"].(string)
	if code, b := op.do("POST", "/api/v1/updates/plans/"+planID+"/confirm", map[string]any{}, nil); code != 200 {
		t.Fatalf("confirm %d %v", code, b)
	}
	// agent policy
	tick()
	if code, b := adm1.do("PUT", "/api/v1/settings/agent-policy/"+tenants[0].(map[string]any)["id"].(string), map[string]string{"min_agent_version": "1.4.0", "channel": "stable", "totp_code": code1()}, nil); code != 200 {
		t.Fatalf("policy %d %v", code, b)
	}
	// restore: operator creates, requires 2 distinct admins
	_, b = ro.do("GET", "/api/v1/restore/plans", nil, nil)
	jobID := b["jobs"].([]any)[0].(map[string]any)["id"].(string)
	code, b = op.do("POST", "/api/v1/restore/plans", map[string]any{"job_id": jobID, "recovery_point_ref": "2026-11-02 23:00", "target_mode": "alternate", "target_host": "UG-SQL01-RESTORE",
		"window_date": day, "window_start": "21:00", "window_end": "23:00", "justification": "Test odtworzenia kwartalny (KSC) — zgł. #123"}, nil)
	if code != 201 {
		t.Fatalf("restore create %d %v", code, b)
	}
	rid := b["id"].(string)
	tick()
	if code, b := adm1.do("POST", "/api/v1/restore/plans/"+rid+"/approve", map[string]string{"totp_code": code1()}, nil); code != 200 || b["status"] != "pending_approval" {
		t.Fatalf("approve1 %d %v", code, b)
	}
	tick()
	if code, _ := adm1.do("POST", "/api/v1/restore/plans/"+rid+"/approve", map[string]string{"totp_code": code1()}, nil); code != 403 {
		t.Fatal("same admin approved twice")
	}
	tick()
	if code, b := adm2.do("POST", "/api/v1/restore/plans/"+rid+"/approve", map[string]string{"totp_code": code2()}, nil); code != 200 || b["status"] != "approved" {
		t.Fatalf("approve2 %d %v", code, b)
	}
	if code, _ := ro.do("GET", "/nonexistent/route", nil, nil); code != 200 {
		t.Fatal("spa fallback")
	}
	if code, _ := ro.do("GET", "/api/v1/nope", nil, nil); code != 404 {
		t.Fatal("api 404")
	}
	if code, b := adm1.do("GET", "/api/v1/audit/verify", nil, nil); code != 200 || b["ok"] != true {
		t.Fatal("audit chain after ops")
	}
}

func TestValidServiceWindow(t *testing.T) {
	ok := map[[2]string]bool{
		{"20:00", "02:00"}: true, {"22:00", "01:30"}: true, {"14:00", "16:00"}: true,
		{"09:00", "11:30"}: true, {"23:00", "01:00"}: true, {"00:00", "02:00"}: true,
	}
	bad := map[[2]string]bool{
		{"21:00", "21:00"}: false, {"25:00", "26:00"}: false, {"08:00", "21:00"}: false, // >12h
	}
	for c, want := range ok {
		if got := ValidServiceWindow(c[0], c[1]); got != want {
			t.Errorf("ValidServiceWindow %v => %v want %v", c, got, want)
		}
	}
	for c, want := range bad {
		if got := ValidServiceWindow(c[0], c[1]); got != want {
			t.Errorf("ValidServiceWindow %v => %v want %v", c, got, want)
		}
	}
	// historyczny helper nocny nadal ogranicza do 20:00–02:00
	if !WindowInside("22:00", "01:30") || WindowInside("14:00", "16:00") {
		t.Error("WindowInside night helper")
	}
	now := time.Now()
	if !validDate(now.In(warsaw()).Format("2006-01-02"), now) || validDate("2020-01-01", now) || validDate("bad", now) {
		t.Error("validDate")
	}
}

func TestValidateAllowPrefix(t *testing.T) {
	for s, ok := range map[string]bool{"10.0.0.0/8": true, "1.0.0.0/7": false, "2001:db8::/32": true, "::/0": false} {
		if (ValidateAllowPrefix(netip.MustParsePrefix(s)) == nil) != ok {
			t.Errorf("%s", s)
		}
	}
	if !validEmail("a@b.pl") || validEmail("a@b") || validEmail("<a>@b.pl") {
		t.Error("validEmail")
	}
}
