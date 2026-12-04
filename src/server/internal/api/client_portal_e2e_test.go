package api

import (
	"context"
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/ar-net/ar-net-panel/server/internal/auth"
)

// TestClientPortal verifies admin client/branch lifecycle and tenant/branch scoping for role=client.
func TestClientPortal(t *testing.T) {
	s, st := setup(t)
	ctx := context.Background()
	clock := time.Now()
	s.now = func() time.Time { return clock }
	h := s.PanelHandler()

	mkAdmin := func() (*tclient, func() string) {
		email, _ := createUser(t, st, "admin")
		u, _ := st.UserByEmail(ctx, email)
		secret, _ := auth.NewTOTPSecret()
		enc, _ := s.Box.Seal([]byte(secret), []byte(u.ID))
		_, _ = st.DB.Exec(ctx, `UPDATE users SET must_change_password=false, totp_enabled=true, totp_secret_enc=$2 WHERE id=$1`, u.ID, enc)
		tok := auth.RandomToken(32)
		_ = st.CreateSession(ctx, u.ID, auth.HashToken(tok), "csrf-"+u.ID, netip.Addr{}, "t", time.Now().Add(time.Hour), true)
		c := &tclient{t: t, h: h, ip: "127.0.0.1", cookies: map[string]string{"__Host-arnet_session": tok}, csrf: "csrf-" + u.ID}
		code := func() string { cd, _ := auth.TOTPCode(secret, auth.TOTPStep(clock)); return cd }
		return c, code
	}
	adm, totp := mkAdmin()
	tick := func() { clock = clock.Add(31 * time.Second) }

	slug := fmt.Sprintf("acme-%d", time.Now().UnixNano())
	tick()
	code, b := adm.do("POST", "/api/v1/clients", map[string]any{"name": "Acme Portal", "slug": slug, "totp_code": totp()}, nil)
	if code != 201 {
		t.Fatalf("create client %d %v", code, b)
	}
	tenantID := b["id"].(string)

	tick()
	code, b = adm.do("POST", "/api/v1/branches", map[string]any{
		"tenant_id": tenantID, "name": "Oddział Centrum", "code": "CTR", "city": "Warszawa", "address": "ul. Test 1", "totp_code": totp(),
	}, nil)
	if code != 201 {
		t.Fatalf("create branch %d %v", code, b)
	}
	branchID := b["id"].(string)

	tick()
	code, b = adm.do("POST", "/api/v1/branches", map[string]any{
		"tenant_id": tenantID, "name": "Oddział Północ", "code": "N", "city": "Gdańsk", "totp_code": totp(),
	}, nil)
	if code != 201 {
		t.Fatalf("create branch2 %d %v", code, b)
	}
	branch2ID := b["id"].(string)

	var otherTenant string
	if err := st.DB.QueryRow(ctx, `SELECT id::text FROM tenants WHERE slug='default'`).Scan(&otherTenant); err != nil {
		t.Fatal(err)
	}
	insertAgent := func(tenant, branch, host string) string {
		var id string
		q := `INSERT INTO agents (tenant_id, hostname, agent_version, status, last_heartbeat_at, branch_id)
			VALUES ($1::uuid,$2,'1.0.0','active',now(),NULLIF($3,'')::uuid) RETURNING id::text`
		if err := st.DB.QueryRow(ctx, q, tenant, host, branch).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	a1 := insertAgent(tenantID, branchID, "HOST-CTR-1")
	a2 := insertAgent(tenantID, branch2ID, "HOST-N-1")
	_ = insertAgent(otherTenant, "", "HOST-OTHER")

	clientEmail := fmt.Sprintf("client-%d@acme.test", time.Now().UnixNano())
	tick()
	code, b = adm.do("POST", "/api/v1/clients/users", map[string]any{
		"email": clientEmail, "display_name": "Portal User", "tenant_id": tenantID, "branch_id": branchID, "totp_code": totp(),
	}, nil)
	if code != 201 || b["role"] != "client" || b["one_time_password"] == "" {
		t.Fatalf("create client user %d %v", code, b)
	}

	// Log in as client portal user (session + MFA like other e2e helpers).
	u, err := st.UserByEmail(ctx, clientEmail)
	if err != nil || u.TenantID != tenantID || u.BranchID != branchID {
		t.Fatalf("client user scope: %+v err=%v", u, err)
	}
	secret, _ := auth.NewTOTPSecret()
	enc, _ := s.Box.Seal([]byte(secret), []byte(u.ID))
	_, _ = st.DB.Exec(ctx, `UPDATE users SET must_change_password=false, totp_enabled=true, totp_secret_enc=$2 WHERE id=$1`, u.ID, enc)
	tok := auth.RandomToken(32)
	_ = st.CreateSession(ctx, u.ID, auth.HashToken(tok), "csrf-client", netip.Addr{}, "t", time.Now().Add(time.Hour), true)
	cl := &tclient{t: t, h: h, ip: "127.0.0.1", cookies: map[string]string{"__Host-arnet_session": tok}, csrf: "csrf-client"}

	code, b = cl.do("GET", "/api/v1/clients", nil, nil)
	if code != 200 {
		t.Fatalf("client list %d %v", code, b)
	}
	clients := b["clients"].([]any)
	if len(clients) != 1 || clients[0].(map[string]any)["id"] != tenantID {
		t.Fatalf("client must see only own tenant: %v", b["clients"])
	}
	branches := b["branches"].([]any)
	if len(branches) < 1 {
		t.Fatalf("expected own branches: %v", b["branches"])
	}

	code, b = cl.do("GET", "/api/v1/agents", nil, nil)
	if code != 200 {
		t.Fatalf("agents %d %v", code, b)
	}
	agents := b["agents"].([]any)
	ids := map[string]bool{}
	for _, raw := range agents {
		ids[raw.(map[string]any)["id"].(string)] = true
	}
	if !ids[a1] || ids[a2] || len(ids) != 1 {
		t.Fatalf("branch-scoped client agents want {%s} got %v", a1, ids)
	}

	tick()
	if code, b := cl.do("POST", "/api/v1/clients", map[string]any{"name": "Evil", "totp_code": "000000"}, nil); code != 403 {
		t.Fatalf("client must not create tenants: %d %v", code, b)
	}
	if code, b := cl.do("POST", "/api/v1/agents/"+a1+"/branch", map[string]any{"branch_id": branch2ID, "totp_code": "000000"}, nil); code != 403 {
		t.Fatalf("client must not assign branch: %d %v", code, b)
	}

	// Tenant-wide client (no branch) sees both oddział agents, still not other tenants.
	wideEmail := fmt.Sprintf("wide-%d@acme.test", time.Now().UnixNano())
	tick()
	code, b = adm.do("POST", "/api/v1/clients/users", map[string]any{
		"email": wideEmail, "display_name": "Wide", "tenant_id": tenantID, "totp_code": totp(),
	}, nil)
	if code != 201 {
		t.Fatalf("wide client user %d %v", code, b)
	}
	wu, _ := st.UserByEmail(ctx, wideEmail)
	wsecret, _ := auth.NewTOTPSecret()
	wenc, _ := s.Box.Seal([]byte(wsecret), []byte(wu.ID))
	_, _ = st.DB.Exec(ctx, `UPDATE users SET must_change_password=false, totp_enabled=true, totp_secret_enc=$2 WHERE id=$1`, wu.ID, wenc)
	wtok := auth.RandomToken(32)
	_ = st.CreateSession(ctx, wu.ID, auth.HashToken(wtok), "csrf-wide", netip.Addr{}, "t", time.Now().Add(time.Hour), true)
	wide := &tclient{t: t, h: h, ip: "127.0.0.1", cookies: map[string]string{"__Host-arnet_session": wtok}, csrf: "csrf-wide"}
	code, b = wide.do("GET", "/api/v1/agents", nil, nil)
	if code != 200 {
		t.Fatalf("wide agents %d %v", code, b)
	}
	ids = map[string]bool{}
	for _, raw := range b["agents"].([]any) {
		ids[raw.(map[string]any)["id"].(string)] = true
	}
	if !ids[a1] || !ids[a2] || len(ids) != 2 {
		t.Fatalf("tenant-wide client agents want {%s,%s} got %v", a1, a2, ids)
	}
}
