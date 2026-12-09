package api

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/ar-net/ar-net-panel/server/internal/auth"
	"github.com/ar-net/ar-net-panel/server/internal/store"
)

func withUser(u *store.User) *http.Request {
	return (&http.Request{}).WithContext(context.WithValue(context.Background(), sessCtxKey{}, &sessCtx{User: u}))
}

func TestRequestScopeLocksClientAndHonorsStaffSwitch(t *testing.T) {
	admin := withUser(&store.User{Role: auth.RoleAdmin})
	admin = admin.WithContext(context.WithValue(admin.Context(), tenantOverrideKey, "tenant-a"))
	tid, bid := requestScope(admin)
	if tid != "tenant-a" || bid != "" {
		t.Fatalf("staff switch: got %q %q", tid, bid)
	}

	client := withUser(&store.User{Role: auth.RoleClient, TenantID: "own", BranchID: "br"})
	client = client.WithContext(context.WithValue(client.Context(), tenantOverrideKey, "tenant-a"))
	tid, bid = requestScope(client)
	if tid != "own" || bid != "br" {
		t.Fatalf("client must stay on own tenant, got %q %q", tid, bid)
	}
}

func TestAccountAllowedSAMSuffix(t *testing.T) {
	accts := []string{"jan"}
	if !accountAllowed(`CORP\jan`, accts) {
		t.Fatal("expected DOMAIN\\sam match")
	}
	if !accountAllowed("jan", accts) {
		t.Fatal("exact sam match")
	}
	if accountAllowed(`CORP\adam`, accts) {
		t.Fatal("other account must not match")
	}
	if accountAllowed("", accts) {
		t.Fatal("empty account must not match")
	}
	if accountAllowed("jan", nil) {
		t.Fatal("empty allow-list rejects")
	}
}

func TestSQLAccountMatchPlaceholder(t *testing.T) {
	got := sqlAccountMatch("s.account", 5)
	if !strings.Contains(got, "$5::text[]") || !strings.Contains(got, `LIKE '%\\' || lower(wa.a)`) {
		t.Fatalf("unexpected SQL: %s", got)
	}
	if !strings.Contains(got, "(nieznane)") || !strings.Contains(got, "NULLIF(trim(s.account), '') IS NULL") {
		t.Fatalf("expected (nieznane) empty-account match: %s", got)
	}
}
