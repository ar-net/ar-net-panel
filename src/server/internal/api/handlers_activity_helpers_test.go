package api

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/ar-net/ar-net-panel/server/internal/auth"
	"github.com/ar-net/ar-net-panel/server/internal/store"
)

func TestCleanWebAllowList(t *testing.T) {
	got := cleanWebAllowList([]string{" Example.COM ", "example.com", "", "ok.org"})
	if len(got) != 2 || got[0] != "Example.COM" || got[1] != "ok.org" {
		t.Fatalf("got %#v", got)
	}
	long := strings.Repeat("a", 300)
	if len(cleanWebAllowList([]string{long})) != 0 {
		t.Fatal("overlong host should drop")
	}
}

func TestCleanBlockPageHTML(t *testing.T) {
	in := "hello\x00world\n"
	out := cleanBlockPageHTML(in)
	if strings.ContainsRune(out, 0) || !strings.Contains(out, "helloworld") && !strings.Contains(out, "hello") {
		// control NUL stripped; newline kept
		if strings.ContainsRune(out, 0) {
			t.Fatal("NUL should be stripped")
		}
	}
	if !strings.Contains(out, "world") || !strings.Contains(out, "\n") {
		t.Fatalf("unexpected: %q", out)
	}
	huge := strings.Repeat("x", maxBlockPageHTML+50)
	if utf8.RuneCountInString(cleanBlockPageHTML(huge)) != maxBlockPageHTML {
		t.Fatal("size cap")
	}
}

func TestActivityRangeDefaultsAndParse(t *testing.T) {
	r := &http.Request{URL: &url.URL{RawQuery: ""}}
	from, to := activityRange(r)
	if to.Before(from) || to.Sub(from) < 23*time.Hour {
		t.Fatalf("default window odd: %v..%v", from, to)
	}
	r2 := &http.Request{URL: &url.URL{RawQuery: "from=2026-03-01&to=2026-03-02"}}
	from, to = activityRange(r2)
	if from.Format("2006-01-02") != "2026-03-01" {
		t.Fatalf("from=%v", from)
	}
	if to.Format("2006-01-02") != "2026-03-02" {
		t.Fatalf("to=%v", to)
	}
}

func TestActivityAgentID(t *testing.T) {
	bad := &http.Request{URL: &url.URL{RawQuery: "agent_id=not-a-uuid"}}
	if activityAgentID(bad) != "" {
		t.Fatal("invalid uuid")
	}
	good := &http.Request{URL: &url.URL{RawQuery: "agent_id=aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"}}
	if activityAgentID(good) == "" {
		t.Fatal("valid uuid expected")
	}
}

func TestParseWebAllowListJSON(t *testing.T) {
	if len(parseWebAllowListJSON(nil)) != 0 {
		t.Fatal("nil")
	}
	got := parseWebAllowListJSON([]byte(`["a.com","a.com","b.com"]`))
	if len(got) != 2 {
		t.Fatalf("got %#v", got)
	}
	if len(parseWebAllowListJSON([]byte(`{bad`))) != 0 {
		t.Fatal("invalid json")
	}
}

func TestRequestActivityAccountsOperatorFilter(t *testing.T) {
	admin := withUser(&store.User{Role: auth.RoleAdmin})
	admin.URL, _ = url.Parse("http://x/?account=CORP%5Cjan")
	got := requestActivityAccounts(admin)
	if len(got) != 1 || got[0] != `CORP\jan` {
		t.Fatalf("operator filter: %#v", got)
	}
	client := withUser(&store.User{Role: auth.RoleClient, WindowsAccounts: []string{"jan"}})
	client.URL, _ = url.Parse("http://x/?account=adam")
	got = requestActivityAccounts(client)
	if len(got) != 1 || got[0] != "jan" {
		t.Fatalf("client must stay in scope: %#v", got)
	}
	client.URL, _ = url.Parse("http://x/?account=jan")
	got = requestActivityAccounts(client)
	if len(got) != 1 || got[0] != "jan" {
		t.Fatalf("client narrow: %#v", got)
	}
}
