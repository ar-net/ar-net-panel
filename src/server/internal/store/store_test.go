package store

import "testing"

func TestPrefixes(t *testing.T) {
	if _, err := prefixesFromStrings([]string{"10.0.0.0/8", "bad"}); err == nil {
		t.Fatal("bad prefix")
	}
	if p, err := prefixesFromStrings([]string{"10.0.0.0/8"}); err != nil || len(p) != 1 {
		t.Fatal("good prefix")
	}
}

func TestSemver(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"1.4.0", "1.3.2", 1}, {"1.3.2", "1.4.0", -1}, {"1.10.0", "1.9.9", 1}, {"1.2", "1.2.0", 0}, {"", "0.0.1", -1}, {"v2.0.0", "1.99.0", 1}, {"1.2.3-beta", "1.2.3", 0},
	}
	for _, c := range cases {
		if got := CompareVersions(c.a, c.b); got != c.want {
			t.Errorf("%s vs %s = %d want %d", c.a, c.b, got, c.want)
		}
	}
}

func TestDeriveAgentUpdateStatus(t *testing.T) {
	cases := []struct {
		name           string
		row            AgentRow
		wantStatus     string
		wantTarget     string
		wantErr        string
	}{
		{
			name:       "current",
			row:        AgentRow{Status: "active", Outdated: false},
			wantStatus: "current",
		},
		{
			name:       "outdated",
			row:        AgentRow{Status: "active", Outdated: true, SelfUpdateTarget: "1.2.0"},
			wantStatus: "outdated",
			wantTarget: "1.2.0",
		},
		{
			name: "updating wins over outdated",
			row: AgentRow{
				Status: "active", Outdated: true,
				SelfUpdateActiveStatus: "queued", SelfUpdateTarget: "1.3.0",
				SelfUpdateLastStatus: "failed", SelfUpdateLogTail: "boom",
			},
			wantStatus: "updating",
			wantTarget: "1.3.0",
		},
		{
			name: "failed while outdated",
			row: AgentRow{
				Status: "active", Outdated: true,
				SelfUpdateLastStatus: "failed", SelfUpdateTarget: "1.3.0", SelfUpdateLogTail: " sig fail ",
			},
			wantStatus: "failed",
			wantTarget: "1.3.0",
			wantErr:    "sig fail",
		},
		{
			name: "failed but no longer outdated",
			row: AgentRow{
				Status: "active", Outdated: false,
				SelfUpdateLastStatus: "failed", SelfUpdateLogTail: "old",
			},
			wantStatus: "current",
		},
		{
			name:       "revoked",
			row:        AgentRow{Status: "revoked", Outdated: true, SelfUpdateActiveStatus: "running"},
			wantStatus: "current",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			row := c.row
			DeriveAgentUpdateStatus(&row)
			if row.UpdateStatus != c.wantStatus {
				t.Fatalf("status=%q want %q", row.UpdateStatus, c.wantStatus)
			}
			if row.TargetVersion != c.wantTarget {
				t.Fatalf("target=%q want %q", row.TargetVersion, c.wantTarget)
			}
			if row.UpdateError != c.wantErr {
				t.Fatalf("error=%q want %q", row.UpdateError, c.wantErr)
			}
		})
	}
}
