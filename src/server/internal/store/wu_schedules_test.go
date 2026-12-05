package store

import (
	"testing"
	"time"
)

func TestCronMatches(t *testing.T) {
	// Monday 20:00
	tm := time.Date(2026, 12, 7, 20, 0, 0, 0, time.UTC)
	if tm.Weekday() != time.Monday {
		t.Fatalf("fixture weekday %v", tm.Weekday())
	}
	if !cronMatches("0 20 * * 1-5", tm) {
		t.Fatal("expected weekday evening match")
	}
	if cronMatches("0 20 * * 1-5", tm.Add(time.Hour)) {
		t.Fatal("hour mismatch")
	}
	if !cronMatches("*/15 * * * *", tm.Add(15*time.Minute)) {
		t.Fatal("step match")
	}
	if cronMatches("bad", tm) {
		t.Fatal("invalid expr")
	}
}

func TestSplitHostUsersPrimary(t *testing.T) {
	dis := true
	rows := []HostUserRow{
		{AgentID: "a1", Hostname: "PC1", Account: "PC1\\Guest", Name: "Guest", Kind: "local", Disabled: &dis},
		{AgentID: "a1", Hostname: "PC1", Account: "PC1\\Arek", Name: "Arek", Kind: "local", LoggedOn: true, SessionState: "Active"},
		{AgentID: "a1", Hostname: "PC1", Account: "PC1\\Administrator", Name: "Administrator", Kind: "local", IsAdmin: true},
		{AgentID: "a2", Hostname: "PC2", Account: "PC2\\Bob", Name: "Bob", Kind: "local"},
	}
	v := SplitHostUsers(rows)
	if len(v.Primaries) != 2 {
		t.Fatalf("primaries=%d %#v", len(v.Primaries), v.Primaries)
	}
	var a1 string
	for _, p := range v.Primaries {
		if p.AgentID == "a1" {
			a1 = p.Name
		}
	}
	if a1 != "Arek" {
		t.Fatalf("want Arek primary, got %q", a1)
	}
}
