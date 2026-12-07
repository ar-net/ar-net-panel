package api

import "testing"

func TestMatchProductivityRuleLongestWins(t *testing.T) {
	rules := []productivityRule{
		{Kind: "app", Pattern: "chrome", Level: "neutral", Category: "Browsers"},
		{Kind: "app", Pattern: "google chrome", Level: "productive", Category: "Work Browser"},
		{Kind: "website", Pattern: "facebook.com", Level: "unproductive", Category: "Social"},
		{Kind: "website", Pattern: "face", Level: "neutral", Category: "Misc"},
	}
	level, cat := matchProductivityRule(rules, "app", "Google Chrome")
	if level != "productive" || cat != "Work Browser" {
		t.Fatalf("app longest: %q / %q", level, cat)
	}
	level, cat = matchProductivityRule(rules, "website", "www.facebook.com")
	if level != "unproductive" || cat != "Social" {
		t.Fatalf("website longest: %q / %q", level, cat)
	}
	if got := matchProductivityLevel(rules, "app", "notepad.exe"); got != "unclassified" {
		t.Fatalf("miss: got %q", got)
	}
	level, cat = matchProductivityRule(rules, "website", "Google Chrome")
	if level != "unclassified" || cat != "" {
		t.Fatalf("kind mismatch: %q / %q", level, cat)
	}
	if got := matchProductivityLevel(nil, "app", "x"); got != "unclassified" {
		t.Fatalf("nil rules: got %q", got)
	}
}

func TestProductivityPct(t *testing.T) {
	if productivityPct(0, 0) != 0 {
		t.Fatal("zero total")
	}
	if got := productivityPct(25, 100); got != 25 {
		t.Fatalf("got %v", got)
	}
	if got := productivityPct(1, 3); got < 33.3 || got > 33.4 {
		t.Fatalf("got %v", got)
	}
}
