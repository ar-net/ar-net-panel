package webfilter

import (
	"testing"
	"time"
)

func TestParsePatternsText(t *testing.T) {
	in := `# comment
facebook.com
*.evil.test

# blank above
0.0.0.0 ads.example.com
http://youtube.com/watch?v=1
FACEBOOK.COM
`
	got := ParsePatternsText(in)
	want := []string{"facebook.com", "*.evil.test", "ads.example.com", "youtube.com"}
	if len(got) != len(want) {
		t.Fatalf("len=%d want %d: %#v", len(got), len(want), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("[%d]=%q want %q", i, got[i], want[i])
		}
	}
}

func TestValidateExternalURL(t *testing.T) {
	if err := ValidateExternalURL(CertPLExampleURL); err != nil {
		t.Fatal(err)
	}
	if err := ValidateExternalURL("https://example.com/list.csv"); err == nil {
		t.Fatal("expected .txt requirement")
	}
	if err := ValidateExternalURL("ftp://x/a.txt"); err == nil {
		t.Fatal("expected http(s)")
	}
}

func TestInSchedule(t *testing.T) {
	loc := time.FixedZone("test", 3600)
	// Monday 2026-03-02 10:30 in loc
	mon := time.Date(2026, 3, 2, 10, 30, 0, 0, loc)
	if !InSchedule(false, "1", 0, 1440, mon, loc) {
		t.Fatal("disabled should always match")
	}
	if !InSchedule(true, "1,2,3,4,5", 8*60, 17*60, mon, loc) {
		t.Fatal("Mon 10:30 should be in work hours")
	}
	if InSchedule(true, "1,2,3,4,5", 8*60, 9*60, mon, loc) {
		t.Fatal("Mon 10:30 should be outside 08-09")
	}
	if InSchedule(true, "6,7", 0, 1440, mon, loc) {
		t.Fatal("Mon should not match weekend-only")
	}
	// Overnight Fri 23:00 → Sat 06:00 window checked on Fri 23:30
	fri := time.Date(2026, 3, 6, 23, 30, 0, 0, loc)
	if !InSchedule(true, "5", 22*60, 6*60, fri, loc) {
		t.Fatal("overnight window should include Fri 23:30")
	}
}
