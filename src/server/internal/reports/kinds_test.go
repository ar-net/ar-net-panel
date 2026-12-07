package reports

import (
	"strings"
	"testing"
	"time"
)

func TestValidKind(t *testing.T) {
	if !ValidKind("helpdesk_sla") {
		t.Fatal("expected helpdesk_sla valid")
	}
	if ValidKind("not_a_report") {
		t.Fatal("expected unknown kind invalid")
	}
}

// TestAllowedKindsCatalog ensures AllowedKinds stays aligned with ValidKind (report_jobs_kind_check).
func TestAllowedKindsCatalog(t *testing.T) {
	if len(AllowedKinds) < 1 {
		t.Fatal("AllowedKinds must not be empty")
	}
	for _, k := range AllowedKinds {
		if !ValidKind(k) {
			t.Fatalf("AllowedKinds contains invalid kind %q", k)
		}
	}
	// Wave 13 expanded catalog (baseline after migration 00080).
	if len(AllowedKinds) < 73 {
		t.Fatalf("expected ≥73 report kinds after Wave 13, got %d", len(AllowedKinds))
	}
	for _, want := range []string{"print_cost_summary", "quiet_hours_rules", "mobile_mdm_commands", "alert_rules_catalog"} {
		if !ValidKind(want) {
			t.Fatalf("expected Wave kind %q valid", want)
		}
	}
	t.Logf("ValidKind report kinds (%d): %s", len(AllowedKinds), strings.Join(AllowedKinds, ", "))
}

func TestParamsWindowDefaults(t *testing.T) {
	p := Params{}
	from, to := p.Window(7)
	if to.IsZero() || from.IsZero() {
		t.Fatal("expected non-zero window")
	}
	if !from.Before(to) {
		t.Fatalf("from %v should be before to %v", from, to)
	}
}

func TestParamsWindowExplicit(t *testing.T) {
	p := Params{
		From: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		To:   time.Date(2026, 1, 10, 0, 0, 0, 0, time.UTC),
	}
	from, to := p.Window(30)
	if !from.Equal(p.From) || !to.Equal(p.To) {
		t.Fatalf("got %v..%v want %v..%v", from, to, p.From, p.To)
	}
}