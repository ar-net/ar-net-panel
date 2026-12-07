package reports

import (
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