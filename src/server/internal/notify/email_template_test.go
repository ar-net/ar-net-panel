package notify

import (
	"strings"
	"testing"
	"time"
)

func TestBuildEmailBodiesAlert(t *testing.T) {
	ev := Event{
		Type:     "live_cpu_high",
		Severity: "warning",
		Title:    "STRAZ · CPU ≥ 90% (teraz 100%)",
		At:       time.Date(2026, 12, 8, 9, 44, 43, 0, time.UTC),
		Details: map[string]any{
			"agent_id":  "071d4052-c36b-4d37-b4c3-f304ac08f8bb",
			"hostname":  "STRAZ",
			"metric":    "live_cpu_pct",
			"threshold": 90.0,
			"value":     100.0,
			"count":     100.0,
		},
	}
	b := BuildEmailBodies(ev)
	if !strings.Contains(b.Plain, "Tytuł: STRAZ") {
		t.Fatalf("plain missing title: %s", b.Plain)
	}
	if !strings.Contains(b.Plain, "Host: STRAZ") {
		t.Fatalf("plain missing host")
	}
	if strings.Contains(b.Plain, `"agent_id"`) {
		t.Fatalf("plain should not dump raw JSON")
	}
	if !strings.Contains(b.HTML, "background:#f7f7f7") {
		t.Fatalf("html missing metadata box")
	}
	if !strings.Contains(b.HTML, "Wiadomość została wygenerowana automatycznie") {
		t.Fatalf("html missing footer")
	}
	if !strings.Contains(b.HTML, "STRAZ") || !strings.Contains(b.HTML, "100%") {
		t.Fatalf("html missing values: %s", b.HTML)
	}
}

func TestBuildEmailBodiesReport(t *testing.T) {
	ev := Event{
		Type:     "report_ready",
		Severity: "info",
		Title:    "Raport cykliczny: websites",
		At:       time.Date(2025, 10, 18, 0, 0, 0, 0, time.UTC),
		Details:  map[string]any{"kind": "websites", "format": "pdf"},
	}
	b := BuildEmailBodies(ev)
	if !strings.Contains(b.Plain, "raport wygenerowany") {
		t.Fatalf("report intro missing: %s", b.Plain)
	}
}
