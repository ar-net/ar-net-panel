package api

import (
	"encoding/json"
	"testing"
)

func TestParseSNMPProfileOIDs(t *testing.T) {
	raw, _ := json.Marshal([]map[string]any{
		{"name": "toner", "oid": "1.3.6.1.2.1.43.11.1.1.9.1.1", "unit": "%", "kind": "gauge"},
		{"name": "skip", "oid": "  ", "unit": ""},
		{"oid": "1.3.6.1.2.1.1.1.0"},
	})
	got := parseSNMPProfileOIDs(raw)
	if len(got) != 2 {
		t.Fatalf("expected 2 oids, got %d", len(got))
	}
	if got[0].Name != "toner" || got[0].OID != "1.3.6.1.2.1.43.11.1.1.9.1.1" || got[0].Unit != "%" {
		t.Fatalf("unexpected first entry: %+v", got[0])
	}
	if got[1].OID != "1.3.6.1.2.1.1.1.0" || got[1].Kind != "gauge" {
		t.Fatalf("unexpected second entry: %+v", got[1])
	}
	if parseSNMPProfileOIDs([]byte("not-json")) != nil {
		t.Fatal("invalid json should yield nil")
	}
}
