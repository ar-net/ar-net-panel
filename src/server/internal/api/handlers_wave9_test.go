package api

import "testing"

func TestNormalizeCertThumbprints(t *testing.T) {
	got := normalizeCertThumbprints([]string{
		"aa bb cc dd",
		"AA:BB:CC:DD",
		"  ",
		"short",
		"1122334455667788",
	})
	if len(got) != 2 {
		t.Fatalf("expected 2 unique thumbs, got %v", got)
	}
	if got[0] != "AABBCCDD" {
		t.Fatalf("got[0]=%q", got[0])
	}
	if got[1] != "1122334455667788" {
		t.Fatalf("got[1]=%q", got[1])
	}
	empty := normalizeCertThumbprints(nil)
	if empty == nil || len(empty) != 0 {
		t.Fatalf("nil input should yield empty slice, got %#v", empty)
	}
}
