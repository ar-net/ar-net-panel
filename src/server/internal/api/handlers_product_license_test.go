package api

import (
	"reflect"
	"testing"
)

func TestNormalizeProductModules(t *testing.T) {
	got := normalizeProductModules([]string{" Network ", "INVENTORY", "network", "unknown", "helpdesk"})
	want := []string{"network", "inventory", "helpdesk"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %#v want %#v", got, want)
	}
	def := normalizeProductModules(nil)
	if len(def) != 5 {
		t.Fatalf("empty input should expand to defaults, got %#v", def)
	}
	def2 := normalizeProductModules([]string{"bogus"})
	if len(def2) != 5 {
		t.Fatalf("all-invalid should expand to defaults, got %#v", def2)
	}
}

func TestLicenseKeyAADShape(t *testing.T) {
	s := &Server{}
	aad := s.licenseKeyAAD("tenant-uuid")
	if string(aad) != "tenant-license:tenant-uuid" {
		t.Fatalf("aad = %q", aad)
	}
}
