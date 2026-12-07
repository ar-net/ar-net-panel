package auth

import (
	"strings"
	"testing"
)

func TestGenerateLicenseKey(t *testing.T) {
	k := GenerateLicenseKey()
	if !ValidLicenseKeyShape(k) {
		t.Fatalf("invalid key shape: %q", k)
	}
	suf := LicenseKeySuffix(k)
	if len(suf) != 5 {
		t.Fatalf("suffix len: %q", suf)
	}
	masked := MaskLicenseKey(suf)
	if !strings.HasSuffix(masked, suf) || !strings.HasPrefix(masked, "XXXXXX-XXXXX-XXXXX-") {
		t.Fatalf("mask=%q", masked)
	}
}

func TestNormalizeLicenseKey(t *testing.T) {
	in := "  ar-abcde-fghij-klmno-pqrst  "
	got := NormalizeLicenseKey(in)
	if got != "AR-ABCDE-FGHIJ-KLMNO-PQRST" {
		t.Fatalf("got %q", got)
	}
	spaced := NormalizeLicenseKey("AR- AB CDE -FGHIJ-KLMNO-PQRST")
	if strings.Contains(spaced, " ") {
		t.Fatalf("spaces remain: %q", spaced)
	}
}

func TestValidLicenseKeyShape(t *testing.T) {
	good := GenerateLicenseKey()
	if !ValidLicenseKeyShape(good) {
		t.Fatal("generated must be valid")
	}
	// lowercase / spaces still ok after normalize
	if !ValidLicenseKeyShape(strings.ToLower(good)) {
		t.Fatal("lowercase should normalize")
	}
	bads := []string{
		"",
		"AR-XXXX",
		"XX-ABCDE-FGHIJ-KLMNO-PQRST",
		"AR-ABCDE-FGHIJ-KLMNO-PQRS",  // short last
		"AR-ABCDE-FGHIJ-KLMNO-PQRSTU", // long last
		"AR-ABC0E-FGHIJ-KLMNO-PQRST",  // digit 0 not in alphabet
		"AR-ABCDE-FGHIJ-KLMNO-PQRS1",  // 1 not in alphabet
		"AR-ABCDE-FGHIJ-KLMNO-PQRSI",  // I not in alphabet
	}
	for _, b := range bads {
		if ValidLicenseKeyShape(b) {
			t.Fatalf("expected invalid: %q", b)
		}
	}
}

func TestMaskLicenseKeyEmpty(t *testing.T) {
	if MaskLicenseKey("") != "XXXXXX-XXXXX-XXXXX-XXXXX" {
		t.Fatal("empty mask")
	}
}

func TestLicenseKeySuffixEdge(t *testing.T) {
	if LicenseKeySuffix("") != "" {
		t.Fatal("empty")
	}
	if LicenseKeySuffix("solo") != "SOLO" {
		t.Fatal("single segment")
	}
}
