package auth

import "testing"

func TestGenerateLicenseKey(t *testing.T) {
	k := GenerateLicenseKey()
	if !ValidLicenseKeyShape(k) {
		t.Fatalf("invalid key shape: %q", k)
	}
	if MaskLicenseKey(LicenseKeySuffix(k)) == "" {
		t.Fatal("empty mask")
	}
}
