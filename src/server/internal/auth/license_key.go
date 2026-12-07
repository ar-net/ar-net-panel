package auth

import (
	"crypto/rand"
	"fmt"
	"math/big"
	"strings"
)

const licenseAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"

// GenerateLicenseKey returns AR-XXXXX-XXXXX-XXXXX-XXXXX (Axence-like product key).
func GenerateLicenseKey() string {
	parts := make([]string, 4)
	for i := range parts {
		var b strings.Builder
		for j := 0; j < 5; j++ {
			idx, err := rand.Int(rand.Reader, big.NewInt(int64(len(licenseAlphabet))))
			if err != nil {
				panic(err)
			}
			b.WriteByte(licenseAlphabet[idx.Int64()])
		}
		parts[i] = b.String()
	}
	return fmt.Sprintf("AR-%s-%s-%s-%s", parts[0], parts[1], parts[2], parts[3])
}

// NormalizeLicenseKey uppercases and strips spaces.
func NormalizeLicenseKey(k string) string {
	k = strings.ToUpper(strings.TrimSpace(k))
	k = strings.ReplaceAll(k, " ", "")
	return k
}

// ValidLicenseKeyShape checks AR-XXXXX-XXXXX-XXXXX-XXXXX.
func ValidLicenseKeyShape(k string) bool {
	k = NormalizeLicenseKey(k)
	if !strings.HasPrefix(k, "AR-") {
		return false
	}
	parts := strings.Split(k, "-")
	if len(parts) != 5 || parts[0] != "AR" {
		return false
	}
	for _, p := range parts[1:] {
		if len(p) != 5 {
			return false
		}
		for _, c := range p {
			if !strings.ContainsRune(licenseAlphabet, c) {
				return false
			}
		}
	}
	return true
}

// LicenseKeySuffix returns the last segment for masked display.
func LicenseKeySuffix(k string) string {
	k = NormalizeLicenseKey(k)
	parts := strings.Split(k, "-")
	if len(parts) == 0 {
		return ""
	}
	return parts[len(parts)-1]
}

// MaskLicenseKey returns XXXXXX-XXXXX-XXXXX-SUFFIX style mask.
func MaskLicenseKey(suffix string) string {
	if suffix == "" {
		return "XXXXXX-XXXXX-XXXXX-XXXXX"
	}
	return "XXXXXX-XXXXX-XXXXX-" + suffix
}
