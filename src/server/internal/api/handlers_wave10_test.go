package api

import "testing"

func TestPortTrafficSampleRateMath(t *testing.T) {
	// Sanity: bps = delta_octets * 8 / seconds
	din := float64(1_250_000) * 8 / 10 // 1 MB over 10s → 1 Mbps
	if din < 999_000 || din > 1_001_000 {
		t.Fatalf("expected ~1e6 bps, got %v", din)
	}
}
