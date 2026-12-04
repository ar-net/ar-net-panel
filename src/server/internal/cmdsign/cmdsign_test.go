package cmdsign

import (
	"encoding/json"
	"testing"
	"time"
)

func TestSignVerifyRoundTrip(t *testing.T) {
	priv, pub, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	s, err := Load(priv)
	if err != nil {
		t.Fatal(err)
	}
	if s.PublicPEM() == "" || s.PublicKeyB64() == "" {
		t.Fatal("missing public material")
	}
	payload, _ := json.Marshal(map[string]any{"kb": "KB123"})
	issued := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	expires := issued.Add(2 * time.Hour)
	sig, err := s.Sign("11111111-1111-1111-1111-111111111111", "wu_install", "22222222-2222-2222-2222-222222222222", issued, expires, "nonce-abc", payload)
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(string(pub), "11111111-1111-1111-1111-111111111111", "wu_install", "22222222-2222-2222-2222-222222222222", issued, expires, "nonce-abc", payload, sig); err != nil {
		t.Fatal(err)
	}
	if err := Verify(s.PublicKeyB64(), "11111111-1111-1111-1111-111111111111", "wu_install", "22222222-2222-2222-2222-222222222222", issued, expires, "nonce-abc", payload, sig); err != nil {
		t.Fatal(err)
	}
	sig[0] ^= 0xff
	if err := Verify(string(pub), "11111111-1111-1111-1111-111111111111", "wu_install", "22222222-2222-2222-2222-222222222222", issued, expires, "nonce-abc", payload, sig); err == nil {
		t.Fatal("tampered signature accepted")
	}
}

func TestCanonicalStable(t *testing.T) {
	payload := []byte(`{"a":1}`)
	issued := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	expires := issued.Add(time.Hour)
	a := Canonical("id", "t", "agent", issued, expires, "n", payload)
	b := Canonical("id", "t", "agent", issued.Local(), expires, "n", payload)
	if a != b {
		t.Fatalf("canonical not UTC-stable:\n%s\n%s", a, b)
	}
}
