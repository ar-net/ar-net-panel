package secretbox

import (
	"bytes"
	"testing"
)

func TestSealOpen(t *testing.T) {
	if _, err := New([]byte("short")); err == nil {
		t.Fatal("short key")
	}
	b, err := New(bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	ct, _ := b.Seal([]byte("secret"), []byte("user-1"))
	pt, err := b.Open(ct, []byte("user-1"))
	if err != nil || string(pt) != "secret" {
		t.Fatal("roundtrip")
	}
	if _, err := b.Open(ct, []byte("user-2")); err == nil {
		t.Fatal("aad not bound")
	}
	if _, err := b.Open([]byte{1}, nil); err == nil {
		t.Fatal("short ct")
	}
}
