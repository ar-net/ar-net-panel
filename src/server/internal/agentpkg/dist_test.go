package agentpkg

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"
)

func TestSupportsSignedUpdates(t *testing.T) {
	for _, tc := range []struct {
		version string
		ok      bool
	}{
		{"", false}, {"0.4.2", false}, {"0.4.3", true}, {"0.5.0", true},
		{"1.0.0", true}, {"0.4.3-rc1", false}, {"v0.4.3", false}, {"2.bad.3", false},
	} {
		if got := SupportsSignedUpdates(tc.version); got != tc.ok {
			t.Errorf("%q: got %v", tc.version, got)
		}
	}
}

func TestSignatureSidecar(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ArNetAgent-0.4.3-win-x64.zip")
	if _, err := Signature(path); err == nil {
		t.Fatal("missing signature accepted")
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := ecdsa.SignASN1(rand.Reader, key, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path+".sig", der, 0600); err != nil {
		t.Fatal(err)
	}
	got, err := Signature(path)
	if err != nil || got != base64.StdEncoding.EncodeToString(der) {
		t.Fatalf("got %q, %v", got, err)
	}
	for _, bad := range [][]byte{{1, 2, 3}, append(append([]byte{}, der...), 0), make([]byte, 4096)} {
		if err := os.WriteFile(path+".sig", bad, 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := Signature(path); err == nil {
			t.Fatal("invalid signature accepted")
		}
	}
}
