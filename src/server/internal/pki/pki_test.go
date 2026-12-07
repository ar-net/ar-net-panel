package pki

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func csrPEM(t *testing.T, key any) []byte {
	t.Helper()
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "evil-admin", Organization: []string{"x"}}, DNSNames: []string{"panel.ar-net.info"}}, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
}

func newCA(t *testing.T) *CA {
	t.Helper()
	c, k, err := GenerateCA("Ar-Net Agent CA (test)", 24*time.Hour*365)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := Load(c, k)
	if err != nil {
		t.Fatal(err)
	}
	return ca
}

func TestSignAndVerify(t *testing.T) {
	ca := newCA(t)
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	csr, err := ParseCSR(csrPEM(t, k))
	if err != nil {
		t.Fatal(err)
	}
	id := "6f1c2c47-3a0e-4d55-9d0e-2b2a4d4a1c11"
	iss, err := ca.SignAgentCSR(csr, id, 0)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(iss.DER)
	if err != nil {
		t.Fatal(err)
	}
	if AgentIDFromCert(cert) != id {
		t.Fatal("SAN URI agent id missing")
	}
	if len(cert.DNSNames) != 0 || cert.Subject.CommonName != "arnet-agent-"+id {
		t.Fatal("CSR subject/SANs must be ignored")
	}
	if cert.IsCA || len(cert.ExtKeyUsage) != 1 || cert.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth {
		t.Fatal("must be client-auth leaf")
	}
	if d := time.Until(cert.NotAfter); d < 89*24*time.Hour || d > 91*24*time.Hour {
		t.Fatalf("validity %v", d)
	}
	if err := ca.Verify(cert); err != nil {
		t.Fatal(err)
	}
	if NormalizeFingerprint(iss.Fingerprint) != iss.Fingerprint || iss.Serial == "" {
		t.Fatal("ids")
	}
	other := newCA(t)
	if other.Verify(cert) == nil {
		t.Fatal("foreign CA must not verify")
	}
}

func TestCSRPolicy(t *testing.T) {
	small, _ := rsa.GenerateKey(rand.Reader, 1024)
	if _, err := ParseCSR(csrPEM(t, small)); !errors.Is(err, ErrBadCSR) {
		t.Fatal("RSA-1024 must be rejected")
	}
	p224, _ := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
	if _, err := ParseCSR(csrPEM(t, p224)); !errors.Is(err, ErrBadCSR) {
		t.Fatal("P-224 must be rejected")
	}
	if _, err := ParseCSR([]byte("garbage")); !errors.Is(err, ErrBadCSR) {
		t.Fatal("garbage")
	}
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	p := csrPEM(t, k)
	b, _ := pem.Decode(p)
	b.Bytes[len(b.Bytes)-3] ^= 0xff // break signature
	if _, err := ParseCSR(pem.EncodeToMemory(b)); err == nil {
		t.Fatal("tampered CSR must be rejected")
	}
}

func TestLoadMismatch(t *testing.T) {
	c1, _, _ := GenerateCA("a", time.Hour)
	_, k2, _ := GenerateCA("b", time.Hour)
	if _, err := Load(c1, k2); err == nil {
		t.Fatal("mismatched key must fail")
	}
}

// The installer generates the CA with openssl (SEC1 key + "EC PARAMETERS" block).
func TestLoadOpenSSLCA(t *testing.T) {
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Skip("openssl not available")
	}
	d := t.TempDir()
	key, crt := filepath.Join(d, "ca.key"), filepath.Join(d, "ca.pem")
	// Strawberry/MSYS OpenSSL often ships with OPENSSLDIR on a missing drive (e.g. Z:).
	// Point OPENSSL_CONF at a minimal local config so `openssl req` works on Windows CI.
	cnf := filepath.Join(d, "openssl.cnf")
	if err := os.WriteFile(cnf, []byte("openssl_conf = openssl_init\n[openssl_init]\n[req]\ndistinguished_name = req_dn\n[req_dn]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	opensslEnv := append(os.Environ(), "OPENSSL_CONF="+cnf)
	runOpenSSL := func(args ...string) {
		t.Helper()
		cmd := exec.Command("openssl", args...)
		cmd.Env = opensslEnv
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatal(string(out))
		}
	}
	runOpenSSL("ecparam", "-name", "prime256v1", "-genkey", "-out", key)
	runOpenSSL("req", "-x509", "-new", "-key", key, "-sha256", "-days", "3650", "-subj", "/O=Ar-Net/CN=Ar-Net Agent CA",
		"-addext", "basicConstraints=critical,CA:TRUE,pathlen:0", "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-out", crt)
	if _, err := LoadFiles(crt, key); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(key)
}
