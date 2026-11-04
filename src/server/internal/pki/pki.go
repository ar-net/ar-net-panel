// Package pki implements the agent certificate authority: it signs agent CSRs
// (client-auth only, SAN URI urn:arnet:agent:{id}), and computes the identifiers
// (serial, SHA-256 fingerprint) stored in the database for revocation.
//
// The CA private key is kept outside the database (Docker secret / 0400 file).
// Revocation is enforced by the backend on every request (fingerprint lookup),
// so a revoked certificate stops working immediately, even though Caddy still
// completes the TLS handshake for any certificate chaining to the CA.
package pki

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"os"
	"strings"
	"time"
)

// URIPrefix is the SAN URI prefix identifying an agent certificate.
const URIPrefix = "urn:arnet:agent:"

// DefaultValidity of issued agent certificates.
const DefaultValidity = 90 * 24 * time.Hour

// MaxCSRBytes bounds the PEM CSR accepted from agents.
const MaxCSRBytes = 16 << 10

// ErrBadCSR is returned for malformed or policy-violating CSRs.
var ErrBadCSR = errors.New("pki: invalid CSR")

// CA is a loaded signing authority.
type CA struct {
	Cert    *x509.Certificate
	CertPEM []byte
	key     crypto.Signer
	now     func() time.Time
}

// Issued describes a freshly signed certificate.
type Issued struct {
	CertPEM     []byte
	DER         []byte
	Serial      string // lowercase hex
	Fingerprint string // sha256 of DER, lowercase hex
	NotBefore   time.Time
	NotAfter    time.Time
}

// LoadFiles loads a CA certificate (PEM) and private key (PKCS#8, SEC1 or PKCS#1 PEM).
func LoadFiles(certPath, keyPath string) (*CA, error) {
	cp, err := os.ReadFile(certPath)
	if err != nil {
		return nil, fmt.Errorf("pki: read CA cert: %w", err)
	}
	kp, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, fmt.Errorf("pki: read CA key: %w", err)
	}
	return Load(cp, kp)
}

// Load parses PEM material.
func Load(certPEM, keyPEM []byte) (*CA, error) {
	b, _ := pem.Decode(certPEM)
	if b == nil || b.Type != "CERTIFICATE" {
		return nil, errors.New("pki: CA cert is not a PEM CERTIFICATE")
	}
	cert, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		return nil, fmt.Errorf("pki: parse CA cert: %w", err)
	}
	if !cert.IsCA || !cert.BasicConstraintsValid {
		return nil, errors.New("pki: certificate is not a CA (basicConstraints CA:TRUE required)")
	}
	key, err := parseKey(keyPEM)
	if err != nil {
		return nil, err
	}
	if !publicKeysEqual(cert.PublicKey, key.Public()) {
		return nil, errors.New("pki: CA key does not match CA certificate")
	}
	return &CA{Cert: cert, CertPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}), key: key, now: time.Now}, nil
}

func parseKey(keyPEM []byte) (crypto.Signer, error) {
	for {
		var b *pem.Block
		b, keyPEM = pem.Decode(keyPEM)
		if b == nil {
			return nil, errors.New("pki: no private key PEM block found")
		}
		switch b.Type {
		case "PRIVATE KEY":
			k, err := x509.ParsePKCS8PrivateKey(b.Bytes)
			if err != nil {
				return nil, fmt.Errorf("pki: parse PKCS#8 key: %w", err)
			}
			s, ok := k.(crypto.Signer)
			if !ok {
				return nil, errors.New("pki: unsupported key type")
			}
			return s, nil
		case "EC PRIVATE KEY":
			return x509.ParseECPrivateKey(b.Bytes)
		case "RSA PRIVATE KEY":
			return x509.ParsePKCS1PrivateKey(b.Bytes)
		case "EC PARAMETERS":
			continue // openssl ecparam -genkey output
		default:
			return nil, fmt.Errorf("pki: unsupported PEM block %q", b.Type)
		}
	}
}

func publicKeysEqual(a, b crypto.PublicKey) bool {
	type eq interface{ Equal(crypto.PublicKey) bool }
	if x, ok := a.(eq); ok {
		return x.Equal(b)
	}
	return false
}

// GenerateCA creates a new self-signed ECDSA P-256 CA (used by `arnet-server pki init-ca` and tests).
func GenerateCA(commonName string, validity time.Duration) (certPEM, keyPEM []byte, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, nil, err
	}
	now := time.Now()
	tpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: commonName, Organization: []string{"Ar-Net"}},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(validity),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	kb, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb}), nil
}

func randomSerial() (*big.Int, error) {
	// 128-bit positive serial (RFC 5280: ≤ 20 octets, positive).
	s, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, err
	}
	return s.Add(s, big.NewInt(1)), nil
}

// ParseCSR decodes and validates a PEM CSR: signature, key algorithm/size.
func ParseCSR(csrPEM []byte) (*x509.CertificateRequest, error) {
	if len(csrPEM) == 0 || len(csrPEM) > MaxCSRBytes {
		return nil, fmt.Errorf("%w: size", ErrBadCSR)
	}
	b, _ := pem.Decode(csrPEM)
	if b == nil || (b.Type != "CERTIFICATE REQUEST" && b.Type != "NEW CERTIFICATE REQUEST") {
		return nil, fmt.Errorf("%w: not a PEM CERTIFICATE REQUEST", ErrBadCSR)
	}
	csr, err := x509.ParseCertificateRequest(b.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrBadCSR, err)
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, fmt.Errorf("%w: signature: %v", ErrBadCSR, err)
	}
	switch k := csr.PublicKey.(type) {
	case *ecdsa.PublicKey:
		if k.Curve != elliptic.P256() && k.Curve != elliptic.P384() {
			return nil, fmt.Errorf("%w: ECDSA curve must be P-256 or P-384", ErrBadCSR)
		}
	case *rsa.PublicKey:
		if k.N.BitLen() < 2048 {
			return nil, fmt.Errorf("%w: RSA key must be ≥ 2048 bits", ErrBadCSR)
		}
	case ed25519.PublicKey:
		// accepted (not used by the Windows agent)
	default:
		return nil, fmt.Errorf("%w: unsupported key type", ErrBadCSR)
	}
	return csr, nil
}

// SignAgentCSR issues a client-auth certificate for agentID. Subject and extensions
// requested in the CSR are ignored — only its public key is used.
func (ca *CA) SignAgentCSR(csr *x509.CertificateRequest, agentID string, validity time.Duration) (*Issued, error) {
	if validity <= 0 {
		validity = DefaultValidity
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	u, err := url.Parse(URIPrefix + agentID)
	if err != nil {
		return nil, err
	}
	now := ca.now().UTC().Truncate(time.Second)
	notAfter := now.Add(validity)
	if notAfter.After(ca.Cert.NotAfter) {
		notAfter = ca.Cert.NotAfter
	}
	tpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "arnet-agent-" + agentID, Organization: []string{"Ar-Net Agent"}},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
		URIs:                  []*url.URL{u},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, ca.Cert, csr.PublicKey, ca.key)
	if err != nil {
		return nil, fmt.Errorf("pki: sign: %w", err)
	}
	return &Issued{
		CertPEM:     pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		DER:         der,
		Serial:      SerialHex(serial),
		Fingerprint: Fingerprint(der),
		NotBefore:   tpl.NotBefore,
		NotAfter:    notAfter,
	}, nil
}

// Verify checks that a client certificate chains to this CA and is valid for client auth.
func (ca *CA) Verify(cert *x509.Certificate) error {
	pool := x509.NewCertPool()
	pool.AddCert(ca.Cert)
	_, err := cert.Verify(x509.VerifyOptions{Roots: pool, CurrentTime: ca.now(), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
	return err
}

// Fingerprint returns the lowercase hex SHA-256 of a DER certificate
// (same format as Caddy's {http.request.tls.client.fingerprint}).
func Fingerprint(der []byte) string {
	h := sha256.Sum256(der)
	return hex.EncodeToString(h[:])
}

// SerialHex formats a serial as lowercase hex without leading zeros.
func SerialHex(s *big.Int) string { return strings.ToLower(s.Text(16)) }

// AgentIDFromCert extracts the agent id from the SAN URI.
func AgentIDFromCert(c *x509.Certificate) string {
	for _, u := range c.URIs {
		if s := u.String(); strings.HasPrefix(s, URIPrefix) {
			return strings.TrimPrefix(s, URIPrefix)
		}
	}
	return ""
}

// EmptyFingerprint is SHA-256("") — what Caddy's {http.request.tls.client.fingerprint}
// yields when the client presented no certificate. Treated as "no certificate".
const EmptyFingerprint = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

// NormalizeFingerprint lowercases and strips ':' separators; returns "" if not 64 hex chars
// or if it is the fingerprint of an empty certificate.
func NormalizeFingerprint(s string) string {
	s = strings.ToLower(strings.ReplaceAll(strings.TrimSpace(s), ":", ""))
	if len(s) != 64 || s == EmptyFingerprint {
		return ""
	}
	if _, err := hex.DecodeString(s); err != nil {
		return ""
	}
	return s
}
