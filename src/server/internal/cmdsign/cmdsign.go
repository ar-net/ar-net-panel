// Package cmdsign signs and verifies agent command envelopes with ECDSA P-256.
// The private key is a Docker secret; agents receive the public key at enroll.
package cmdsign

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"strings"
	"time"
)

// tsUTC formats timestamps exactly like the Windows agent CommandVerifier
// (yyyy-MM-ddTHH:mm:ssZ, whole seconds). Go's time.RFC3339 would include
// fractional seconds when present and break verification.
func tsUTC(t time.Time) string {
	return t.UTC().Truncate(time.Second).Format("2006-01-02T15:04:05Z")
}

// Canonical string hashed before signing (pipe-separated, no spaces).
// issued_at / expires_at are whole-second UTC (yyyy-MM-ddTHH:mm:ssZ).
func Canonical(id, typ, agentID string, issuedAt, expiresAt time.Time, nonce string, payload []byte) string {
	sum := sha256.Sum256(payload)
	return strings.Join([]string{
		id,
		typ,
		strings.ToLower(strings.TrimSpace(agentID)),
		tsUTC(issuedAt),
		tsUTC(expiresAt),
		nonce,
		hex.EncodeToString(sum[:]),
	}, "|")
}

// Signer holds the command-signing private key.
type Signer struct {
	key *ecdsa.PrivateKey
	pub []byte // SubjectPublicKeyInfo PEM
}

// PublicPEM returns the SPKI PEM agents store as server_sign_pubkey.
func (s *Signer) PublicPEM() string {
	if s == nil {
		return ""
	}
	return string(s.pub)
}

// PublicKeyB64 returns raw SPKI DER as base64 (compact wire form for enroll JSON).
func (s *Signer) PublicKeyB64() string {
	if s == nil {
		return ""
	}
	block, _ := pem.Decode(s.pub)
	if block == nil {
		return ""
	}
	return base64.StdEncoding.EncodeToString(block.Bytes)
}

// Sign returns ASN.1 DER ECDSA signature bytes for a command envelope.
func (s *Signer) Sign(id, typ, agentID string, issuedAt, expiresAt time.Time, nonce string, payload []byte) ([]byte, error) {
	if s == nil || s.key == nil {
		return nil, errors.New("cmdsign: signer not configured")
	}
	sum := sha256.Sum256([]byte(Canonical(id, typ, agentID, issuedAt, expiresAt, nonce, payload)))
	return ecdsa.SignASN1(rand.Reader, s.key, sum[:])
}

// Verify checks a base64 or raw DER signature against a public key PEM/SPKI.
func Verify(pubPEMOrB64, id, typ, agentID string, issuedAt, expiresAt time.Time, nonce string, payload []byte, sig []byte) error {
	pub, err := parsePublic(pubPEMOrB64)
	if err != nil {
		return err
	}
	sum := sha256.Sum256([]byte(Canonical(id, typ, agentID, issuedAt, expiresAt, nonce, payload)))
	if !ecdsa.VerifyASN1(pub, sum[:], sig) {
		return errors.New("cmdsign: invalid signature")
	}
	return nil
}

// LoadFile loads a PKCS#8 or EC PRIVATE KEY PEM.
func LoadFile(path string) (*Signer, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Load(b)
}

// Load parses a private key PEM and builds a Signer.
func Load(keyPEM []byte) (*Signer, error) {
	block, _ := pem.Decode(keyPEM)
	if block == nil {
		return nil, errors.New("cmdsign: no PEM block")
	}
	var key *ecdsa.PrivateKey
	switch block.Type {
	case "PRIVATE KEY":
		k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("cmdsign: pkcs8: %w", err)
		}
		ek, ok := k.(*ecdsa.PrivateKey)
		if !ok {
			return nil, errors.New("cmdsign: not an ECDSA key")
		}
		key = ek
	case "EC PRIVATE KEY":
		k, err := x509.ParseECPrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("cmdsign: sec1: %w", err)
		}
		key = k
	default:
		return nil, fmt.Errorf("cmdsign: unsupported PEM type %q", block.Type)
	}
	if key.Curve != elliptic.P256() {
		return nil, errors.New("cmdsign: require P-256")
	}
	spki, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return nil, err
	}
	pub := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: spki})
	return &Signer{key: key, pub: pub}, nil
}

// Generate creates a new P-256 keypair (install / tests).
func Generate() (privPEM, pubPEM []byte, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	privPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	spki, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return nil, nil, err
	}
	pubPEM = pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: spki})
	return privPEM, pubPEM, nil
}

func parsePublic(s string) (*ecdsa.PublicKey, error) {
	s = strings.TrimSpace(s)
	var der []byte
	if strings.Contains(s, "BEGIN") {
		block, _ := pem.Decode([]byte(s))
		if block == nil {
			return nil, errors.New("cmdsign: bad public PEM")
		}
		der = block.Bytes
	} else {
		var err error
		der, err = base64.StdEncoding.DecodeString(s)
		if err != nil {
			return nil, err
		}
	}
	pub, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, err
	}
	ek, ok := pub.(*ecdsa.PublicKey)
	if !ok || ek.Curve != elliptic.P256() {
		return nil, errors.New("cmdsign: public key must be ECDSA P-256")
	}
	if ek.X == nil || ek.Y == nil || ek.X.Cmp(big.NewInt(0)) == 0 {
		return nil, errors.New("cmdsign: invalid public key")
	}
	return ek, nil
}
