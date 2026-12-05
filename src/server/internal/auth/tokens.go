package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"math/big"
	"strings"
)

// RandomToken returns n random bytes encoded as URL-safe base64.
func RandomToken(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// HashToken returns SHA-256 of a session or recovery token (tokens are high-entropy,
// so a fast hash is sufficient; only the hash is stored).
func HashToken(tok string) []byte {
	s := sha256.Sum256([]byte(tok))
	return s[:]
}

const pwAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"
const pwSpecial = "-_.!@#+=" // no '%' — easy to mistype / confuse with URL encoding

// GeneratePassword creates a random one-time password satisfying the policy.
func GeneratePassword(n int) string {
	if n < 16 {
		n = 16
	}
	for {
		var sb strings.Builder
		for i := 0; i < n; i++ {
			set := pwAlphabet
			if i%6 == 5 {
				set = pwSpecial
			}
			idx, err := rand.Int(rand.Reader, big.NewInt(int64(len(set))))
			if err != nil {
				panic(err)
			}
			sb.WriteByte(set[idx.Int64()])
		}
		pw := sb.String()
		if ValidatePasswordPolicy(pw) == nil {
			return pw
		}
	}
}

// GenerateRecoveryCode returns a human-friendly recovery code like "abcd-efgh-jkmn".
func GenerateRecoveryCode() string {
	const alpha = "abcdefghjkmnpqrstuvwxyz23456789"
	var sb strings.Builder
	for i := 0; i < 12; i++ {
		if i > 0 && i%4 == 0 {
			sb.WriteByte('-')
		}
		idx, err := rand.Int(rand.Reader, big.NewInt(int64(len(alpha))))
		if err != nil {
			panic(err)
		}
		sb.WriteByte(alpha[idx.Int64()])
	}
	return sb.String()
}

// NormalizeRecoveryCode lowercases and strips spaces.
func NormalizeRecoveryCode(c string) string {
	return strings.ToLower(strings.ReplaceAll(strings.TrimSpace(c), " ", ""))
}
