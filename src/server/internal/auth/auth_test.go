package auth

import (
	"strings"
	"testing"
	"time"
)

func TestPasswordRoundTrip(t *testing.T) {
	h, err := hashWith("Correct-Horse-9", Argon2Params{Memory: 8 * 1024, Time: 1, Threads: 1, SaltLen: 16, KeyLen: 32})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(h, "$argon2id$v=19$m=8192,t=1,p=1$") {
		t.Fatalf("unexpected format %q", h)
	}
	ok, err := VerifyPassword("Correct-Horse-9", h)
	if err != nil || !ok {
		t.Fatalf("verify failed: %v", err)
	}
	ok, _ = VerifyPassword("wrong", h)
	if ok {
		t.Fatal("wrong password accepted")
	}
}

func TestDefaultParamsOWASP(t *testing.T) {
	if DefaultArgon2.Memory < 64*1024 || DefaultArgon2.Time < 3 || DefaultArgon2.Threads < 1 {
		t.Fatal("argon2 params below OWASP minimum")
	}
	h, err := HashPassword("Abcdef-123456")
	if err != nil {
		t.Fatal(err)
	}
	if ok, _ := VerifyPassword("Abcdef-123456", h); !ok {
		t.Fatal("default hash does not verify")
	}
}

func TestVerifyRejectsMalformed(t *testing.T) {
	for _, h := range []string{"", "$argon2i$v=19$m=65536,t=3,p=1$AAAA$BBBB", "$argon2id$v=19$m=1,t=3,p=1$c2FsdHNhbHQ$aGFzaGhhc2hoYXNoaGFzaA", "plain", "$argon2id$v=18$m=65536,t=3,p=1$c2FsdHNhbHQ$aGFzaA"} {
		if ok, err := VerifyPassword("x", h); ok || err == nil {
			t.Errorf("malformed hash %q accepted", h)
		}
	}
}

func TestPasswordPolicy(t *testing.T) {
	if ValidatePasswordPolicy("short") == nil {
		t.Error("short accepted")
	}
	if ValidatePasswordPolicy("alllowercaseletters") == nil {
		t.Error("single class accepted")
	}
	if err := ValidatePasswordPolicy("Valid-Password1"); err != nil {
		t.Error(err)
	}
	if ValidatePasswordPolicy(strings.Repeat("Aa1-", 70)) == nil {
		t.Error("too long accepted")
	}
	for i := 0; i < 20; i++ {
		if err := ValidatePasswordPolicy(GeneratePassword(20)); err != nil {
			t.Fatal(err)
		}
	}
}

// RFC 6238 Appendix B test vectors (SHA1, secret "12345678901234567890").
func TestTOTPRFCVectors(t *testing.T) {
	secret := b32.EncodeToString([]byte("12345678901234567890"))
	cases := map[int64]string{59: "287082", 1111111109: "081804", 1111111111: "050471", 1234567890: "005924", 2000000000: "279037", 20000000000: "353130"}
	for ts, want := range cases {
		got, err := TOTPCode(secret, ts/30)
		if err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Errorf("t=%d got %s want %s", ts, got, want)
		}
	}
}

func TestTOTPWindowAndReplay(t *testing.T) {
	secret, err := NewTOTPSecret()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_000, 0)
	cur := TOTPStep(now)
	for _, d := range []int64{-1, 0, 1} {
		code, _ := TOTPCode(secret, cur+d)
		if _, ok := VerifyTOTP(secret, code, now, 0); !ok {
			t.Errorf("skew %d rejected", d)
		}
	}
	for _, d := range []int64{-2, 2} {
		code, _ := TOTPCode(secret, cur+d)
		if _, ok := VerifyTOTP(secret, code, now, 0); ok {
			t.Errorf("skew %d accepted", d)
		}
	}
	code, _ := TOTPCode(secret, cur)
	step, ok := VerifyTOTP(secret, code, now, 0)
	if !ok || step != cur {
		t.Fatal("valid code rejected")
	}
	if _, ok := VerifyTOTP(secret, code, now, step); ok {
		t.Fatal("replayed code accepted")
	}
	if _, ok := VerifyTOTP(secret, "12345", now, 0); ok {
		t.Fatal("short code accepted")
	}
	if _, ok := VerifyTOTP("!!!", "123456", now, 0); ok {
		t.Fatal("bad secret accepted")
	}
	uri := TOTPURI("Ar-Net Panel", "a@b.pl", secret)
	if !strings.HasPrefix(uri, "otpauth://totp/Ar-Net%20Panel:a@b.pl?") {
		t.Fatalf("bad uri label: %s", uri)
	}
	if !strings.Contains(uri, "issuer=Ar-Net%20Panel") {
		t.Fatalf("bad issuer query: %s", uri)
	}
}

func TestRateLimiter(t *testing.T) {
	rl := NewRateLimiter(5, time.Minute)
	base := time.Unix(0, 0)
	rl.now = func() time.Time { return base }
	for i := 0; i < 5; i++ {
		if !rl.Allow("ip") {
			t.Fatalf("hit %d denied", i)
		}
	}
	if rl.Allow("ip") {
		t.Fatal("6th allowed")
	}
	if !rl.Allow("other") {
		t.Fatal("other key denied")
	}
	base = base.Add(time.Minute)
	if !rl.Allow("ip") {
		t.Fatal("not reset after window")
	}
}

func TestRBAC(t *testing.T) {
	if !HasRole(RoleAdmin, RoleOperator) || !HasRole(RoleOperator, RoleOperator) || HasRole(RoleReadonly, RoleOperator) {
		t.Fatal("rank logic")
	}
	if HasRole("root", RoleReadonly) || HasRole(RoleAdmin, "superuser") {
		t.Fatal("unknown role must be denied")
	}
	if !ValidRole("readonly") || ValidRole("x") || !RequiresMFA(RoleReadonly) {
		t.Fatal("ValidRole")
	}
	if !ValidRole(RoleClient) || !HasRole(RoleClient, RoleReadonly) || !HasRole(RoleClient, RoleOperator) || HasRole(RoleClient, RoleAdmin) || !IsClientRole(RoleClient) {
		t.Fatal("client role should be org-admin (operator-equivalent, not MSP admin)")
	}
}

func TestTokens(t *testing.T) {
	a, b := RandomToken(32), RandomToken(32)
	if a == b || len(a) < 40 {
		t.Fatal("tokens")
	}
	if len(HashToken(a)) != 32 {
		t.Fatal("hash len")
	}
	c := GenerateRecoveryCode()
	if len(c) != 14 || NormalizeRecoveryCode(" "+strings.ToUpper(c)+" ") != c {
		t.Fatalf("recovery code %q", c)
	}
	BurnTime("x")
}
