package crypto

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// RFC 6238 Appendix B (SHA-1 seed "12345678901234567890"); six-digit codes are
// the last six digits of the published eight-digit values.
func TestTOTPMatchesRFC6238Vectors(t *testing.T) {
	seed := []byte("12345678901234567890")
	for unix, want := range map[int64]string{59: "287082", 1111111109: "081804", 1111111111: "050471", 1234567890: "005924", 2000000000: "279037", 20000000000: "353130"} {
		if got := string(totp(seed, unix/TOTPPeriod)); got != want {
			t.Fatalf("t=%d: got %s want %s", unix, got, want)
		}
		step, ok := VerifyTOTP(seed, want, time.Unix(unix, 0), 0)
		if !ok || step != unix/TOTPPeriod {
			t.Fatalf("t=%d: verify %d %v", unix, step, ok)
		}
	}
}

func TestVerifyTOTPWindowAndReplay(t *testing.T) {
	seed := []byte("12345678901234567890")
	now := time.Unix(1111111111, 0)
	step := TOTPStep(now)
	for delta, accept := range map[int64]bool{-2: false, -1: true, 0: true, 1: true, 2: false} {
		code := string(totp(seed, step+delta))
		if _, ok := VerifyTOTP(seed, code, now, 0); ok != accept {
			t.Fatalf("delta %d: accepted=%v", delta, ok)
		}
	}
	code := string(totp(seed, step))
	if _, ok := VerifyTOTP(seed, code, now, step); ok {
		t.Fatal("a code for an already used step was accepted again")
	}
	if got, ok := VerifyTOTP(seed, string(totp(seed, step+1)), now, step); !ok || got != step+1 {
		t.Fatal("the next step must still be accepted after a used step")
	}
	for _, bad := range []string{"", "12345", "1234567", "12345a", " 12345", "２８７０８２"} {
		if _, ok := VerifyTOTP(seed, bad, now, 0); ok {
			t.Fatalf("accepted malformed %q", bad)
		}
	}
}

func TestMFASeedSealingIsBoundToKeyAndEnrollment(t *testing.T) {
	dir := t.TempDir()
	paths := []string{filepath.Join(dir, "a"), filepath.Join(dir, "b")}
	keys := []*MFAKey{}
	for _, p := range paths {
		if err := WriteToken(p); err != nil {
			t.Fatal(err)
		}
		k, err := LoadMFAKey(p)
		if err != nil {
			t.Fatal(err)
		}
		defer k.Close()
		keys = append(keys, k)
	}
	if keys[0].ID() == keys[1].ID() || len(keys[0].ID()) != 64 {
		t.Fatal("key IDs must differ and be 64 hex digits")
	}
	aad := MFASeedAAD("t", "p", "a", "e1")
	sealed, err := keys[0].NewMFASeed(aad)
	if err != nil || len(sealed) != SealedMFASeedBytes {
		t.Fatalf("seal: %v %d", err, len(sealed))
	}
	seed, err := keys[0].OpenMFASeed(sealed, aad)
	if err != nil || len(seed.Bytes) != 20 {
		t.Fatal("open failed")
	}
	seed.Close()
	if _, err = keys[1].OpenMFASeed(sealed, aad); err == nil {
		t.Fatal("another deployment key opened the seed")
	}
	if _, err = keys[0].OpenMFASeed(sealed, MFASeedAAD("t", "p", "a", "e2")); err == nil {
		t.Fatal("the seed opened for another enrollment")
	}
	sealed[len(sealed)-1] ^= 1
	if _, err = keys[0].OpenMFASeed(sealed, aad); err == nil {
		t.Fatal("tampered sealed seed opened")
	}
	if err = os.WriteFile(filepath.Join(dir, "upper"), []byte(strings.Repeat("A", 64)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err = LoadMFAKey(filepath.Join(dir, "upper")); err == nil {
		t.Fatal("accepted a non-canonical key reference")
	}
}

func TestMFARecoveryCodesAndProvisioning(t *testing.T) {
	seed := []byte("12345678901234567890")
	codes := MFARecoveryCodes(seed)
	if len(codes) != RecoveryCodeCount {
		t.Fatal("wrong recovery code count")
	}
	seen := map[string]bool{}
	for _, c := range codes {
		d, ok := MFARecoveryDigest(c)
		if !ok || len(c) != 19 || seen[d] {
			t.Fatalf("bad recovery code %q", c)
		}
		seen[d] = true
		if d2, ok := MFARecoveryDigest(strings.ToLower(strings.ReplaceAll(c, "-", " "))); !ok || d2 != d {
			t.Fatal("typed variants must normalize to the same digest")
		}
	}
	if other := MFARecoveryCodes([]byte("12345678901234567891")); other[0] == codes[0] {
		t.Fatal("recovery codes must depend on the seed")
	}
	for _, bad := range []string{"", "AAAA-AAAA-AAAA-AAA", "AAAA-AAAA-AAAA-AAA1", "AAAA-AAAA-AAAA-AAAAA"} {
		if _, ok := MFARecoveryDigest(bad); ok {
			t.Fatalf("accepted %q", bad)
		}
	}
	// RFC 6238's public seed is the ASCII "1234567890" twice; each ten-byte
	// half encodes to the same 16 base32 characters.
	known := strings.Repeat("GEZDGNBVGY3TQOJQ", 2)
	secret := MFASecretText(seed)
	if string(secret.Bytes) != known {
		t.Fatalf("base32 %s", secret.Bytes)
	}
	secret.Close()
	uri := MFAProvisioningURI(seed, "freightctl", "ops admin")
	if uri != "otpauth://totp/freightctl:ops%20admin?algorithm=SHA1&digits=6&issuer=freightctl&period=30&secret="+known {
		t.Fatal(uri)
	}
}
