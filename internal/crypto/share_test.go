package crypto

import (
	"strings"
	"testing"
)

func TestShareSecretsAreIndependentNormalizedAndDigestOnly(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 64; i++ {
		secret, sd, passcode, pd, err := NewShareSecrets()
		if err != nil {
			t.Fatal(err)
		}
		s, p := string(secret.Bytes), string(passcode.Bytes)
		if d, ok := ShareSecretDigest(s); !ok || d != sd || d == s {
			t.Fatal("link secret digest", s)
		}
		if d, ok := SharePasscodeDigest(p); !ok || d != pd || d == sd {
			t.Fatal("passcode digest", p)
		}
		if len(p) != 11 || p[5] != '-' || seen[s] || seen[p] {
			t.Fatal("passcode shape or repetition", p)
		}
		seen[s], seen[p] = true, true
		// People type it in any case, with or without the dash.
		loose := strings.ToLower(strings.ReplaceAll(p, "-", " "))
		if d, ok := SharePasscodeDigest(loose); !ok || !EqualDigest(d, pd) {
			t.Fatal("passcode normalization", loose)
		}
		secret.Close()
		passcode.Close()
		if secret.Bytes != nil || passcode.Bytes != nil {
			t.Fatal("secrets not cleared")
		}
	}
	// Crockford reading: O is zero, I and L are one.
	a, _ := SharePasscodeDigest("0011A-BCDEF")
	b, ok := SharePasscodeDigest("oOiLa bcdef")
	if !ok || a != b {
		t.Fatal("Crockford aliases")
	}
	for _, bad := range []string{"", "0011A-BCDE", "0011A-BCDEFG", "0011A-BCDEU", strings.Repeat("A", 33)} {
		if _, ok := SharePasscodeDigest(bad); ok {
			t.Fatal("accepted", bad)
		}
	}
	for _, bad := range []string{"", strings.Repeat("A", 64), strings.Repeat("0", 63), strings.Repeat("g", 64)} {
		if _, ok := ShareSecretDigest(bad); ok {
			t.Fatal("accepted secret", bad)
		}
	}
	if EqualDigest(a, a[:63]) || !EqualDigest(a, a) {
		t.Fatal("EqualDigest")
	}
}

// A lone link secret and a lone passcode have the same shapes and digests as
// the pair NewShareSecrets makes, and two link secrets never repeat.
func TestLoneLinkSecretAndPasscodeMatchTheirDigests(t *testing.T) {
	a, aDigest, err := NewLinkSecret()
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	b, bDigest, err := NewLinkSecret()
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if got, ok := ShareSecretDigest(string(a.Bytes)); !ok || got != aDigest || aDigest == bDigest || string(a.Bytes) == string(b.Bytes) {
		t.Fatal("link secrets must be 64 hex digits, digest as presented, and never repeat")
	}
	p, pDigest, err := NewSharePasscode()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if got, ok := SharePasscodeDigest(string(p.Bytes)); !ok || got != pDigest || len(p.Bytes) != 11 || p.Bytes[5] != '-' {
		t.Fatalf("passcode shape or digest: %q", p.Bytes)
	}
}
