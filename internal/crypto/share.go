package crypto

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"strings"
)

// Share links carry two independent secrets. The link secret (256 random
// bits, 64 hex digits) is the key in the URL fragment; the passcode (50
// random bits, ten Crockford base32 characters) travels by another channel.
// Only SHA-256 digests are stored. The passcode is short enough to read
// aloud; five wrong tries lock the link, so it cannot be guessed online, and
// a stolen database holds neither secret.

const sharePasscodeAlphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

// NewShareSecrets returns the link secret and passcode in protected buffers,
// with their digests.
func NewShareSecrets() (secret *Secret, secretDigest string, passcode *Secret, passcodeDigest string, err error) {
	if secret, secretDigest, err = NewLinkSecret(); err != nil {
		return nil, "", nil, "", err
	}
	if passcode, passcodeDigest, err = NewSharePasscode(); err != nil {
		secret.Close()
		return nil, "", nil, "", err
	}
	return secret, secretDigest, passcode, passcodeDigest, nil
}

// NewLinkSecret returns one link secret (256 random bits as 64 lowercase hex
// digits) in a protected buffer, with the digest ShareSecretDigest gives for
// it. A guest sign-up request's claim is one: it later becomes the link half
// of the invitation that approves the request.
func NewLinkSecret() (*Secret, string, error) {
	raw := make([]byte, 32)
	defer Clear(raw)
	if _, err := rand.Read(raw); err != nil {
		return nil, "", err
	}
	s := make([]byte, 64)
	hex.Encode(s, raw)
	return ProtectBytes(s), Digest(s), nil
}

// NewSharePasscode returns one passcode (50 random bits as ten Crockford
// base32 characters, shown as XXXXX-XXXXX) in a protected buffer, with the
// digest SharePasscodeDigest gives for it.
func NewSharePasscode() (*Secret, string, error) {
	pick := make([]byte, 10)
	defer Clear(pick)
	if _, err := rand.Read(pick); err != nil {
		return nil, "", err
	}
	p := make([]byte, 11)
	j := 0
	for i, b := range pick {
		if i == 5 {
			p[j] = '-'
			j++
		}
		// 256 is a multiple of 32, so b%32 is uniform.
		p[j] = sharePasscodeAlphabet[b%32]
		j++
	}
	digest, _ := SharePasscodeDigest(string(p))
	return ProtectBytes(p), digest, nil
}

// ShareSecretDigest validates a presented link secret and returns its digest.
func ShareSecretDigest(secret string) (string, bool) {
	if len(secret) != 64 {
		return "", false
	}
	for i := 0; i < len(secret); i++ {
		c := secret[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return "", false
		}
	}
	return Digest([]byte(secret)), true
}

// SharePasscodeDigest normalizes a typed passcode the Crockford way (case,
// spaces and dashes ignored; O reads as 0, I and L as 1) and returns its
// domain-separated digest.
func SharePasscodeDigest(code string) (string, bool) {
	return passcodeDigest("freightctl.share.passcode.v1", code)
}

// FormPasscodeDigest is SharePasscodeDigest for a secure form's passcode, in
// its own domain, so a share passcode can never stand in for a form's.
func FormPasscodeDigest(code string) (string, bool) {
	return passcodeDigest("freightctl.form.passcode.v1", code)
}

// NewFormPasscode returns a form passcode in the share passcode's shape,
// with its FormPasscodeDigest.
func NewFormPasscode() (*Secret, string, error) {
	code, _, err := NewSharePasscode()
	if err != nil {
		return nil, "", err
	}
	digest, _ := FormPasscodeDigest(string(code.Bytes))
	return code, digest, nil
}

func passcodeDigest(domain, code string) (string, bool) {
	if len(code) > 32 {
		return "", false
	}
	var b strings.Builder
	for _, c := range strings.ToUpper(code) {
		switch {
		case c == '-' || c == ' ':
			continue
		case c == 'O':
			c = '0'
		case c == 'I' || c == 'L':
			c = '1'
		}
		if !strings.ContainsRune(sharePasscodeAlphabet, c) {
			return "", false
		}
		b.WriteRune(c)
	}
	if b.Len() != 10 {
		return "", false
	}
	return Digest([]byte(domain + "\x00" + b.String())), true
}

// EqualDigest compares two hex digests in constant time.
func EqualDigest(a, b string) bool {
	return len(a) == 64 && len(b) == 64 && subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}
