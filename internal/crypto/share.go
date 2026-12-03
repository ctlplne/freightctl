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
	raw := make([]byte, 32)
	defer Clear(raw)
	if _, err = rand.Read(raw); err != nil {
		return nil, "", nil, "", err
	}
	s := make([]byte, 64)
	hex.Encode(s, raw)
	secret = ProtectBytes(s)
	pick := make([]byte, 10)
	defer Clear(pick)
	if _, err = rand.Read(pick); err != nil {
		secret.Close()
		return nil, "", nil, "", err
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
	passcode = ProtectBytes(p)
	secretDigest = Digest(s)
	passcodeDigest, _ = SharePasscodeDigest(string(p))
	return secret, secretDigest, passcode, passcodeDigest, nil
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
	return Digest([]byte("freightctl.share.passcode.v1\x00" + b.String())), true
}

// EqualDigest compares two hex digests in constant time.
func EqualDigest(a, b string) bool {
	return len(a) == 64 && len(b) == 64 && subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}
