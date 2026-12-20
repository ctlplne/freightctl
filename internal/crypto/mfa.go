package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"net/url"
	"strings"
	"time"
)

// Local multi-factor authentication. Think of the seed as a shared dice
// pattern: the server and the person's authenticator app both hold it, and
// every 30 seconds each rolls the same six digits from it (RFC 6238 TOTP,
// HMAC-SHA1, the parameters every stock authenticator app accepts). The seed
// is stored only sealed under a deployment key that never enters PostgreSQL,
// so a database copy alone cannot mint codes.

const (
	TOTPPeriod        = 30
	totpDigits        = 6
	mfaSeedBytes      = 20
	RecoveryCodeCount = 10
	// SealedMFASeedBytes is nonce(12) + seed(20) + GCM tag(16).
	SealedMFASeedBytes = 12 + mfaSeedBytes + 16
)

var errMFAInput = errors.New("invalid multi-factor input")

// MFAKey seals and opens TOTP seeds. Load it from a protected 64-hex-digit
// reference written by WriteToken (the same format as every other freightctl
// token file). During a rotation it may also carry the previous key, like a
// locksmith holding the old and the new key while every lock is changed:
// new seeds are always sealed with the current key, and a seed still sealed
// with the previous one can be opened until it is moved (LoadMFAKeys).
type MFAKey struct {
	key      *Secret
	id       string
	previous *MFAKey
}

// LoadMFAKeys loads the current key and, when previous is not empty, the
// key it replaces. The two must differ.
func LoadMFAKeys(current, previous string) (*MFAKey, error) {
	k, err := LoadMFAKey(current)
	if err != nil || previous == "" {
		return k, err
	}
	old, err := LoadMFAKey(previous)
	if err != nil {
		k.Close()
		return nil, err
	}
	if old.id == k.id {
		old.Close()
		k.Close()
		return nil, errors.New("the previous multi-factor key is the same as the current one")
	}
	k.previous = old
	return k, nil
}

func LoadMFAKey(path string) (*MFAKey, error) {
	ref, err := ReadSecret(path, 64)
	if err != nil {
		return nil, err
	}
	defer ref.Close()
	if len(ref.Bytes) != 64 {
		return nil, errors.New("multi-factor key reference must hold 64 lowercase hex digits")
	}
	raw := make([]byte, 32)
	if _, err = hex.Decode(raw, ref.Bytes); err != nil || hex.EncodeToString(raw) != string(ref.Bytes) {
		Clear(raw)
		return nil, errors.New("multi-factor key reference must hold 64 lowercase hex digits")
	}
	k := &MFAKey{key: ProtectBytes(raw)}
	id := protectedHexMAC(raw, "freightctl.mfa.key-id.v1")
	k.id = string(id.Bytes)
	id.Close()
	return k, nil
}

// ID names the key without revealing it, so a deployment started with a
// different key fails closed instead of rejecting every code as wrong.
func (k *MFAKey) ID() string { return k.id }

// PreviousID names the previous key, or is empty outside a rotation.
func (k *MFAKey) PreviousID() string {
	if k == nil || k.previous == nil {
		return ""
	}
	return k.previous.id
}

// For returns the key named id, the current or the previous one, or nil, so
// a seed is only ever opened with the key it says it was sealed with.
func (k *MFAKey) For(id string) *MFAKey {
	switch {
	case k == nil || id == "":
		return nil
	case k.id == id:
		return k
	case k.previous != nil && k.previous.id == id:
		return k.previous
	}
	return nil
}

func (k *MFAKey) Close() {
	if k != nil && k.key != nil {
		k.key.Close()
	}
	if k != nil && k.previous != nil {
		k.previous.Close()
	}
}

// MFASeedAAD binds a sealed seed to exactly one account enrollment: moving
// the sealed bytes to another tenant, partner, actor or enrollment row makes
// them fail to open.
func MFASeedAAD(tenant, partner, actor, enrollment string) string {
	return "freightctl.mfa.seed.v1\x00" + tenant + "\x00" + partner + "\x00" + actor + "\x00" + enrollment
}

func (k *MFAKey) aead() (cipher.AEAD, error) {
	if k == nil || k.key == nil || len(k.key.Bytes) != 32 {
		return nil, errMFAInput
	}
	block, err := aes.NewCipher(k.key.Bytes)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// NewMFASeed draws a fresh 160-bit seed and returns it sealed for aad.
func (k *MFAKey) NewMFASeed(aad string) ([]byte, error) {
	seed := make([]byte, mfaSeedBytes)
	defer Clear(seed)
	FillRandom(seed)
	return k.seal(seed, aad)
}

func (k *MFAKey) seal(seed []byte, aad string) ([]byte, error) {
	g, err := k.aead()
	if err != nil || len(seed) != mfaSeedBytes {
		return nil, errMFAInput
	}
	nonce := make([]byte, g.NonceSize())
	if _, err = rand.Read(nonce); err != nil {
		return nil, err
	}
	return g.Seal(nonce, nonce, seed, []byte(aad)), nil
}

// OpenMFASeed returns the seed in a protected buffer; the caller closes it.
func (k *MFAKey) OpenMFASeed(sealed []byte, aad string) (*Secret, error) {
	g, err := k.aead()
	if err != nil || len(sealed) != SealedMFASeedBytes {
		return nil, errMFAInput
	}
	seed, err := g.Open(nil, sealed[:g.NonceSize()], sealed[g.NonceSize():], []byte(aad))
	if err != nil || len(seed) != mfaSeedBytes {
		Clear(seed)
		return nil, errors.New("multi-factor seed does not open under this key and enrollment")
	}
	return ProtectBytes(seed), nil
}

// Reseal moves a seed sealed with k for aad to the key to, for the same
// aad, without the seed leaving this package: it opens, seals again with a
// fresh nonce, and clears the plaintext.
func (k *MFAKey) Reseal(sealed []byte, aad string, to *MFAKey) ([]byte, error) {
	if to == nil || to.id == k.id {
		return nil, errMFAInput
	}
	seed, err := k.OpenMFASeed(sealed, aad)
	if err != nil {
		return nil, err
	}
	defer seed.Close()
	return to.seal(seed.Bytes, aad)
}

// totp computes the RFC 6238 code for one 30-second step.
func totp(seed []byte, step int64) []byte {
	var counter [8]byte
	binary.BigEndian.PutUint64(counter[:], uint64(step))
	h := hmac.New(sha1.New, seed)
	_, _ = h.Write(counter[:])
	sum := h.Sum(nil)
	defer Clear(sum)
	offset := sum[len(sum)-1] & 0x0f
	value := binary.BigEndian.Uint32(sum[offset:offset+4]) & 0x7fffffff
	out := make([]byte, totpDigits)
	for i := totpDigits - 1; i >= 0; i-- {
		out[i] = byte('0' + value%10)
		value /= 10
	}
	return out
}

// TOTPStep is the 30-second step number that contains now.
func TOTPStep(now time.Time) int64 { return now.Unix() / TOTPPeriod }

// VerifyTOTP accepts a six-digit code for the current step or one step either
// side (about a minute of clock drift), but only for a step strictly newer
// than lastStep, so a code that already signed someone in cannot be replayed.
// Every candidate is compared in constant time. It returns the matched step.
func VerifyTOTP(seed []byte, code string, now time.Time, lastStep int64) (int64, bool) {
	if len(seed) != mfaSeedBytes || len(code) != totpDigits {
		return 0, false
	}
	for _, c := range []byte(code) {
		if c < '0' || c > '9' {
			return 0, false
		}
	}
	current := TOTPStep(now)
	var matched int64
	found := 0
	for step := current - 1; step <= current+1; step++ {
		want := totp(seed, step)
		equal := subtle.ConstantTimeCompare(want, []byte(code))
		Clear(want)
		if equal == 1 && step > lastStep && found == 0 {
			matched, found = step, 1
		}
	}
	return matched, found == 1
}

var mfaBase32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// MFASecretText is the seed as the base32 text an authenticator app accepts
// when the person types it instead of scanning the otpauth link.
func MFASecretText(seed []byte) *Secret {
	out := make([]byte, mfaBase32.EncodedLen(len(seed)))
	mfaBase32.Encode(out, seed)
	return ProtectBytes(out)
}

// MFAProvisioningURI is the standard otpauth:// link (the content of the QR
// code authenticator apps scan).
func MFAProvisioningURI(seed []byte, issuer, account string) string {
	secret := MFASecretText(seed)
	defer secret.Close()
	label := url.PathEscape(issuer) + ":" + url.PathEscape(account)
	q := url.Values{}
	q.Set("secret", string(secret.Bytes))
	q.Set("issuer", issuer)
	q.Set("algorithm", "SHA1")
	q.Set("digits", "6")
	q.Set("period", "30")
	return "otpauth://totp/" + label + "?" + q.Encode()
}

// MFARecoveryCodes derives the enrollment's ten single-use recovery codes
// from its seed, so a retried enrollment request shows the same codes; only
// their digests are stored. Each carries 80 random bits as XXXX-XXXX-XXXX-XXXX.
func MFARecoveryCodes(seed []byte) []string {
	out := make([]string, 0, RecoveryCodeCount)
	for i := 0; i < RecoveryCodeCount; i++ {
		mac := hmac.New(sha256.New, seed)
		_, _ = mac.Write([]byte{'f', 'r', 'e', 'i', 'g', 'h', 't', 'c', 't', 'l', '.', 'm', 'f', 'a', '.', 'r', 'e', 'c', 'o', 'v', 'e', 'r', 'y', '.', 'v', '1', 0, byte(i)})
		sum := mac.Sum(nil)
		text := mfaBase32.EncodeToString(sum[:10])
		Clear(sum)
		out = append(out, text[0:4]+"-"+text[4:8]+"-"+text[8:12]+"-"+text[12:16])
	}
	return out
}

// MFARecoveryDigest normalizes a typed recovery code (case, dashes and spaces
// ignored) and returns its stored SHA-256 digest; false means it cannot be a
// recovery code at all.
func MFARecoveryDigest(code string) (string, bool) {
	if len(code) > 32 {
		return "", false
	}
	normal := strings.ToUpper(strings.NewReplacer("-", "", " ", "").Replace(code))
	if len(normal) != 16 {
		return "", false
	}
	if _, err := mfaBase32.DecodeString(normal); err != nil {
		return "", false
	}
	return Digest([]byte("freightctl.mfa.recovery.v1\x00" + normal)), true
}

// TOTPCodeForTest computes the code for a step, for tests that play the role
// of the person's authenticator.
func TOTPCodeForTest(seed []byte, step int64) string { return string(totp(seed, step)) }
