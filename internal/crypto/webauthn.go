package crypto

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"unicode/utf8"
)

// WebAuthn (passkeys and security keys), relying-party side, for exactly one
// relying party ID and origin.
//
// ELI5: the person's device keeps a private key it never shows anyone;
// freightctl keeps only the matching public key. To sign in, freightctl
// sends a fresh random challenge. The device signs that challenge together
// with what it saw -- this site's name, and whether the person touched it or
// unlocked it -- and freightctl checks the signature and every one of those
// fields before it believes anything.
//
// Only attestation "none" is accepted at registration: freightctl learns the
// public key but makes no claim about the authenticator's make. Keys are
// ES256 (P-256), RS256 (2048 bits or more) or Ed25519.

const (
	// WebAuthnChallengeBytes is the size of every challenge: 256 random bits.
	WebAuthnChallengeBytes = 32
	// WebAuthnMaxCredentialID bounds a credential ID (WebAuthn level 3 caps
	// it at 1023 bytes).
	WebAuthnMaxCredentialID = 1023
	webauthnMaxObject       = 16 << 10
	webauthnMaxClientData   = 4 << 10
	cborMaxDepth            = 8
	cborMaxItems            = 512

	webauthnFlagUP = 0x01
	webauthnFlagUV = 0x04
	webauthnFlagBE = 0x08
	webauthnFlagBS = 0x10
	webauthnFlagAT = 0x40
	webauthnFlagED = 0x80

	// COSE algorithms freightctl verifies.
	COSEAlgES256 = -7
	COSEAlgEdDSA = -8
	COSEAlgRS256 = -257
)

var (
	// ErrWebAuthn is any malformed, mismatched or unverifiable response.
	ErrWebAuthn = errors.New("WebAuthn response not accepted")
	// ErrWebAuthnCounter is a signature counter that did not move forward:
	// the sign that the authenticator may have been cloned.
	ErrWebAuthnCounter = errors.New("WebAuthn signature counter did not advance")
)

// WebAuthnCredential is what freightctl keeps for one registered
// authenticator. PublicKey is the COSE_Key exactly as registered.
type WebAuthnCredential struct {
	ID             []byte
	PublicKey      []byte
	Algorithm      int
	SignCount      uint32
	AAGUID         [16]byte
	UserVerified   bool
	BackupEligible bool
}

// WebAuthnCheck is what a response must match: the exact challenge
// freightctl issued, the exact origin of the page and the relying party ID.
type WebAuthnCheck struct {
	Challenge               []byte
	Origin                  string
	RPID                    string
	RequireUserVerification bool
}

// NewWebAuthnChallenge returns 256 fresh random bits.
func NewWebAuthnChallenge() ([]byte, error) {
	b := make([]byte, WebAuthnChallengeBytes)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		return nil, err
	}
	return b, nil
}

// VerifyWebAuthnRegistration checks a navigator.credentials.create() answer
// (attestation "none") against c and returns the credential to keep.
func VerifyWebAuthnRegistration(attestationObject, clientDataJSON []byte, c WebAuthnCheck) (*WebAuthnCredential, error) {
	if err := checkClientData(clientDataJSON, "webauthn.create", c); err != nil {
		return nil, err
	}
	if len(attestationObject) == 0 || len(attestationObject) > webauthnMaxObject {
		return nil, ErrWebAuthn
	}
	v, n, err := decodeCBOR(attestationObject)
	if err != nil || n != len(attestationObject) {
		return nil, ErrWebAuthn
	}
	m, ok := v.(cborMap)
	if !ok || len(m) != 3 {
		return nil, ErrWebAuthn
	}
	format, ok1 := m.text("fmt")
	statement, ok2 := m.get("attStmt").(cborMap)
	authData, ok3 := m.get("authData").([]byte)
	if !ok1 || !ok2 || !ok3 || format != "none" || len(statement) != 0 {
		return nil, ErrWebAuthn
	}
	ad, err := parseAuthenticatorData(authData, c, true)
	if err != nil {
		return nil, err
	}
	return &WebAuthnCredential{ID: ad.credentialID, PublicKey: ad.publicKey, Algorithm: ad.algorithm, SignCount: ad.signCount, AAGUID: ad.aaguid,
		UserVerified: ad.flags&webauthnFlagUV != 0, BackupEligible: ad.flags&webauthnFlagBE != 0}, nil
}

// VerifyWebAuthnAssertion checks a navigator.credentials.get() answer for
// cred against c and returns the new signature counter to store. A counter
// that does not advance, once either side has counted, is refused
// (ErrWebAuthnCounter); an authenticator that always reports zero is fine.
func VerifyWebAuthnAssertion(cred *WebAuthnCredential, authenticatorData, clientDataJSON, signature []byte, c WebAuthnCheck) (uint32, error) {
	if cred == nil || len(signature) == 0 || len(signature) > 1024 {
		return 0, ErrWebAuthn
	}
	if err := checkClientData(clientDataJSON, "webauthn.get", c); err != nil {
		return 0, err
	}
	ad, err := parseAuthenticatorData(authenticatorData, c, false)
	if err != nil {
		return 0, err
	}
	if ad.flags&webauthnFlagBE != 0 != cred.BackupEligible {
		// Backup eligibility is fixed when the credential is made.
		return 0, ErrWebAuthn
	}
	key, alg, err := parseCOSEKey(cred.PublicKey)
	if err != nil || alg != cred.Algorithm {
		return 0, ErrWebAuthn
	}
	clientHash := sha256.Sum256(clientDataJSON)
	signed := append(append([]byte{}, authenticatorData...), clientHash[:]...)
	if !verifyCOSE(key, alg, signed, signature) {
		return 0, ErrWebAuthn
	}
	if (cred.SignCount != 0 || ad.signCount != 0) && ad.signCount <= cred.SignCount {
		return 0, ErrWebAuthnCounter
	}
	return ad.signCount, nil
}

// checkClientData applies WebAuthn's client data rules: one JSON object
// without duplicate keys, the expected type, the exact challenge (compared
// in constant time), the exact origin, and no cross-origin use.
func checkClientData(raw []byte, kind string, c WebAuthnCheck) error {
	if len(raw) == 0 || len(raw) > webauthnMaxClientData || !utf8.Valid(raw) || len(c.Challenge) != WebAuthnChallengeBytes || c.Origin == "" || c.RPID == "" {
		return ErrWebAuthn
	}
	if duplicateTopLevelKeys(raw) {
		return ErrWebAuthn
	}
	var cd struct {
		Type        string           `json:"type"`
		Challenge   string           `json:"challenge"`
		Origin      string           `json:"origin"`
		CrossOrigin *bool            `json:"crossOrigin"`
		TopOrigin   *json.RawMessage `json:"topOrigin"`
	}
	if json.Unmarshal(raw, &cd) != nil || cd.Type != kind || cd.Origin != c.Origin || cd.TopOrigin != nil || (cd.CrossOrigin != nil && *cd.CrossOrigin) {
		return ErrWebAuthn
	}
	got, err := base64.RawURLEncoding.DecodeString(cd.Challenge)
	if err != nil || subtle.ConstantTimeCompare(got, c.Challenge) != 1 {
		return ErrWebAuthn
	}
	return nil
}

// duplicateTopLevelKeys reports whether a JSON object names a key twice;
// encoding/json would silently keep the last.
func duplicateTopLevelKeys(raw []byte) bool {
	d := json.NewDecoder(bytes.NewReader(raw))
	if t, err := d.Token(); err != nil || t != json.Delim('{') {
		return true
	}
	seen := map[string]bool{}
	for d.More() {
		t, err := d.Token()
		key, ok := t.(string)
		if err != nil || !ok || seen[key] {
			return true
		}
		seen[key] = true
		var skip json.RawMessage
		if d.Decode(&skip) != nil {
			return true
		}
	}
	t, err := d.Token()
	return err != nil || t != json.Delim('}')
}

type authenticatorData struct {
	flags        byte
	signCount    uint32
	aaguid       [16]byte
	credentialID []byte
	publicKey    []byte
	algorithm    int
}

// parseAuthenticatorData reads rpIdHash, flags and counter, then (for a
// registration) the attested credential data, then optional extensions,
// and refuses anything left over.
func parseAuthenticatorData(raw []byte, c WebAuthnCheck, registration bool) (*authenticatorData, error) {
	if len(raw) < 37 || len(raw) > webauthnMaxObject {
		return nil, ErrWebAuthn
	}
	rp := sha256.Sum256([]byte(c.RPID))
	if subtle.ConstantTimeCompare(raw[:32], rp[:]) != 1 {
		return nil, ErrWebAuthn
	}
	ad := &authenticatorData{flags: raw[32], signCount: binary.BigEndian.Uint32(raw[33:37])}
	if ad.flags&webauthnFlagUP == 0 || (c.RequireUserVerification && ad.flags&webauthnFlagUV == 0) ||
		(ad.flags&webauthnFlagBS != 0 && ad.flags&webauthnFlagBE == 0) || (ad.flags&webauthnFlagAT != 0) != registration {
		return nil, ErrWebAuthn
	}
	rest := raw[37:]
	if registration {
		if len(rest) < 18 {
			return nil, ErrWebAuthn
		}
		copy(ad.aaguid[:], rest[:16])
		idLen := int(binary.BigEndian.Uint16(rest[16:18]))
		rest = rest[18:]
		if idLen == 0 || idLen > WebAuthnMaxCredentialID || len(rest) < idLen {
			return nil, ErrWebAuthn
		}
		ad.credentialID = append([]byte{}, rest[:idLen]...)
		rest = rest[idLen:]
		_, n, err := decodeCBOR(rest)
		if err != nil {
			return nil, ErrWebAuthn
		}
		ad.publicKey = append([]byte{}, rest[:n]...)
		if _, ad.algorithm, err = parseCOSEKey(ad.publicKey); err != nil {
			return nil, ErrWebAuthn
		}
		rest = rest[n:]
	}
	if ad.flags&webauthnFlagED != 0 {
		v, n, err := decodeCBOR(rest)
		if _, ok := v.(cborMap); err != nil || !ok {
			return nil, ErrWebAuthn
		}
		rest = rest[n:]
	}
	if len(rest) != 0 {
		return nil, ErrWebAuthn
	}
	return ad, nil
}

// parseCOSEKey reads one of the three key types freightctl verifies.
func parseCOSEKey(raw []byte) (crypto.PublicKey, int, error) {
	v, n, err := decodeCBOR(raw)
	if err != nil || n != len(raw) {
		return nil, 0, ErrWebAuthn
	}
	m, ok := v.(cborMap)
	if !ok {
		return nil, 0, ErrWebAuthn
	}
	kty, ok1 := m.integer(1)
	alg, ok2 := m.integer(3)
	if !ok1 || !ok2 {
		return nil, 0, ErrWebAuthn
	}
	switch {
	case kty == 2 && alg == COSEAlgES256:
		crv, ok := m.integer(-1)
		x, okx := m.get(int64(-2)).([]byte)
		y, oky := m.get(int64(-3)).([]byte)
		if !ok || crv != 1 || !okx || !oky || len(x) != 32 || len(y) != 32 || len(m) != 5 {
			return nil, 0, ErrWebAuthn
		}
		pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append(append([]byte{4}, x...), y...))
		if err != nil {
			return nil, 0, ErrWebAuthn
		}
		return pub, COSEAlgES256, nil
	case kty == 3 && alg == COSEAlgRS256:
		nb, okn := m.get(int64(-1)).([]byte)
		eb, oke := m.get(int64(-2)).([]byte)
		if !okn || !oke || len(m) != 4 || len(eb) == 0 || len(eb) > 4 || len(nb) < 256 || len(nb) > 1024 || nb[0] == 0 || eb[0] == 0 {
			return nil, 0, ErrWebAuthn
		}
		e := int(new(big.Int).SetBytes(eb).Int64())
		if e < 3 || e%2 == 0 {
			return nil, 0, ErrWebAuthn
		}
		pub := &rsa.PublicKey{N: new(big.Int).SetBytes(nb), E: e}
		if pub.N.BitLen() < 2048 {
			return nil, 0, ErrWebAuthn
		}
		return pub, COSEAlgRS256, nil
	case kty == 1 && alg == COSEAlgEdDSA:
		crv, ok := m.integer(-1)
		x, okx := m.get(int64(-2)).([]byte)
		if !ok || crv != 6 || !okx || len(x) != ed25519.PublicKeySize || len(m) != 4 {
			return nil, 0, ErrWebAuthn
		}
		return ed25519.PublicKey(append([]byte{}, x...)), COSEAlgEdDSA, nil
	}
	return nil, 0, ErrWebAuthn
}

func verifyCOSE(key crypto.PublicKey, alg int, signed, signature []byte) bool {
	switch alg {
	case COSEAlgES256:
		pub, ok := key.(*ecdsa.PublicKey)
		digest := sha256.Sum256(signed)
		return ok && ecdsa.VerifyASN1(pub, digest[:], signature)
	case COSEAlgRS256:
		pub, ok := key.(*rsa.PublicKey)
		digest := sha256.Sum256(signed)
		return ok && rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest[:], signature) == nil
	case COSEAlgEdDSA:
		pub, ok := key.(ed25519.PublicKey)
		return ok && len(signature) == ed25519.SignatureSize && ed25519.Verify(pub, signed, signature)
	}
	return false
}

// cborMap is a decoded CBOR map: keys are int64 or string, never repeated.
type cborMap []cborPair

type cborPair struct {
	key   any
	value any
}

func (m cborMap) get(key any) any {
	for _, p := range m {
		if p.key == key {
			return p.value
		}
	}
	return nil
}

func (m cborMap) text(key string) (string, bool) {
	s, ok := m.get(key).(string)
	return s, ok
}

func (m cborMap) integer(key int64) (int64, bool) {
	i, ok := m.get(key).(int64)
	return i, ok
}

// decodeCBOR reads exactly one CBOR data item from the front of b and
// returns it with the number of bytes it took. It is the strict subset
// WebAuthn needs: unsigned and negative integers, byte and text strings,
// arrays, maps with integer or text keys (none repeated), and false, true
// and null -- definite lengths only, at most 8 levels and 512 items.
func decodeCBOR(b []byte) (any, int, error) {
	items := 0
	return cborItem(b, 0, &items)
}

func cborItem(b []byte, depth int, items *int) (any, int, error) {
	*items++
	if depth > cborMaxDepth || *items > cborMaxItems || len(b) == 0 {
		return nil, 0, ErrWebAuthn
	}
	major, info := b[0]>>5, b[0]&0x1f
	arg, n, err := cborArgument(b, info)
	if err != nil {
		return nil, 0, err
	}
	switch major {
	case 0:
		if arg > 1<<63-1 {
			return nil, 0, ErrWebAuthn
		}
		return int64(arg), n, nil
	case 1:
		if arg > 1<<63-1 {
			return nil, 0, ErrWebAuthn
		}
		return -1 - int64(arg), n, nil
	case 2, 3:
		if arg > uint64(len(b)-n) {
			return nil, 0, ErrWebAuthn
		}
		end := n + int(arg)
		if major == 3 {
			if !utf8.Valid(b[n:end]) {
				return nil, 0, ErrWebAuthn
			}
			return string(b[n:end]), end, nil
		}
		return append([]byte{}, b[n:end]...), end, nil
	case 4:
		if arg > cborMaxItems {
			return nil, 0, ErrWebAuthn
		}
		out := make([]any, 0, arg)
		for i := uint64(0); i < arg; i++ {
			v, used, err := cborItem(b[n:], depth+1, items)
			if err != nil {
				return nil, 0, err
			}
			out = append(out, v)
			n += used
		}
		return out, n, nil
	case 5:
		if arg > cborMaxItems {
			return nil, 0, ErrWebAuthn
		}
		out := make(cborMap, 0, arg)
		for i := uint64(0); i < arg; i++ {
			k, used, err := cborItem(b[n:], depth+1, items)
			if err != nil {
				return nil, 0, err
			}
			n += used
			switch k.(type) {
			case int64, string:
			default:
				return nil, 0, ErrWebAuthn
			}
			if out.get(k) != nil {
				return nil, 0, ErrWebAuthn
			}
			v, used, err := cborItem(b[n:], depth+1, items)
			if err != nil || v == nil {
				// A null value would be indistinguishable from an absent
				// key; nothing WebAuthn sends needs one.
				return nil, 0, ErrWebAuthn
			}
			out = append(out, cborPair{key: k, value: v})
			n += used
		}
		return out, n, nil
	case 7:
		switch info {
		case 20:
			return false, 1, nil
		case 21:
			return true, 1, nil
		case 22:
			return nil, 1, nil
		}
	}
	// Tags, floats, undefined and other simple values.
	return nil, 0, ErrWebAuthn
}

// cborArgument reads the argument that follows an initial byte; lengths
// 28 to 31 (reserved and indefinite) are refused.
func cborArgument(b []byte, info byte) (uint64, int, error) {
	switch {
	case info < 24:
		return uint64(info), 1, nil
	case info == 24 && len(b) >= 2:
		return uint64(b[1]), 2, nil
	case info == 25 && len(b) >= 3:
		return uint64(binary.BigEndian.Uint16(b[1:3])), 3, nil
	case info == 26 && len(b) >= 5:
		return uint64(binary.BigEndian.Uint32(b[1:5])), 5, nil
	case info == 27 && len(b) >= 9:
		return binary.BigEndian.Uint64(b[1:9]), 9, nil
	}
	return 0, 0, ErrWebAuthn
}
