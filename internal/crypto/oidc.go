package crypto

import (
	stdcrypto "crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"strings"
)

// ErrJWS covers every reason an ID token signature is not accepted. The
// cause is not reported to the browser.
var ErrJWS = errors.New("ID token signature not accepted")

const (
	maxJWS     = 16 << 10
	maxJWKS    = 64 << 10
	maxJWKKeys = 32
)

type jwk struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Use string `json:"use"`
	Alg string `json:"alg"`
	N   string `json:"n"`
	E   string `json:"e"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

// VerifyJWS checks a compact JWS (an OIDC ID token) against the issuer's
// JWKS and returns its payload. Only RS256 (RSA keys of at least 2048 bits)
// and ES256 (P-256) are accepted; "none", HMAC algorithms, critical headers
// and embedded keys are refused, so a token cannot choose its own trust.
// unknownKey reports a kid missing from this JWKS, so the caller may fetch a
// rotated key set once.
func VerifyJWS(token string, jwks []byte) (payload []byte, unknownKey bool, err error) {
	if len(token) > maxJWS || len(jwks) > maxJWKS {
		return nil, false, ErrJWS
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, false, ErrJWS
	}
	rawHeader, err1 := base64.RawURLEncoding.DecodeString(parts[0])
	payload, err2 := base64.RawURLEncoding.DecodeString(parts[1])
	signature, err3 := base64.RawURLEncoding.DecodeString(parts[2])
	if err1 != nil || err2 != nil || err3 != nil {
		return nil, false, ErrJWS
	}
	var header map[string]json.RawMessage
	if json.Unmarshal(rawHeader, &header) != nil {
		return nil, false, ErrJWS
	}
	for name := range header {
		switch name {
		case "alg", "kid", "typ":
		default: // crit, jwk, jku, x5u, x5c and anything else
			return nil, false, ErrJWS
		}
	}
	var alg, kid string
	if json.Unmarshal(header["alg"], &alg) != nil || (alg != "RS256" && alg != "ES256") {
		return nil, false, ErrJWS
	}
	if raw, ok := header["kid"]; ok && json.Unmarshal(raw, &kid) != nil {
		return nil, false, ErrJWS
	}
	var set struct {
		Keys []jwk `json:"keys"`
	}
	if json.Unmarshal(jwks, &set) != nil || len(set.Keys) > maxJWKKeys {
		return nil, false, ErrJWS
	}
	want := "RSA"
	if alg == "ES256" {
		want = "EC"
	}
	var candidates []jwk
	for _, k := range set.Keys {
		if k.Kty != want || (k.Use != "" && k.Use != "sig") || (k.Alg != "" && k.Alg != alg) {
			continue
		}
		if kid != "" && k.Kid != kid {
			continue
		}
		candidates = append(candidates, k)
	}
	if len(candidates) != 1 {
		// No match, or several keys and no kid to choose between them.
		return nil, kid != "" && len(candidates) == 0, ErrJWS
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	k := candidates[0]
	switch alg {
	case "RS256":
		n, err1 := base64.RawURLEncoding.DecodeString(k.N)
		e, err2 := base64.RawURLEncoding.DecodeString(k.E)
		if err1 != nil || err2 != nil || len(e) == 0 || len(e) > 4 {
			return nil, false, ErrJWS
		}
		key := &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}
		if key.N.BitLen() < 2048 || key.E < 3 || key.E%2 == 0 {
			return nil, false, ErrJWS
		}
		if rsa.VerifyPKCS1v15(key, stdcrypto.SHA256, digest[:], signature) != nil {
			return nil, false, ErrJWS
		}
	case "ES256":
		x, err1 := base64.RawURLEncoding.DecodeString(k.X)
		y, err2 := base64.RawURLEncoding.DecodeString(k.Y)
		if err1 != nil || err2 != nil || k.Crv != "P-256" || len(x) != 32 || len(y) != 32 || len(signature) != 64 {
			return nil, false, ErrJWS
		}
		point := append([]byte{4}, append(x, y...)...)
		key, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), point)
		if err != nil {
			return nil, false, ErrJWS
		}
		r, s := new(big.Int).SetBytes(signature[:32]), new(big.Int).SetBytes(signature[32:])
		if !ecdsa.Verify(key, digest[:], r, s) {
			return nil, false, ErrJWS
		}
	}
	return payload, false, nil
}

// JWSType returns the "typ" header of a compact JWS ("" when it is absent or
// unreadable). Call it only on a token VerifyJWS accepted: the header is
// covered by the signature, so the issuer, not the bearer, chose it. RFC 9068
// access tokens say "at+jwt", which keeps an ID token signed by the same key
// from passing as an access token.
func JWSType(token string) string {
	head, _, ok := strings.Cut(token, ".")
	raw, err := base64.RawURLEncoding.DecodeString(head)
	if !ok || err != nil || len(raw) > maxJWS {
		return ""
	}
	var h struct {
		Typ string `json:"typ"`
	}
	if json.Unmarshal(raw, &h) != nil {
		return ""
	}
	return h.Typ
}

// OIDCLoginSecrets are the per-attempt random values of an authorization
// code login: state (CSRF binding of the callback to this browser), nonce
// (binding of the ID token to this attempt) and the PKCE verifier (binding
// of the code exchange to this server).
type OIDCLoginSecrets struct {
	State, Nonce, Verifier string
}

func randomURLToken() string {
	b := make([]byte, 32)
	FillRandom(b)
	defer Clear(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func NewOIDCLoginSecrets() OIDCLoginSecrets {
	return OIDCLoginSecrets{State: randomURLToken(), Nonce: randomURLToken(), Verifier: randomURLToken()}
}

// PKCEChallenge is the S256 code challenge for a verifier (RFC 7636).
func PKCEChallenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// EqualString compares two strings in time independent of where they differ.
func EqualString(a, b string) bool {
	return len(a) == len(b) && subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// CookieSealer encrypts and authenticates short-lived login state kept in a
// browser cookie, so the server stores nothing per attempt and the browser
// can neither read nor alter the nonce and PKCE verifier.
type CookieSealer struct{ aead cipher.AEAD }

// NewCookieSealer derives an AES-256-GCM key from a protected secret of at
// least 32 bytes, separated by purpose.
func NewCookieSealer(secret []byte, purpose string) (*CookieSealer, error) {
	if len(secret) < 32 || purpose == "" {
		return nil, errors.New("cookie sealing secret too short")
	}
	h := sha256.New()
	h.Write([]byte("freightctl.cookie-seal.v1\x00" + purpose + "\x00"))
	h.Write(secret)
	key := h.Sum(nil)
	defer Clear(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &CookieSealer{aead: aead}, nil
}

func (c *CookieSealer) Seal(plaintext []byte, binding string) string {
	nonce := make([]byte, c.aead.NonceSize())
	FillRandom(nonce)
	return base64.RawURLEncoding.EncodeToString(c.aead.Seal(nonce, nonce, plaintext, []byte(binding)))
}

func (c *CookieSealer) Open(sealed, binding string) ([]byte, error) {
	raw, err := base64.RawURLEncoding.DecodeString(sealed)
	if err != nil || len(raw) < c.aead.NonceSize()+c.aead.Overhead() || len(raw) > 4096 {
		return nil, errors.New("sealed cookie not accepted")
	}
	plain, err := c.aead.Open(nil, raw[:c.aead.NonceSize()], raw[c.aead.NonceSize():], []byte(binding))
	if err != nil {
		return nil, errors.New("sealed cookie not accepted")
	}
	return plain, nil
}
