package crypto

import (
	stdcrypto "crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"strings"
	"testing"
)

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func signRS256(t *testing.T, key *rsa.PrivateKey, header, payload string) string {
	t.Helper()
	input := b64([]byte(header)) + "." + b64([]byte(payload))
	sum := sha256.Sum256([]byte(input))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, stdcrypto.SHA256, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return input + "." + b64(sig)
}

func rsaJWKS(keys map[string]*rsa.PublicKey) []byte {
	var list []map[string]string
	for kid, k := range keys {
		list = append(list, map[string]string{"kty": "RSA", "kid": kid, "use": "sig", "alg": "RS256", "n": b64(k.N.Bytes()), "e": b64(big.NewInt(int64(k.E)).Bytes())})
	}
	b, _ := json.Marshal(map[string]any{"keys": list})
	return b
}

func TestVerifyJWSAcceptsOnlyTheIssuersKeyAndAlgorithm(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	other, _ := rsa.GenerateKey(rand.Reader, 2048)
	jwks := rsaJWKS(map[string]*rsa.PublicKey{"k1": &key.PublicKey})
	payload := `{"iss":"https://idp.example","sub":"ana"}`
	good := signRS256(t, key, `{"alg":"RS256","kid":"k1"}`, payload)
	if got, _, err := VerifyJWS(good, jwks); err != nil || string(got) != payload {
		t.Fatalf("valid token: %v", err)
	}
	parts := strings.Split(good, ".")
	tampered := parts[0] + "." + b64([]byte(`{"iss":"https://idp.example","sub":"root"}`)) + "." + parts[2]
	for name, token := range map[string]string{
		"tampered payload": tampered,
		"other key":        signRS256(t, other, `{"alg":"RS256","kid":"k1"}`, payload),
		"alg none":         b64([]byte(`{"alg":"none"}`)) + "." + b64([]byte(payload)) + ".",
		"HS256":            b64([]byte(`{"alg":"HS256","kid":"k1"}`)) + "." + b64([]byte(payload)) + "." + b64([]byte("mac")),
		"embedded jwk":     signRS256(t, key, `{"alg":"RS256","kid":"k1","jwk":{}}`, payload),
		"crit":             signRS256(t, key, `{"alg":"RS256","kid":"k1","crit":["exp"]}`, payload),
		"two parts":        parts[0] + "." + parts[1],
	} {
		if _, _, err := VerifyJWS(token, jwks); err != ErrJWS {
			t.Errorf("%s accepted", name)
		}
	}
	if _, unknown, err := VerifyJWS(signRS256(t, key, `{"alg":"RS256","kid":"rotated"}`, payload), jwks); err != ErrJWS || !unknown {
		t.Fatal("an unknown kid must ask for a refreshed key set")
	}
	small, _ := rsa.GenerateKey(rand.Reader, 1024)
	if _, _, err := VerifyJWS(signRS256(t, small, `{"alg":"RS256","kid":"s"}`, payload), rsaJWKS(map[string]*rsa.PublicKey{"s": &small.PublicKey})); err != ErrJWS {
		t.Fatal("1024-bit RSA accepted")
	}
	two := rsaJWKS(map[string]*rsa.PublicKey{"a": &key.PublicKey, "b": &other.PublicKey})
	if _, _, err := VerifyJWS(signRS256(t, key, `{"alg":"RS256"}`, payload), two); err != ErrJWS {
		t.Fatal("no kid with two keys must not guess")
	}
}

func TestVerifyJWSES256(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	raw, _ := key.PublicKey.Bytes()
	jwks, _ := json.Marshal(map[string]any{"keys": []map[string]string{{"kty": "EC", "crv": "P-256", "kid": "e1", "x": b64(raw[1:33]), "y": b64(raw[33:])}}})
	input := b64([]byte(`{"alg":"ES256","kid":"e1"}`)) + "." + b64([]byte(`{"sub":"x"}`))
	sum := sha256.Sum256([]byte(input))
	r, s, _ := ecdsa.Sign(rand.Reader, key, sum[:])
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	if _, _, err := VerifyJWS(input+"."+b64(sig), jwks); err != nil {
		t.Fatal(err)
	}
	sig[10] ^= 1
	if _, _, err := VerifyJWS(input+"."+b64(sig), jwks); err != ErrJWS {
		t.Fatal("altered ES256 signature accepted")
	}
}

func TestPKCEAndSealedCookie(t *testing.T) {
	// RFC 7636 appendix B.
	if PKCEChallenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk") != "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM" {
		t.Fatal("PKCE S256 differs from RFC 7636")
	}
	s := NewOIDCLoginSecrets()
	if len(s.State) != 43 || s.State == s.Nonce || s.Nonce == s.Verifier {
		t.Fatal("login secrets")
	}
	sealer, err := NewCookieSealer([]byte(strings.Repeat("k", 64)), "oidc-login")
	if err != nil {
		t.Fatal(err)
	}
	sealed := sealer.Seal([]byte("secret state"), "tenant/partner")
	if got, err := sealer.Open(sealed, "tenant/partner"); err != nil || string(got) != "secret state" {
		t.Fatal("open", err)
	}
	if _, err := sealer.Open(sealed, "other/partner"); err == nil {
		t.Fatal("cookie opened under another binding")
	}
	other, _ := NewCookieSealer([]byte(strings.Repeat("k", 64)), "other-purpose")
	if _, err := other.Open(sealed, "tenant/partner"); err == nil {
		t.Fatal("cookie opened for another purpose")
	}
	raw, _ := base64.RawURLEncoding.DecodeString(sealed)
	raw[len(raw)-1] ^= 1
	if _, err := sealer.Open(b64(raw), "tenant/partner"); err == nil {
		t.Fatal("altered cookie accepted")
	}
	if !EqualString("abc", "abc") || EqualString("abc", "abd") || EqualString("abc", "ab") {
		t.Fatal("EqualString")
	}
}

func TestJWSTypeReadsTheSignedHeader(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	jwks := rsaJWKS(map[string]*rsa.PublicKey{"k1": &key.PublicKey})
	access := signRS256(t, key, `{"alg":"RS256","kid":"k1","typ":"at+jwt"}`, `{"sub":"agent"}`)
	if _, _, err := VerifyJWS(access, jwks); err != nil || JWSType(access) != "at+jwt" {
		t.Fatal("access token type", err, JWSType(access))
	}
	if got := JWSType(signRS256(t, key, `{"alg":"RS256","kid":"k1"}`, `{"sub":"x"}`)); got != "" {
		t.Fatal("absent typ must read as empty, got", got)
	}
	// Changing the header to claim at+jwt breaks the signature: the
	// issuer, not the bearer, decides what kind of token it is.
	parts := strings.Split(signRS256(t, key, `{"alg":"RS256","kid":"k1","typ":"JWT"}`, `{"sub":"x"}`), ".")
	forged := b64([]byte(`{"alg":"RS256","kid":"k1","typ":"at+jwt"}`)) + "." + parts[1] + "." + parts[2]
	if _, _, err := VerifyJWS(forged, jwks); err != ErrJWS {
		t.Fatal("a rewritten typ header must fail verification")
	}
	for _, bad := range []string{"", "no-dots", "!!!.x.y", b64([]byte(`{"typ":1}`)) + ".x.y"} {
		if JWSType(bad) != "" {
			t.Fatal("unreadable header must read as empty:", bad)
		}
	}
}
