package crypto

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"strings"
	"testing"
)

// A tiny CBOR encoder for the tests: maps keep the given order.
type cborTestMap []cborPair

func cborHead(major byte, n uint64) []byte {
	switch {
	case n < 24:
		return []byte{major<<5 | byte(n)}
	case n < 1<<8:
		return []byte{major<<5 | 24, byte(n)}
	case n < 1<<16:
		return binary.BigEndian.AppendUint16([]byte{major<<5 | 25}, uint16(n))
	default:
		return binary.BigEndian.AppendUint32([]byte{major<<5 | 26}, uint32(n))
	}
}

func cborEnc(v any) []byte {
	switch x := v.(type) {
	case int:
		if x >= 0 {
			return cborHead(0, uint64(x))
		}
		return cborHead(1, uint64(-1-x))
	case []byte:
		return append(cborHead(2, uint64(len(x))), x...)
	case string:
		return append(cborHead(3, uint64(len(x))), x...)
	case bool:
		if x {
			return []byte{0xf5}
		}
		return []byte{0xf4}
	case cborTestMap:
		out := cborHead(5, uint64(len(x)))
		for _, p := range x {
			out = append(append(out, cborEnc(p.key)...), cborEnc(p.value)...)
		}
		return out
	}
	panic("cborEnc")
}

const (
	testRPID   = "files.example.test"
	testOrigin = "https://files.example.test"
)

type testAuthenticator struct {
	alg  int
	sign func(data []byte) []byte
	cose []byte
	id   []byte
}

func newTestAuthenticator(t *testing.T, alg int) *testAuthenticator {
	t.Helper()
	a := &testAuthenticator{alg: alg, id: []byte("credential-" + string(rune('A'+alg%26)))}
	switch alg {
	case COSEAlgES256:
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := key.PublicKey.Bytes()
		if err != nil {
			t.Fatal(err)
		}
		a.cose = cborEnc(cborTestMap{{1, 2}, {3, -7}, {-1, 1}, {-2, raw[1:33]}, {-3, raw[33:65]}})
		a.sign = func(data []byte) []byte {
			d := sha256.Sum256(data)
			sig, err := ecdsa.SignASN1(rand.Reader, key, d[:])
			if err != nil {
				t.Fatal(err)
			}
			return sig
		}
	case COSEAlgRS256:
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		a.cose = cborEnc(cborTestMap{{1, 3}, {3, -257}, {-1, key.N.Bytes()}, {-2, []byte{1, 0, 1}}})
		a.sign = func(data []byte) []byte {
			d := sha256.Sum256(data)
			sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, d[:])
			if err != nil {
				t.Fatal(err)
			}
			return sig
		}
	case COSEAlgEdDSA:
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		a.cose = cborEnc(cborTestMap{{1, 1}, {3, -8}, {-1, 6}, {-2, []byte(pub)}})
		a.sign = func(data []byte) []byte { return ed25519.Sign(priv, data) }
	}
	return a
}

func clientData(kind string, challenge []byte, extra string) []byte {
	return []byte(`{"type":"` + kind + `","challenge":"` + base64.RawURLEncoding.EncodeToString(challenge) + `","origin":"` + testOrigin + `"` + extra + `}`)
}

func authData(rpID string, flags byte, counter uint32, attested []byte) []byte {
	rp := sha256.Sum256([]byte(rpID))
	out := append(rp[:], flags)
	out = binary.BigEndian.AppendUint32(out, counter)
	return append(out, attested...)
}

func (a *testAuthenticator) attested() []byte {
	out := make([]byte, 16)
	out = binary.BigEndian.AppendUint16(out, uint16(len(a.id)))
	out = append(out, a.id...)
	return append(out, a.cose...)
}

func attestation(fmtName string, statement cborTestMap, ad []byte) []byte {
	return cborEnc(cborTestMap{{"fmt", fmtName}, {"attStmt", statement}, {"authData", ad}})
}

func TestWebAuthnRegistersAndVerifiesEachKeyType(t *testing.T) {
	for _, alg := range []int{COSEAlgES256, COSEAlgRS256, COSEAlgEdDSA} {
		a := newTestAuthenticator(t, alg)
		challenge, err := NewWebAuthnChallenge()
		if err != nil {
			t.Fatal(err)
		}
		check := WebAuthnCheck{Challenge: challenge, Origin: testOrigin, RPID: testRPID, RequireUserVerification: true}
		obj := attestation("none", cborTestMap{}, authData(testRPID, webauthnFlagUP|webauthnFlagUV|webauthnFlagAT, 0, a.attested()))
		cred, err := VerifyWebAuthnRegistration(obj, clientData("webauthn.create", challenge, `,"crossOrigin":false`), check)
		if err != nil || string(cred.ID) != string(a.id) || cred.Algorithm != alg || cred.SignCount != 0 || !cred.UserVerified || cred.BackupEligible {
			t.Fatalf("alg %d registration: %+v %v", alg, cred, err)
		}
		// Sign in: a counter of zero is fine while both sides are at zero.
		get, _ := NewWebAuthnChallenge()
		check.Challenge = get
		assert := func(flags byte, counter uint32) ([]byte, []byte, []byte) {
			ad := authData(testRPID, flags, counter, nil)
			cd := clientData("webauthn.get", get, "")
			h := sha256.Sum256(cd)
			return ad, cd, a.sign(append(append([]byte{}, ad...), h[:]...))
		}
		ad, cd, sig := assert(webauthnFlagUP|webauthnFlagUV, 0)
		if n, err := VerifyWebAuthnAssertion(cred, ad, cd, sig, check); err != nil || n != 0 {
			t.Fatalf("alg %d assertion at zero: %d %v", alg, n, err)
		}
		ad, cd, sig = assert(webauthnFlagUP|webauthnFlagUV, 7)
		n, err := VerifyWebAuthnAssertion(cred, ad, cd, sig, check)
		if err != nil || n != 7 {
			t.Fatalf("alg %d assertion at seven: %d %v", alg, n, err)
		}
		cred.SignCount = n
		// The same counter again looks like a cloned authenticator.
		if _, err = VerifyWebAuthnAssertion(cred, ad, cd, sig, check); !errors.Is(err, ErrWebAuthnCounter) {
			t.Fatalf("alg %d repeated counter: %v", alg, err)
		}
		// A changed byte breaks the signature.
		bad := append([]byte{}, sig...)
		bad[len(bad)/2] ^= 1
		if _, err = VerifyWebAuthnAssertion(&WebAuthnCredential{ID: cred.ID, PublicKey: cred.PublicKey, Algorithm: alg}, ad, cd, bad, check); !errors.Is(err, ErrWebAuthn) {
			t.Fatalf("alg %d tampered signature: %v", alg, err)
		}
	}
}

func TestWebAuthnRefusesEachDefect(t *testing.T) {
	a := newTestAuthenticator(t, COSEAlgES256)
	challenge, _ := NewWebAuthnChallenge()
	check := WebAuthnCheck{Challenge: challenge, Origin: testOrigin, RPID: testRPID}
	good := authData(testRPID, webauthnFlagUP|webauthnFlagAT, 0, a.attested())
	cd := clientData("webauthn.create", challenge, "")
	if _, err := VerifyWebAuthnRegistration(attestation("none", cborTestMap{}, good), cd, check); err != nil {
		t.Fatal("control registration", err)
	}
	other, _ := NewWebAuthnChallenge()
	es384 := cborEnc(cborTestMap{{1, 2}, {3, -35}, {-1, 2}, {-2, make([]byte, 48)}, {-3, make([]byte, 48)}})
	offCurve := cborEnc(cborTestMap{{1, 2}, {3, -7}, {-1, 1}, {-2, make([]byte, 32)}, {-3, make([]byte, 32)}})
	smallRSA, _ := rsa.GenerateKey(rand.Reader, 1024)
	weakRSA := cborEnc(cborTestMap{{1, 3}, {3, -257}, {-1, smallRSA.N.Bytes()}, {-2, []byte{1, 0, 1}}})
	withKey := func(cose []byte) []byte {
		out := binary.BigEndian.AppendUint16(make([]byte, 16), uint16(len(a.id)))
		return append(append(out, a.id...), cose...)
	}
	longID := append(binary.BigEndian.AppendUint16(make([]byte, 16), 1024), append(make([]byte, 1024), a.cose...)...)
	refused := map[string]struct {
		obj, cd []byte
		check   WebAuthnCheck
	}{
		"another challenge":            {attestation("none", cborTestMap{}, good), clientData("webauthn.create", other, ""), check},
		"another origin":               {attestation("none", cborTestMap{}, good), []byte(strings.Replace(string(cd), testOrigin, "https://evil.example.test", 1)), check},
		"a sign-in answer":             {attestation("none", cborTestMap{}, good), clientData("webauthn.get", challenge, ""), check},
		"cross-origin":                 {attestation("none", cborTestMap{}, good), clientData("webauthn.create", challenge, `,"crossOrigin":true`), check},
		"a top origin":                 {attestation("none", cborTestMap{}, good), clientData("webauthn.create", challenge, `,"topOrigin":"https://x.example.test"`), check},
		"a repeated client data key":   {attestation("none", cborTestMap{}, good), clientData("webauthn.create", challenge, `,"origin":"`+testOrigin+`"`), check},
		"another relying party":        {attestation("none", cborTestMap{}, authData("evil.example.test", webauthnFlagUP|webauthnFlagAT, 0, a.attested())), cd, check},
		"no user presence":             {attestation("none", cborTestMap{}, authData(testRPID, webauthnFlagAT, 0, a.attested())), cd, check},
		"no user verification":         {attestation("none", cborTestMap{}, good), cd, WebAuthnCheck{Challenge: challenge, Origin: testOrigin, RPID: testRPID, RequireUserVerification: true}},
		"no attested credential":       {attestation("none", cborTestMap{}, authData(testRPID, webauthnFlagUP, 0, nil)), cd, check},
		"a backed-up key not eligible": {attestation("none", cborTestMap{}, authData(testRPID, webauthnFlagUP|webauthnFlagAT|webauthnFlagBS, 0, a.attested())), cd, check},
		"trailing bytes":               {attestation("none", cborTestMap{}, append(append([]byte{}, good...), 0)), cd, check},
		"packed attestation":           {attestation("packed", cborTestMap{}, good), cd, check},
		"a statement under none":       {attestation("none", cborTestMap{{"alg", -7}}, good), cd, check},
		"a credential ID over 1023":    {attestation("none", cborTestMap{}, authData(testRPID, webauthnFlagUP|webauthnFlagAT, 0, longID)), cd, check},
		"an ES384 key":                 {attestation("none", cborTestMap{}, authData(testRPID, webauthnFlagUP|webauthnFlagAT, 0, withKey(es384))), cd, check},
		"a point off the curve":        {attestation("none", cborTestMap{}, authData(testRPID, webauthnFlagUP|webauthnFlagAT, 0, withKey(offCurve))), cd, check},
		"a 1024-bit RSA key":           {attestation("none", cborTestMap{}, authData(testRPID, webauthnFlagUP|webauthnFlagAT, 0, withKey(weakRSA))), cd, check},
		"an indefinite-length object":  {append([]byte{0xbf}, attestation("none", cborTestMap{}, good)[1:]...), cd, check},
		"a tagged object":              {append([]byte{0xd8, 0x18}, attestation("none", cborTestMap{}, good)...), cd, check},
		"a repeated CBOR key":          {cborEnc(cborTestMap{{"fmt", "none"}, {"fmt", "none"}, {"authData", good}}), cd, check},
		"bytes after the object":       {append(attestation("none", cborTestMap{}, good), 0), cd, check},
	}
	for name, c := range refused {
		if _, err := VerifyWebAuthnRegistration(c.obj, c.cd, c.check); !errors.Is(err, ErrWebAuthn) {
			t.Errorf("accepted: %s (%v)", name, err)
		}
	}
	// A sign-in answer must not carry a new credential, and its backup
	// eligibility cannot change.
	cred, _ := VerifyWebAuthnRegistration(attestation("none", cborTestMap{}, good), cd, check)
	get, _ := NewWebAuthnChallenge()
	check.Challenge = get
	for name, ad := range map[string][]byte{
		"an attested credential in a sign-in": authData(testRPID, webauthnFlagUP|webauthnFlagAT, 1, a.attested()),
		"backup eligibility gained":           authData(testRPID, webauthnFlagUP|webauthnFlagBE, 1, nil),
	} {
		gcd := clientData("webauthn.get", get, "")
		h := sha256.Sum256(gcd)
		if _, err := VerifyWebAuthnAssertion(cred, ad, gcd, a.sign(append(append([]byte{}, ad...), h[:]...)), check); !errors.Is(err, ErrWebAuthn) {
			t.Errorf("accepted: %s (%v)", name, err)
		}
	}
	// Another authenticator's signature does not verify for this one.
	b := newTestAuthenticator(t, COSEAlgES256)
	ad := authData(testRPID, webauthnFlagUP, 1, nil)
	gcd := clientData("webauthn.get", get, "")
	h := sha256.Sum256(gcd)
	if _, err := VerifyWebAuthnAssertion(cred, ad, gcd, b.sign(append(append([]byte{}, ad...), h[:]...)), check); !errors.Is(err, ErrWebAuthn) {
		t.Error("another authenticator's signature verified", err)
	}
}

func TestCBORDecoderBounds(t *testing.T) {
	deep := []byte{}
	for i := 0; i < 12; i++ {
		deep = append(deep, 0x81)
	}
	deep = append(deep, 0x00)
	for name, b := range map[string][]byte{
		"too deep":           deep,
		"a float":            {0xfa, 0, 0, 0, 0},
		"undefined":          {0xf7},
		"a short string":     {0x45, 1, 2},
		"a map key array":    {0xa1, 0x80, 0x01},
		"a huge length":      {0x5b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
		"too many items":     append(cborHead(4, 600), make([]byte, 600)...),
		"invalid UTF-8":      {0x62, 0xff, 0xfe},
		"a null map value":   {0xa1, 0x01, 0xf6},
		"a negative too big": {0x3b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
	} {
		if _, _, err := decodeCBOR(b); !errors.Is(err, ErrWebAuthn) {
			t.Errorf("decoded: %s", name)
		}
	}
	v, n, err := decodeCBOR(cborEnc(cborTestMap{{1, -7}, {"k", []byte{1}}, {"t", true}}))
	// a3, 01 26, 61 6b 41 01, 61 74 f5: ten bytes.
	if err != nil || n != 10 {
		t.Fatal(v, n, err)
	}
	m := v.(cborMap)
	if i, ok := m.integer(1); !ok || i != -7 || m.get("t") != true {
		t.Fatalf("%#v", m)
	}
}
