// Package webauthntest is a software security key for tests. It answers a
// relying party the way a real authenticator does (attestation "none", an
// ES256 key, user presence, a signature counter that counts up) so store and
// API tests can drive freightctl's passkey checks without a browser. It sits
// under internal/crypto because only that tree may hold cryptography; no
// production code imports it, and the real-browser proof uses Chromium's
// own virtual authenticator instead.
package webauthntest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
)

// Authenticator is one software credential for one relying party.
type Authenticator struct {
	Origin string
	RPID   string
	ID     []byte
	// Count is the signature counter the next answer reports after adding
	// one; set Step to 0 to model an authenticator that never counts.
	Count uint32
	Step  uint32
	key   *ecdsa.PrivateKey
}

// New makes a fresh ES256 credential with a random 16-byte ID.
func New(origin, rpID string) (*Authenticator, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	id := make([]byte, 16)
	if _, err = rand.Read(id); err != nil {
		return nil, err
	}
	return &Authenticator{Origin: origin, RPID: rpID, ID: id, Step: 1, key: key}, nil
}

// ClientData is the JSON a browser builds for kind ("webauthn.create" or
// "webauthn.get"), for origin, over challenge.
func ClientData(kind, origin string, challenge []byte) []byte {
	b, _ := json.Marshal(struct {
		Type        string `json:"type"`
		Challenge   string `json:"challenge"`
		Origin      string `json:"origin"`
		CrossOrigin bool   `json:"crossOrigin"`
	}{kind, base64.RawURLEncoding.EncodeToString(challenge), origin, false})
	return b
}

func head(major byte, n uint64) []byte {
	switch {
	case n < 24:
		return []byte{major<<5 | byte(n)}
	case n < 1<<8:
		return []byte{major<<5 | 24, byte(n)}
	default:
		return binary.BigEndian.AppendUint16([]byte{major<<5 | 25}, uint16(n))
	}
}

func cborInt(v int) []byte {
	if v >= 0 {
		return head(0, uint64(v))
	}
	return head(1, uint64(-1-v))
}

func cborBytes(b []byte) []byte { return append(head(2, uint64(len(b))), b...) }
func cborText(s string) []byte  { return append(head(3, uint64(len(s))), s...) }

func (a *Authenticator) cose() []byte {
	raw, _ := a.key.PublicKey.Bytes()
	out := head(5, 5)
	out = append(append(out, cborInt(1)...), cborInt(2)...)
	out = append(append(out, cborInt(3)...), cborInt(-7)...)
	out = append(append(out, cborInt(-1)...), cborInt(1)...)
	out = append(append(out, cborInt(-2)...), cborBytes(raw[1:33])...)
	return append(append(out, cborInt(-3)...), cborBytes(raw[33:65])...)
}

func (a *Authenticator) authData(rpID string, attested bool) []byte {
	rp := sha256.Sum256([]byte(rpID))
	flags := byte(0x01) // user present
	if attested {
		flags |= 0x40
	}
	out := append(rp[:], flags)
	out = binary.BigEndian.AppendUint32(out, a.Count)
	if attested {
		out = append(out, make([]byte, 16)...)
		out = binary.BigEndian.AppendUint16(out, uint16(len(a.ID)))
		out = append(out, a.ID...)
		out = append(out, a.cose()...)
	}
	return out
}

// Register answers navigator.credentials.create for challenge: the
// attestation object and the client data.
func (a *Authenticator) Register(challenge []byte) (attestationObject, clientDataJSON []byte) {
	a.Count += a.Step
	clientDataJSON = ClientData("webauthn.create", a.Origin, challenge)
	out := head(5, 3)
	out = append(append(out, cborText("fmt")...), cborText("none")...)
	out = append(append(out, cborText("attStmt")...), head(5, 0)...)
	out = append(append(out, cborText("authData")...), cborBytes(a.authData(a.RPID, true))...)
	return out, clientDataJSON
}

// Assert answers navigator.credentials.get for challenge as rpID from
// origin (normally a.RPID and a.Origin; tests pass others to model a
// look-alike site).
func (a *Authenticator) Assert(challenge []byte, origin, rpID string) (authenticatorData, clientDataJSON, signature []byte) {
	a.Count += a.Step
	clientDataJSON = ClientData("webauthn.get", origin, challenge)
	authenticatorData = a.authData(rpID, false)
	hash := sha256.Sum256(clientDataJSON)
	digest := sha256.Sum256(append(append([]byte{}, authenticatorData...), hash[:]...))
	signature, _ = ecdsa.SignASN1(rand.Reader, a.key, digest[:])
	return authenticatorData, clientDataJSON, signature
}
