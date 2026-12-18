package crypto

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"errors"
)

// ErrSupportBundleSignature means a support bundle's manifest signature does
// not verify with the key the verifier trusts, or the bundle names another
// signer.
var ErrSupportBundleSignature = errors.New("support bundle signature does not verify with the trusted key")

func ed25519PublicKey(pemBytes []byte) (ed25519.PublicKey, []byte, error) {
	if len(pemBytes) == 0 || len(pemBytes) > 4096 {
		return nil, nil, ErrSupportBundleSignature
	}
	block, rest := pem.Decode(pemBytes)
	if block == nil || block.Type != "PUBLIC KEY" || len(bytesTrimSpace(rest)) != 0 {
		return nil, nil, ErrSupportBundleSignature
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, nil, ErrSupportBundleSignature
	}
	key, ok := parsed.(ed25519.PublicKey)
	if !ok {
		return nil, nil, ErrSupportBundleSignature
	}
	return key, block.Bytes, nil
}

func bytesTrimSpace(b []byte) []byte {
	for len(b) > 0 && (b[0] == ' ' || b[0] == '\n' || b[0] == '\r' || b[0] == '\t') {
		b = b[1:]
	}
	return b
}

// VerifySupportManifest checks a support bundle's manifest signature with
// an Ed25519 public key the verifier already trusts, and returns that key's
// SHA-256 (of its DER form). The bundle's embedded key must be the same
// key: a bundle cannot vouch for itself, since anyone could re-sign a
// changed bundle with a key of their own.
func VerifySupportManifest(trustedPEM, embeddedPEM, manifest, signature []byte) (string, error) {
	trusted, der, err := ed25519PublicKey(trustedPEM)
	if err != nil {
		return "", err
	}
	embedded, _, err := ed25519PublicKey(embeddedPEM)
	if err != nil || !trusted.Equal(embedded) {
		return "", ErrSupportBundleSignature
	}
	if len(signature) != ed25519.SignatureSize || len(manifest) > MaxAuditPayload || !ed25519.Verify(trusted, manifest, signature) {
		return "", ErrSupportBundleSignature
	}
	return Digest(der), nil
}
