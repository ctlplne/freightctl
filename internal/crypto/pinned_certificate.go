package crypto

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"time"
)

// ErrPinnedReferenceChanged means a referenced certificate file no longer
// hashes to the SHA-256 a definition pinned, so deliveries using it stop.
var ErrPinnedReferenceChanged = errors.New("pinned certificate reference no longer matches its SHA-256")

// PinnedCertificateFacts reads a pinned certificate reference the way a
// delivery worker does (a protected reference, at most MaxAS2Certificate
// octets, hashing to its pin) and returns when the certificate stops being
// valid and its subject's common name. PEM and DER both read.
func PinnedCertificateFacts(reference, pin string) (time.Time, string, error) {
	secret, err := ReadSecret(reference, MaxAS2Certificate)
	if err != nil {
		return time.Time{}, "", err
	}
	defer secret.Close()
	if !EqualString(Digest(secret.Bytes), pin) {
		return time.Time{}, "", ErrPinnedReferenceChanged
	}
	der := secret.Bytes
	if block, _ := pem.Decode(der); block != nil && block.Type == "CERTIFICATE" {
		der = block.Bytes
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return time.Time{}, "", err
	}
	return cert.NotAfter, cert.Subject.CommonName, nil
}
