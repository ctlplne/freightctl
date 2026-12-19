package crypto

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"os"
	"time"
)

// A partner's TLS identity can be refused for reasons an operator fixes in
// different ways: a certificate outside its validity period means the
// partner must renew it; an authority other than the pinned one means the
// right CA must be pinned; a certificate for another name means the
// destination's server name is wrong. Each has its own error, so a refused
// connection says which instead of looking like a network outage.
var (
	ErrPeerCertificateExpired      = errors.New("the partner's certificate is outside its validity period (expired or not yet valid)")
	ErrPeerCertificateUntrusted    = errors.New("the partner's certificate is not issued by the pinned authority")
	ErrPeerCertificateNameMismatch = errors.New("the partner's certificate does not name the expected server")
	// ErrPeerHostKeyChanged is the SSH counterpart: the SFTP receiver
	// presented a host key other than the pinned one. The partner may have
	// rebuilt its server, or something else answers at that address; either
	// way the new key must be confirmed with the partner out of band before
	// a new destination version pins it.
	ErrPeerHostKeyChanged = errors.New("the receiver presented a host key other than the pinned one")
)

// PeerHostKeyChanged is ErrPeerHostKeyChanged with the key the receiver
// showed instead, by type and SHA-256 fingerprint as ssh-keygen -l prints
// it, so an operator can read it to the partner and compare. Presented is
// empty when no key could be read. errors.Is(err, ErrPeerHostKeyChanged)
// holds for it.
type PeerHostKeyChanged struct{ Presented string }

func (e *PeerHostKeyChanged) Error() string {
	if e == nil || e.Presented == "" {
		return ErrPeerHostKeyChanged.Error()
	}
	return ErrPeerHostKeyChanged.Error() + "; it showed " + e.Presented
}
func (e *PeerHostKeyChanged) Unwrap() error { return ErrPeerHostKeyChanged }

// peerRefusal names a TLS handshake failure caused by the partner's
// certificate, or returns nil for any other failure. Go's verifier reports
// both an expired and a not-yet-valid certificate as x509.Expired.
func peerRefusal(err error) error {
	var invalid x509.CertificateInvalidError
	var unknown x509.UnknownAuthorityError
	var hostname x509.HostnameError
	switch {
	case errors.As(err, &invalid) && invalid.Reason == x509.Expired:
		return ErrPeerCertificateExpired
	case errors.As(err, &unknown):
		return ErrPeerCertificateUntrusted
	case errors.As(err, &hostname):
		return ErrPeerCertificateNameMismatch
	}
	return nil
}

// PeerRefusal reports whether err carries one of the named partner
// certificate refusals.
func PeerRefusal(err error) bool {
	return errors.Is(err, ErrPeerCertificateExpired) || errors.Is(err, ErrPeerCertificateUntrusted) || errors.Is(err, ErrPeerCertificateNameMismatch)
}

// CertificateNotAfter reads the first certificate in a PEM file (at most
// 1 MiB) and returns when it stops being valid. The serve command reports it
// so an alarm can warn before the HTTPS certificate partners see expires.
func CertificateNotAfter(path string) (time.Time, error) {
	f, err := os.Open(path)
	if err != nil {
		return time.Time{}, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, 1<<20))
	if err != nil {
		return time.Time{}, err
	}
	for {
		var block *pem.Block
		block, data = pem.Decode(data)
		if block == nil {
			return time.Time{}, errors.New("no certificate in the file")
		}
		if block.Type == "CERTIFICATE" {
			cert, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				return time.Time{}, err
			}
			return cert.NotAfter.UTC(), nil
		}
	}
}
