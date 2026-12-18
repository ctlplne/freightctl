package crypto

import (
	"crypto/x509"
	"errors"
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
