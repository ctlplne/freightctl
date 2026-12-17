package crypto

import (
	"crypto/tls"
	"net"
)

// NewSMTPSListener wraps a TCP listener in implicit TLS (RFC 8314: the
// connection is encrypted from its first byte, so there is no plaintext
// STARTTLS step a middlebox can strip). The certificate and protected key use
// the same bounded loading rules as FTPS. TLS 1.3 only; no session tickets, so
// a resumed connection cannot skip the full handshake. The handshake runs on
// the first read or write, so callers set a deadline before touching the
// connection.
func NewSMTPSListener(inner net.Listener, certFile, keyFile string) (net.Listener, error) {
	identity, err := LoadFTPSIdentity(certFile, keyFile)
	if err != nil {
		return nil, err
	}
	c := TLSConfig()
	c.Certificates = []tls.Certificate{identity.certificate}
	c.SessionTicketsDisabled = true
	return tls.NewListener(inner, c), nil
}

// NewOFTPListener wraps a TCP listener in TLS 1.3 for OFTP2 (RFC 5024
// §7: ODETTE FTP over TLS, encrypted from the first octet), with the same
// identity loading and no session tickets as SMTPS.
func NewOFTPListener(inner net.Listener, certFile, keyFile string) (net.Listener, error) {
	return NewSMTPSListener(inner, certFile, keyFile)
}

// NewPeSITListener wraps a TCP listener in TLS 1.3 for PeSIT-TLS: the
// PeSIT connection, its pre-connection message and password travel inside
// TLS from the first byte.
func NewPeSITListener(inner net.Listener, certFile, keyFile string) (net.Listener, error) {
	return NewSMTPSListener(inner, certFile, keyFile)
}
