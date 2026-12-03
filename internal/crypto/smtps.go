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
