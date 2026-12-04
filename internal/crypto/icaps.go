package crypto

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net"
	"time"
)

// DialICAPS opens an ICAP connection inside TLS 1.3. Only the certificates
// in caPEM are trusted (never the system roots), and the server's
// certificate must name serverName. A scanner verdict is only as good as
// the identity of the service that gave it.
func DialICAPS(ctx context.Context, address, serverName string, caPEM []byte) (net.Conn, error) {
	pool := x509.NewCertPool()
	if serverName == "" || !pool.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("ICAP trust anchor and server name required")
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: pool, ServerName: serverName}
	d := tls.Dialer{NetDialer: &net.Dialer{Timeout: 5 * time.Second}, Config: cfg}
	return d.DialContext(ctx, "tcp", address)
}

// CertificatesOnlyPEM reports whether data is one or more PEM certificates
// and nothing else: no private key or other block can hide in a trust file.
func CertificatesOnlyPEM(data []byte) bool {
	count := 0
	for {
		var block *pem.Block
		block, data = pem.Decode(data)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			return false
		}
		if _, err := x509.ParseCertificate(block.Bytes); err != nil {
			return false
		}
		count++
	}
	return count > 0 && len(bytes.TrimSpace(data)) == 0
}
