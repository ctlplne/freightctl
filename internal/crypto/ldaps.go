package crypto

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"time"
)

// DialLDAPS opens an implicit-TLS (ldaps://) connection: TLS 1.3, the
// server's certificate verified for serverName against the system roots
// plus caPEM (when given). Directory passwords never cross plaintext.
func DialLDAPS(ctx context.Context, address, serverName string, caPEM []byte) (net.Conn, error) {
	cfg := TLSConfig()
	if len(caPEM) > 0 {
		var err error
		if cfg, err = TLSConfigWithRoots(caPEM); err != nil {
			return nil, err
		}
	}
	if serverName == "" {
		return nil, errors.New("LDAPS server name required")
	}
	cfg.ServerName = serverName
	d := tls.Dialer{NetDialer: &net.Dialer{Timeout: 5 * time.Second}, Config: cfg}
	return d.DialContext(ctx, "tcp", address)
}
