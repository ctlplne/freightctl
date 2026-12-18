package crypto

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"os"
	"time"

	"github.com/ctlplne/freightctl/internal/protectedfs"
)

var ErrPinnedCA = errors.New("pinned CA reference unavailable or changed")

// UpgradeClientTLS turns an open connection into a TLS 1.3 client session
// whose certificate is verified for serverName. With caPEM, only those
// certificates are trusted (an exact pin, not an addition to the system
// roots); without it, the system roots are used. NATS uses this after its
// plaintext INFO line, before any credentials are sent.
func UpgradeClientTLS(ctx context.Context, conn net.Conn, serverName string, caPEM []byte) (net.Conn, error) {
	if serverName == "" {
		return nil, errors.New("TLS server name required")
	}
	cfg := TLSConfig()
	if len(caPEM) > 0 {
		roots := x509.NewCertPool()
		if !roots.AppendCertsFromPEM(caPEM) {
			return nil, ErrPinnedCA
		}
		cfg.RootCAs = roots
	}
	cfg.MinVersion, cfg.MaxVersion, cfg.ServerName = tls.VersionTLS13, tls.VersionTLS13, serverName
	client := tls.Client(conn, cfg)
	deadline := time.Now().Add(10 * time.Second)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = client.SetDeadline(deadline)
	if err := client.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	_ = client.SetDeadline(time.Time{})
	return client, nil
}

// PeerCertificateNotAfter is when the certificate the server presented on
// a verified TLS connection stops being valid; zero for any other
// connection.
func PeerCertificateNotAfter(conn net.Conn) time.Time {
	if c, ok := conn.(*tls.Conn); ok {
		if state := c.ConnectionState(); len(state.PeerCertificates) > 0 {
			return state.PeerCertificates[0].NotAfter
		}
	}
	return time.Time{}
}

// ReadPinnedCA reads a public CA bundle reference and returns its bytes only
// when they hash to the pinned SHA-256. A replaced file is refused rather
// than silently trusted.
func ReadPinnedCA(path, pinned string) ([]byte, error) {
	st, err := os.Lstat(path)
	if err != nil || !st.Mode().IsRegular() || st.Size() < 1 || st.Size() > 128<<10 {
		return nil, ErrPinnedCA
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, ErrPinnedCA
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(st, opened) || opened.Size() != st.Size() || protectedfs.ValidatePublicFile(f) != nil {
		return nil, ErrPinnedCA
	}
	data, err := io.ReadAll(io.LimitReader(f, (128<<10)+1))
	if err != nil || int64(len(data)) != st.Size() || !EqualString(Digest(data), pinned) {
		return nil, ErrPinnedCA
	}
	if !x509.NewCertPool().AppendCertsFromPEM(data) {
		return nil, ErrPinnedCA
	}
	return data, nil
}
