//go:build integration

package crypto

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net"
	"time"
)

// NativeProofCertificatePEM serializes a valid public fixture certificate for a
// stock client's CA reference. It never relaxes trust or exposes a private key.
func NativeProofCertificatePEM(der []byte) ([]byte, error) {
	if len(der) < 1 || len(der) > 128<<10 {
		return nil, errors.New("invalid bounded public fixture certificate")
	}
	if _, err := x509.ParseCertificate(der); err != nil {
		return nil, errors.New("invalid public fixture certificate")
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), nil
}

// NativeProofTLS is available only to explicit integration builds. It loads a
// protected generated identity through the ordinary key loader and pins its
// certificate as the fixture trust root. Callers consume both immutable TLS1.3
// configurations;they must never relax verification or alter the identity.
func NativeProofTLS(certFile, keyFile string) (client, server *TLSConfiguration, err error) {
	identity, err := LoadFTPSIdentity(certFile, keyFile)
	if err != nil {
		return nil, nil, err
	}
	client, err = NativeProofClientTLS(certFile)
	if err != nil {
		return nil, nil, err
	}
	server = TLSConfig()
	server.Certificates = []tls.Certificate{*identity.current.Load()}
	return client, server, nil
}

// NativeProofClientTLS establishes TLS 1.3 trust for a stock-client fixture
// without opening the server's private key.
func NativeProofClientTLS(certFile string) (*TLSConfiguration, error) {
	certificate, err := ReadSecret(certFile, 128<<10)
	if err != nil {
		return nil, errors.New("native TLS proof requires a protected certificate reference")
	}
	defer certificate.Close()
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(certificate.Bytes) {
		return nil, errors.New("native TLS proof certificate cannot establish trust")
	}
	client := TLSConfig()
	client.RootCAs = pool
	return client, nil
}

// NativeProofDialTLS connects only to a loopback test listener. The exact
// protected fixture certificate is the trust root, TLS 1.3 is mandatory and
// both connection and handshake are bounded by the caller's context and a
// three-second local proof limit.
func NativeProofDialTLS(ctx context.Context, address, certFile string) (net.Conn, error) {
	host, _, err := net.SplitHostPort(address)
	if err != nil || !net.ParseIP(host).IsLoopback() {
		return nil, errors.New("native TLS proof requires a numeric loopback listener")
	}
	client, err := NativeProofClientTLS(certFile)
	if err != nil {
		return nil, err
	}
	client.ServerName = host
	dialCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	dialer := &tls.Dialer{NetDialer: &net.Dialer{Timeout: 3 * time.Second}, Config: client}
	return dialer.DialContext(dialCtx, "tcp", address)
}
