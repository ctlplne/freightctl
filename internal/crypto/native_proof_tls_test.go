//go:build integration

package crypto

import (
	"crypto/tls"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestNativeProofDialTLSRequiresLoopbackAndPinnedTLS13(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	cert, key := filepath.Join(dir, "server.pem"), filepath.Join(dir, "server.key")
	otherCert, otherKey := filepath.Join(dir, "other.pem"), filepath.Join(dir, "other.key")
	if err := DevCertificate(cert, key); err != nil {
		t.Fatal(err)
	}
	if err := DevCertificate(otherCert, otherKey); err != nil {
		t.Fatal(err)
	}
	pair, err := tls.LoadX509KeyPair(cert, key)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{pair}})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
			_ = conn.(*tls.Conn).Handshake()
			_ = conn.Close()
		}
	}()
	t.Cleanup(func() { _ = listener.Close(); <-done })
	ctx := t.Context()
	if _, err := NativeProofDialTLS(ctx, "localhost:443", cert); err == nil {
		t.Fatal("DNS hostname bypassed the numeric loopback proof boundary")
	}
	if _, err := NativeProofDialTLS(ctx, "192.0.2.1:443", cert); err == nil {
		t.Fatal("nonloopback address reached the proof dialer")
	}
	conn, err := NativeProofDialTLS(ctx, listener.Addr().String(), cert)
	if err != nil {
		t.Fatal("pinned local TLS handshake failed", err)
	}
	if state := conn.(*tls.Conn).ConnectionState(); state.Version != tls.VersionTLS13 || !state.HandshakeComplete {
		t.Fatal("native proof used an unverified or older TLS connection")
	}
	_ = conn.Close()
	if conn, err = NativeProofDialTLS(ctx, listener.Addr().String(), otherCert); err == nil {
		_ = conn.Close()
		t.Fatal("a different current certificate bypassed exact fixture trust")
	}
}
