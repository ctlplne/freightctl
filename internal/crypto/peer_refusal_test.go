package crypto

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Real TLS handshakes name why a partner's certificate was refused: an
// expired one, one from another authority, and one for another name each get
// their own error; a failure that is not about the certificate gets none.
func TestPeerRefusalNamesTheCertificateCause(t *testing.T) {
	dir := t.TempDir()
	certificate := func(name string, notBefore, notAfter time.Time) (tls.Certificate, *x509.CertPool) {
		t.Helper()
		cert, key := filepath.Join(dir, name+".pem"), filepath.Join(dir, name+".key")
		if err := DevCertificateValid(cert, key, notBefore, notAfter); err != nil {
			t.Fatal(err)
		}
		pair, err := tls.LoadX509KeyPair(cert, key)
		if err != nil {
			t.Fatal(err)
		}
		pem, err := os.ReadFile(cert)
		if err != nil {
			t.Fatal(err)
		}
		pool := x509.NewCertPool()
		pool.AppendCertsFromPEM(pem)
		return pair, pool
	}
	now := time.Now()
	expired, expiredRoots := certificate("expired", now.Add(-48*time.Hour), now.Add(-time.Hour))
	early, earlyRoots := certificate("early", now.Add(time.Hour), now.Add(48*time.Hour))
	valid, validRoots := certificate("valid", now.Add(-time.Minute), now.Add(time.Hour))
	_, otherRoots := certificate("other", now.Add(-time.Minute), now.Add(time.Hour))
	handshake := func(serve tls.Certificate, roots *x509.CertPool, name string) error {
		t.Helper()
		l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{serve}, MinVersion: tls.VersionTLS13})
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		go func() {
			if c, err := l.Accept(); err == nil {
				_ = c.(*tls.Conn).Handshake()
				c.Close()
			}
		}()
		c, err := tls.Dial("tcp", l.Addr().String(), &tls.Config{RootCAs: roots, ServerName: name, MinVersion: tls.VersionTLS13})
		if err == nil {
			c.Close()
		}
		return err
	}
	for label, c := range map[string]struct {
		err  error
		want error
	}{
		"expired":        {handshake(expired, expiredRoots, "localhost"), ErrPeerCertificateExpired},
		"not yet valid":  {handshake(early, earlyRoots, "localhost"), ErrPeerCertificateExpired},
		"other issuer":   {handshake(valid, otherRoots, "localhost"), ErrPeerCertificateUntrusted},
		"other name":     {handshake(valid, validRoots, "receiver.example.invalid"), ErrPeerCertificateNameMismatch},
		"valid accepted": {handshake(valid, validRoots, "localhost"), nil},
	} {
		if got := peerRefusal(c.err); got != c.want {
			t.Fatalf("%s: %v named %v, want %v", label, c.err, got, c.want)
		}
	}
	refused := func() error {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		address := l.Addr().String()
		l.Close()
		_, err = tls.Dial("tcp", address, &tls.Config{RootCAs: validRoots, ServerName: "localhost"})
		return err
	}()
	if refused == nil || peerRefusal(refused) != nil || PeerRefusal(refused) {
		t.Fatal("a refused connection was named a certificate problem:", refused)
	}
	if !PeerRefusal(errors.Join(ErrFTPSClient, ErrPeerCertificateExpired)) || PeerRefusal(ErrFTPSClient) {
		t.Fatal("PeerRefusal must recognise only the named refusals")
	}
}

// The presented certificate's expiry is read from its PEM file exactly; a
// file without a certificate is refused.
func TestCertificateNotAfterReadsThePresentedCertificate(t *testing.T) {
	dir := t.TempDir()
	cert, key := filepath.Join(dir, "server.pem"), filepath.Join(dir, "server.key")
	notAfter := time.Now().Add(72 * time.Hour).UTC().Truncate(time.Second)
	if err := DevCertificateValid(cert, key, time.Now().Add(-time.Minute), notAfter); err != nil {
		t.Fatal(err)
	}
	got, err := CertificateNotAfter(cert)
	if err != nil || !got.Equal(notAfter) {
		t.Fatalf("not after %v, want %v: %v", got, notAfter, err)
	}
	if _, err = CertificateNotAfter(key); err == nil {
		t.Fatal("a key file was read as a certificate")
	}
}
