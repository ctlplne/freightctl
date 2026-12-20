package crypto

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A listener's certificate is swapped while a connection stays open: the
// open connection keeps working, new handshakes get the new certificate,
// and a replacement whose key does not match, that has expired, that is not
// yet valid, or that cannot be read is refused while the current one stays.
func TestServingCertificateReloadsWithoutDroppingConnections(t *testing.T) {
	dir := t.TempDir()
	issue := func(name string, notBefore, notAfter time.Time) (cert, key []byte, pool *x509.CertPool) {
		t.Helper()
		c, k := filepath.Join(dir, name+".crt"), filepath.Join(dir, name+".key")
		if err := DevCertificateValid(c, k, notBefore, notAfter); err != nil {
			t.Fatal(err)
		}
		cert, _ = os.ReadFile(c)
		key, _ = os.ReadFile(k)
		pool = x509.NewCertPool()
		pool.AppendCertsFromPEM(cert)
		return cert, key, pool
	}
	now := time.Now()
	certA, keyA, poolA := issue("a", now.Add(-time.Minute), now.Add(time.Hour))
	certB, keyB, poolB := issue("b", now.Add(-time.Minute), now.Add(2*time.Hour))
	expired, expiredKey, _ := issue("expired", now.Add(-2*time.Hour), now.Add(-time.Hour))
	early, earlyKey, _ := issue("early", now.Add(time.Hour), now.Add(2*time.Hour))
	certPath, keyPath := filepath.Join(dir, "serving.crt"), filepath.Join(dir, "serving.key")
	place := func(cert, key []byte) {
		t.Helper()
		if err := os.WriteFile(certPath, cert, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(keyPath, key, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	place(certA, keyA)
	s, err := LoadServingCertificate(certPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if d := s.NotAfter().Sub(now.Add(time.Hour)); d > time.Second || d < -time.Second {
		t.Fatal("expiry", s.NotAfter())
	}
	first := s.Fingerprint()

	listener, err := tls.Listen("tcp", "127.0.0.1:0", s.TLSConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		for {
			c, err := listener.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); io.Copy(c, c) }()
		}
	}()
	dial := func(pool *x509.CertPool) (*tls.Conn, error) {
		return tls.Dial("tcp", listener.Addr().String(), &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13})
	}
	echo := func(c *tls.Conn, text string) {
		t.Helper()
		c.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := io.WriteString(c, text); err != nil {
			t.Fatal(err)
		}
		got := make([]byte, len(text))
		if _, err := io.ReadFull(c, got); err != nil || string(got) != text {
			t.Fatal("echo", err, string(got))
		}
	}
	open, err := dial(poolA)
	if err != nil {
		t.Fatal("the first certificate", err)
	}
	defer open.Close()
	echo(open, "before")

	place(certB, keyB)
	if err = s.Reload(); err != nil {
		t.Fatal(err)
	}
	if s.Fingerprint() == first {
		t.Fatal("the reload kept the old certificate")
	}
	echo(open, "the open connection keeps its session")
	if c, err := dial(poolA); err == nil {
		c.Close()
		t.Fatal("a new handshake still got the old certificate")
	}
	c, err := dial(poolB)
	if err != nil {
		t.Fatal("a new handshake did not get the new certificate", err)
	}
	echo(c, "after")
	c.Close()
	second := s.Fingerprint()

	for name, pair := range map[string][2][]byte{
		"a key that does not match": {certA, keyB},
		"an expired certificate":    {expired, expiredKey},
		"a not yet valid one":       {early, earlyKey},
		"unreadable bytes":          {[]byte("not a certificate"), keyB},
	} {
		place(pair[0], pair[1])
		if err = s.Reload(); !errors.Is(err, ErrServingCertificate) || s.Fingerprint() != second {
			t.Fatal("reload accepted", name, err)
		}
		if c, err := dial(poolB); err != nil {
			t.Fatal("a refused reload changed what is presented:", name, err)
		} else {
			c.Close()
		}
	}
	os.Remove(certPath)
	if err = s.Reload(); !errors.Is(err, ErrServingCertificate) || s.Fingerprint() != second {
		t.Fatal("reload accepted a missing file", err)
	}

	// Starting is only refused for a pair that does not match; an expired
	// certificate starts and its expiry is reported.
	place(expired, expiredKey)
	if late, err := LoadServingCertificate(certPath, keyPath); err != nil || !late.NotAfter().Before(now) {
		t.Fatal("an expired certificate at start", err)
	}
	place(certA, keyB)
	if _, err = LoadServingCertificate(certPath, keyPath); !errors.Is(err, ErrServingCertificate) {
		t.Fatal("a mismatched pair at start", err)
	}
}
