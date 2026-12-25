package crypto

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/egress/egresstest"
)

// oftpTLSPeer listens with a self-signed certificate for name and echoes
// one line; it returns the pinned destination.
func oftpTLSPeer(t *testing.T, name string, version uint16) OFTPDestination {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{MinVersion: version, MaxVersion: version, Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				buf := make([]byte, 5)
				if _, err := io.ReadFull(c, buf); err == nil {
					c.Write(buf)
				}
			}()
		}
	}()
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	path := filepath.Join(t.TempDir(), "partner-ca.pem")
	if err = os.WriteFile(path, ca, 0o600); err != nil {
		t.Fatal(err)
	}
	return OFTPDestination{Address: l.Addr().String(), ServerName: name, CAFile: path, CASHA256: Digest(ca)}
}

func TestDialOFTPTrustsOnlyThePinnedCAOverTLS13(t *testing.T) {
	d := oftpTLSPeer(t, "oftp.partner.test", tls.VersionTLS13)
	conn, err := DialOFTP(egresstest.Here(context.Background()), d)
	if err != nil {
		t.Fatal(err)
	}
	if conn.(*tls.Conn).ConnectionState().Version != tls.VersionTLS13 {
		t.Fatal("not TLS 1.3")
	}
	conn.Write([]byte("hello"))
	got := make([]byte, 5)
	if _, err = io.ReadFull(conn, got); err != nil || string(got) != "hello" {
		t.Fatalf("echo %q %v", got, err)
	}
	conn.Close()

	other := d
	other.ServerName = "other.partner.test"
	stranger := oftpTLSPeer(t, "oftp.partner.test", tls.VersionTLS13)
	stranger.CAFile, stranger.CASHA256 = d.CAFile, d.CASHA256
	changed := d
	changed.CASHA256 = Digest([]byte("another file"))
	old := oftpTLSPeer(t, "oftp.partner.test", tls.VersionTLS12)
	named := d
	named.Address = "localhost" + d.Address[len("127.0.0.1"):]
	for name, bad := range map[string]OFTPDestination{
		"other server name": other, "certificate from another CA": stranger, "CA file changed": changed, "host name address": named,
	} {
		if _, err := DialOFTP(egresstest.Here(context.Background()), bad); !errors.Is(err, ErrOFTPTrust) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if conn, err := DialOFTP(egresstest.Here(context.Background()), old); err == nil {
		conn.Close()
		t.Error("TLS 1.2 partner accepted")
	}
}

func TestReadOFTPCertificateChecksThePin(t *testing.T) {
	path := filepath.Join(t.TempDir(), "partner-eerp.der")
	if err := os.WriteFile(path, []byte("certificate"), 0o600); err != nil {
		t.Fatal(err)
	}
	if b, err := ReadOFTPCertificate(path, Digest([]byte("certificate"))); err != nil || string(b) != "certificate" {
		t.Fatalf("%q %v", b, err)
	}
	if _, err := ReadOFTPCertificate(path, Digest([]byte("other"))); !errors.Is(err, ErrOFTPTrust) {
		t.Fatal("changed certificate accepted", err)
	}
	if _, err := ReadOFTPCertificate("relative.der", Digest([]byte("certificate"))); !errors.Is(err, ErrOFTPTrust) {
		t.Fatal("relative reference accepted", err)
	}
}
