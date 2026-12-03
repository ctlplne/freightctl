package crypto

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
)

func TestTLSConfigWithRootsTrustsTheBundleAndRefusesAnEmptyOne(t *testing.T) {
	dir := t.TempDir()
	certPath, keyPath := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	if err := DevCertificate(certPath, keyPath); err != nil {
		t.Fatal(err)
	}
	bundle, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatal(err)
	}
	c, err := TLSConfigWithRoots(bundle)
	if err != nil || c.MinVersion != tls.VersionTLS13 || c.RootCAs == nil {
		t.Fatalf("config: %+v %v", c, err)
	}
	block, _ := pem.Decode(bundle)
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = leaf.Verify(x509.VerifyOptions{Roots: c.RootCAs, DNSName: "localhost"}); err != nil {
		t.Fatalf("bundle certificate not trusted: %v", err)
	}
	for _, bad := range [][]byte{nil, []byte("not pem"), []byte("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n")} {
		if _, err = TLSConfigWithRoots(bad); err == nil {
			t.Fatalf("accepted bundle %q", bad)
		}
	}
}

func TestFillRandomFillsEveryByteRange(t *testing.T) {
	a, b := make([]byte, 32), make([]byte, 32)
	FillRandom(a)
	FillRandom(b)
	if string(a) == string(b) || string(a) == string(make([]byte, 32)) {
		t.Fatal("random source returned repeated or zero bytes")
	}
}
