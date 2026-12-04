package crypto

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"testing"
	"time"
)

func TestICAPTrustFileHoldsOnlyCertificates(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "icap ca"}, NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, _ := x509.MarshalECPrivateKey(key)
	private := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if !CertificatesOnlyPEM(cert) || !CertificatesOnlyPEM(append(append([]byte{}, cert...), cert...)) {
		t.Fatal("certificate bundle refused")
	}
	for name, data := range map[string][]byte{
		"empty":       nil,
		"private key": append(append([]byte{}, cert...), private...),
		"trailing":    append(append([]byte{}, cert...), []byte("junk")...),
		"broken":      pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("x")}),
	} {
		if CertificatesOnlyPEM(data) {
			t.Fatal("accepted", name)
		}
	}
	if _, err := DialICAPS(context.Background(), "127.0.0.1:1", "", cert); err == nil {
		t.Fatal("dial without a server name")
	}
	if _, err := DialICAPS(context.Background(), "127.0.0.1:1", "icap.test", []byte("no pem")); err == nil {
		t.Fatal("dial without a trust anchor")
	}
}
