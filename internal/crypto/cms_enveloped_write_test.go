package crypto

import (
	"bytes"
	"crypto/x509"
	"encoding/asn1"
	"testing"

	"github.com/digitorus/pkcs7"
)

func TestSealCMSEnvelopedOpensForThePinnedRecipientOnly(t *testing.T) {
	partner, stranger := newStationIdentity(t, "oftp-partner"), newStationIdentity(t, "oftp-stranger")
	header, err := CMSEnvelopedHeaderSize(partner.cert, partner.pin, 0, as4TestNow)
	if err != nil {
		t.Fatal(err)
	}
	for _, size := range []int{0, 1, 15, 16, 17, 32<<10 - 1, 32 << 10, 32<<10 + 1, 200000} {
		content := bytes.Repeat([]byte("INVOIC;8008;EUR;990.00\r\n"), size/24+1)[:size]
		for _, suite := range []int{OFTPSuiteAESSHA256, OFTPSuiteAESSHA512} {
			var wire bytes.Buffer
			n, err := SealCMSEnveloped(&wire, bytes.NewReader(content), int64(size), suite, partner.cert, partner.pin, as4TestNow)
			if err != nil || n != int64(wire.Len()) {
				t.Fatalf("size %d suite %d: %d %v", size, suite, n, err)
			}
			wantHeader, _ := CMSEnvelopedHeaderSize(partner.cert, partner.pin, int64(size), as4TestNow)
			if n != CMSEnvelopedSize(int64(size), wantHeader) || (size == 0 && wantHeader != header) {
				t.Fatalf("size %d: %d octets, predicted %d", size, n, CMSEnvelopedSize(int64(size), wantHeader))
			}
			// Strict DER all the way down, readable by an independent parser.
			var outer asn1.RawValue
			if rest, err := asn1.Unmarshal(wire.Bytes(), &outer); err != nil || len(rest) != 0 {
				t.Fatalf("size %d: not one DER value: %v", size, err)
			}
			if p7, err := pkcs7.Parse(wire.Bytes()); err != nil {
				t.Fatalf("size %d: pkcs7 parse: %v", size, err)
			} else if plain, err := p7.Decrypt(mustCert(t, partner), mustKey(t, partner)); err != nil || !bytes.Equal(plain, content) {
				t.Fatalf("size %d: independent decrypt %v", size, err)
			}
			got, err := openEnveloped(wire.Bytes(), suite, partner)
			if err != nil || !bytes.Equal(got, content) {
				t.Fatalf("size %d suite %d: opened %d octets: %v", size, suite, len(got), err)
			}
			if _, err := openEnveloped(wire.Bytes(), suite, stranger); err == nil {
				t.Fatalf("size %d: a stranger opened it", size)
			}
		}
	}
	var sink bytes.Buffer
	for name, err := range map[string]error{
		"3DES suite": func() error {
			_, e := SealCMSEnveloped(&sink, bytes.NewReader(nil), 0, OFTPSuite3DESSHA256, partner.cert, partner.pin, as4TestNow)
			return e
		}(),
		"other pin": func() error {
			_, e := SealCMSEnveloped(&sink, bytes.NewReader(nil), 0, OFTPSuiteAESSHA256, partner.cert, stranger.pin, as4TestNow)
			return e
		}(),
		"short source": func() error {
			_, e := SealCMSEnveloped(&sink, bytes.NewReader([]byte("ab")), 3, OFTPSuiteAESSHA256, partner.cert, partner.pin, as4TestNow)
			return e
		}(),
		"longer source": func() error {
			_, e := SealCMSEnveloped(&sink, bytes.NewReader([]byte("abcd")), 3, OFTPSuiteAESSHA256, partner.cert, partner.pin, as4TestNow)
			return e
		}(),
		"signing-only cert": func() error {
			signer := newAS4Identity(t, "signer")
			_, e := SealCMSEnveloped(&sink, bytes.NewReader(nil), 0, OFTPSuiteAESSHA256, signer.cert, signer.pin, as4TestNow)
			return e
		}(),
	} {
		if err == nil {
			t.Errorf("%s: sealed", name)
		}
	}
}

func mustCert(t *testing.T, id as4Identity) *x509.Certificate {
	t.Helper()
	c, err := x509.ParseCertificate(id.cert)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func mustKey(t *testing.T, id as4Identity) any {
	t.Helper()
	k, err := x509.ParsePKCS8PrivateKey(id.pkcs8)
	if err != nil {
		t.Fatal(err)
	}
	return k
}
