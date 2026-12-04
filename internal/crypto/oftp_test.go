package crypto

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha512"
	"errors"
	"testing"
	"time"
)

func TestOFTPEERPSignatureCarriesTheSignedFields(t *testing.T) {
	station := newAS4Identity(t, "freightctl OFTP station")
	other := newAS4Identity(t, "someone else")
	for _, tc := range []struct {
		suite int
		size  int
	}{{OFTPSuite3DESSHA256, sha256.Size}, {OFTPSuiteAESSHA256, sha256.Size}, {OFTPSuite3DESSHA512, sha512.Size}, {OFTPSuiteAESSHA512, sha512.Size}} {
		h := OFTPFileHash(tc.suite)
		h.Write([]byte("id,amount\n1,10\n"))
		sum := h.Sum(nil)
		if len(sum) != tc.size {
			t.Fatalf("suite %d hash is %d octets", tc.suite, len(sum))
		}
		content := append([]byte("INVOICES.CSV              202612041530450123O0013000000PARTNER       O0013000000FREIGHTCTL    "), sum...)
		signature, err := SignOFTPEERP(content, tc.suite, station.cert, station.pkcs8, station.pin, as4TestNow)
		if err != nil {
			t.Fatalf("suite %d: %v", tc.suite, err)
		}
		again, _ := SignOFTPEERP(content, tc.suite, station.cert, station.pkcs8, station.pin, as4TestNow)
		if !bytes.Equal(signature, again) {
			t.Fatal("the same EERP signed to different octets")
		}
		if !bytes.Contains(signature, content) {
			t.Fatal("the envelope does not carry the signed fields")
		}
		if err = VerifyOFTPEERP(content, signature, tc.suite, station.cert, station.pin, as4TestNow); err != nil {
			t.Fatalf("suite %d verify: %v", tc.suite, err)
		}
		changed := bytes.Clone(content)
		changed[len(changed)-1] ^= 1
		wrongSuite := OFTPSuiteAESSHA512
		if tc.size == sha512.Size {
			wrongSuite = OFTPSuiteAESSHA256
		}
		for name, check := range map[string]error{
			"other fields":      VerifyOFTPEERP(changed, signature, tc.suite, station.cert, station.pin, as4TestNow),
			"other certificate": VerifyOFTPEERP(content, signature, tc.suite, other.cert, other.pin, as4TestNow),
			"wrong pin":         VerifyOFTPEERP(content, signature, tc.suite, station.cert, other.pin, as4TestNow),
			"other suite hash":  VerifyOFTPEERP(content, signature, wrongSuite, station.cert, station.pin, as4TestNow),
			"expired":           VerifyOFTPEERP(content, signature, tc.suite, station.cert, station.pin, as4TestNow.Add(48*time.Hour)),
		} {
			if !errors.Is(check, ErrOFTPSignature) {
				t.Errorf("suite %d %s: %v", tc.suite, name, check)
			}
		}
		bad := bytes.Clone(signature)
		bad[len(bad)-10] ^= 1
		if !errors.Is(VerifyOFTPEERP(content, bad, tc.suite, station.cert, station.pin, as4TestNow), ErrOFTPSignature) {
			t.Errorf("suite %d: damaged signature verified", tc.suite)
		}
	}
	content := bytes.Repeat([]byte("A"), 150)
	for _, suite := range []int{0, 1, 2, 7, 8} {
		if OFTPFileHash(suite) != nil {
			t.Errorf("suite %d has a hash", suite)
		}
		if _, err := SignOFTPEERP(content, suite, station.cert, station.pkcs8, station.pin, as4TestNow); !errors.Is(err, ErrOFTPSignature) {
			t.Errorf("suite %d signed: %v", suite, err)
		}
	}
	if _, err := SignOFTPEERP(content, OFTPSuiteAESSHA256, station.cert, other.pkcs8, station.pin, as4TestNow); !errors.Is(err, ErrOFTPSignature) {
		t.Error("signed with a key that is not the certificate's")
	}
}
