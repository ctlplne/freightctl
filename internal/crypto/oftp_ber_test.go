package crypto

import (
	"bytes"
	"errors"
	"os"
	"testing"
	"time"
)

// A signed EERP exactly as stock mendelson opensource OFTP2 1.1b53
// (BouncyCastle) produced it: CMS in BER with indefinite lengths and the
// signed fields in a constructed OCTET STRING, signing time and algorithm
// protection attributes, SHA-256 (suite 04).
func TestVerifyOFTPEERPAcceptsMendelsonBER(t *testing.T) {
	read := func(name string) []byte {
		b, err := os.ReadFile("testdata/" + name)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	sig, content, cert := read("mendelson-oftp2-eerp.p7"), read("mendelson-oftp2-eerp.content"), read("mendelson-oftp2-eerp-signer.der")
	at := time.Date(2026, 12, 5, 0, 0, 0, 0, time.UTC)
	if err := VerifyOFTPEERP(content, sig, OFTPSuiteAESSHA256, cert, Digest(cert), at); err != nil {
		t.Fatal(err)
	}
	changed := bytes.Clone(content)
	changed[0] = 'X'
	damaged := bytes.Clone(sig)
	damaged[len(damaged)-40] ^= 1
	for name, err := range map[string]error{
		"other fields":    VerifyOFTPEERP(changed, sig, OFTPSuiteAESSHA256, cert, Digest(cert), at),
		"other suite":     VerifyOFTPEERP(content, sig, OFTPSuiteAESSHA512, cert, Digest(cert), at),
		"wrong pin":       VerifyOFTPEERP(content, sig, OFTPSuiteAESSHA256, cert, Digest(content), at),
		"after expiry":    VerifyOFTPEERP(content, sig, OFTPSuiteAESSHA256, cert, Digest(cert), at.Add(72*time.Hour)),
		"damaged":         VerifyOFTPEERP(content, damaged, OFTPSuiteAESSHA256, cert, Digest(cert), at),
		"trailing octets": VerifyOFTPEERP(content, append(bytes.Clone(sig), 0x05, 0x00), OFTPSuiteAESSHA256, cert, Digest(cert), at),
		"missing EOC":     VerifyOFTPEERP(content, sig[:len(sig)-2], OFTPSuiteAESSHA256, cert, Digest(cert), at),
	} {
		if !errors.Is(err, ErrOFTPSignature) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestBoundedCMSBER(t *testing.T) {
	deep := []byte{}
	for i := 0; i < 30; i++ {
		deep = append([]byte{0x30, 0x80}, deep...)
	}
	deep = append(deep, 0x05, 0x00)
	for i := 0; i < 30; i++ {
		deep = append(deep, 0, 0)
	}
	wide := []byte{0x30, 0x80}
	for i := 0; i < 5000; i++ {
		wide = append(wide, 0x05, 0x00)
	}
	wide = append(wide, 0, 0)
	for name, tc := range map[string]struct {
		wire []byte
		ok   bool
		n    int
	}{
		"definite sequence":                {[]byte{0x30, 0x03, 0x02, 0x01, 0x01}, true, 5},
		"indefinite sequence":              {[]byte{0x30, 0x80, 0x02, 0x01, 0x01, 0, 0}, true, 7},
		"chunked octet string":             {[]byte{0x24, 0x80, 0x04, 0x01, 'a', 0x04, 0x01, 'b', 0, 0}, true, 10},
		"long-form length":                 {[]byte{0x04, 0x81, 0x01, 'a'}, true, 4},
		"stops at element end":             {[]byte{0x05, 0x00, 0xff}, true, 2},
		"indefinite primitive":             {[]byte{0x04, 0x80, 'a', 0, 0}, false, 0},
		"no end of contents":               {[]byte{0x30, 0x80, 0x02, 0x01, 0x01}, false, 0},
		"constructed integer":              {[]byte{0x22, 0x03, 0x02, 0x01, 0x01}, false, 0},
		"octet string holding a sequence":  {[]byte{0x24, 0x80, 0x30, 0x00, 0, 0}, false, 0},
		"primitive sequence":               {[]byte{0x10, 0x00}, false, 0},
		"high tag number":                  {[]byte{0x1f, 0x81, 0x01, 0x00}, false, 0},
		"five length octets":               {[]byte{0x04, 0x85, 0, 0, 0, 0, 1, 'a'}, false, 0},
		"length past the end":              {[]byte{0x04, 0x05, 'a'}, false, 0},
		"child past the parent":            {[]byte{0x30, 0x02, 0x04, 0x05, 'a', 'b', 'c', 'd', 'e'}, false, 0},
		"end of contents at the top level": {[]byte{0x00, 0x00}, false, 0},
		"too deep":                         {deep, false, 0},
		"too many elements":                {wide, false, 0},
	} {
		remaining := 4096
		n, ok := boundedCMSBER(tc.wire, 0, &remaining)
		if ok != tc.ok || (ok && n != tc.n) {
			t.Errorf("%s: got %d %v, want %d %v", name, n, ok, tc.n, tc.ok)
		}
	}
}
