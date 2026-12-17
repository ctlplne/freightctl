package crypto

import (
	"bytes"
	"crypto/rand"
	"crypto/subtle"
	"crypto/x509"
	"io"
	"time"
)

// OFTPSessionAuth is OFTP2 secure authentication (RFC 5024 §4.2.4) for one
// session: this station proves it holds the key of its pinned certificate
// by opening the partner's challenge, and challenges the partner with 20
// random octets sealed to the partner's pinned certificate. Like each side
// sending the other a note in a box only the real addressee can open, and
// asking for it to be read back.
type OFTPSessionAuth struct {
	ownCert, partnerCert []byte
	ownKey               *Secret
	ownPin, partnerPin   string
	now                  time.Time
}

// NewOFTPSessionAuth checks both certificates now: this station's must be
// current, allow key encipherment and belong to its key; the partner's
// must be current and allow key encipherment. The key stays with the
// caller, who closes it after the session.
func NewOFTPSessionAuth(ownCert []byte, ownKey *Secret, ownPin string, partnerCert []byte, partnerPin string, now time.Time) (*OFTPSessionAuth, error) {
	_, own := parseAS2Leaf(ownCert, ownPin, x509.KeyUsageKeyEncipherment, now)
	_, partner := parseAS2Leaf(partnerCert, partnerPin, x509.KeyUsageKeyEncipherment, now)
	if own == nil || partner == nil || ownKey == nil || parseAS2PrivateKey(ownKey.Bytes, own) == nil {
		return nil, ErrOFTPTrust
	}
	return &OFTPSessionAuth{ownCert: ownCert, ownKey: ownKey, ownPin: ownPin, partnerCert: partnerCert, partnerPin: partnerPin, now: now}, nil
}

// Challenge seals 20 fresh random octets to the partner's certificate
// (CMS EnvelopedData, AES-256-CBC) and returns a constant-time check of
// the partner's answer.
func (a *OFTPSessionAuth) Challenge() ([]byte, func([]byte) bool, error) {
	plain := make([]byte, 20)
	if _, err := rand.Read(plain); err != nil {
		return nil, nil, err
	}
	var sealed bytes.Buffer
	if _, err := SealCMSEnveloped(&sealed, bytes.NewReader(plain), int64(len(plain)), OFTPSuiteAESSHA256, a.partnerCert, a.partnerPin, a.now); err != nil {
		return nil, nil, err
	}
	return sealed.Bytes(), func(response []byte) bool {
		return len(response) == len(plain) && subtle.ConstantTimeCompare(response, plain) == 1
	}, nil
}

// Answer opens a challenge sealed to this station's certificate with
// AES-256 or 3DES (any suite cipher may be used, RFC 5024 §5.3.17) and
// returns its 20 octets.
func (a *OFTPSessionAuth) Answer(challenge []byte) ([]byte, error) {
	for _, suite := range []int{OFTPSuiteAESSHA256, OFTPSuite3DESSHA256} {
		r, err := OpenCMSEnveloped(bytes.NewReader(challenge), suite, a.ownCert, a.ownKey.Bytes, a.ownPin, a.now)
		if err != nil {
			continue
		}
		plain, err := io.ReadAll(io.LimitReader(r, 21))
		if err == nil && len(plain) == 20 {
			return plain, nil
		}
	}
	return nil, ErrCMSEnveloped
}
