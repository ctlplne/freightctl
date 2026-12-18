package crypto

import (
	"bufio"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"io"
	"time"
)

// ErrCMSEnveloped reports an encrypted virtual file that is not exactly one
// CMS EnvelopedData addressed to this station's certificate with the agreed
// content cipher, or whose decryption fails. Every cause looks the same to
// the sender.
var ErrCMSEnveloped = errors.New("not one CMS EnvelopedData this station can decrypt with the agreed cipher")

var (
	oidEnvelopedData = []byte{0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x03} // 1.2.840.113549.1.7.3
	oidAES256CBC     = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 42}
	oidDESEDE3CBC    = asn1.ObjectIdentifier{1, 2, 840, 113549, 3, 7}
)

// oftpContentCipher is the content cipher an OFTP2 cipher suite names
// (RFC 5024 §10.2): suites 03 and 05 are 3DES, 04 and 06 are AES-256, each
// in CBC mode.
func oftpContentCipher(suite int) (asn1.ObjectIdentifier, int, func([]byte) (cipher.Block, error)) {
	switch suite {
	case OFTPSuite3DESSHA256, OFTPSuite3DESSHA512:
		return oidDESEDE3CBC, 24, des.NewTripleDESCipher
	case OFTPSuiteAESSHA256, OFTPSuiteAESSHA512:
		return oidAES256CBC, 32, aes.NewCipher
	}
	return nil, 0, nil
}

type cmsEnveloped struct {
	s       *berStream
	content *octets
	mode    cipher.BlockMode
	block   int
	pending []byte // decrypted, not yet returned (the last block is held back)
	carry   []byte // ciphertext not yet a whole block
	out     []byte
	closers []berHeader
	done    bool
	err     error
}

func (c *cmsEnveloped) Read(p []byte) (int, error) {
	for len(c.out) == 0 {
		if c.err != nil {
			return 0, c.err
		}
		if c.done {
			return 0, io.EOF
		}
		buf := make([]byte, 32<<10)
		n, err := c.content.Read(buf)
		c.carry = append(c.carry, buf[:n]...)
		if whole := len(c.carry) / c.block * c.block; whole > 0 {
			plain := make([]byte, whole)
			c.mode.CryptBlocks(plain, c.carry[:whole])
			c.carry = c.carry[whole:]
			c.pending = append(c.pending, plain...)
			// Hold back the last block: it carries the padding.
			if keep := len(c.pending) - c.block; keep > 0 {
				c.out, c.pending = c.pending[:keep], bytes.Clone(c.pending[keep:])
			}
		}
		if errors.Is(err, io.EOF) {
			c.err = c.finish()
			if c.err == nil {
				c.done = true
			}
		} else if err != nil {
			c.err = ErrCMSEnveloped
		}
	}
	n := copy(p, c.out)
	c.out = c.out[n:]
	return n, nil
}

// finish removes the PKCS#7 padding from the held-back block and checks
// that the envelope closes properly with nothing after it.
func (c *cmsEnveloped) finish() error {
	if len(c.carry) != 0 || len(c.pending) != c.block {
		return ErrCMSEnveloped
	}
	pad := int(c.pending[c.block-1])
	if pad < 1 || pad > c.block {
		return ErrCMSEnveloped
	}
	for _, b := range c.pending[c.block-pad:] {
		if int(b) != pad {
			return ErrCMSEnveloped
		}
	}
	c.out = append(c.out, c.pending[:c.block-pad]...)
	c.pending = nil
	// encryptedContentInfo, then optional unprotected attributes [1],
	// then EnvelopedData, [0] and ContentInfo.
	last := len(c.closers) - 1
	if err := c.s.close(c.closers[last]); err != nil {
		return ErrCMSEnveloped
	}
	if b, err := c.s.r.Peek(1); err == nil && b[0] == 0xa1 {
		if _, err = c.s.capture(16 << 10); err != nil {
			return ErrCMSEnveloped
		}
	}
	for i := last - 1; i >= 0; i-- {
		if err := c.s.close(c.closers[i]); err != nil {
			return ErrCMSEnveloped
		}
	}
	if _, err := c.s.r.Peek(1); !errors.Is(err, io.EOF) {
		return ErrCMSEnveloped
	}
	return nil
}

// OpenCMSEnveloped reads a CMS ContentInfo holding EnvelopedData (DER, or
// BER as BouncyCastle streams it) and returns the decrypted content as it
// arrives. The content key must be transported to this station's
// certificate (issuer and serial number) with RSA PKCS#1 v1.5, and the
// content cipher must be the one the OFTP suite names (3DES or AES-256 in
// CBC mode). The certificate must be the pinned one, current and allow key
// encipherment; the key must belong to it. The reader reports io.EOF only
// after valid padding and a properly closed envelope, so a caller publishes
// nothing that did not decrypt cleanly.
//
// Decrypting cleanly is not integrity: CBC has no checksum. A changed
// middle block decrypts to other bytes without an error, and a changed
// last block still ends in valid padding about one time in 256. Integrity
// comes from the transport (TLS), from a signature inside the envelope
// (OpenCMSSigned) or from the sender comparing the signed EERP's hash of
// the envelope.
func OpenCMSEnveloped(r io.Reader, suite int, certificate, pkcs8 []byte, pin string, now time.Time) (io.Reader, error) {
	cipherOID, keySize, newBlock := oftpContentCipher(suite)
	station, public := parseAS2Leaf(certificate, pin, x509.KeyUsageKeyEncipherment, now)
	if cipherOID == nil || public == nil {
		return nil, ErrCMSEnveloped
	}
	private := parseAS2PrivateKey(pkcs8, public)
	if private == nil {
		return nil, ErrCMSEnveloped
	}
	s := &berStream{r: bufio.NewReaderSize(r, 32<<10)}
	var closers []berHeader
	open := func(class, tag int) error {
		h, err := s.expect(class, tag, true)
		if err == nil {
			closers = append(closers, h)
		}
		return err
	}
	if open(0, 16) != nil || s.exact(0, 6, oidEnvelopedData) != nil || open(2, 0) != nil || open(0, 16) != nil {
		return nil, ErrCMSEnveloped
	}
	version, err := s.expect(0, 2, false)
	if err != nil || version.length != 1 {
		return nil, ErrCMSEnveloped
	}
	if v, err := s.byte(); err != nil || (v != 0 && v != 2) {
		return nil, ErrCMSEnveloped
	}
	if b, err := s.r.Peek(1); err != nil || b[0] == 0xa0 {
		return nil, ErrCMSEnveloped // originator information is not accepted
	}
	recipients, err := s.capture(64 << 10)
	if err != nil {
		return nil, ErrCMSEnveloped
	}
	key, ok := cmsContentKey(recipients, station, private, keySize)
	if !ok {
		return nil, ErrCMSEnveloped
	}
	if open(0, 16) != nil || s.exact(0, 6, oidData) != nil {
		return nil, ErrCMSEnveloped
	}
	algorithmDER, err := s.capture(256)
	if err != nil {
		return nil, ErrCMSEnveloped
	}
	var algorithm struct {
		Algorithm asn1.ObjectIdentifier
		IV        []byte
	}
	if rest, err := asn1.Unmarshal(algorithmDER, &algorithm); err != nil || len(rest) != 0 || !algorithm.Algorithm.Equal(cipherOID) {
		return nil, ErrCMSEnveloped
	}
	block, err := newBlock(key)
	if err != nil || len(algorithm.IV) != block.BlockSize() {
		return nil, ErrCMSEnveloped
	}
	// [0] IMPLICIT encryptedContent: primitive, or constructed from
	// OCTET STRING segments.
	h, err := s.header()
	if err != nil || h.class != 2 || h.tag != 0 {
		return nil, ErrCMSEnveloped
	}
	content := &octets{s: s}
	if h.constructed {
		content.stack = []berHeader{h}
	} else {
		content.left = h.length
		content.stack = []berHeader{{length: h.length, end: h.end}}
	}
	return &cmsEnveloped{s: s, content: content, mode: cipher.NewCBCDecrypter(block, algorithm.IV), block: block.BlockSize(), closers: closers}, nil
}

// cmsContentKey finds the KeyTransRecipientInfo for the station's
// certificate and unwraps the content key. A wrong key yields a random one
// of the right size (no oracle); the content then fails to decrypt.
func cmsContentKey(recipients []byte, station *x509.Certificate, private *rsa.PrivateKey, size int) ([]byte, bool) {
	var set asn1.RawValue
	if rest, err := asn1.Unmarshal(recipients, &set); err != nil || len(rest) != 0 || set.Tag != 17 || !set.IsCompound {
		return nil, false
	}
	for rest := set.Bytes; len(rest) > 0; {
		var info struct {
			Version      int
			Recipient    cmsIssuerAndSerial
			KeyAlgorithm cmsAlgorithmIdentifier
			EncryptedKey []byte
		}
		var err error
		if rest, err = asn1.Unmarshal(rest, &info); err != nil {
			return nil, false // only key transport recipients are understood
		}
		if info.Version != 0 || info.Recipient.Serial == nil || info.Recipient.Serial.Cmp(station.SerialNumber) != 0 ||
			!bytes.Equal(info.Recipient.Issuer.FullBytes, station.RawIssuer) {
			continue
		}
		if !info.KeyAlgorithm.Algorithm.Equal(oidRSAEncryption) {
			return nil, false
		}
		key := make([]byte, size)
		if _, err = rand.Read(key); err != nil {
			return nil, false
		}
		if rsa.DecryptPKCS1v15SessionKey(nil, private, info.EncryptedKey, key) != nil {
			return nil, false
		}
		return key, true
	}
	return nil, false
}
