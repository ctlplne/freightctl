package crypto

import (
	"bufio"
	"bytes"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"hash"
	"io"
	"math/big"
	"time"
)

// ErrCMSSigned reports a signed virtual file that is not exactly one CMS
// SignedData with id-data content and one signer, or whose signature does
// not verify with the pinned partner certificate and the agreed digest.
var ErrCMSSigned = errors.New("not one CMS SignedData verified by the pinned partner certificate")

var (
	oidSignedData        = []byte{0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02} // 1.2.840.113549.1.7.2
	oidAttrContentType   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 3}            //
	oidAttrMessageDigest = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 4}            //
	oidIDData            = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}            //
	oidRSAEncryption     = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}            //
)

// capture reads one complete BER element (definite or indefinite) and
// returns its octets exactly as they travelled, refusing anything larger
// than limit.
func (s *berStream) capture(limit int) ([]byte, error) {
	var out bytes.Buffer
	s.rec = &out
	defer func() { s.rec = nil }()
	var walk func(depth int) error
	walk = func(depth int) error {
		if depth > 16 {
			return ErrCMSSigned
		}
		h, err := s.header()
		if err != nil {
			return err
		}
		if h.length >= 0 {
			if h.length > int64(limit-out.Len()) {
				return ErrCMSSigned
			}
			if _, err = io.CopyN(&out, s.r, h.length); err != nil {
				return ErrCMSSigned
			}
			s.pos += h.length
			return nil
		}
		for {
			if b, err := s.r.Peek(2); err == nil && b[0] == 0 && b[1] == 0 {
				s.byte()
				s.byte()
				return nil
			}
			if err = walk(depth + 1); err != nil {
				return err
			}
			if out.Len() > limit {
				return ErrCMSSigned
			}
		}
	}
	err := walk(0)
	return out.Bytes(), err
}

type cmsSigned struct {
	s       *berStream
	content *octets
	closers []berHeader
	digest  hash.Hash
	verify  func(digest []byte, signerInfos []byte) error
	err     error
}

func (c *cmsSigned) Read(p []byte) (int, error) {
	if c.err != nil {
		return 0, c.err
	}
	n, err := c.content.Read(p)
	c.digest.Write(p[:n])
	if errors.Is(err, io.EOF) {
		if err = c.finish(); err == nil {
			err = io.EOF
		}
	} else if err != nil {
		err = ErrCMSSigned
	}
	if err != nil {
		c.err = err
	}
	return n, err
}

func (c *cmsSigned) finish() error {
	// encapContentInfo's [0] and SEQUENCE.
	for _, h := range []berHeader{c.closers[len(c.closers)-1], c.closers[len(c.closers)-2]} {
		if err := c.s.close(h); err != nil {
			return ErrCMSSigned
		}
	}
	c.closers = c.closers[:len(c.closers)-2]
	// Certificates [0] and CRLs [1] are skipped: only the pinned
	// certificate counts, never one the envelope brings along.
	for _, tag := range []byte{0xa0, 0xa1} {
		if b, err := c.s.r.Peek(1); err == nil && b[0] == tag {
			if _, err = c.s.capture(256 << 10); err != nil {
				return ErrCMSSigned
			}
		}
	}
	signerInfos, err := c.s.capture(64 << 10)
	if err != nil {
		return ErrCMSSigned
	}
	for i := len(c.closers) - 1; i >= 0; i-- {
		if err := c.s.close(c.closers[i]); err != nil {
			return ErrCMSSigned
		}
	}
	if _, err := c.s.r.Peek(1); !errors.Is(err, io.EOF) {
		return ErrCMSSigned
	}
	return c.verify(c.digest.Sum(nil), signerInfos)
}

// OpenCMSSigned reads a CMS ContentInfo holding SignedData with id-data
// content carried inside (DER, or BER as BouncyCastle streams it) and
// returns the content as it arrives. Only after the last octet does it
// check the one SignerInfo: issued to the pinned certificate (which must be
// current and allow digital signatures), with the suite's digest, signed
// attributes whose message digest equals the content's, and an RSA PKCS#1
// v1.5 signature over them. The reader reports io.EOF only when all of that
// holds, so a caller publishes nothing it has not verified.
func OpenCMSSigned(r io.Reader, suite int, certificate []byte, pin string, now time.Time) (io.Reader, error) {
	digestOID, signatureOID, size := oftpAlgorithms(suite)
	peer, public := parseAS2Leaf(certificate, pin, x509.KeyUsageDigitalSignature, now)
	if digestOID == nil || public == nil {
		return nil, ErrCMSSigned
	}
	algorithm := x509.SHA256WithRSA
	if size == 64 {
		algorithm = x509.SHA512WithRSA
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
	fail := func(err error) (io.Reader, error) {
		if err != nil {
			return nil, ErrCMSSigned
		}
		return nil, nil
	}
	// ContentInfo { id-signedData, [0] { SignedData { version,
	// digestAlgorithms, EncapsulatedContentInfo { id-data, [0] { OCTET
	// STRING } }, [0] certificates, [1] crls, signerInfos } } }
	if err := open(0, 16); err != nil {
		return fail(err)
	}
	if err := s.exact(0, 6, oidSignedData); err != nil {
		return fail(err)
	}
	if err := open(2, 0); err != nil {
		return fail(err)
	}
	if err := open(0, 16); err != nil {
		return fail(err)
	}
	version, err := s.expect(0, 2, false)
	if err != nil || version.length != 1 {
		return fail(ErrCMSSigned)
	}
	if v, err := s.byte(); err != nil || (v != 1 && v != 3) {
		return fail(ErrCMSSigned)
	}
	if _, err = s.capture(1 << 10); err != nil { // digestAlgorithms
		return fail(err)
	}
	if err = open(0, 16); err != nil {
		return fail(err)
	}
	if err = s.exact(0, 6, oidData); err != nil {
		return fail(err)
	}
	if err = open(2, 0); err != nil {
		return fail(err)
	}
	h, err := s.expect(0, 4, false)
	content := &octets{s: s}
	if err != nil {
		if h.class != 0 || h.tag != 4 || !h.constructed {
			return fail(ErrCMSSigned)
		}
		content.stack = []berHeader{h}
	} else {
		content.left = h.length
		content.stack = []berHeader{{length: h.length, end: h.end}}
	}
	verify := func(digest, signerInfos []byte) error {
		return verifyCMSSigner(signerInfos, digest, digestOID, signatureOID, algorithm, peer)
	}
	return &cmsSigned{s: s, content: content, closers: closers, digest: OFTPFileHash(suite), verify: verify}, nil
}

func verifyCMSSigner(signerInfos, digest []byte, digestOID, signatureOID asn1.ObjectIdentifier, algorithm x509.SignatureAlgorithm, peer *x509.Certificate) error {
	var set asn1.RawValue
	if rest, err := asn1.Unmarshal(signerInfos, &set); err != nil || len(rest) != 0 || set.Class != 0 || set.Tag != 17 || !set.IsCompound {
		return ErrCMSSigned
	}
	var info asn1.RawValue
	if rest, err := asn1.Unmarshal(set.Bytes, &info); err != nil || len(rest) != 0 || info.Tag != 16 || !info.IsCompound {
		return ErrCMSSigned // exactly one signer
	}
	var fields []asn1.RawValue
	for rest := info.Bytes; len(rest) > 0; {
		var f asn1.RawValue
		var err error
		if rest, err = asn1.Unmarshal(rest, &f); err != nil {
			return ErrCMSSigned
		}
		fields = append(fields, f)
	}
	// version, sid, digestAlgorithm, [0] signedAttrs, signatureAlgorithm,
	// signature; unsigned attributes are not accepted.
	if len(fields) != 6 || fields[3].Class != 2 || fields[3].Tag != 0 || !fields[3].IsCompound {
		return ErrCMSSigned
	}
	var sid struct {
		Issuer asn1.RawValue
		Serial *big.Int
	}
	if rest, err := asn1.Unmarshal(fields[1].FullBytes, &sid); err != nil || len(rest) != 0 || sid.Serial == nil ||
		sid.Serial.Cmp(peer.SerialNumber) != 0 || !bytes.Equal(sid.Issuer.FullBytes, peer.RawIssuer) {
		return ErrCMSSigned
	}
	var digestAlgorithm, signatureAlgorithm struct {
		Algorithm  asn1.ObjectIdentifier
		Parameters asn1.RawValue `asn1:"optional"`
	}
	if rest, err := asn1.Unmarshal(fields[2].FullBytes, &digestAlgorithm); err != nil || len(rest) != 0 || !digestAlgorithm.Algorithm.Equal(digestOID) {
		return ErrCMSSigned
	}
	if rest, err := asn1.Unmarshal(fields[4].FullBytes, &signatureAlgorithm); err != nil || len(rest) != 0 {
		return ErrCMSSigned
	}
	if !signatureAlgorithm.Algorithm.Equal(oidRSAEncryption) && !signatureAlgorithm.Algorithm.Equal(signatureOID) {
		return ErrCMSSigned
	}
	var signature []byte
	if rest, err := asn1.Unmarshal(fields[5].FullBytes, &signature); err != nil || len(rest) != 0 {
		return ErrCMSSigned
	}
	// Signed attributes: content type id-data and the message digest of
	// exactly the content that arrived, each once with one value.
	seen := map[string]bool{}
	var contentType, messageDigest bool
	for rest := fields[3].Bytes; len(rest) > 0; {
		var attribute struct {
			Type   asn1.ObjectIdentifier
			Values asn1.RawValue `asn1:"set"`
		}
		var err error
		if rest, err = asn1.Unmarshal(rest, &attribute); err != nil || seen[attribute.Type.String()] || !cmsOneValue(attribute.Values.Bytes) {
			return ErrCMSSigned
		}
		seen[attribute.Type.String()] = true
		switch {
		case attribute.Type.Equal(oidAttrContentType):
			var oid asn1.ObjectIdentifier
			if r, err := asn1.Unmarshal(attribute.Values.Bytes, &oid); err != nil || len(r) != 0 || !oid.Equal(oidIDData) {
				return ErrCMSSigned
			}
			contentType = true
		case attribute.Type.Equal(oidAttrMessageDigest):
			var value []byte
			if r, err := asn1.Unmarshal(attribute.Values.Bytes, &value); err != nil || len(r) != 0 || !bytes.Equal(value, digest) {
				return ErrCMSSigned
			}
			messageDigest = true
		}
	}
	if !contentType || !messageDigest {
		return ErrCMSSigned
	}
	// The signature covers the attributes' DER SET encoding (RFC 5652 5.4).
	signed := bytes.Clone(fields[3].FullBytes)
	signed[0] = 0x31
	if peer.CheckSignature(algorithm, signed, signature) != nil {
		return ErrCMSSigned
	}
	return nil
}
