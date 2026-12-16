package crypto

import (
	"bytes"
	"crypto"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"hash"
	"io"
	"math/big"
	"time"
)

// CMSSignedLayout is a DER CMS SignedData envelope (RFC 5652) that carries
// one source inside it, signed by one RSA key with PKCS#1 v1.5 over signed
// attributes (content type id-data and the content's message digest, no
// signing time), with the signer's certificate included. Without a signing
// time the envelope is the same every time for the same source and key, so
// its size can be announced before sending and every attempt sends the same
// octets.
type CMSSignedLayout struct {
	Size    int64
	content int64
	header  []byte // everything before the content octets
	trailer []byte // certificates and signerInfos, then nothing
	digest  []byte
	suite   int
}

var errCMSSignedLayout = errors.New("the signed envelope differs from its prepared layout")

type cmsAlgorithmIdentifier struct {
	Algorithm  asn1.ObjectIdentifier
	Parameters asn1.RawValue `asn1:"optional"`
}

type cmsAttribute struct {
	Type   asn1.ObjectIdentifier
	Values asn1.RawValue `asn1:"set"`
}

type cmsIssuerAndSerial struct {
	Issuer asn1.RawValue
	Serial *big.Int
}

// PrepareCMSSigned reads the source once (size octets) and builds the
// envelope's layout, signing with the key that belongs to the pinned
// certificate (which must be current and allow digital signatures). The
// suite (03 to 06) chooses SHA-256 or SHA-512.
func PrepareCMSSigned(source io.Reader, size int64, suite int, certificate, pkcs8 []byte, pin string, now time.Time) (*CMSSignedLayout, error) {
	digestOID, _, _ := oftpAlgorithms(suite)
	signer, public := parseAS2Leaf(certificate, pin, x509.KeyUsageDigitalSignature, now)
	if digestOID == nil || public == nil || size < 0 {
		return nil, ErrCMSSigned
	}
	private := parseAS2PrivateKey(pkcs8, public)
	if private == nil {
		return nil, ErrCMSSigned
	}
	h := OFTPFileHash(suite)
	if n, err := io.Copy(h, io.LimitReader(source, size+1)); err != nil || n != size {
		return nil, ErrCMSSigned
	}
	digest := h.Sum(nil)
	null := asn1.RawValue{Tag: asn1.TagNull}
	attribute := func(oid asn1.ObjectIdentifier, value any) cmsAttribute {
		raw, _ := asn1.Marshal(value)
		return cmsAttribute{Type: oid, Values: asn1.RawValue{Class: 0, Tag: 17, IsCompound: true, Bytes: raw}}
	}
	attributes, err := asn1.MarshalWithParams([]cmsAttribute{attribute(oidAttrContentType, oidIDData), attribute(oidAttrMessageDigest, digest)}, "set")
	if err != nil {
		return nil, ErrCMSSigned
	}
	hashed := OFTPFileHash(suite)
	hashed.Write(attributes)
	algorithm := crypto.SHA256
	if len(digest) == 64 {
		algorithm = crypto.SHA512
	}
	signature, err := rsa.SignPKCS1v15(nil, private, algorithm, hashed.Sum(nil))
	if err != nil {
		return nil, ErrCMSSigned
	}
	implicit := bytes.Clone(attributes)
	implicit[0] = 0xa0 // [0] IMPLICIT SET
	sid, _ := asn1.Marshal(cmsIssuerAndSerial{Issuer: asn1.RawValue{FullBytes: signer.RawIssuer}, Serial: signer.SerialNumber})
	digestAlgorithm, _ := asn1.Marshal(cmsAlgorithmIdentifier{Algorithm: digestOID, Parameters: null})
	signatureAlgorithm, _ := asn1.Marshal(cmsAlgorithmIdentifier{Algorithm: oidRSAEncryption, Parameters: null})
	version, _ := asn1.Marshal(1)
	signatureOctets, _ := asn1.Marshal(signature)
	var info []byte
	for _, part := range [][]byte{version, sid, digestAlgorithm, implicit, signatureAlgorithm, signatureOctets} {
		info = append(info, part...)
	}
	info = append(derHeader(0x30, int64(len(info))), info...)
	signerInfos := append(derHeader(0x31, int64(len(info))), info...)
	certificates := append(derHeader(0xa0, int64(len(certificate))), certificate...)
	trailer := append(certificates, signerInfos...)
	digestAlgorithms := append(derHeader(0x31, int64(len(digestAlgorithm))), digestAlgorithm...)

	octets := derHeader(0x04, size)
	explicit := derHeader(0xa0, int64(len(octets))+size)
	dataOID := append(derHeader(0x06, int64(len(oidData))), oidData...)
	encapLen := int64(len(dataOID)+len(explicit)+len(octets)) + size
	encap := derHeader(0x30, encapLen)
	sdLen := int64(len(version)+len(digestAlgorithms)+len(encap)) + encapLen + int64(len(trailer))
	sd := derHeader(0x30, sdLen)
	content := derHeader(0xa0, int64(len(sd))+sdLen)
	typeOID := append(derHeader(0x06, int64(len(oidSignedData))), oidSignedData...)
	outerLen := int64(len(typeOID)+len(content)+len(sd)) + sdLen
	header := derHeader(0x30, outerLen)
	for _, part := range [][]byte{typeOID, content, sd, version, digestAlgorithms, encap, dataOID, explicit, octets} {
		header = append(header, part...)
	}
	return &CMSSignedLayout{Size: int64(len(header)) + size + int64(len(trailer)), content: size, header: header, trailer: trailer, digest: digest, suite: suite}, nil
}

// Reader streams the envelope for the same source. The content is hashed
// again on the way: if it differs from what was signed, the stream fails
// before the signer information is sent.
func (l *CMSSignedLayout) Reader(source io.Reader) io.Reader {
	return io.MultiReader(bytes.NewReader(l.header), &digestCheck{r: io.LimitReader(source, l.content), h: OFTPFileHash(l.suite), want: l.digest, left: l.content},
		bytes.NewReader(l.trailer))
}

type digestCheck struct {
	r    io.Reader
	h    hash.Hash
	want []byte
	left int64
}

func (d *digestCheck) Read(p []byte) (int, error) {
	n, err := d.r.Read(p)
	d.h.Write(p[:n])
	d.left -= int64(n)
	if errors.Is(err, io.EOF) && (d.left != 0 || !bytes.Equal(d.h.Sum(nil), d.want)) {
		return n, errCMSSignedLayout
	}
	return n, err
}
