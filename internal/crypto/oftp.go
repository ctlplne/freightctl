package crypto

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"hash"
	"time"

	"github.com/digitorus/pkcs7"
)

// ErrOFTPSignature is an EERP that could not be signed or verified.
var ErrOFTPSignature = errors.New("OFTP EERP signature or pinned certificate verification failed")

// MaxOFTPEERPSignature bounds an EERP's CMS envelope: it carries the signed
// fields (at most 26+8+10+25+25+64 octets), one certificate and a signature.
const MaxOFTPEERPSignature = 32 << 10

// OFTP cipher suites (RFC 5024 §10.2) whose hash freightctl uses for a
// signed end-to-end response. Suites 01 and 02 hash with SHA-1, which
// freightctl does not sign with; suite 07 is not supported yet.
const (
	OFTPSuite3DESSHA256   = 3
	OFTPSuiteAESSHA256    = 4
	OFTPSuite3DESSHA512   = 5
	OFTPSuiteAESSHA512    = 6
	maxOFTPSignedEERPBody = 26 + 8 + 10 + 25 + 25 + 64
)

// OFTPFileHash returns the hash a signed EERP carries for files sent with
// suite, or nil when freightctl cannot sign an EERP for that suite.
func OFTPFileHash(suite int) hash.Hash {
	switch suite {
	case OFTPSuite3DESSHA256, OFTPSuiteAESSHA256:
		return sha256.New()
	case OFTPSuite3DESSHA512, OFTPSuiteAESSHA512:
		return sha512.New()
	}
	return nil
}

func oftpAlgorithms(suite int) (digest, signature asn1.ObjectIdentifier, size int) {
	switch suite {
	case OFTPSuite3DESSHA256, OFTPSuiteAESSHA256:
		return pkcs7.OIDDigestAlgorithmSHA256, pkcs7.OIDEncryptionAlgorithmRSASHA256, sha256.Size
	case OFTPSuite3DESSHA512, OFTPSuiteAESSHA512:
		return pkcs7.OIDDigestAlgorithmSHA512, pkcs7.OIDEncryptionAlgorithmRSASHA512, sha512.Size
	}
	return nil, nil, 0
}

// SignOFTPEERP signs an EERP's fields (RFC 5024 §5.3.10 EERPSIG): a CMS
// SignedData that carries the signed octets inside it, with the suite's
// digest and RSA PKCS#1 v1.5. The certificate must match its pin and allow
// digital signatures; the key must belong to it. No signing time is added,
// so the same EERP always signs to the same octets.
func SignOFTPEERP(content []byte, suite int, certificate, pkcs8 []byte, pin string, now time.Time) ([]byte, error) {
	digest, algorithm, size := oftpAlgorithms(suite)
	if digest == nil || len(content) <= size || len(content) > maxOFTPSignedEERPBody {
		return nil, ErrOFTPSignature
	}
	signer, public := parseAS2Leaf(certificate, pin, x509.KeyUsageDigitalSignature, now)
	if public == nil {
		return nil, ErrOFTPSignature
	}
	private := parseAS2PrivateKey(pkcs8, public)
	if private == nil {
		return nil, ErrOFTPSignature
	}
	signed, err := pkcs7.NewSignedData(content)
	if err != nil {
		return nil, ErrOFTPSignature
	}
	signed.SetDigestAlgorithm(digest)
	signed.SetEncryptionAlgorithm(algorithm)
	if err = signed.AddSigner(signer, private, pkcs7.SignerInfoConfig{SkipSigningTime: true}); err != nil {
		return nil, ErrOFTPSignature
	}
	signature, err := signed.Finish()
	if err != nil || len(signature) == 0 || len(signature) > MaxOFTPEERPSignature {
		return nil, ErrOFTPSignature
	}
	return signature, nil
}

// VerifyOFTPEERP checks that signature is a CMS SignedData by the exact
// pinned certificate, with the suite's digest, over exactly content.
func VerifyOFTPEERP(content, signature []byte, suite int, certificate []byte, pin string, now time.Time) error {
	digest, _, size := oftpAlgorithms(suite)
	if digest == nil || len(content) <= size || len(content) > maxOFTPSignedEERPBody ||
		len(signature) == 0 || len(signature) > MaxOFTPEERPSignature {
		return ErrOFTPSignature
	}
	remaining := 4096
	if !boundedCMSDER(signature, 0, &remaining) {
		return ErrOFTPSignature
	}
	peer, public := parseAS2Leaf(certificate, pin, x509.KeyUsageDigitalSignature, now)
	if public == nil {
		return ErrOFTPSignature
	}
	signed, err := pkcs7.Parse(signature)
	if err != nil || len(signed.Signers) != 1 || !bytes.Equal(signed.Content, content) {
		return ErrOFTPSignature
	}
	signer := signed.Signers[0]
	if !cmsAlgorithm(signer.DigestAlgorithm, digest) || signer.IssuerAndSerialNumber.SerialNumber == nil ||
		signer.IssuerAndSerialNumber.SerialNumber.Cmp(peer.SerialNumber) != 0 ||
		!bytes.Equal(signer.IssuerAndSerialNumber.IssuerName.FullBytes, peer.RawIssuer) {
		return ErrOFTPSignature
	}
	if len(signer.AuthenticatedAttributes) != 0 {
		var contentType asn1.ObjectIdentifier
		if signed.UnmarshalSignedAttribute(pkcs7.OIDAttributeContentType, &contentType) != nil || !contentType.Equal(pkcs7.OIDData) {
			return ErrOFTPSignature
		}
	}
	// Verify against the pinned certificate only, never one the envelope
	// brought along.
	signed.Certificates = []*x509.Certificate{peer}
	if signed.VerifyWithChainAtTime(nil, now) != nil {
		return ErrOFTPSignature
	}
	return nil
}
