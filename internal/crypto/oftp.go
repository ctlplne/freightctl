package crypto

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"hash"
	"net"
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
	return signOFTPResponse(content, maxOFTPSignedEERPBody, suite, certificate, pkcs8, pin, now)
}

// SignOFTPNERP signs a NERP's fields (RFC 5024 §5.3.14 NERPSIG: the EERP's
// fields plus NERPCREA, the creator; the reason is not signed) the same
// way.
func SignOFTPNERP(content []byte, suite int, certificate, pkcs8 []byte, pin string, now time.Time) ([]byte, error) {
	return signOFTPResponse(content, maxOFTPSignedEERPBody+25, suite, certificate, pkcs8, pin, now)
}

func signOFTPResponse(content []byte, max, suite int, certificate, pkcs8 []byte, pin string, now time.Time) ([]byte, error) {
	digest, algorithm, size := oftpAlgorithms(suite)
	if digest == nil || len(content) <= size || len(content) > max {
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
	return verifyOFTPResponse(content, maxOFTPSignedEERPBody, signature, suite, certificate, pin, now)
}

// VerifyOFTPNERP checks a signed NERP the same way, over its signed fields.
func VerifyOFTPNERP(content, signature []byte, suite int, certificate []byte, pin string, now time.Time) error {
	return verifyOFTPResponse(content, maxOFTPSignedEERPBody+25, signature, suite, certificate, pin, now)
}

func verifyOFTPResponse(content []byte, max int, signature []byte, suite int, certificate []byte, pin string, now time.Time) error {
	digest, _, size := oftpAlgorithms(suite)
	if digest == nil || len(content) <= size || len(content) > max ||
		len(signature) == 0 || len(signature) > MaxOFTPEERPSignature {
		return ErrOFTPSignature
	}
	// CMS allows BER, and stations built on BouncyCastle send indefinite
	// lengths: bound the structure before any parser sees it.
	remaining := 4096
	if n, ok := boundedCMSBER(signature, 0, &remaining); !ok || n != len(signature) {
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

// ErrOFTPTrust is a partner station whose pinned CA file changed or whose
// TLS identity could not be established; nothing was sent.
var ErrOFTPTrust = errors.New("OFTP partner trust reference changed or TLS identity unverified")

// OFTPDestination is one partner OFTP2 station over TLS: a numeric address,
// the name its TLS certificate must carry, and the one CA (a PEM file,
// pinned by SHA-256) that must issue it.
type OFTPDestination struct {
	Address    string `json:"address"`
	ServerName string `json:"server_name"`
	CAFile     string `json:"ca_reference"`
	CASHA256   string `json:"ca_sha256"`
}

func (d OFTPDestination) Valid() bool {
	return ValidHTTPSPeer(d.Address, d.ServerName) && ValidAS2CertificateReference(d.CAFile) && httpsReadDigest(d.CASHA256)
}

// DialOFTP opens a TLS 1.3 connection to the pinned address, trusting only
// the pinned CA for the configured server name. No name resolution decides
// where the bytes go, and no session ticket is kept.
func DialOFTP(ctx context.Context, d OFTPDestination) (net.Conn, error) {
	if !d.Valid() {
		return nil, ErrOFTPTrust
	}
	trust, err := httpsReadTrust(HTTPSReadDestination{CAFile: d.CAFile, CASHA256: d.CASHA256, ServerName: d.ServerName})
	if err != nil {
		return nil, ErrOFTPTrust
	}
	trust.MinVersion, trust.MaxVersion = tls.VersionTLS13, tls.VersionTLS13
	dialer := tls.Dialer{NetDialer: &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 15 * time.Second}, Config: trust}
	conn, err := dialer.DialContext(ctx, "tcp", d.Address)
	if err != nil {
		var unknown x509.UnknownAuthorityError
		var invalid x509.CertificateInvalidError
		var hostname x509.HostnameError
		if errors.As(err, &unknown) || errors.As(err, &invalid) || errors.As(err, &hostname) {
			return nil, ErrOFTPTrust
		}
		return nil, err
	}
	return conn, nil
}

// ReadOFTPCertificate reads a partner's EERP certificate (DER) by reference
// and checks it against its pin.
func ReadOFTPCertificate(ref, pin string) ([]byte, error) {
	if !ValidAS2CertificateReference(ref) || !httpsReadDigest(pin) {
		return nil, ErrOFTPTrust
	}
	cert, err := ReadSecret(ref, MaxAS2Certificate)
	if err != nil {
		return nil, ErrOFTPTrust
	}
	defer cert.Close()
	if Digest(cert.Bytes) != pin {
		return nil, ErrOFTPTrust
	}
	return bytes.Clone(cert.Bytes), nil
}

// boundedCMSBER walks one BER element (RFC 5652 permits BER for CMS) and
// returns how many octets it took. It bounds nesting depth and the number
// of elements, accepts only low tag numbers and lengths of at most four
// octets, requires every indefinite length to end with its end-of-contents
// marker inside the input, and allows the constructed form only for
// SEQUENCE, SET, context or application tags, and OCTET STRING made of
// primitive OCTET STRING pieces (how streaming encoders chunk eContent).
func boundedCMSBER(wire []byte, depth int, remaining *int) (int, bool) {
	if depth > 24 || *remaining == 0 || len(wire) < 2 {
		return 0, false
	}
	(*remaining)--
	tag := wire[0]
	class, constructed, number := tag>>6, tag&0x20 != 0, tag&0x1f
	if number == 0x1f || (class == 0 && number == 0) {
		return 0, false
	}
	if class == 0 && constructed && number != asn1.TagSequence && number != asn1.TagSet && number != asn1.TagOctetString {
		return 0, false
	}
	if class == 0 && !constructed && (number == asn1.TagSequence || number == asn1.TagSet) {
		return 0, false
	}
	header, length, indefinite := 2, int(wire[1]), false
	switch {
	case wire[1] == 0x80:
		if !constructed {
			return 0, false
		}
		indefinite = true
	case wire[1] > 0x80:
		octets := int(wire[1] & 0x7f)
		if octets > 4 || len(wire) < 2+octets {
			return 0, false
		}
		length = 0
		for _, b := range wire[2 : 2+octets] {
			length = length<<8 | int(b)
		}
		header += octets
	}
	child := func(b []byte) (int, bool) {
		n, ok := boundedCMSBER(b, depth+1, remaining)
		if ok && class == 0 && number == asn1.TagOctetString && b[0] != asn1.TagOctetString {
			return 0, false
		}
		return n, ok
	}
	if indefinite {
		for at := header; ; {
			if len(wire)-at < 2 {
				return 0, false
			}
			if wire[at] == 0 && wire[at+1] == 0 {
				return at + 2, true
			}
			n, ok := child(wire[at:])
			if !ok {
				return 0, false
			}
			at += n
		}
	}
	if length > len(wire)-header {
		return 0, false
	}
	if constructed {
		for at := header; at < header+length; {
			n, ok := child(wire[at : header+length])
			if !ok {
				return 0, false
			}
			at += n
		}
	}
	return header + length, true
}

// PeSITDestination is a partner's PeSIT-TLS server: its numeric address,
// the name its certificate must carry and the pinned CA, exactly as for
// OFTP2.
type PeSITDestination = OFTPDestination

// DialPeSIT opens a TLS 1.3 connection to a partner's PeSIT-TLS server,
// trusting only the pinned CA for the configured name; the PeSIT password
// travels only inside it.
func DialPeSIT(ctx context.Context, d PeSITDestination) (net.Conn, error) {
	return DialOFTP(ctx, d)
}
