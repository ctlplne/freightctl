package crypto

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"math/big"
	"time"

	"github.com/digitorus/pkcs7"
)

const (
	MaxAS2SignedMessage = MaxAS2SignedEntity + (128 << 10)
	MaxAS2Envelope      = MaxAS2SignedMessage + (16 << 10)
	MaxAS2PrivateKey    = 16 << 10
)

var (
	ErrAS2Envelope  = errors.New("AS2 encrypted message or pinned recipient could not be authenticated")
	oidAuthEnvelope = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 1, 23}
	oidRSAOAEP      = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 7}
	oidMGF1         = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 8}
)

// The zero value selects AuthEnvelopedData with AES-256-GCM. EnvelopedData
// is a separate outbound choice for a peer that requires that container.
type AS2EnvelopeProfile string

const AS2EnvelopeAES256CBC AS2EnvelopeProfile = "cms-enveloped-data-aes256-cbc-rsa-oaep-sha256-v1"

func (p AS2EnvelopeProfile) Valid() bool { return p == "" || p == AS2EnvelopeAES256CBC }

type as2EnvelopeContentInfo struct {
	Type asn1.ObjectIdentifier
	Data asn1.RawValue `asn1:"explicit,tag:0"`
}

type as2EnvelopedData struct {
	Version    int
	Recipients []envelopeRecipient `asn1:"set"`
	Encrypted  envelopeCiphertext
}

type authEnvelope struct {
	Version    int
	Recipients []envelopeRecipient `asn1:"set"`
	Encrypted  envelopeCiphertext
	Tag        []byte
}

type envelopeRecipient struct {
	Version   int
	ID        envelopeIssuerSerial
	Algorithm pkix.AlgorithmIdentifier
	Key       []byte
}

type envelopeIssuerSerial struct {
	Issuer asn1.RawValue
	Serial *big.Int
}

type envelopeCiphertext struct {
	Type      asn1.ObjectIdentifier
	Algorithm pkix.AlgorithmIdentifier
	Data      asn1.RawValue `asn1:"tag:0"`
}

type as2OAEPParameters struct {
	Hash pkix.AlgorithmIdentifier `asn1:"explicit,tag:0"`
	Mask pkix.AlgorithmIdentifier `asn1:"explicit,tag:1"`
}

type as2GCMParameters struct {
	Nonce   []byte
	TagSize int
}

// OpenAS2Envelope admits the default authenticated single-recipient envelope.
func OpenAS2Envelope(wire, certificate, pkcs8 []byte, pin string, now time.Time) (*Secret, error) {
	return OpenAS2EnvelopeProfile("", wire, certificate, pkcs8, pin, now)
}

// OpenAS2EnvelopeProfile decrypts the selected CMS profile. CBC plaintext
// remains untrusted until the caller verifies its inner sender signature.
func OpenAS2EnvelopeProfile(profile AS2EnvelopeProfile, wire, certificate, pkcs8 []byte, pin string, now time.Time) (*Secret, error) {
	if !profile.Valid() || len(wire) == 0 || len(wire) > MaxAS2Envelope {
		return nil, ErrAS2Envelope
	}
	peer, public := parseAS2Leaf(certificate, pin, x509.KeyUsageKeyEncipherment, now)
	if public == nil {
		return nil, ErrAS2Envelope
	}
	parsedWire := wire
	if profile == AS2EnvelopeAES256CBC && bytes.HasPrefix(wire, []byte{0x30, 0x80}) {
		var converted bool
		parsedWire, converted = as2EnvelopeFromStreamingCMS(wire)
		if !converted {
			return nil, ErrAS2Envelope
		}
	}
	recipient, encrypted, ok := readAS2Envelope(profile, parsedWire, peer)
	if !ok || len(recipient.Key) != public.Size() {
		return nil, ErrAS2Envelope
	}
	private := parseAS2PrivateKey(pkcs8, public)
	if private == nil {
		return nil, ErrAS2Envelope
	}
	contentKey, err := rsa.DecryptOAEP(sha256.New(), nil, private, recipient.Key, nil)
	if err != nil || len(contentKey) != 32 {
		Clear(contentKey)
		return nil, ErrAS2Envelope
	}
	keyBuffer := ProtectBytes(contentKey)
	defer keyBuffer.Close()
	block, err := aes.NewCipher(keyBuffer.Bytes)
	if err != nil {
		return nil, ErrAS2Envelope
	}
	if profile == AS2EnvelopeAES256CBC {
		plain := ProtectBytes(bytes.Clone(encrypted.sealed))
		defer plain.Close()
		cipher.NewCBCDecrypter(block, encrypted.nonce).CryptBlocks(plain.Bytes, plain.Bytes)
		padding := int(plain.Bytes[len(plain.Bytes)-1])
		valid := subtle.ConstantTimeLessOrEq(1, padding) & subtle.ConstantTimeLessOrEq(padding, aes.BlockSize)
		for i := range aes.BlockSize {
			valid &= subtle.ConstantTimeByteEq(plain.Bytes[len(plain.Bytes)-1-i], byte(padding)) | subtle.ConstantTimeLessOrEq(padding, i)
		}
		if valid != 1 || len(plain.Bytes)-padding == 0 || len(plain.Bytes)-padding > MaxAS2SignedMessage {
			return nil, ErrAS2Envelope
		}
		return ProtectBytes(bytes.Clone(plain.Bytes[:len(plain.Bytes)-padding])), nil
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, ErrAS2Envelope
	}
	plain, err := gcm.Open(nil, encrypted.nonce, encrypted.sealed, nil)
	if err != nil {
		return nil, ErrAS2Envelope
	}
	return ProtectBytes(plain), nil
}

// SealAS2Envelope encrypts an already signed MIME message for the exact peer.
func SealAS2Envelope(profile AS2EnvelopeProfile, signed, certificate []byte, pin string, now time.Time) ([]byte, error) {
	if !profile.Valid() || len(signed) == 0 || len(signed) > MaxAS2SignedMessage {
		return nil, ErrAS2Envelope
	}
	peer, public := parseAS2Leaf(certificate, pin, x509.KeyUsageKeyEncipherment, now)
	if public == nil {
		return nil, ErrAS2Envelope
	}
	contentKey := ProtectBytes(make([]byte, 32))
	defer contentKey.Close()
	if _, err := rand.Read(contentKey.Bytes); err != nil {
		return nil, ErrAS2Envelope
	}
	wrapped, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, public, contentKey.Bytes, nil)
	if err != nil {
		return nil, ErrAS2Envelope
	}
	block, err := aes.NewCipher(contentKey.Bytes)
	if err != nil {
		return nil, ErrAS2Envelope
	}
	sha := pkix.AlgorithmIdentifier{Algorithm: pkcs7.OIDDigestAlgorithmSHA256}
	maskHash, err := asn1.Marshal(sha)
	if err != nil {
		return nil, ErrAS2Envelope
	}
	oaep, err := asn1.Marshal(as2OAEPParameters{
		Hash: sha, Mask: pkix.AlgorithmIdentifier{Algorithm: oidMGF1, Parameters: asn1.RawValue{FullBytes: maskHash}},
	})
	if err != nil {
		return nil, ErrAS2Envelope
	}
	recipient := envelopeRecipient{
		ID:        envelopeIssuerSerial{Issuer: asn1.RawValue{FullBytes: peer.RawIssuer}, Serial: peer.SerialNumber},
		Algorithm: pkix.AlgorithmIdentifier{Algorithm: oidRSAOAEP, Parameters: asn1.RawValue{FullBytes: oaep}},
		Key:       wrapped,
	}
	if profile == AS2EnvelopeAES256CBC {
		return sealAS2EnvelopedData(block, signed, recipient)
	}
	return sealAS2AuthEnvelopedData(block, signed, recipient)
}

func sealAS2AuthEnvelopedData(block cipher.Block, signed []byte, recipient envelopeRecipient) ([]byte, error) {
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, ErrAS2Envelope
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, ErrAS2Envelope
	}
	sealed := gcm.Seal(nil, nonce, signed, nil)
	payloadLen := len(sealed) - gcm.Overhead()
	params, err := asn1.Marshal(as2GCMParameters{Nonce: nonce, TagSize: gcm.Overhead()})
	if err != nil {
		return nil, ErrAS2Envelope
	}
	return marshalAS2Envelope(oidAuthEnvelope, authEnvelope{
		Recipients: []envelopeRecipient{recipient},
		Encrypted: envelopeCiphertext{
			Type:      pkcs7.OIDData,
			Algorithm: pkix.AlgorithmIdentifier{Algorithm: pkcs7.OIDEncryptionAlgorithmAES256GCM, Parameters: asn1.RawValue{FullBytes: params}},
			Data:      asn1.RawValue{Class: 2, Tag: 0, Bytes: sealed[:payloadLen]},
		},
		Tag: sealed[payloadLen:],
	})
}

func sealAS2EnvelopedData(block cipher.Block, signed []byte, recipient envelopeRecipient) ([]byte, error) {
	iv := make([]byte, aes.BlockSize)
	if _, err := rand.Read(iv); err != nil {
		return nil, ErrAS2Envelope
	}
	params, err := asn1.Marshal(iv)
	if err != nil {
		return nil, ErrAS2Envelope
	}
	padding := aes.BlockSize - len(signed)%aes.BlockSize
	padded := ProtectBytes(make([]byte, len(signed)+padding))
	defer padded.Close()
	copy(padded.Bytes, signed)
	for i := len(signed); i < len(padded.Bytes); i++ {
		padded.Bytes[i] = byte(padding)
	}
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(padded.Bytes, padded.Bytes)
	return marshalAS2Envelope(pkcs7.OIDEnvelopedData, as2EnvelopedData{
		Recipients: []envelopeRecipient{recipient},
		Encrypted: envelopeCiphertext{
			Type:      pkcs7.OIDData,
			Algorithm: pkix.AlgorithmIdentifier{Algorithm: pkcs7.OIDEncryptionAlgorithmAES256CBC, Parameters: asn1.RawValue{FullBytes: params}},
			Data:      asn1.RawValue{Class: 2, Tag: 0, Bytes: padded.Bytes},
		},
	})
}

func marshalAS2Envelope(oid asn1.ObjectIdentifier, data any) ([]byte, error) {
	content, err := asn1.Marshal(data)
	if err != nil {
		return nil, ErrAS2Envelope
	}
	wire, err := asn1.Marshal(as2EnvelopeContentInfo{
		Type: oid, Data: asn1.RawValue{Class: 2, Tag: 0, IsCompound: true, Bytes: content},
	})
	if err != nil || len(wire) > MaxAS2Envelope {
		return nil, ErrAS2Envelope
	}
	return wire, nil
}

func parseAS2Leaf(certificate []byte, pin string, usage x509.KeyUsage, now time.Time) (*x509.Certificate, *rsa.PublicKey) {
	if len(certificate) == 0 || len(certificate) > MaxAS2Certificate || Digest(certificate) != pin {
		return nil, nil
	}
	peer, err := x509.ParseCertificate(certificate)
	if err != nil {
		return nil, nil
	}
	return peer, usableAS2Certificate(peer, usage, now)
}

func parseAS2PrivateKey(wire []byte, public *rsa.PublicKey) *rsa.PrivateKey {
	if len(wire) == 0 || len(wire) > MaxAS2PrivateKey {
		return nil
	}
	key, err := x509.ParsePKCS8PrivateKey(wire)
	private, ok := key.(*rsa.PrivateKey)
	if err != nil || !ok || len(private.Primes) != 2 || !public.Equal(&private.PublicKey) {
		return nil
	}
	return private
}

type as2SealedCiphertext struct {
	nonce  []byte
	sealed []byte
}

func readAS2Envelope(profile AS2EnvelopeProfile, wire []byte, peer *x509.Certificate) (*envelopeRecipient, as2SealedCiphertext, bool) {
	var empty as2SealedCiphertext
	budget := 4096
	if !boundedCMSDER(wire, 0, &budget) {
		return nil, empty, false
	}
	var outer as2EnvelopeContentInfo
	if !exactCMSDER(wire, &outer) || !cmsTag(outer.Data, 2, 0) {
		return nil, empty, false
	}
	var envelope authEnvelope
	if profile == AS2EnvelopeAES256CBC {
		if !outer.Type.Equal(pkcs7.OIDEnvelopedData) {
			return nil, empty, false
		}
		var cbc as2EnvelopedData
		if !exactCMSDER(outer.Data.Bytes, &cbc) {
			return nil, empty, false
		}
		envelope.Version, envelope.Recipients, envelope.Encrypted = cbc.Version, cbc.Recipients, cbc.Encrypted
	} else if !outer.Type.Equal(oidAuthEnvelope) || !exactCMSDER(outer.Data.Bytes, &envelope) || len(envelope.Tag) != 16 {
		return nil, empty, false
	}
	if envelope.Version != 0 || len(envelope.Recipients) != 1 {
		return nil, empty, false
	}
	recipient := &envelope.Recipients[0]
	if recipient.Version != 0 || recipient.ID.Serial == nil || recipient.ID.Serial.Cmp(peer.SerialNumber) != 0 ||
		!bytes.Equal(recipient.ID.Issuer.FullBytes, peer.RawIssuer) || !recipient.Algorithm.Algorithm.Equal(oidRSAOAEP) {
		return nil, empty, false
	}
	var oaep as2OAEPParameters
	var mgfHash pkix.AlgorithmIdentifier
	if !exactCMSDER(recipient.Algorithm.Parameters.FullBytes, &oaep) ||
		!cmsAlgorithm(oaep.Hash, pkcs7.OIDDigestAlgorithmSHA256) || !oaep.Mask.Algorithm.Equal(oidMGF1) ||
		!exactCMSDER(oaep.Mask.Parameters.FullBytes, &mgfHash) || !cmsAlgorithm(mgfHash, pkcs7.OIDDigestAlgorithmSHA256) {
		return nil, empty, false
	}
	content := envelope.Encrypted
	if profile == AS2EnvelopeAES256CBC {
		var iv []byte
		if !content.Type.Equal(pkcs7.OIDData) || !content.Algorithm.Algorithm.Equal(pkcs7.OIDEncryptionAlgorithmAES256CBC) ||
			!exactCMSDER(content.Algorithm.Parameters.FullBytes, &iv) || len(iv) != aes.BlockSize ||
			content.Data.Class != 2 || content.Data.Tag != 0 || content.Data.IsCompound ||
			len(content.Data.Bytes) == 0 || len(content.Data.Bytes)%aes.BlockSize != 0 || len(content.Data.Bytes) > MaxAS2SignedMessage+aes.BlockSize {
			return nil, empty, false
		}
		return recipient, as2SealedCiphertext{nonce: iv, sealed: content.Data.Bytes}, true
	}
	var params as2GCMParameters
	if !content.Type.Equal(pkcs7.OIDData) || !content.Algorithm.Algorithm.Equal(pkcs7.OIDEncryptionAlgorithmAES256GCM) ||
		!exactCMSDER(content.Algorithm.Parameters.FullBytes, &params) || len(params.Nonce) != 12 || params.TagSize != len(envelope.Tag) ||
		content.Data.Class != 2 || content.Data.Tag != 0 || content.Data.IsCompound ||
		len(content.Data.Bytes) == 0 || len(content.Data.Bytes) > MaxAS2SignedMessage {
		return nil, empty, false
	}
	sealed := make([]byte, len(content.Data.Bytes)+len(envelope.Tag))
	copy(sealed, content.Data.Bytes)
	copy(sealed[len(content.Data.Bytes):], envelope.Tag)
	return recipient, as2SealedCiphertext{nonce: params.Nonce, sealed: sealed}, true
}

// Re-encoding checks fields that encoding/asn1 might otherwise ignore at the
// end of a sequence. The only BER entry is the bounded stock CBC wrapper
// converter above; extra envelope roles stay out of this path.
func exactCMSDER[T any](data []byte, result *T) bool {
	rest, err := asn1.Unmarshal(data, result)
	if err != nil || len(rest) != 0 {
		return false
	}
	canonical, err := asn1.Marshal(*result)
	return err == nil && bytes.Equal(data, canonical)
}
