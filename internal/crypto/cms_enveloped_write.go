package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"io"
	"time"
)

// CMSEnvelopedSize is the DER size of the CMS EnvelopedData SealCMSEnveloped
// writes for size octets of content to a recipient whose RSA modulus is
// modulus octets long: everything around the content is fixed once the
// recipient is known, and AES-CBC with PKCS#7 padding always adds 1 to 16
// octets.
func CMSEnvelopedSize(size int64, header int) int64 {
	return int64(header) + (size/aes.BlockSize+1)*aes.BlockSize
}

// SealCMSEnveloped encrypts size octets read from source to the pinned
// recipient certificate as one DER CMS ContentInfo holding EnvelopedData
// (RFC 5652 §6), the form RFC 5024 §6.3 uses for an encrypted virtual
// file: version 0, one KeyTransRecipientInfo (issuer and serial number,
// RSA PKCS#1 v1.5 key transport, as rsaEncryption names it), and the
// content (id-data) encrypted with a fresh random AES-256 key in CBC mode.
// Like locking a parcel in a box only the partner's key opens: the box key
// travels inside, sealed to the partner's certificate. Only the AES suites
// 04 and 06 are offered for sending; 3DES is accepted on receipt only. The
// certificate must be the pinned one, current and allow key encipherment.
// The content is streamed; the writer receives exactly the returned
// number of octets on success.
func SealCMSEnveloped(out io.Writer, source io.Reader, size int64, suite int, certificate []byte, pin string, now time.Time) (int64, error) {
	if suite != OFTPSuiteAESSHA256 && suite != OFTPSuiteAESSHA512 || size < 0 {
		return 0, ErrCMSEnveloped
	}
	cipherOID, keySize, newBlock := oftpContentCipher(suite)
	recipient, public := parseAS2Leaf(certificate, pin, x509.KeyUsageKeyEncipherment, now)
	if cipherOID == nil || public == nil {
		return 0, ErrCMSEnveloped
	}
	contentKey := ProtectBytes(make([]byte, keySize))
	defer contentKey.Close()
	iv := make([]byte, aes.BlockSize)
	if _, err := rand.Read(contentKey.Bytes); err != nil {
		return 0, ErrCMSEnveloped
	}
	if _, err := rand.Read(iv); err != nil {
		return 0, ErrCMSEnveloped
	}
	wrapped, err := rsa.EncryptPKCS1v15(rand.Reader, public, contentKey.Bytes) //nolint:staticcheck // RFC 5024 key transport is rsaEncryption
	if err != nil {
		return 0, ErrCMSEnveloped
	}
	header, err := cmsEnvelopedHeader(recipient, wrapped, cipherOID, iv, size)
	if err != nil {
		return 0, ErrCMSEnveloped
	}
	block, err := newBlock(contentKey.Bytes)
	if err != nil {
		return 0, ErrCMSEnveloped
	}
	n, err := out.Write(header)
	written := int64(n)
	if err != nil {
		return written, err
	}
	mode := cipher.NewCBCEncrypter(block, iv)
	buf := ProtectBytes(make([]byte, 32<<10))
	defer buf.Close()
	var read int64
	for {
		m, rerr := io.ReadFull(source, buf.Bytes)
		read += int64(m)
		if read > size {
			return written, ErrCMSEnveloped
		}
		final := errors.Is(rerr, io.EOF) || errors.Is(rerr, io.ErrUnexpectedEOF)
		if rerr != nil && !final {
			return written, rerr
		}
		chunk := buf.Bytes[:m]
		if final {
			if read != size {
				return written, ErrCMSEnveloped
			}
			padding := aes.BlockSize - m%aes.BlockSize
			for i := 0; i < padding; i++ {
				chunk = append(chunk, byte(padding))
			}
		}
		// A full buffer is a whole number of blocks (32 KiB).
		mode.CryptBlocks(chunk, chunk)
		n, err = out.Write(chunk)
		written += int64(n)
		if err != nil {
			return written, err
		}
		if final {
			return written, nil
		}
	}
}

// cmsEnvelopedHeader is every octet of the envelope before the encrypted
// content; the content's length follows from size.
func cmsEnvelopedHeader(recipient *x509.Certificate, wrapped []byte, cipherOID asn1.ObjectIdentifier, iv []byte, size int64) ([]byte, error) {
	info, err := asn1.Marshal(struct {
		Version      int
		Recipient    cmsIssuerAndSerial
		KeyAlgorithm cmsAlgorithmIdentifier
		EncryptedKey []byte
	}{0, cmsIssuerAndSerial{Issuer: asn1.RawValue{FullBytes: recipient.RawIssuer}, Serial: recipient.SerialNumber},
		cmsAlgorithmIdentifier{Algorithm: oidRSAEncryption, Parameters: asn1.NullRawValue}, wrapped})
	if err != nil {
		return nil, err
	}
	recipients := append(derHeader(0x31, int64(len(info))), info...)
	algorithm, err := asn1.Marshal(struct {
		Algorithm asn1.ObjectIdentifier
		IV        []byte
	}{cipherOID, iv})
	if err != nil {
		return nil, err
	}
	encrypted := CMSEnvelopedSize(size, 0)
	dataOID := append(derHeader(0x06, int64(len(oidData))), oidData...)
	contentHeader := derHeader(0x80, encrypted) // [0] IMPLICIT encryptedContent, primitive
	eciLen := int64(len(dataOID)+len(algorithm)+len(contentHeader)) + encrypted
	eci := append(append(append(derHeader(0x30, eciLen), dataOID...), algorithm...), contentHeader...)
	version := []byte{0x02, 0x01, 0x00}
	edLen := int64(len(version)+len(recipients)) + eciLen + int64(len(derHeader(0x30, eciLen)))
	ed := append(append(derHeader(0x30, edLen), version...), recipients...)
	explicitLen := edLen + int64(len(derHeader(0x30, edLen)))
	typeOID := append(derHeader(0x06, int64(len(oidEnvelopedData))), oidEnvelopedData...)
	outerLen := int64(len(typeOID)) + int64(len(derHeader(0xa0, explicitLen))) + explicitLen
	out := append(append(derHeader(0x30, outerLen), typeOID...), derHeader(0xa0, explicitLen)...)
	out = append(append(out, ed...), eci...)
	return out, nil
}

// CMSEnvelopedHeaderSize is the size of everything SealCMSEnveloped writes
// before the encrypted content for this recipient and content size, so the
// whole envelope's size can be bounded before anything is encrypted.
func CMSEnvelopedHeaderSize(certificate []byte, pin string, size int64, now time.Time) (int, error) {
	recipient, public := parseAS2Leaf(certificate, pin, x509.KeyUsageKeyEncipherment, now)
	if public == nil || size < 0 {
		return 0, ErrCMSEnveloped
	}
	header, err := cmsEnvelopedHeader(recipient, make([]byte, public.Size()), oidAES256CBC, make([]byte, aes.BlockSize), size)
	if err != nil {
		return 0, ErrCMSEnveloped
	}
	return len(header), nil
}
