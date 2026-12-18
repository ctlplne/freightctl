package crypto

import (
	"bytes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"io"
	"math/big"
	"testing"
	"time"

	"github.com/digitorus/pkcs7"
)

func newStationIdentity(t *testing.T, name string) as4Identity {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name},
		NotBefore: as4TestNow.Add(-time.Hour), NotAfter: as4TestNow.Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment}
	cert, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	pkcs8, _ := x509.MarshalPKCS8PrivateKey(key)
	return as4Identity{cert: cert, pkcs8: pkcs8, pin: Digest(cert)}
}

// envelopedFile builds EnvelopedData for the station's certificate with the
// suite's cipher; segmented puts the ciphertext in a constructed [0] of
// 1000-octet OCTET STRINGs with indefinite lengths, as BouncyCastle streams.
func envelopedFile(t *testing.T, to as4Identity, content []byte, suite int, segmented bool) []byte {
	t.Helper()
	oid, size, newBlock := oftpContentCipher(suite)
	cert, _ := x509.ParseCertificate(to.cert)
	key := make([]byte, size)
	rand.Read(key)
	block, _ := newBlock(key)
	iv := make([]byte, block.BlockSize())
	rand.Read(iv)
	pad := block.BlockSize() - len(content)%block.BlockSize()
	plain := append(bytes.Clone(content), bytes.Repeat([]byte{byte(pad)}, pad)...)
	sealed := make([]byte, len(plain))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(sealed, plain)
	wrapped, err := rsa.EncryptPKCS1v15(rand.Reader, cert.PublicKey.(*rsa.PublicKey), key)
	if err != nil {
		t.Fatal(err)
	}
	ktri, _ := asn1.Marshal(struct {
		Version      int
		Recipient    cmsIssuerAndSerial
		KeyAlgorithm cmsAlgorithmIdentifier
		EncryptedKey []byte
	}{0, cmsIssuerAndSerial{Issuer: asn1.RawValue{FullBytes: cert.RawIssuer}, Serial: cert.SerialNumber}, cmsAlgorithmIdentifier{Algorithm: oidRSAEncryption, Parameters: asn1.RawValue{Tag: asn1.TagNull}}, wrapped})
	recipients := derTLV(0x31, ktri)
	algorithm, _ := asn1.Marshal(struct {
		Algorithm asn1.ObjectIdentifier
		IV        []byte
	}{oid, iv})
	dataOID := derTLV(0x06, oidData)
	if segmented {
		var parts [][]byte
		for rest := sealed; len(rest) > 0; {
			n := min(1000, len(rest))
			parts = append(parts, derTLV(0x04, rest[:n]))
			rest = rest[n:]
		}
		eci := berIndef(0x30, dataOID, algorithm, berIndef(0xa0, parts...))
		ed := berIndef(0x30, derTLV(0x02, []byte{0}), recipients, eci)
		return berIndef(0x30, derTLV(0x06, oidEnvelopedData), berIndef(0xa0, ed))
	}
	eci := derTLV(0x30, append(append(dataOID, algorithm...), derTLV(0x80, sealed)...))
	ed := derTLV(0x30, append(append(derTLV(0x02, []byte{0}), recipients...), eci...))
	return derTLV(0x30, append(derTLV(0x06, oidEnvelopedData), derTLV(0xa0, ed)...))
}

func openEnveloped(wire []byte, suite int, id as4Identity) ([]byte, error) {
	r, err := OpenCMSEnveloped(bytes.NewReader(wire), suite, id.cert, id.pkcs8, id.pin, as4TestNow)
	if err != nil {
		return nil, err
	}
	return io.ReadAll(r)
}

func TestOpenCMSEnvelopedDecryptsForThisStationOnly(t *testing.T) {
	station, other := newStationIdentity(t, "freightctl station"), newStationIdentity(t, "another station")
	content := bytes.Repeat([]byte("INVOIC;7007;2026-12-04;EUR;1250.00\r\n"), 7000)
	for _, suite := range []int{OFTPSuite3DESSHA256, OFTPSuiteAESSHA256, OFTPSuite3DESSHA512, OFTPSuiteAESSHA512} {
		for _, segmented := range []bool{false, true} {
			wire := envelopedFile(t, station, content, suite, segmented)
			if got, err := openEnveloped(wire, suite, station); err != nil || !bytes.Equal(got, content) {
				t.Fatalf("suite %d segmented=%v: %v (%d octets)", suite, segmented, err, len(got))
			}
			otherSuite := map[int]int{3: 4, 4: 3, 5: 6, 6: 5}[suite]
			_, size, newBlock := oftpContentCipher(suite)
			cbc, _ := newBlock(make([]byte, size))
			bs := cbc.BlockSize()
			// The content fills whole blocks, so the last plaintext block is
			// all padding, and CBC makes it D(C[n]) XOR C[n-1]. last is the
			// index of C[n-1]'s last octet: in DER the ciphertext ends the
			// file; segmented, the file ends with the last bs-octet part
			// (04 bs C[n]) and five end-of-contents.
			last := len(wire) - 1 - bs
			if segmented {
				end := len(wire) - 10
				if !bytes.Equal(wire[end:], make([]byte, 10)) || wire[end-bs-2] != 0x04 || int(wire[end-bs-1]) != bs {
					t.Fatalf("suite %d: unexpected segmented layout", suite)
				}
				last = end - bs - 3
			}
			// Flipping the low bit of C[n-1]'s last octet flips the low bit
			// of the padding length p. p^1 is never valid PKCS#7 padding:
			// 0 or bs+1 is out of range, and otherwise the octet before it
			// still says p. So this damage is refused every time. (A flip
			// inside C[n] itself makes the last block random, which ends in
			// valid padding about one time in 256: no CBC reader can refuse
			// that reliably.)
			padding := bytes.Clone(wire)
			padding[last] ^= 1
			refusals := map[string][]byte{
				"another station's file": envelopedFile(t, other, content, suite, segmented),
				"trailing octets":        append(bytes.Clone(wire), 0),
				"damaged padding":        padding,
				"truncated":              wire[:len(wire)-20],
			}
			if segmented {
				closing := bytes.Clone(wire)
				closing[len(closing)-10] ^= 1 // the first end-of-contents
				refusals["damaged end-of-contents"] = closing
			}
			for name, wire := range refusals {
				if _, err := openEnveloped(wire, suite, station); !errors.Is(err, ErrCMSEnveloped) {
					t.Fatalf("suite %d segmented=%v %s: %v", suite, segmented, name, err)
				}
			}
			// CBC carries no checksum. A flip in an earlier block garbles
			// that block and flips one bit of the next, the padding stays
			// valid, and the reader cannot notice: encryption keeps a file
			// private but does not prove it unchanged. TLS protects the
			// octets on the way, signed files and the signed EERP's hash of
			// the envelope prove them end to end (docs/oftp2-receive.md).
			middle := bytes.Clone(wire)
			middle[last-4*bs] ^= 1
			if got, err := openEnveloped(middle, suite, station); err != nil || len(got) != len(content) || bytes.Equal(got, content) {
				t.Fatalf("suite %d segmented=%v: a changed middle block gave %v (%d octets, unchanged %v)", suite, segmented, err, len(got), bytes.Equal(got, content))
			}
			if _, err := openEnveloped(wire, otherSuite, station); !errors.Is(err, ErrCMSEnveloped) {
				t.Fatal("the content cipher of another suite was accepted")
			}
		}
	}
	// Interoperability: the pkcs7 library's AES-256-CBC EnvelopedData.
	cert, _ := x509.ParseCertificate(station.cert)
	pkcs7.ContentEncryptionAlgorithm = pkcs7.EncryptionAlgorithmAES256CBC
	wire, err := pkcs7.Encrypt(content, []*x509.Certificate{cert})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := openEnveloped(wire, OFTPSuiteAESSHA256, station); err != nil || !bytes.Equal(got, content) {
		t.Fatalf("pkcs7 library envelope: %v", err)
	}
	// A certificate without key encipherment is refused.
	signing := newAS4Identity(t, "signing only")
	if _, err := OpenCMSEnveloped(bytes.NewReader(wire), OFTPSuiteAESSHA256, signing.cert, signing.pkcs8, signing.pin, as4TestNow); !errors.Is(err, ErrCMSEnveloped) {
		t.Fatal("a signing-only certificate was used to decrypt")
	}
}
