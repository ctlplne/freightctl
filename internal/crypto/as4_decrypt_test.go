package crypto

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"strings"
	"testing"
)

// as4SealedFixture builds what an eDelivery AS4 sender puts in the security
// header for one encrypted attachment, and the attachment's ciphertext.
func as4SealedFixture(t *testing.T, to as4Identity, plain []byte, keySize int, edit func(string) string) ([]byte, []byte) {
	t.Helper()
	cert, err := x509.ParseCertificate(to.cert)
	if err != nil {
		t.Fatal(err)
	}
	key := make([]byte, keySize)
	rand.Read(key)
	wrapped, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, cert.PublicKey.(*rsa.PublicKey), key, nil)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := aes.NewCipher(key)
	gcm, _ := cipher.NewGCM(block)
	iv := make([]byte, 12)
	rand.Read(iv)
	sealed := gcm.Seal(append([]byte(nil), iv...), iv, plain, nil)
	alg := map[int]string{16: "aes128-gcm", 32: "aes256-gcm"}[keySize]
	header := `<xenc:EncryptedKey xmlns:xenc="http://www.w3.org/2001/04/xmlenc#" Id="EK-1"><xenc:EncryptionMethod Algorithm="http://www.w3.org/2009/xmlenc11#rsa-oaep"><ds:DigestMethod xmlns:ds="http://www.w3.org/2000/09/xmldsig#" Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><xenc11:MGF xmlns:xenc11="http://www.w3.org/2009/xmlenc11#" Algorithm="http://www.w3.org/2009/xmlenc11#mgf1sha256"/></xenc:EncryptionMethod>` +
		`<ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><wsse:SecurityTokenReference><ds:X509Data><ds:X509IssuerSerial><ds:X509IssuerName>` + cert.Issuer.String() + `</ds:X509IssuerName><ds:X509SerialNumber>` + cert.SerialNumber.String() + `</ds:X509SerialNumber></ds:X509IssuerSerial></ds:X509Data></wsse:SecurityTokenReference></ds:KeyInfo>` +
		`<xenc:CipherData><xenc:CipherValue>` + base64.StdEncoding.EncodeToString(wrapped) + `</xenc:CipherValue></xenc:CipherData><xenc:ReferenceList><xenc:DataReference URI="#ED-1"/></xenc:ReferenceList></xenc:EncryptedKey>` +
		`<xenc:EncryptedData xmlns:xenc="http://www.w3.org/2001/04/xmlenc#" Id="ED-1" MimeType="application/octet-stream" Type="http://docs.oasis-open.org/wss/oasis-wss-SwAProfile-1.1#Attachment-Content-Only"><xenc:EncryptionMethod Algorithm="http://www.w3.org/2009/xmlenc11#` + alg + `"/>` +
		`<ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><wsse:SecurityTokenReference xmlns:wsse11="http://docs.oasis-open.org/wss/oasis-wss-wssecurity-secext-1.1.xsd" wsse11:TokenType="http://docs.oasis-open.org/wss/oasis-wss-soap-message-security-1.1#EncryptedKey"><wsse:Reference URI="#EK-1"/></wsse:SecurityTokenReference></ds:KeyInfo>` +
		`<xenc:CipherData><xenc:CipherReference URI="cid:payload-1@partner.test"><xenc:Transforms><ds:Transform xmlns:ds="http://www.w3.org/2000/09/xmldsig#" Algorithm="http://docs.oasis-open.org/wss/oasis-wss-SwAProfile-1.1#Attachment-Ciphertext-Transform"/></xenc:Transforms></xenc:CipherReference></xenc:CipherData></xenc:EncryptedData>`
	if edit != nil {
		header = edit(header)
	}
	envelope := `<soapenv:Envelope xmlns:soapenv="http://www.w3.org/2003/05/soap-envelope"><soapenv:Header><wsse:Security xmlns:wsse="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd">` +
		header + `</wsse:Security></soapenv:Header><soapenv:Body/></soapenv:Envelope>`
	return []byte(envelope), sealed
}

func TestOpenAS4EncryptedAttachmentOnlyTheAgreedWay(t *testing.T) {
	receiver, stranger := newStationIdentity(t, "as4-receiver"), newStationIdentity(t, "as4-stranger")
	plain := bytes.Repeat([]byte("REMADV;7007;EUR;4410.50\r\n"), 1000)
	open := func(envelope, sealed []byte, id as4Identity) (*AS4Decrypted, error) {
		return OpenAS4EncryptedAttachment(envelope, "payload-1@partner.test", sealed, id.cert, id.pkcs8, id.pin, as4TestNow)
	}
	for _, size := range []int{16, 32} {
		envelope, sealed := as4SealedFixture(t, receiver, plain, size, nil)
		if !AS4PayloadEncrypted(envelope) {
			t.Fatal("encryption not noticed")
		}
		d, err := open(envelope, sealed, receiver)
		if err != nil || !bytes.Equal(d.Plain.Bytes, plain) || d.MimeType != "application/octet-stream" {
			t.Fatalf("key size %d: %v", size, err)
		}
		d.Plain.Close()
	}
	envelope, sealed := as4SealedFixture(t, receiver, plain, 16, nil)
	if _, err := open(envelope, sealed, stranger); err == nil {
		t.Fatal("a stranger decrypted it")
	}
	flipped := bytes.Clone(sealed)
	flipped[len(flipped)/2] ^= 1
	if _, err := open(envelope, flipped, receiver); err == nil {
		t.Fatal("a changed ciphertext was accepted")
	}
	if _, err := open(envelope, sealed[:len(sealed)-1], receiver); err == nil {
		t.Fatal("a cut tag was accepted")
	}
	for name, edit := range map[string]func(string) string{
		"OAEP with SHA-1": func(h string) string { return strings.Replace(h, "xmlenc#sha256", "xmldsig#sha1", 1) },
		"no MGF": func(h string) string {
			return strings.Replace(h, `<xenc11:MGF xmlns:xenc11="http://www.w3.org/2009/xmlenc11#" Algorithm="http://www.w3.org/2009/xmlenc11#mgf1sha256"/>`, "", 1)
		},
		"AES-CBC content":    func(h string) string { return strings.Replace(h, "xmlenc11#aes128-gcm", "xmlenc#aes128-cbc", 1) },
		"another attachment": func(h string) string { return strings.Replace(h, "cid:payload-1@", "cid:payload-2@", 1) },
		"attachment complete": func(h string) string {
			return strings.Replace(h, "#Attachment-Content-Only", "#Attachment-Complete", 1)
		},
		"another serial": func(h string) string { return strings.Replace(h, "<ds:X509SerialNumber>", "<ds:X509SerialNumber>9", 1) },
		"unlisted data": func(h string) string {
			return strings.Replace(h, `<xenc:DataReference URI="#ED-1"/>`, `<xenc:DataReference URI="#ED-2"/>`, 1)
		},
		"another key reference": func(h string) string {
			return strings.Replace(h, `<wsse:Reference URI="#EK-1"/>`, `<wsse:Reference URI="#EK-2"/>`, 1)
		},
		"no ciphertext transform": func(h string) string {
			return strings.Replace(h, "#Attachment-Ciphertext-Transform", "#Attachment-Content-Signature-Transform", 1)
		},
		"second encrypted data": func(h string) string {
			i := strings.Index(h, "<xenc:EncryptedData")
			return h + h[i:]
		},
	} {
		envelope, sealed := as4SealedFixture(t, receiver, plain, 16, edit)
		if _, err := open(envelope, sealed, receiver); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// freightctl's own encrypted message opens with its own decryptor, keeps a
// signature that still verifies over the plaintext, and refuses a payload
// that is not the signed one.
func TestSealAS4PayloadRoundTrip(t *testing.T) {
	signer, receiver := newAS4Identity(t, "as4-signer"), newStationIdentity(t, "as4-receiver")
	payload := bytes.Repeat([]byte("INVOIC;8008;EUR;990.00\r\n"), 5000)
	m := testAS4Message(payload)
	prepared, err := PrepareAS4UserMessage(m, signer.cert, signer.pkcs8, signer.pin, as4TestNow)
	if err != nil {
		t.Fatal(err)
	}
	sealed, envelope, err := sealAS4Payload(prepared.Envelope, m, bytes.NewReader(payload), receiver.cert, receiver.pin, as4TestNow)
	if err != nil {
		t.Fatal(err)
	}
	if len(sealed) != 12+len(payload)+16 || bytes.Contains(sealed, payload[:24]) {
		t.Fatalf("ciphertext of %d octets", len(sealed))
	}
	in, err := VerifyAS4EncryptedUserMessage(envelope, m.PayloadID, signer.cert, signer.pin, as4TestNow)
	if err != nil || in.PayloadSHA256 != m.PayloadSHA256 {
		t.Fatalf("signature after sealing: %v", err)
	}
	if _, err := VerifyAS4UserMessage(envelope, m.PayloadID, signer.cert, signer.pin, as4TestNow); err == nil {
		t.Fatal("an encrypted message passed as an unencrypted one")
	}
	d, err := OpenAS4EncryptedAttachment(envelope, m.PayloadID, sealed, receiver.cert, receiver.pkcs8, receiver.pin, as4TestNow)
	if err != nil || !bytes.Equal(d.Plain.Bytes, payload) || d.Algorithm != "aes128-gcm" {
		t.Fatalf("open: %v", err)
	}
	other := bytes.Clone(payload)
	other[0] ^= 1
	if _, _, err := sealAS4Payload(prepared.Envelope, m, bytes.NewReader(other), receiver.cert, receiver.pin, as4TestNow); err == nil {
		t.Fatal("a payload that is not the signed one was sealed")
	}
	if _, _, err := sealAS4Payload(prepared.Envelope, m, bytes.NewReader(payload), signer.cert, signer.pin, as4TestNow); err == nil {
		t.Fatal("sealed to a certificate without key encipherment")
	}
}
