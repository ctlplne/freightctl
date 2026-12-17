package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"math/big"
	"strings"
	"time"

	"github.com/beevik/etree"
)

// ErrAS4Decryption reports an encrypted AS4 payload this receiver cannot
// open: not encrypted the agreed way, not for this receiver's certificate,
// or failing its authentication tag. Every cause looks the same to the
// sender (EBMS:0102 FailedDecryption).
var ErrAS4Decryption = errors.New("the AS4 payload cannot be decrypted with this receiver's certificate")

// MaxAS4EncryptedPayload bounds an encrypted payload: AES-GCM authenticates
// only after the last octet, so the ciphertext is held in protected memory
// and opened whole before anything reaches custody.
const MaxAS4EncryptedPayload = 64 << 20

const (
	as4XENC            = "http://www.w3.org/2001/04/xmlenc#"
	as4XENC11          = "http://www.w3.org/2009/xmlenc11#"
	as4RSAOAEP         = "http://www.w3.org/2009/xmlenc11#rsa-oaep"
	as4MGF1SHA256      = "http://www.w3.org/2009/xmlenc11#mgf1sha256"
	as4AES128GCM       = "http://www.w3.org/2009/xmlenc11#aes128-gcm"
	as4AES256GCM       = "http://www.w3.org/2009/xmlenc11#aes256-gcm"
	as4ContentOnly     = "http://docs.oasis-open.org/wss/oasis-wss-SwAProfile-1.1#Attachment-Content-Only"
	as4CiphertextXform = "http://docs.oasis-open.org/wss/oasis-wss-SwAProfile-1.1#Attachment-Ciphertext-Transform"
	as4EncryptedKeyTok = "http://docs.oasis-open.org/wss/oasis-wss-soap-message-security-1.1#EncryptedKey"
)

// AS4PayloadEncrypted reports whether the message's security header holds
// encryption (an EncryptedKey or EncryptedData), so the receiver can decide
// before reading the payload.
func AS4PayloadEncrypted(envelope []byte) bool {
	doc, err := as4Parse(envelope)
	if err != nil {
		return false
	}
	security := as4Only(as4Only(doc.Root(), as4SOAP, "Header"), as4WSSE, "Security")
	if security == nil {
		return false
	}
	for _, c := range security.ChildElements() {
		if as4Is(c, as4XENC, "EncryptedKey") || as4Is(c, as4XENC, "EncryptedData") {
			return true
		}
	}
	return false
}

// AS4Decrypted is an opened payload: the plaintext in protected memory and
// the content cipher that was used.
type AS4Decrypted struct {
	Plain     *Secret
	Algorithm string // aes128-gcm or aes256-gcm
	// MimeType is the payload part's type before encryption (the
	// EncryptedData MimeType): application/gzip for a compressed payload.
	MimeType string
}

// OpenAS4EncryptedAttachment decrypts an attachment encrypted the eDelivery
// AS4 way (WS-Security SwA 1.1 with XML Encryption 1.1): one EncryptedKey,
// RSA-OAEP with SHA-256 and MGF1-SHA-256, naming this receiver's
// certificate by issuer and serial number and listing exactly the one
// EncryptedData; that EncryptedData is Attachment-Content-Only, AES-GCM
// (128 or 256), keyed by that EncryptedKey, with a CipherReference to
// exactly this attachment through the Attachment-Ciphertext-Transform. The
// ciphertext is the 12-octet IV, the encrypted content and the 16-octet
// tag. Like a parcel whose lock key travels in a small envelope only this
// receiver can open: both must match before anything is unpacked. The
// signature is checked separately (over the plaintext, signed before
// encryption).
func OpenAS4EncryptedAttachment(envelope []byte, attachmentID string, ciphertext, certificate, pkcs8 []byte, pin string, now time.Time) (*AS4Decrypted, error) {
	receiver, public := parseAS2Leaf(certificate, pin, x509.KeyUsageKeyEncipherment, now)
	if receiver == nil || public == nil || len(ciphertext) < 12+16 || len(ciphertext) > MaxAS4EncryptedPayload+28 {
		return nil, ErrAS4Decryption
	}
	private := parseAS2PrivateKey(pkcs8, public)
	if private == nil {
		return nil, ErrAS4Decryption
	}
	doc, err := as4Parse(envelope)
	if err != nil {
		return nil, ErrAS4Decryption
	}
	security := as4Only(as4Only(doc.Root(), as4SOAP, "Header"), as4WSSE, "Security")
	key, data := as4Only(security, as4XENC, "EncryptedKey"), as4Only(security, as4XENC, "EncryptedData")
	if key == nil || data == nil {
		return nil, ErrAS4Decryption
	}
	keyID, dataID := key.SelectAttrValue("Id", ""), data.SelectAttrValue("Id", "")
	if keyID == "" || dataID == "" || !as4Shape(key, [2]string{as4XENC, "EncryptionMethod"}, [2]string{as4DS, "KeyInfo"}, [2]string{as4XENC, "CipherData"}, [2]string{as4XENC, "ReferenceList"}) {
		return nil, ErrAS4Decryption
	}
	// Key transport: RSA-OAEP, SHA-256 digest, MGF1 with SHA-256.
	method := as4Only(key, as4XENC, "EncryptionMethod")
	digest, mgf := as4Only(method, as4DS, "DigestMethod"), as4Only(method, as4XENC11, "MGF")
	if !as4Shape(method, [2]string{as4DS, "DigestMethod"}, [2]string{as4XENC11, "MGF"}) || method.SelectAttrValue("Algorithm", "") != as4RSAOAEP ||
		digest.SelectAttrValue("Algorithm", "") != as4SHA256 || mgf.SelectAttrValue("Algorithm", "") != as4MGF1SHA256 {
		return nil, ErrAS4Decryption
	}
	if !as4IssuerSerial(as4Only(key, as4DS, "KeyInfo"), receiver) {
		return nil, ErrAS4Decryption
	}
	refs := as4Only(key, as4XENC, "ReferenceList")
	ref := as4Only(refs, as4XENC, "DataReference")
	if !as4Shape(refs, [2]string{as4XENC, "DataReference"}) || ref.SelectAttrValue("URI", "") != "#"+dataID {
		return nil, ErrAS4Decryption
	}
	wrapped, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(as4Text(as4Only(as4Only(key, as4XENC, "CipherData"), as4XENC, "CipherValue"))), ""))
	if err != nil || len(wrapped) != public.Size() {
		return nil, ErrAS4Decryption
	}
	// The payload: Attachment-Content-Only, AES-GCM, keyed by that
	// EncryptedKey, ciphertext in exactly this attachment.
	if !as4Shape(data, [2]string{as4XENC, "EncryptionMethod"}, [2]string{as4DS, "KeyInfo"}, [2]string{as4XENC, "CipherData"}) {
		return nil, ErrAS4Decryption
	}
	contentMethod := as4Only(data, as4XENC, "EncryptionMethod")
	size := map[string]int{as4AES128GCM: 16, as4AES256GCM: 32}[contentMethod.SelectAttrValue("Algorithm", "")]
	if data.SelectAttrValue("Type", "") != as4ContentOnly || size == 0 || len(contentMethod.ChildElements()) != 0 {
		return nil, ErrAS4Decryption
	}
	keyInfo := as4Only(data, as4DS, "KeyInfo")
	str := as4Only(keyInfo, as4WSSE, "SecurityTokenReference")
	tokenRef := as4Only(str, as4WSSE, "Reference")
	if !as4Shape(keyInfo, [2]string{as4WSSE, "SecurityTokenReference"}) || !as4Shape(str, [2]string{as4WSSE, "Reference"}) ||
		tokenRef.SelectAttrValue("URI", "") != "#"+keyID {
		return nil, ErrAS4Decryption
	}
	if t := str.SelectAttrValue("wsse11:TokenType", str.SelectAttrValue("TokenType", "")); t != "" && t != as4EncryptedKeyTok {
		return nil, ErrAS4Decryption
	}
	cipherData := as4Only(data, as4XENC, "CipherData")
	cipherRef := as4Only(cipherData, as4XENC, "CipherReference")
	transforms := as4Only(cipherRef, as4XENC, "Transforms")
	transform := as4Only(transforms, as4DS, "Transform")
	if !as4Shape(cipherData, [2]string{as4XENC, "CipherReference"}) || !as4Shape(cipherRef, [2]string{as4XENC, "Transforms"}) ||
		!as4Shape(transforms, [2]string{as4DS, "Transform"}) || cipherRef.SelectAttrValue("URI", "") != "cid:"+attachmentID ||
		transform.SelectAttrValue("Algorithm", "") != as4CiphertextXform {
		return nil, ErrAS4Decryption
	}
	content := ProtectBytes(make([]byte, size))
	defer content.Close()
	plainKey, err := rsa.DecryptOAEP(sha256.New(), nil, private, wrapped, nil)
	if err != nil || len(plainKey) != size {
		Clear(plainKey)
		return nil, ErrAS4Decryption
	}
	copy(content.Bytes, plainKey)
	Clear(plainKey)
	block, err := aes.NewCipher(content.Bytes)
	if err != nil {
		return nil, ErrAS4Decryption
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, ErrAS4Decryption
	}
	plain := ProtectBytes(make([]byte, 0, len(ciphertext)-28))
	if plain.Bytes, err = gcm.Open(plain.Bytes, ciphertext[:12], ciphertext[12:], nil); err != nil {
		plain.Close()
		return nil, ErrAS4Decryption
	}
	name := "aes128-gcm"
	if size == 32 {
		name = "aes256-gcm"
	}
	return &AS4Decrypted{Plain: plain, Algorithm: name, MimeType: data.SelectAttrValue("MimeType", "application/octet-stream")}, nil
}

// as4IssuerSerial checks a KeyInfo naming the certificate by issuer and
// serial number (wsse:SecurityTokenReference/ds:X509Data/X509IssuerSerial).
func as4IssuerSerial(keyInfo *etree.Element, c *x509.Certificate) bool {
	str := as4Only(keyInfo, as4WSSE, "SecurityTokenReference")
	data := as4Only(str, as4DS, "X509Data")
	is := as4Only(data, as4DS, "X509IssuerSerial")
	if !as4Shape(keyInfo, [2]string{as4WSSE, "SecurityTokenReference"}) || !as4Shape(str, [2]string{as4DS, "X509Data"}) ||
		!as4Shape(data, [2]string{as4DS, "X509IssuerSerial"}) || !as4Shape(is, [2]string{as4DS, "X509IssuerName"}, [2]string{as4DS, "X509SerialNumber"}) {
		return false
	}
	serial, ok := new(big.Int).SetString(as4Text(as4Only(is, as4DS, "X509SerialNumber")), 10)
	normal := func(s string) string {
		return strings.ToLower(strings.Join(strings.Fields(strings.ReplaceAll(s, ", ", ",")), " "))
	}
	return ok && serial.Cmp(c.SerialNumber) == 0 && normal(as4Text(as4Only(is, as4DS, "X509IssuerName"))) == normal(c.Issuer.String())
}

// as4Shape reports whether el exists and has exactly these children, in
// order, each named by namespace and local name.
func as4Shape(el *etree.Element, children ...[2]string) bool {
	if el == nil {
		return false
	}
	got := el.ChildElements()
	if len(got) != len(children) {
		return false
	}
	for i, c := range got {
		if !as4Is(c, children[i][0], children[i][1]) {
			return false
		}
	}
	return true
}
