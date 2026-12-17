package crypto

import (
	"bytes"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"mime"
	"mime/multipart"
	"regexp"
	"strings"
	"time"

	"github.com/beevik/etree"
	dsig "github.com/russellhaering/goxmldsig"
	"github.com/russellhaering/goxmldsig/etreeutils"
)

// AS4 (OASIS AS4 Profile of ebMS 3.0, ebHandler conformance profile) moves
// one payload as a SOAP 1.2 message with attachments. The sender signs the
// ebMS header (eb:Messaging), the SOAP Body and every attachment with one
// WS-Security X.509 signature; the receiver answers with a Receipt signal
// whose own signature covers a copy of the sender's signature references
// (non-repudiation of receipt, NRR). Comparing that copy with what was sent
// proves the receiver saw exactly these bytes.

const (
	as4SOAP           = "http://www.w3.org/2003/05/soap-envelope"
	as4EB             = "http://docs.oasis-open.org/ebxml-msg/ebms/v3.0/ns/core/200704/"
	as4WSSE           = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd"
	as4WSU            = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd"
	as4DS             = "http://www.w3.org/2000/09/xmldsig#"
	as4EBBP           = "http://docs.oasis-open.org/ebxml-bp/ebbp-signals-2.0"
	as4ExcC14N        = "http://www.w3.org/2001/10/xml-exc-c14n#"
	as4RSASHA256      = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"
	as4SHA256         = "http://www.w3.org/2001/04/xmlenc#sha256"
	as4AttachmentSig  = "http://docs.oasis-open.org/wss/oasis-wss-SwAProfile-1.1#Attachment-Content-Signature-Transform"
	as4X509v3         = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-x509-token-profile-1.0#X509v3"
	as4Base64Binary   = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-soap-message-security-1.0#Base64Binary"
	as4OneWay         = "http://docs.oasis-open.org/ebxml-msg/ebms/v3.0/ns/core/200704/oneWay"
	as4MessagingID    = "freightctl-messaging"
	as4BodyID         = "freightctl-body"
	as4TokenID        = "freightctl-signer"
	MaxAS4Envelope    = 64 << 10
	MaxAS4Response    = 256 << 10
	maxAS4References  = 16
	maxAS4XMLElements = 512
)

var (
	ErrAS4Message = errors.New("AS4 message refused")
	// ErrAS4Receipt means the response is not a valid signed receipt for
	// exactly the message that was sent.
	ErrAS4Receipt = errors.New("AS4 receipt refused")
	// ErrAS4ErrorSignal means the receiver answered with an ebMS Error.
	ErrAS4ErrorSignal = errors.New("AS4 receiver answered with an ebMS error")

	as4Token   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:@/+=-]{0,254}$`)
	as4CID     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}@freightctl\.invalid$`)
	as4MIME    = regexp.MustCompile(`^[a-z0-9][a-z0-9!#$&^_.+-]{0,62}/[a-z0-9][a-z0-9!#$&^_.+-]{0,62}$`)
	as4HexHash = regexp.MustCompile(`^[0-9a-f]{64}$`)
	as4Code    = regexp.MustCompile(`^EBMS:[0-9]{4}$`)
	as4Time    = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z$`)
)

// AS4Party is one ebMS party: its identifier and its role in this exchange.
type AS4Party struct {
	ID   string `json:"party_id"`
	Role string `json:"role"`
}

// AS4UserMessage is everything the signed ebMS header says about one
// payload. The payload itself travels as the only attachment; the Body is
// empty.
type AS4UserMessage struct {
	MessageID      string   `json:"message_id"`
	Timestamp      string   `json:"timestamp"`
	From           AS4Party `json:"from"`
	To             AS4Party `json:"to"`
	Agreement      string   `json:"agreement"`
	Service        string   `json:"service"`
	ServiceType    string   `json:"service_type"`
	Action         string   `json:"action"`
	ConversationID string   `json:"conversation_id"`
	PayloadID      string   `json:"payload_content_id"`
	PayloadMIME    string   `json:"payload_mime_type"`
	PayloadSHA256  string   `json:"payload_sha256"`
	PayloadSize    int64    `json:"payload_size"`
	// Compression is AS4Gzip when the payload travels as one gzip member
	// (AS4 compression); PayloadSHA256 and PayloadSize then describe the
	// gzip bytes, which are what the signature covers.
	Compression string `json:"compression_type,omitempty"`
}

func (m AS4UserMessage) Valid() bool {
	t, err := time.Parse("2006-01-02T15:04:05.000Z", m.Timestamp)
	return err == nil && as4Time.MatchString(m.Timestamp) && !t.IsZero() &&
		as4CID.MatchString(m.MessageID) && as4CID.MatchString(m.PayloadID) && m.MessageID != m.PayloadID &&
		as4Token.MatchString(m.From.ID) && as4Token.MatchString(m.From.Role) &&
		as4Token.MatchString(m.To.ID) && as4Token.MatchString(m.To.Role) && m.From.ID != m.To.ID &&
		as4Token.MatchString(m.Agreement) && as4Token.MatchString(m.Service) && as4Token.MatchString(m.ServiceType) &&
		as4Token.MatchString(m.Action) && as4Token.MatchString(m.ConversationID) &&
		as4MIME.MatchString(m.PayloadMIME) && as4HexHash.MatchString(m.PayloadSHA256) && m.PayloadSize >= 0 &&
		(m.Compression == "" || m.Compression == AS4Gzip)
}

// AS4Reference is one signed reference: what it points at and the base64
// SHA-256 digest of the canonical bytes it covered.
type AS4Reference struct {
	URI    string `json:"uri"`
	Digest string `json:"digest"`
}

// AS4Prepared is a signed SOAP envelope ready to be sent, and resent
// byte-for-byte, with the immutable payload.
type AS4Prepared struct {
	Envelope   []byte         `json:"-"`
	References []AS4Reference `json:"references"`
}

var as4Escaper = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;")

func as4Escape(s string) string { return as4Escaper.Replace(s) }

// as4UnsignedEnvelope writes the envelope with an empty Security header.
// Every element the signature covers is written in one fixed form.
func as4UnsignedEnvelope(m AS4UserMessage, certificate []byte) string {
	e := as4Escape
	return `<S12:Envelope xmlns:S12="` + as4SOAP + `" xmlns:eb="` + as4EB + `">` +
		`<S12:Header>` +
		as4SecurityHeader(certificate) +
		`<eb:Messaging xmlns:wsu="` + as4WSU + `" S12:mustUnderstand="true" wsu:Id="` + as4MessagingID + `">` +
		`<eb:UserMessage>` +
		`<eb:MessageInfo><eb:Timestamp>` + e(m.Timestamp) + `</eb:Timestamp><eb:MessageId>` + e(m.MessageID) + `</eb:MessageId></eb:MessageInfo>` +
		`<eb:PartyInfo>` +
		`<eb:From><eb:PartyId>` + e(m.From.ID) + `</eb:PartyId><eb:Role>` + e(m.From.Role) + `</eb:Role></eb:From>` +
		`<eb:To><eb:PartyId>` + e(m.To.ID) + `</eb:PartyId><eb:Role>` + e(m.To.Role) + `</eb:Role></eb:To>` +
		`</eb:PartyInfo>` +
		`<eb:CollaborationInfo>` +
		`<eb:AgreementRef>` + e(m.Agreement) + `</eb:AgreementRef>` +
		`<eb:Service type="` + e(m.ServiceType) + `">` + e(m.Service) + `</eb:Service>` +
		`<eb:Action>` + e(m.Action) + `</eb:Action>` +
		`<eb:ConversationId>` + e(m.ConversationID) + `</eb:ConversationId>` +
		`</eb:CollaborationInfo>` +
		`<eb:PayloadInfo><eb:PartInfo href="cid:` + e(m.PayloadID) + `"><eb:PartProperties>` +
		`<eb:Property name="MimeType">` + e(m.PayloadMIME) + `</eb:Property>` + compressionProperty(m) +
		`</eb:PartProperties></eb:PartInfo></eb:PayloadInfo>` +
		`</eb:UserMessage>` +
		`</eb:Messaging>` +
		`</S12:Header>` +
		`<S12:Body xmlns:wsu="` + as4WSU + `" wsu:Id="` + as4BodyID + `"/>` +
		`</S12:Envelope>`
}

// as4Canonical returns the exclusive canonical form of one element, with
// the namespaces it inherits from its ancestors, without changing the tree.
func as4Canonical(el *etree.Element, prefixes string) ([]byte, error) {
	ctx, err := etreeutils.NSBuildParentContext(el)
	if err != nil {
		return nil, err
	}
	detached, err := etreeutils.NSDetatch(ctx, el)
	if err != nil {
		return nil, err
	}
	return dsig.MakeC14N10ExclusiveCanonicalizerWithPrefixList(prefixes).Canonicalize(detached)
}

func as4Parse(raw []byte) (*etree.Document, error) {
	if len(raw) == 0 || len(raw) > MaxAS4Response || bytes.Contains(raw, []byte("<!")) {
		return nil, ErrAS4Message
	}
	doc := etree.NewDocument()
	doc.ReadSettings = etree.ReadSettings{Permissive: false}
	if err := doc.ReadFromBytes(raw); err != nil || doc.Root() == nil {
		return nil, ErrAS4Message
	}
	count := 0
	var walk func(*etree.Element) bool
	walk = func(el *etree.Element) bool {
		count++
		if count > maxAS4XMLElements {
			return false
		}
		for _, c := range el.ChildElements() {
			if !walk(c) {
				return false
			}
		}
		return true
	}
	if !walk(doc.Root()) {
		return nil, ErrAS4Message
	}
	return doc, nil
}

func as4Is(el *etree.Element, space, tag string) bool {
	return el != nil && el.Tag == tag && el.NamespaceURI() == space
}

// as4Only returns the single child with this name, or nil when there is
// none or more than one.
func as4Only(el *etree.Element, space, tag string) *etree.Element {
	if el == nil {
		return nil
	}
	var found *etree.Element
	for _, c := range el.ChildElements() {
		if as4Is(c, space, tag) {
			if found != nil {
				return nil
			}
			found = c
		}
	}
	return found
}

func as4Text(el *etree.Element) string {
	if el == nil || len(el.ChildElements()) != 0 {
		return ""
	}
	return strings.TrimSpace(el.Text())
}

func as4Digest(data []byte) string {
	sum := sha256.Sum256(data)
	return base64.StdEncoding.EncodeToString(sum[:])
}

func as4HexToBase64(hexDigest string) (string, bool) {
	raw, err := hex.DecodeString(hexDigest)
	if err != nil || len(raw) != sha256.Size {
		return "", false
	}
	return base64.StdEncoding.EncodeToString(raw), true
}

func as4SigningCertificate(certificate []byte, pin string, now time.Time) (*x509.Certificate, *rsa.PublicKey, error) {
	cert, err := x509.ParseCertificate(certificate)
	if err != nil || Digest(certificate) != pin {
		return nil, nil, ErrAS4Message
	}
	key := usableAS2Certificate(cert, x509.KeyUsageDigitalSignature, now)
	if key == nil {
		return nil, nil, ErrAS4Message
	}
	return cert, key, nil
}

func as4SigningKey(certificate, pkcs8 []byte, pin string, now time.Time) (*rsa.PrivateKey, *rsa.PublicKey, error) {
	_, public, err := as4SigningCertificate(certificate, pin, now)
	if err != nil {
		return nil, nil, err
	}
	parsed, err := x509.ParsePKCS8PrivateKey(pkcs8)
	if err != nil {
		return nil, nil, ErrAS4Message
	}
	private, ok := parsed.(*rsa.PrivateKey)
	if !ok || !private.PublicKey.Equal(public) {
		return nil, nil, ErrAS4Message
	}
	return private, public, nil
}

func as4Transform(uri string) string {
	if strings.HasPrefix(uri, "cid:") {
		return as4AttachmentSig
	}
	return as4ExcC14N
}

func as4ReferenceXML(r AS4Reference) string {
	return `<ds:Reference URI="` + as4Escape(r.URI) + `"><ds:Transforms><ds:Transform Algorithm="` + as4Transform(r.URI) + `"/></ds:Transforms><ds:DigestMethod Algorithm="` + as4SHA256 + `"/><ds:DigestValue>` + r.Digest + `</ds:DigestValue></ds:Reference>`
}

// as4SignEnvelope signs eb:Messaging, the Body and the given attachments
// of an envelope written with an empty-signature Security header. The
// signature is spliced in as text so the signed elements keep the exact
// bytes that were digested.
func as4SignEnvelope(unsigned string, private *rsa.PrivateKey, attachments []AS4Reference) ([]byte, []AS4Reference, error) {
	doc, err := as4Parse([]byte(unsigned))
	if err != nil {
		return nil, nil, err
	}
	header := as4Only(doc.Root(), as4SOAP, "Header")
	messaging := as4Only(header, as4EB, "Messaging")
	body := as4Only(doc.Root(), as4SOAP, "Body")
	if as4SecurityFor(header, "") == nil || messaging == nil || body == nil {
		return nil, nil, ErrAS4Message
	}
	refs := make([]AS4Reference, 0, 2+len(attachments))
	for _, part := range []struct {
		el *etree.Element
		id string
	}{{messaging, as4MessagingID}, {body, as4BodyID}} {
		canonical, err := as4Canonical(part.el, "")
		if err != nil {
			return nil, nil, ErrAS4Message
		}
		refs = append(refs, AS4Reference{URI: "#" + part.id, Digest: as4Digest(canonical)})
	}
	refs = append(refs, attachments...)
	var signedInfo strings.Builder
	signedInfo.WriteString(`<ds:SignedInfo xmlns:ds="` + as4DS + `"><ds:CanonicalizationMethod Algorithm="` + as4ExcC14N + `"/><ds:SignatureMethod Algorithm="` + as4RSASHA256 + `"/>`)
	for _, r := range refs {
		signedInfo.WriteString(as4ReferenceXML(r))
	}
	signedInfo.WriteString(`</ds:SignedInfo>`)
	si, err := as4Parse([]byte(signedInfo.String()))
	if err != nil {
		return nil, nil, ErrAS4Message
	}
	canonicalSI, err := as4Canonical(si.Root(), "")
	if err != nil {
		return nil, nil, ErrAS4Message
	}
	sum := sha256.Sum256(canonicalSI)
	value, err := rsa.SignPKCS1v15(nil, private, crypto.SHA256, sum[:])
	if err != nil {
		return nil, nil, ErrAS4Message
	}
	signature := `<ds:Signature xmlns:ds="` + as4DS + `">` + signedInfo.String() +
		`<ds:SignatureValue>` + base64.StdEncoding.EncodeToString(value) + `</ds:SignatureValue>` +
		`<ds:KeyInfo><wsse:SecurityTokenReference><wsse:Reference URI="#` + as4TokenID + `" ValueType="` + as4X509v3 + `"/></wsse:SecurityTokenReference></ds:KeyInfo>` +
		`</ds:Signature>`
	marker := `</wsse:BinarySecurityToken></wsse:Security>`
	if strings.Count(unsigned, marker) != 1 {
		return nil, nil, ErrAS4Message
	}
	envelope := []byte(strings.Replace(unsigned, marker, `</wsse:BinarySecurityToken>`+signature+`</wsse:Security>`, 1))
	if len(envelope) > MaxAS4Envelope {
		return nil, nil, ErrAS4Message
	}
	// Check the envelope the way a receiver will.
	digests := map[string]string{}
	for _, a := range attachments {
		digests[a.URI] = a.Digest
	}
	if _, _, err = verifyAS4Signature(envelope, &private.PublicKey, digests); err != nil {
		return nil, nil, ErrAS4Message
	}
	return envelope, refs, nil
}

func as4SecurityHeader(certificate []byte) string {
	return `<wsse:Security xmlns:wsse="` + as4WSSE + `" xmlns:wsu="` + as4WSU + `" S12:mustUnderstand="true">` +
		`<wsse:BinarySecurityToken EncodingType="` + as4Base64Binary + `" ValueType="` + as4X509v3 + `" wsu:Id="` + as4TokenID + `">` +
		base64.StdEncoding.EncodeToString(certificate) + `</wsse:BinarySecurityToken></wsse:Security>`
}

// PrepareAS4UserMessage signs the envelope for one payload. The payload is
// not read: with the attachment content transform, its digest is the
// SHA-256 of its exact bytes, which custody already holds. RSA PKCS#1 v1.5
// signatures are deterministic, so the same inputs give the same bytes.
func PrepareAS4UserMessage(m AS4UserMessage, certificate, pkcs8 []byte, pin string, now time.Time) (*AS4Prepared, error) {
	if !m.Valid() {
		return nil, ErrAS4Message
	}
	private, _, err := as4SigningKey(certificate, pkcs8, pin, now)
	if err != nil {
		return nil, err
	}
	payloadDigest, ok := as4HexToBase64(m.PayloadSHA256)
	if !ok {
		return nil, ErrAS4Message
	}
	envelope, refs, err := as4SignEnvelope(as4UnsignedEnvelope(m, certificate), private, []AS4Reference{{URI: "cid:" + m.PayloadID, Digest: payloadDigest}})
	if err != nil {
		return nil, err
	}
	return &AS4Prepared{Envelope: envelope, References: refs}, nil
}

// SignAS4Receipt answers a verified user message with a signed receipt
// that repeats the sender's signature references (non-repudiation).
func SignAS4Receipt(receiptID, timestamp, refToMessageID string, references []AS4Reference, certificate, pkcs8 []byte, pin string, now time.Time) ([]byte, error) {
	if !as4CID.MatchString(receiptID) || !as4Time.MatchString(timestamp) || !as4Token.MatchString(refToMessageID) ||
		len(references) == 0 || len(references) > maxAS4References {
		return nil, ErrAS4Message
	}
	private, _, err := as4SigningKey(certificate, pkcs8, pin, now)
	if err != nil {
		return nil, err
	}
	var nri strings.Builder
	for _, r := range references {
		if (!strings.HasPrefix(r.URI, "#") && !strings.HasPrefix(r.URI, "cid:")) || len(r.URI) > 300 || len(r.Digest) != 44 {
			return nil, ErrAS4Message
		}
		nri.WriteString(`<ebbp:MessagePartNRInformation>` + strings.Replace(as4ReferenceXML(r), `<ds:Reference `, `<ds:Reference xmlns:ds="`+as4DS+`" `, 1) + `</ebbp:MessagePartNRInformation>`)
	}
	unsigned := `<S12:Envelope xmlns:S12="` + as4SOAP + `" xmlns:eb="` + as4EB + `">` +
		`<S12:Header>` + as4SecurityHeader(certificate) +
		`<eb:Messaging xmlns:wsu="` + as4WSU + `" S12:mustUnderstand="true" wsu:Id="` + as4MessagingID + `">` +
		`<eb:SignalMessage><eb:MessageInfo><eb:Timestamp>` + timestamp + `</eb:Timestamp><eb:MessageId>` + receiptID + `</eb:MessageId>` +
		`<eb:RefToMessageId>` + as4Escape(refToMessageID) + `</eb:RefToMessageId></eb:MessageInfo>` +
		`<eb:Receipt><ebbp:NonRepudiationInformation xmlns:ebbp="` + as4EBBP + `">` + nri.String() + `</ebbp:NonRepudiationInformation></eb:Receipt>` +
		`</eb:SignalMessage></eb:Messaging></S12:Header>` +
		`<S12:Body xmlns:wsu="` + as4WSU + `" wsu:Id="` + as4BodyID + `"/></S12:Envelope>`
	envelope, _, err := as4SignEnvelope(unsigned, private, nil)
	return envelope, err
}

func compressionProperty(m AS4UserMessage) string {
	if m.Compression == AS4Gzip {
		return `<eb:Property name="CompressionType">` + AS4Gzip + `</eb:Property>`
	}
	return ""
}

// AS4MIME returns the boundary and content type for one prepared message.
// Both are derived from the message ID, so a resend is byte-identical.
func AS4MIME(m AS4UserMessage) (boundary, contentType string) {
	boundary = "freightctl-as4-" + strings.TrimSuffix(m.MessageID, "@freightctl.invalid")
	return boundary, `multipart/related; boundary="` + boundary + `"; type="application/soap+xml"; start="<root.` + m.MessageID + `>"`
}

// AS4MIMEFraming returns the bytes before and after the payload.
func AS4MIMEFraming(m AS4UserMessage, p *AS4Prepared) (before, after []byte) {
	boundary, _ := AS4MIME(m)
	var b bytes.Buffer
	b.WriteString("--" + boundary + "\r\n")
	b.WriteString("Content-Type: application/soap+xml; charset=UTF-8\r\n")
	b.WriteString("Content-Transfer-Encoding: binary\r\n")
	b.WriteString("Content-ID: <root." + m.MessageID + ">\r\n\r\n")
	b.Write(p.Envelope)
	b.WriteString("\r\n--" + boundary + "\r\n")
	// Always octet-stream on the wire: for text/* and XML types the
	// attachment content transform rewrites line endings or canonicalises
	// XML before digesting, and then the signed digest would no longer be
	// the SHA-256 of the exact custody bytes. The business type travels in
	// the signed MimeType part property.
	// A compressed payload is an application/gzip part, as the AS4
	// profile requires.
	if m.Compression == AS4Gzip {
		b.WriteString("Content-Type: application/gzip\r\n")
	} else {
		b.WriteString("Content-Type: application/octet-stream\r\n")
	}
	b.WriteString("Content-Transfer-Encoding: binary\r\n")
	b.WriteString("Content-ID: <" + m.PayloadID + ">\r\n\r\n")
	return b.Bytes(), []byte("\r\n--" + boundary + "--\r\n")
}

// verifyAS4Signature checks the single WS-Security signature of an
// envelope against a pinned public key. Every same-document reference must
// name exactly one element by wsu:Id; attachment references are checked
// against the digests the caller supplies. It returns the document and the
// references in signed order.
func verifyAS4Signature(raw []byte, key *rsa.PublicKey, attachments map[string]string) (*etree.Document, []AS4Reference, error) {
	doc, err := as4Parse(raw)
	if err != nil {
		return nil, nil, err
	}
	root := doc.Root()
	header := as4Only(root, as4SOAP, "Header")
	if !as4Is(root, as4SOAP, "Envelope") || header == nil || as4Only(root, as4SOAP, "Body") == nil {
		return nil, nil, ErrAS4Message
	}
	// The signature lives in the default (ultimate receiver) header; an
	// ebms-role header may only carry a UsernameToken, checked separately.
	security := as4SecurityFor(header, "")
	signature := as4Only(security, as4DS, "Signature")
	signedInfo := as4Only(signature, as4DS, "SignedInfo")
	signatureValue := as4Only(signature, as4DS, "SignatureValue")
	if signedInfo == nil || signatureValue == nil {
		return nil, nil, ErrAS4Message
	}
	ids := map[string][]*etree.Element{}
	var index func(*etree.Element)
	index = func(el *etree.Element) {
		for _, a := range el.Attr {
			if a.Key == "Id" && a.NamespaceURI() == as4WSU {
				ids[a.Value] = append(ids[a.Value], el)
			}
		}
		for _, c := range el.ChildElements() {
			index(c)
		}
	}
	index(root)

	method, prefixes, ok := as4C14NMethod(as4Only(signedInfo, as4DS, "CanonicalizationMethod"))
	if !ok || method != as4ExcC14N {
		return nil, nil, ErrAS4Message
	}
	if sm := as4Only(signedInfo, as4DS, "SignatureMethod"); sm == nil || sm.SelectAttrValue("Algorithm", "") != as4RSASHA256 || len(sm.ChildElements()) != 0 {
		return nil, nil, ErrAS4Message
	}
	var refs []AS4Reference
	seen := map[string]bool{}
	for _, child := range signedInfo.ChildElements() {
		if as4Is(child, as4DS, "CanonicalizationMethod") || as4Is(child, as4DS, "SignatureMethod") {
			continue
		}
		if !as4Is(child, as4DS, "Reference") || len(refs) == maxAS4References {
			return nil, nil, ErrAS4Message
		}
		uri := child.SelectAttrValue("URI", "")
		transforms := as4Only(child, as4DS, "Transforms")
		digestMethod := as4Only(child, as4DS, "DigestMethod")
		digestValue := as4Text(as4Only(child, as4DS, "DigestValue"))
		if uri == "" || seen[uri] || transforms == nil || len(transforms.ChildElements()) != 1 || len(child.ChildElements()) != 3 ||
			digestMethod == nil || digestMethod.SelectAttrValue("Algorithm", "") != as4SHA256 || digestValue == "" {
			return nil, nil, ErrAS4Message
		}
		seen[uri] = true
		transform := transforms.ChildElements()[0]
		var digest string
		switch {
		case strings.HasPrefix(uri, "#"):
			algorithm, prefixList, ok := as4C14NMethod(transform)
			targets := ids[uri[1:]]
			if !ok || algorithm != as4ExcC14N || len(targets) != 1 {
				return nil, nil, ErrAS4Message
			}
			canonical, err := as4Canonical(targets[0], prefixList)
			if err != nil {
				return nil, nil, ErrAS4Message
			}
			digest = as4Digest(canonical)
		case strings.HasPrefix(uri, "cid:"):
			want, ok := attachments[uri]
			if !ok || !as4Is(transform, as4DS, "Transform") || transform.SelectAttrValue("Algorithm", "") != as4AttachmentSig || len(transform.ChildElements()) != 0 {
				return nil, nil, ErrAS4Message
			}
			digest = want
		default:
			return nil, nil, ErrAS4Message
		}
		if digest != digestValue {
			return nil, nil, ErrAS4Message
		}
		refs = append(refs, AS4Reference{URI: uri, Digest: digestValue})
	}
	if len(refs) == 0 {
		return nil, nil, ErrAS4Message
	}
	canonicalSI, err := as4Canonical(signedInfo, prefixes)
	if err != nil {
		return nil, nil, ErrAS4Message
	}
	value, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(signatureValue.Text()), ""))
	sum := sha256.Sum256(canonicalSI)
	if err != nil || len(signatureValue.ChildElements()) != 0 || rsa.VerifyPKCS1v15(key, crypto.SHA256, sum[:], value) != nil {
		return nil, nil, ErrAS4Message
	}
	return doc, refs, nil
}

// as4C14NMethod reads a CanonicalizationMethod or Transform element with
// an optional InclusiveNamespaces PrefixList.
func as4C14NMethod(el *etree.Element) (algorithm, prefixes string, ok bool) {
	if el == nil {
		return "", "", false
	}
	children := el.ChildElements()
	switch len(children) {
	case 0:
	case 1:
		if !as4Is(children[0], as4ExcC14N, "InclusiveNamespaces") || len(children[0].ChildElements()) != 0 {
			return "", "", false
		}
		prefixes = children[0].SelectAttrValue("PrefixList", "")
	default:
		return "", "", false
	}
	return el.SelectAttrValue("Algorithm", ""), prefixes, true
}

// as4SignedElement reports whether the signature covered this exact element.
func as4SignedElement(el *etree.Element, refs []AS4Reference) bool {
	if el == nil {
		return false
	}
	for _, a := range el.Attr {
		if a.Key == "Id" && a.NamespaceURI() == as4WSU {
			for _, r := range refs {
				if r.URI == "#"+a.Value {
					return true
				}
			}
		}
	}
	return false
}

// AS4Receipt is a verified non-repudiation receipt for one sent message.
type AS4Receipt struct {
	MessageID      string         `json:"receipt_message_id"`
	RefToMessageID string         `json:"ref_to_message_id"`
	Timestamp      string         `json:"timestamp"`
	References     []AS4Reference `json:"non_repudiation_references"`
	SHA256         string         `json:"receipt_sha256"`
}

// AS4ErrorSignal carries the ebMS error codes a receiver answered with.
type AS4ErrorSignal struct {
	Codes []string
}

func (e *AS4ErrorSignal) Error() string { return ErrAS4ErrorSignal.Error() }
func (e *AS4ErrorSignal) Unwrap() error { return ErrAS4ErrorSignal }

// AS4ResponseEnvelope returns the SOAP envelope of a synchronous AS4
// response: a bare SOAP 1.2 message or the root part of a multipart one.
func AS4ResponseEnvelope(contentType string, body []byte) ([]byte, error) {
	media, params, err := mime.ParseMediaType(contentType)
	if err != nil || len(body) == 0 || len(body) > MaxAS4Response {
		return nil, ErrAS4Receipt
	}
	switch media {
	case "application/soap+xml":
		return body, nil
	case "multipart/related":
		boundary := params["boundary"]
		if boundary == "" || len(boundary) > 200 {
			return nil, ErrAS4Receipt
		}
		reader := multipart.NewReader(bytes.NewReader(body), boundary)
		part, err := reader.NextRawPart()
		if err != nil {
			return nil, ErrAS4Receipt
		}
		partType, _, err := mime.ParseMediaType(part.Header.Get("Content-Type"))
		if err != nil || partType != "application/soap+xml" {
			return nil, ErrAS4Receipt
		}
		var root bytes.Buffer
		if _, err = root.ReadFrom(part); err != nil {
			return nil, ErrAS4Receipt
		}
		if _, err = reader.NextRawPart(); err == nil {
			return nil, ErrAS4Receipt // a receipt carries no attachments
		}
		return root.Bytes(), nil
	}
	return nil, ErrAS4Receipt
}

// VerifyAS4Receipt accepts only a Receipt signal, signed by the pinned
// receiver certificate over its own eb:Messaging header, that refers to the
// sent message and repeats exactly the references that were signed.
// An ebMS Error signal is reported as *AS4ErrorSignal.
func VerifyAS4Receipt(envelope []byte, sent AS4UserMessage, prepared *AS4Prepared, receiverCertificate []byte, receiverPin string, now time.Time) (*AS4Receipt, error) {
	if prepared == nil || !sent.Valid() {
		return nil, ErrAS4Receipt
	}
	if code, ok := as4UnsignedError(envelope, sent.MessageID); ok {
		return nil, &AS4ErrorSignal{Codes: code}
	}
	_, key, err := as4SigningCertificate(receiverCertificate, receiverPin, now)
	if err != nil {
		return nil, ErrAS4Receipt
	}
	doc, refs, err := verifyAS4Signature(envelope, key, nil)
	if err != nil {
		return nil, ErrAS4Receipt
	}
	header := as4Only(doc.Root(), as4SOAP, "Header")
	messaging := as4Only(header, as4EB, "Messaging")
	signal := as4Only(messaging, as4EB, "SignalMessage")
	if !as4SignedElement(messaging, refs) || signal == nil || len(messaging.ChildElements()) != 1 {
		return nil, ErrAS4Receipt
	}
	info := as4Only(signal, as4EB, "MessageInfo")
	r := &AS4Receipt{
		MessageID:      as4Text(as4Only(info, as4EB, "MessageId")),
		RefToMessageID: as4Text(as4Only(info, as4EB, "RefToMessageId")),
		Timestamp:      as4Text(as4Only(info, as4EB, "Timestamp")),
		SHA256:         Digest(envelope),
	}
	if r.RefToMessageID != sent.MessageID || r.MessageID == "" || r.MessageID == sent.MessageID || r.Timestamp == "" {
		return nil, ErrAS4Receipt
	}
	if as4Only(signal, as4EB, "Error") != nil {
		return nil, &AS4ErrorSignal{Codes: as4ErrorCodes(signal)}
	}
	receipt := as4Only(signal, as4EB, "Receipt")
	nri := as4Only(receipt, as4EBBP, "NonRepudiationInformation")
	if nri == nil || len(receipt.ChildElements()) != 1 {
		return nil, ErrAS4Receipt
	}
	for _, part := range nri.ChildElements() {
		ref := as4Only(part, as4DS, "Reference")
		if !as4Is(part, as4EBBP, "MessagePartNRInformation") || ref == nil || len(part.ChildElements()) != 1 || len(r.References) == maxAS4References {
			return nil, ErrAS4Receipt
		}
		r.References = append(r.References, AS4Reference{URI: ref.SelectAttrValue("URI", ""), Digest: as4Text(as4Only(ref, as4DS, "DigestValue"))})
	}
	if !as4SameReferences(r.References, prepared.References) {
		return nil, ErrAS4Receipt
	}
	return r, nil
}

func as4SameReferences(got, want []AS4Reference) bool {
	if len(got) != len(want) {
		return false
	}
	have := map[AS4Reference]int{}
	for _, r := range want {
		have[r]++
	}
	for _, r := range got {
		if have[r] == 0 {
			return false
		}
		have[r]--
	}
	return true
}

// as4UnsignedError recognises an ebMS Error signal for the sent message.
// Errors need not be signed; they are reported, never accepted as receipts.
func as4UnsignedError(envelope []byte, messageID string) ([]string, bool) {
	doc, err := as4Parse(envelope)
	if err != nil {
		return nil, false
	}
	signal := as4Only(as4Only(as4Only(doc.Root(), as4SOAP, "Header"), as4EB, "Messaging"), as4EB, "SignalMessage")
	if !as4HasError(signal) {
		return nil, false
	}
	ref := as4Text(as4Only(as4Only(signal, as4EB, "MessageInfo"), as4EB, "RefToMessageId"))
	for _, e := range signal.ChildElements() {
		if as4Is(e, as4EB, "Error") && e.SelectAttrValue("refToMessageInError", "") == messageID {
			ref = messageID
		}
	}
	if ref != messageID {
		return nil, false
	}
	return as4ErrorCodes(signal), true
}

// as4HasError reports whether a signal carries one or more eb:Error
// elements (an MSH may report several faults of one message unit).
func as4HasError(signal *etree.Element) bool {
	if signal == nil {
		return false
	}
	for _, c := range signal.ChildElements() {
		if as4Is(c, as4EB, "Error") {
			return true
		}
	}
	return false
}

func as4ErrorCodes(signal *etree.Element) []string {
	var codes []string
	for _, e := range signal.ChildElements() {
		if as4Is(e, as4EB, "Error") && len(codes) < 8 {
			code := e.SelectAttrValue("errorCode", "")
			if as4Code.MatchString(code) {
				codes = append(codes, code)
			} else {
				codes = append(codes, "EBMS:unknown")
			}
		}
	}
	return codes
}

// NewAS4MessageID returns a fresh message or content identifier.
func NewAS4MessageID(kind string) string {
	return fmt.Sprintf("%s-%s@freightctl.invalid", kind, randomURLToken()[:22])
}
