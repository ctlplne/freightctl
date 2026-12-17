package crypto

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"io"
	"mime"
	"mime/multipart"
	"net/textproto"
	"strings"
	"time"

	"github.com/beevik/etree"
)

// Receiving AS4 is the mirror image of sending it. Think of a courier who
// hands over a sealed envelope and a parcel: the envelope (the SOAP part)
// says who sent what to whom and carries the sender's seal over the
// envelope, its empty body and the parcel's fingerprint (SHA-256). freightctl
// checks the seal with the partner's pinned certificate before it touches
// the parcel, then weighs and fingerprints the parcel while it is stored
// and keeps it only if the fingerprint is the one that was sealed. The
// signed slip it hands back (the receipt) repeats the seals it checked.

const (
	as4DefaultMPC = "http://docs.oasis-open.org/ebxml-msg/ebms/v3.0/ns/core/200704/defaultMPC"
	// MaxAS4Inbound bounds the SOAP part of an inbound user message.
	MaxAS4Inbound = 64 << 10
	// AS4Gzip is the only AS4 compression type (AS4 profile 3.1).
	AS4Gzip = "application/gzip"
)

// ValidAS4Token reports whether a party, role, agreement, service, action
// or message identifier is one printable token freightctl accepts.
func ValidAS4Token(v string) bool { return as4Token.MatchString(v) }

// AS4Request is an inbound multipart/related AS4 request positioned at its
// only attachment. Envelope is the SOAP part, read in full and bounded;
// Attachment streams the payload bytes; Finish confirms nothing follows.
type AS4Request struct {
	Envelope     []byte
	AttachmentID string
	// AttachmentType is application/octet-stream, or AS4Gzip for a
	// compressed payload.
	AttachmentType string
	Attachment     io.Reader
	reader         *multipart.Reader
}

func as4PartType(h textproto.MIMEHeader, want string, params bool) bool {
	media, p, err := mime.ParseMediaType(h.Get("Content-Type"))
	if err != nil || media != want || len(h.Values("Content-Type")) != 1 {
		return false
	}
	if !params && len(p) != 0 {
		return false
	}
	for k, v := range p {
		if k != "charset" && k != "action" || (k == "charset" && !strings.EqualFold(v, "utf-8")) {
			return false
		}
	}
	switch strings.ToLower(h.Get("Content-Transfer-Encoding")) {
	case "", "binary", "8bit":
	default:
		return false
	}
	return len(h.Values("Content-Transfer-Encoding")) <= 1
}

func as4ContentID(h textproto.MIMEHeader) (string, bool) {
	values := h.Values("Content-Id")
	if len(values) != 1 {
		return "", false
	}
	v := strings.TrimSpace(values[0])
	if len(v) < 3 || v[0] != '<' || v[len(v)-1] != '>' {
		return "", false
	}
	id := v[1 : len(v)-1]
	return id, as4Token.MatchString(id)
}

// OpenAS4Request reads the SOAP part of an inbound request and positions
// the reader at the single attachment. Only exact octets are accepted:
// for text and XML attachments the signature transform would cover a
// rewritten form, not the stored bytes.
func OpenAS4Request(contentType string, body io.Reader) (*AS4Request, error) {
	media, params, err := mime.ParseMediaType(contentType)
	boundary := params["boundary"]
	if err != nil || media != "multipart/related" || params["type"] != "application/soap+xml" || boundary == "" || len(boundary) > 200 {
		return nil, ErrAS4Message
	}
	reader := multipart.NewReader(body, boundary)
	root, err := reader.NextRawPart()
	if err != nil || !as4PartType(root.Header, "application/soap+xml", true) {
		return nil, ErrAS4Message
	}
	if start := params["start"]; start != "" {
		if id, ok := as4ContentID(root.Header); !ok || "<"+id+">" != start {
			return nil, ErrAS4Message
		}
	}
	envelope, err := io.ReadAll(io.LimitReader(root, MaxAS4Inbound+1))
	if err != nil || len(envelope) == 0 || len(envelope) > MaxAS4Inbound {
		return nil, ErrAS4Message
	}
	part, err := reader.NextRawPart()
	if err != nil {
		return nil, ErrAS4Message
	}
	kind := "application/octet-stream"
	if as4PartType(part.Header, AS4Gzip, false) {
		kind = AS4Gzip
	} else if !as4PartType(part.Header, kind, false) {
		return nil, ErrAS4Message
	}
	id, ok := as4ContentID(part.Header)
	if !ok {
		return nil, ErrAS4Message
	}
	return &AS4Request{Envelope: envelope, AttachmentID: id, AttachmentType: kind, Attachment: part, reader: reader}, nil
}

// Finish confirms that the attachment was the last part and the request
// ended with its closing boundary.
func (r *AS4Request) Finish() error {
	if _, err := r.reader.NextRawPart(); err != io.EOF {
		return ErrAS4Message
	}
	return nil
}

// AS4Inbound is a verified inbound user message. PayloadSHA256 is the
// digest the sender signed for the attachment; the caller must compare it
// with the bytes it actually stored.
type AS4Inbound struct {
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
	// PayloadCompression is AS4Gzip when the sender compressed the payload
	// before signing; PayloadSHA256 is then the digest of the gzip bytes.
	PayloadCompression string         `json:"payload_compression,omitempty"`
	PayloadSHA256      string         `json:"payload_sha256"`
	References         []AS4Reference `json:"references"`
	EnvelopeSHA256     string         `json:"envelope_sha256"`
}

// as4Leaf returns the trimmed text of a child that has no attributes and
// no children, or "" when it is missing, repeated or not a leaf.
func as4Leaf(parent *etree.Element, tag string) string {
	el := as4Only(parent, as4EB, tag)
	if el == nil || len(el.Attr) != 0 {
		return ""
	}
	return as4Text(el)
}

func as4Children(el *etree.Element, tags ...string) bool {
	children := el.ChildElements()
	if len(children) != len(tags) {
		return false
	}
	for i, c := range children {
		if !as4Is(c, as4EB, tags[i]) {
			return false
		}
	}
	return true
}

func as4Party(el *etree.Element) (AS4Party, bool) {
	if el == nil || len(el.Attr) != 0 || !as4Children(el, "PartyId", "Role") {
		return AS4Party{}, false
	}
	p := AS4Party{ID: as4Leaf(el, "PartyId"), Role: as4Leaf(el, "Role")}
	return p, as4Token.MatchString(p.ID) && as4Token.MatchString(p.Role)
}

// VerifyAS4UserMessage checks the sender's signature with the pinned
// certificate and reads the signed ebMS header. The signature must cover
// exactly the eb:Messaging header, the empty SOAP Body and the one
// attachment; the header must describe exactly one push user message with
// that attachment. Nothing outside the signed elements is read.
func VerifyAS4UserMessage(envelope []byte, attachmentID string, senderCertificate []byte, senderPin string, now time.Time) (*AS4Inbound, error) {
	return verifyAS4UserMessage(envelope, attachmentID, senderCertificate, senderPin, as4DefaultMPC, false, now)
}

// VerifyAS4EncryptedUserMessage is VerifyAS4UserMessage for a pushed
// message whose payload is encrypted: the security header must then hold
// exactly one EncryptedKey and one EncryptedData besides the signature
// (OpenAS4EncryptedAttachment checks them); the signature covers the
// plaintext payload, signed before it was encrypted.
func VerifyAS4EncryptedUserMessage(envelope []byte, attachmentID string, senderCertificate []byte, senderPin string, now time.Time) (*AS4Inbound, error) {
	return verifyAS4UserMessage(envelope, attachmentID, senderCertificate, senderPin, as4DefaultMPC, true, now)
}

// VerifyAS4PulledUserMessage is VerifyAS4UserMessage for a message pulled
// from a partner: it must sit on exactly the message partition channel
// that was pulled (an absent mpc attribute means the default channel).
func VerifyAS4PulledUserMessage(envelope []byte, attachmentID string, senderCertificate []byte, senderPin, mpc string, now time.Time) (*AS4Inbound, error) {
	if !as4Token.MatchString(mpc) {
		return nil, ErrAS4Message
	}
	return verifyAS4UserMessage(envelope, attachmentID, senderCertificate, senderPin, mpc, false, now)
}

// VerifyAS4PulledEncryptedUserMessage is VerifyAS4PulledUserMessage for a
// pulled message whose payload is encrypted to this receiver (see
// VerifyAS4EncryptedUserMessage).
func VerifyAS4PulledEncryptedUserMessage(envelope []byte, attachmentID string, senderCertificate []byte, senderPin, mpc string, now time.Time) (*AS4Inbound, error) {
	if !as4Token.MatchString(mpc) {
		return nil, ErrAS4Message
	}
	return verifyAS4UserMessage(envelope, attachmentID, senderCertificate, senderPin, mpc, true, now)
}

func verifyAS4UserMessage(envelope []byte, attachmentID string, senderCertificate []byte, senderPin, mpc string, encrypted bool, now time.Time) (*AS4Inbound, error) {
	_, key, err := as4SigningCertificate(senderCertificate, senderPin, now)
	if err != nil || !as4Token.MatchString(attachmentID) {
		return nil, ErrAS4Message
	}
	pre, err := as4Parse(envelope)
	if err != nil {
		return nil, ErrAS4Message
	}
	cid := "cid:" + attachmentID
	claimed := ""
	security := as4Only(as4Only(pre.Root(), as4SOAP, "Header"), as4WSSE, "Security")
	signedInfo := as4Only(as4Only(security, as4DS, "Signature"), as4DS, "SignedInfo")
	if signedInfo == nil {
		return nil, ErrAS4Message
	}
	for _, ref := range signedInfo.ChildElements() {
		if as4Is(ref, as4DS, "Reference") && ref.SelectAttrValue("URI", "") == cid {
			claimed = as4Text(as4Only(ref, as4DS, "DigestValue"))
		}
	}
	raw, err := base64.StdEncoding.DecodeString(claimed)
	if err != nil || len(raw) != 32 || base64.StdEncoding.EncodeToString(raw) != claimed {
		return nil, ErrAS4Message
	}
	doc, refs, err := verifyAS4Signature(envelope, key, map[string]string{cid: claimed})
	if err != nil {
		return nil, ErrAS4Message
	}
	root := doc.Root()
	header := as4Only(root, as4SOAP, "Header")
	body := as4Only(root, as4SOAP, "Body")
	messaging := as4Only(header, as4EB, "Messaging")
	security = as4Only(header, as4WSSE, "Security")
	if len(root.ChildElements()) != 2 || len(header.ChildElements()) != 2 || messaging == nil || security == nil ||
		len(body.ChildElements()) != 0 || strings.TrimSpace(body.Text()) != "" ||
		!as4SignedElement(messaging, refs) || !as4SignedElement(body, refs) || len(refs) != 3 {
		return nil, ErrAS4Message
	}
	// A token in the header, if present, must be the pinned certificate: a
	// second identity in the message is ambiguous even when unused.
	keys, data := 0, 0
	for _, c := range security.ChildElements() {
		switch {
		case as4Is(c, as4DS, "Signature"):
		case encrypted && as4Is(c, as4XENC, "EncryptedKey"):
			keys++
		case encrypted && as4Is(c, as4XENC, "EncryptedData"):
			data++
		case as4Is(c, as4WSSE, "BinarySecurityToken"):
			der, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(c.Text()), ""))
			if err != nil || !bytes.Equal(der, senderCertificate) {
				return nil, ErrAS4Message
			}
		default:
			return nil, ErrAS4Message
		}
	}
	if encrypted && (keys != 1 || data != 1) {
		return nil, ErrAS4Message
	}
	user := as4Only(messaging, as4EB, "UserMessage")
	if user == nil || len(messaging.ChildElements()) != 1 {
		return nil, ErrAS4Message
	}
	channel := as4DefaultMPC
	for _, a := range user.Attr {
		if a.Space != "" || a.Key != "mpc" {
			return nil, ErrAS4Message
		}
		channel = a.Value
	}
	if channel != mpc {
		return nil, ErrAS4Message
	}
	if !as4Children(user, "MessageInfo", "PartyInfo", "CollaborationInfo", "PayloadInfo") {
		return nil, ErrAS4Message
	}
	info := as4Only(user, as4EB, "MessageInfo")
	party := as4Only(user, as4EB, "PartyInfo")
	collaboration := as4Only(user, as4EB, "CollaborationInfo")
	payload := as4Only(user, as4EB, "PayloadInfo")
	if len(info.Attr) != 0 || !as4Children(info, "Timestamp", "MessageId") || len(party.Attr) != 0 || !as4Children(party, "From", "To") ||
		len(collaboration.Attr) != 0 || !as4Children(collaboration, "AgreementRef", "Service", "Action", "ConversationId") ||
		len(payload.Attr) != 0 || !as4Children(payload, "PartInfo") {
		return nil, ErrAS4Message
	}
	m := &AS4Inbound{
		MessageID: as4Leaf(info, "MessageId"), Timestamp: as4Leaf(info, "Timestamp"),
		Agreement: as4Leaf(collaboration, "AgreementRef"), Action: as4Leaf(collaboration, "Action"),
		ConversationID: as4Leaf(collaboration, "ConversationId"), PayloadID: attachmentID,
		References: refs, EnvelopeSHA256: Digest(envelope),
	}
	var ok bool
	if m.From, ok = as4Party(as4Only(party, as4EB, "From")); !ok {
		return nil, ErrAS4Message
	}
	if m.To, ok = as4Party(as4Only(party, as4EB, "To")); !ok {
		return nil, ErrAS4Message
	}
	service := as4Only(collaboration, as4EB, "Service")
	if len(service.Attr) != 1 || service.Attr[0].Space != "" || service.Attr[0].Key != "type" || len(service.ChildElements()) != 0 {
		return nil, ErrAS4Message
	}
	m.Service, m.ServiceType = as4Text(service), service.Attr[0].Value
	stamp, err := time.Parse(time.RFC3339Nano, m.Timestamp)
	if err != nil || stamp.IsZero() || len(m.Timestamp) > 40 {
		return nil, ErrAS4Message
	}
	part := as4Only(payload, as4EB, "PartInfo")
	if len(part.Attr) != 1 || part.Attr[0].Space != "" || part.Attr[0].Key != "href" || part.Attr[0].Value != cid {
		return nil, ErrAS4Message
	}
	switch children := part.ChildElements(); len(children) {
	case 0:
	case 1:
		// Only the business MIME type and AS4 compression may be
		// described, each at most once; any other property would change
		// what the bytes mean. AS4 compression (gzip, before signing)
		// requires the MimeType of the uncompressed payload.
		properties := children[0]
		if !as4Is(properties, as4EB, "PartProperties") || len(properties.Attr) != 0 || len(properties.ChildElements()) < 1 || len(properties.ChildElements()) > 2 {
			return nil, ErrAS4Message
		}
		for _, p := range properties.ChildElements() {
			if !as4Is(p, as4EB, "Property") || len(p.Attr) != 1 || p.Attr[0].Space != "" || p.Attr[0].Key != "name" || len(p.ChildElements()) != 0 {
				return nil, ErrAS4Message
			}
			switch v := as4Text(p); {
			case p.Attr[0].Value == "MimeType" && m.PayloadMIME == "" && as4MIME.MatchString(v):
				m.PayloadMIME = v
			case p.Attr[0].Value == "CompressionType" && m.PayloadCompression == "" && v == AS4Gzip:
				m.PayloadCompression = v
			default:
				return nil, ErrAS4Message
			}
		}
		if m.PayloadCompression != "" && m.PayloadMIME == "" {
			return nil, ErrAS4Message
		}
	default:
		return nil, ErrAS4Message
	}
	if m.PayloadMIME == "" {
		m.PayloadMIME = "application/octet-stream"
	}
	m.PayloadSHA256 = hex.EncodeToString(raw)
	// Keep the references in one order (header, body, attachment) whatever
	// order the sender signed them in; a receipt repeats them as a set.
	ordered := make([]AS4Reference, 0, 3)
	for _, el := range []*etree.Element{messaging, body} {
		for _, r := range refs {
			if as4SignedElement(el, []AS4Reference{r}) {
				ordered = append(ordered, r)
			}
		}
	}
	for _, r := range refs {
		if r.URI == cid {
			ordered = append(ordered, r)
		}
	}
	if len(ordered) != 3 {
		return nil, ErrAS4Message
	}
	m.References = ordered
	if !as4Token.MatchString(m.MessageID) || m.MessageID == attachmentID || m.From.ID == m.To.ID ||
		!as4Token.MatchString(m.Agreement) || !as4Token.MatchString(m.Service) || !as4Token.MatchString(m.ServiceType) ||
		!as4Token.MatchString(m.Action) || !as4Token.MatchString(m.ConversationID) {
		return nil, ErrAS4Message
	}
	return m, nil
}

// AS4ErrorEnvelope is an unsigned ebMS Error signal: the receiver's
// refusal of one message, which the sender's MSH reports and does not
// retry. refTo may be empty when the message could not be identified.
func AS4ErrorEnvelope(errorID, timestamp, refTo, code, shortDescription string) ([]byte, error) {
	if !as4CID.MatchString(errorID) || !as4Time.MatchString(timestamp) || (refTo != "" && !as4Token.MatchString(refTo)) ||
		!as4Code.MatchString(code) || !as4Token.MatchString(shortDescription) {
		return nil, ErrAS4Message
	}
	// The AS4 profile's own errors (EBMS:030x, such as 0303
	// DecompressionFailure) are Communication errors; the core ones used
	// here are Processing errors.
	ref, inError, category, severity := "", "", "Processing", "failure"
	if strings.HasPrefix(code, "EBMS:030") {
		category = "Communication"
	}
	// EBMS:0006 (EmptyMessagePartitionChannel) is the core warning that
	// answers a pull when nothing waits.
	if code == "EBMS:0006" {
		category, severity = "Communication", "warning"
	}
	if refTo != "" {
		ref = `<eb:RefToMessageId>` + as4Escape(refTo) + `</eb:RefToMessageId>`
		inError = ` refToMessageInError="` + as4Escape(refTo) + `"`
	}
	return []byte(`<S12:Envelope xmlns:S12="` + as4SOAP + `" xmlns:eb="` + as4EB + `"><S12:Header>` +
		`<eb:Messaging S12:mustUnderstand="true"><eb:SignalMessage><eb:MessageInfo><eb:Timestamp>` + timestamp +
		`</eb:Timestamp><eb:MessageId>` + errorID + `</eb:MessageId>` + ref + `</eb:MessageInfo>` +
		`<eb:Error errorCode="` + code + `" severity="` + severity + `" origin="ebMS" category="` + category + `" shortDescription="` + as4Escape(shortDescription) + `"` + inError + `/>` +
		`</eb:SignalMessage></eb:Messaging></S12:Header><S12:Body/></S12:Envelope>`), nil
}

// AS4Routing is what a user message claims about itself before its
// signature is checked: only good for choosing which pinned sender
// certificate to check it with, never for a decision.
type AS4Routing struct {
	From, To                                AS4Party
	Agreement, Service, ServiceType, Action string
}

// PeekAS4Routing reads the unverified routing of a user message.
func PeekAS4Routing(envelope []byte) (AS4Routing, bool) {
	doc, err := as4Parse(envelope)
	if err != nil {
		return AS4Routing{}, false
	}
	user := as4Only(as4Only(as4Only(doc.Root(), as4SOAP, "Header"), as4EB, "Messaging"), as4EB, "UserMessage")
	party, collaboration := as4Only(user, as4EB, "PartyInfo"), as4Only(user, as4EB, "CollaborationInfo")
	if party == nil || collaboration == nil {
		return AS4Routing{}, false
	}
	var r AS4Routing
	var ok1, ok2 bool
	r.From, ok1 = as4Party(as4Only(party, as4EB, "From"))
	r.To, ok2 = as4Party(as4Only(party, as4EB, "To"))
	service := as4Only(collaboration, as4EB, "Service")
	r.Agreement, r.Action = as4Leaf(collaboration, "AgreementRef"), as4Leaf(collaboration, "Action")
	if service != nil {
		r.Service, r.ServiceType = as4Text(service), service.SelectAttrValue("type", "")
	}
	return r, ok1 && ok2
}
