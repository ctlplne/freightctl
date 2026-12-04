package smtpd

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"mime"
	"mime/quotedprintable"
	"net/mail"
	"regexp"
	"strings"
	"time"

	"github.com/ctlplne/freightctl/internal/as2"
	secure "github.com/ctlplne/freightctl/internal/crypto"
)

// AS1Route turns a mail drop route into an AS1 (RFC 3335) receiving point for
// one trading partner. A message must be S/MIME encrypted to our pinned
// recipient certificate and signed by the partner's pinned certificate. Key
// and certificate values never appear in the configuration: only protected
// file references and SHA-256 pins.
type AS1Route struct {
	Sender                         string                    `json:"sender"`
	SenderCertificate              string                    `json:"sender_certificate_reference"`
	SenderCertificateSHA256        string                    `json:"sender_certificate_sha256"`
	RecipientCertificate           string                    `json:"recipient_certificate_reference"`
	RecipientCertificateSHA256     string                    `json:"recipient_certificate_sha256"`
	RecipientKey                   string                    `json:"recipient_key_reference"`
	ReceiptSignerCertificate       string                    `json:"receipt_signer_certificate_reference"`
	ReceiptSignerCertificateSHA256 string                    `json:"receipt_signer_certificate_sha256"`
	ReceiptSignerKey               string                    `json:"receipt_signer_key_reference"`
	EnvelopeProfile                secure.AS2EnvelopeProfile `json:"envelope_profile,omitempty"`
	// The partner's receipt certificate. When set, the same route also takes
	// the partner's signed receipts (MDNs) for messages freightctl sent.
	PartnerReceiptCertificate       string `json:"partner_receipt_certificate_reference,omitempty"`
	PartnerReceiptCertificateSHA256 string `json:"partner_receipt_certificate_sha256,omitempty"`
}

const (
	AS1Profile     = "as1-smime-email-signed-mdn-sha256-v1"
	as1RecordName  = "as1-receipt.json"
	as1MDNName     = "as1-mdn.mime"
	as1PayloadName = "as1-payload.bin"
	// PartnerMDNName is the file a partner's receipt for one of our messages
	// is stored as, in the folder named after our original Message-ID.
	PartnerMDNName = "as1-partner-mdn.mime"
)

func hexPin(v string) bool { return len(v) == 64 && strings.Trim(v, "0123456789abcdef") == "" }

func (a *AS1Route) valid() bool {
	if a == nil || !as2.ValidMailAddress(a.Sender) || !a.EnvelopeProfile.Valid() {
		return false
	}
	for _, ref := range []string{a.SenderCertificate, a.RecipientCertificate, a.RecipientKey, a.ReceiptSignerCertificate, a.ReceiptSignerKey} {
		if !secure.ValidAS2CertificateReference(ref) {
			return false
		}
	}
	if (a.PartnerReceiptCertificate == "") != (a.PartnerReceiptCertificateSHA256 == "") ||
		(a.PartnerReceiptCertificate != "" && (!secure.ValidAS2CertificateReference(a.PartnerReceiptCertificate) || !hexPin(a.PartnerReceiptCertificateSHA256))) {
		return false
	}
	return hexPin(a.SenderCertificateSHA256) && hexPin(a.RecipientCertificateSHA256) && hexPin(a.ReceiptSignerCertificateSHA256)
}

// smimeType is the S/MIME smime-type that matches the agreed envelope:
// AuthEnvelopedData (AES-256-GCM) by default, EnvelopedData for CBC.
func (a *AS1Route) smimeType() string {
	if a.EnvelopeProfile == secure.AS2EnvelopeAES256CBC {
		return "enveloped-data"
	}
	return "authenveloped-data"
}

var (
	errAS1Format          = refuse(550, "5.6.0", "AS1 route requires one base64 S/MIME encrypted message", "as1_format")
	errAS1Sender          = refuse(550, "5.7.1", "From differs from the trading partner agreement", "as1_sender")
	errAS1Security        = refuse(554, "5.7.5", "message could not be decrypted for this recipient or its signature verified", "as1_security")
	errAS1Receipt         = refuse(550, "5.7.1", "receipt address or options differ from the trading partner agreement", "as1_receipt_request")
	errAS1Payload         = refuse(550, "5.6.0", "the signed content is not a single file part", "as1_payload")
	errAS1Material        = refuse(451, "4.3.0", "receiving certificates unavailable, try again later", "as1_material_unavailable")
	errAS1ReceiptOriginal = refuse(550, "5.7.1", "receipt does not name a message sent from this domain", "as1_receipt_original")
)

// as1Record is the verification record stored next to the payload. It is
// derived only from the message, so a resend rebuilds identical bytes.
type as1Record struct {
	Schema              int    `json:"schema_version"`
	Profile             string `json:"profile"`
	MessageID           string `json:"message_id"`
	Sender              string `json:"sender"`
	FinalRecipient      string `json:"final_recipient"`
	EnvelopeProfile     string `json:"envelope_profile"`
	EnvelopeSHA256      string `json:"envelope_sha256"`
	SignedEntitySHA256  string `json:"signed_entity_sha256"`
	SignerSHA256        string `json:"signer_certificate_sha256"`
	RecipientSHA256     string `json:"recipient_certificate_sha256"`
	PayloadName         string `json:"payload_name"`
	PayloadBytes        int64  `json:"payload_size_bytes"`
	PayloadSHA256       string `json:"payload_sha256"`
	ReceiptRequested    bool   `json:"receipt_requested"`
	ReceiptSHA256       string `json:"receipt_sha256,omitempty"`
	ReceiptSignerSHA256 string `json:"receipt_signer_certificate_sha256,omitempty"`
	ReceiptTransmission string `json:"receipt_transmission"`
	BusinessAcceptance  string `json:"business_acceptance"`
}

func oneHeader(h mail.Header, key string) (string, bool) {
	v := h[key]
	if len(v) != 1 {
		return "", false
	}
	return strings.TrimSpace(v[0]), true
}

func sameAddress(raw, want string) bool {
	addr, err := mail.ParseAddress(raw)
	return err == nil && strings.EqualFold(addr.Address, want)
}

// readMaterial reads protected certificate and key references (each at most
// 16 KiB). Pins are checked by the CMS layer against the exact bytes.
func readMaterial(refs ...string) ([]*secure.Secret, bool) {
	out := make([]*secure.Secret, 0, len(refs))
	for _, ref := range refs {
		s, err := secure.ReadSecret(ref, max(secure.MaxAS2Certificate, secure.MaxAS2PrivateKey))
		if err != nil {
			for _, o := range out {
				o.Close()
			}
			return nil, false
		}
		out = append(out, s)
	}
	return out, true
}

// parseAS1 authenticates one AS1 message and returns the files to store, in
// order: the payload, the verification record and (when the partner asked
// for one) the signed MDN.
func parseAS1(raw []byte, route, domain string, a *AS1Route, maxFile int64, now time.Time) (*message, *refusal) {
	m, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return nil, errMalformed
	}
	id, ok := oneHeader(m.Header, "Message-Id")
	if !ok || !messageIDPattern.MatchString(id) {
		return nil, errMessageID
	}
	if _, ok := as2.MessageIDIdentity(id); !ok {
		return nil, errMessageID
	}
	if from, ok := oneHeader(m.Header, "From"); !ok || !sameAddress(from, a.Sender) {
		return nil, errAS1Sender
	}
	if contentType, ok := oneHeader(m.Header, "Content-Type"); ok {
		if media, _, err := mime.ParseMediaType(contentType); err == nil && media == "multipart/signed" {
			return parseAS1Receipt(m, contentType, domain, a, now)
		}
	}
	// A receipt is only ever addressed to the agreed partner and only in the
	// one form freightctl signs. Anything else is refused, not ignored.
	requested := false
	if values := m.Header["Disposition-Notification-To"]; len(values) > 0 {
		options, ok := oneHeader(m.Header, "Disposition-Notification-Options")
		if len(values) != 1 || !sameAddress(values[0], a.Sender) || !ok || !as2.SignedReceiptRequested(options) {
			return nil, errAS1Receipt
		}
		requested = true
	} else if len(m.Header["Disposition-Notification-Options"]) > 0 {
		return nil, errAS1Receipt
	}
	contentType, ok := oneHeader(m.Header, "Content-Type")
	if !ok {
		return nil, errAS1Format
	}
	media, params, err := mime.ParseMediaType(contentType)
	encoding, encOK := oneHeader(m.Header, "Content-Transfer-Encoding")
	if err != nil || (media != "application/pkcs7-mime" && media != "application/x-pkcs7-mime") ||
		!strings.EqualFold(params["smime-type"], a.smimeType()) || !encOK || !strings.EqualFold(encoding, "base64") {
		return nil, errAS1Format
	}
	envelope, err := io.ReadAll(io.LimitReader(base64.NewDecoder(base64.StdEncoding, m.Body), secure.MaxAS2Envelope+1))
	if err != nil || len(envelope) == 0 || len(envelope) > secure.MaxAS2Envelope {
		return nil, errAS1Format
	}
	material, ok := readMaterial(a.SenderCertificate, a.RecipientCertificate, a.RecipientKey)
	if !ok {
		return nil, errAS1Material
	}
	sender, recipient, key := material[0], material[1], material[2]
	defer sender.Close()
	defer recipient.Close()
	defer key.Close()
	request := as2.MessageRequest{Schema: 1, RecipientPin: a.RecipientCertificateSHA256, SignerPin: a.SenderCertificateSHA256, EnvelopeProfile: a.EnvelopeProfile}
	entity, observed, err := as2.OpenEncryptedMessage(request, envelope, recipient.Bytes, key.Bytes, sender.Bytes, now)
	if err != nil {
		return nil, errAS1Security
	}
	// The payload is decoded into its own buffer; the decrypted entity is
	// cleared when this function returns.
	defer entity.Close()
	payload, name, r := as1Payload(entity.Bytes, maxFile)
	if r != nil {
		return nil, r
	}
	identity := secure.Digest([]byte(route + "\n" + id))
	finalRecipient := route + "@" + domain
	record := as1Record{Schema: 1, Profile: AS1Profile, MessageID: id, Sender: strings.ToLower(a.Sender), FinalRecipient: finalRecipient,
		EnvelopeProfile: observed.Profile, EnvelopeSHA256: observed.EnvelopeSHA, SignedEntitySHA256: observed.EntitySHA,
		SignerSHA256: observed.SignerPin, RecipientSHA256: observed.RecipientPin, PayloadName: name,
		PayloadBytes: int64(len(payload)), PayloadSHA256: secure.Digest(payload), ReceiptRequested: requested,
		ReceiptTransmission: "not sent by the mail drop", BusinessAcceptance: "unknown"}
	w := walker{names: map[string]bool{"ready.json": true, as1RecordName: true, as1MDNName: true}}
	files := []attachment{{name: w.uniqueName(name, 1), data: payload}}
	record.PayloadName = files[0].name
	if requested {
		signer, ok := readMaterial(a.ReceiptSignerCertificate, a.ReceiptSignerKey)
		if !ok {
			return nil, errAS1Material
		}
		defer signer[0].Close()
		defer signer[1].Close()
		expect := as2.ExpectedMDN{Schema: 1, OriginalMessageID: id, FinalRecipient: finalRecipient, ContentMIC: observed.EntitySHA, SignerPin: a.ReceiptSignerCertificateSHA256}
		ct, body, err := as2.SignMailMDN(expect, identity, signer[0].Bytes, signer[1].Bytes, now)
		if err != nil {
			return nil, errAS1Material
		}
		capture, err := as2.CaptureMDN(ct, body)
		if err != nil {
			return nil, errAS1Material
		}
		record.ReceiptSHA256, record.ReceiptSignerSHA256 = secure.Digest(capture), a.ReceiptSignerCertificateSHA256
		encoded, _ := json.Marshal(record)
		files = append(files, attachment{name: as1RecordName, data: encoded}, attachment{name: as1MDNName, data: capture})
	} else {
		encoded, _ := json.Marshal(record)
		files = append(files, attachment{name: as1RecordName, data: encoded})
	}
	return &message{id: id, attachments: files}, nil
}

// as1Payload decodes the signed content: one non-multipart MIME part whose
// body is the file. Its file name comes from Content-Disposition or the
// Content-Type name parameter.
func as1Payload(entity []byte, maxFile int64) ([]byte, string, *refusal) {
	part, err := mail.ReadMessage(bytes.NewReader(entity))
	if err != nil {
		return nil, "", errAS1Payload
	}
	contentType, ok := oneHeader(part.Header, "Content-Type")
	if !ok {
		return nil, "", errAS1Payload
	}
	media, params, err := mime.ParseMediaType(contentType)
	if err != nil || strings.HasPrefix(media, "multipart/") || strings.HasPrefix(media, "message/") {
		return nil, "", errAS1Payload
	}
	name := params["name"]
	if v, ok := oneHeader(part.Header, "Content-Disposition"); ok {
		if _, dparams, err := mime.ParseMediaType(v); err == nil && dparams["filename"] != "" {
			name = dparams["filename"]
		}
	}
	if name == "" {
		name = as1PayloadName
	}
	var decoded io.Reader
	encoding, _ := oneHeader(part.Header, "Content-Transfer-Encoding")
	switch strings.ToLower(encoding) {
	case "base64":
		decoded = base64.NewDecoder(base64.StdEncoding, part.Body)
	case "quoted-printable":
		decoded = quotedprintable.NewReader(part.Body)
	case "", "7bit", "8bit", "binary":
		decoded = part.Body
	default:
		return nil, "", errEncoding
	}
	data, err := io.ReadAll(io.LimitReader(decoded, maxFile+1))
	if err != nil {
		return nil, "", errAS1Payload
	}
	if int64(len(data)) > maxFile {
		return nil, "", errFileTooBig
	}
	return data, name, nil
}

// Our outbound AS1 Message-IDs are <delivery id@our mail domain>.
var ourMessageID = regexp.MustCompile(`^<[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}@([a-z0-9.-]+)>$`)

// parseAS1Receipt files the partner's signed receipt for one of our
// messages. The signature must verify under the pinned partner receipt
// certificate before anything is stored, so a stranger cannot occupy the
// folder. The receipt is stored under our original Message-ID; the sender
// then checks its disposition and MIC against what it sent.
func parseAS1Receipt(m *mail.Message, contentType, domain string, a *AS1Route, now time.Time) (*message, *refusal) {
	if a.PartnerReceiptCertificate == "" {
		return nil, errAS1Format
	}
	if len(m.Header["Disposition-Notification-To"]) > 0 || len(m.Header["Disposition-Notification-Options"]) > 0 {
		return nil, errAS1Receipt
	}
	if encoding, _ := oneHeader(m.Header, "Content-Transfer-Encoding"); encoding != "" && !strings.EqualFold(encoding, "7bit") && !strings.EqualFold(encoding, "8bit") {
		return nil, errAS1Format
	}
	body, err := io.ReadAll(io.LimitReader(m.Body, as2.MaxSignedMDN+1))
	if err != nil || len(body) == 0 || len(body) > as2.MaxSignedMDN {
		return nil, errAS1Format
	}
	capture, err := as2.CaptureMDN(contentType, body)
	if err != nil {
		return nil, errAS1Format
	}
	material, ok := readMaterial(a.PartnerReceiptCertificate)
	if !ok {
		return nil, errAS1Material
	}
	defer material[0].Close()
	original, err := as2.ReadSignedMailMDN(capture, material[0].Bytes, a.PartnerReceiptCertificateSHA256, now)
	if err != nil {
		return nil, errAS1Security
	}
	if match := ourMessageID.FindStringSubmatch(original); match == nil || match[1] != domain {
		return nil, errAS1ReceiptOriginal
	}
	return &message{id: original, receipt: true, attachments: []attachment{{name: PartnerMDNName, data: capture}}}, nil
}
