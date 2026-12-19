package delivery

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"os"
	"reflect"
	"regexp"
	"strings"
	"time"

	"github.com/ctlplne/freightctl/internal/as2"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/mailsend"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/ctlplne/freightctl/internal/vpath"
)

// AS1 (RFC 3335) sends one accepted file by email: signed with our key,
// encrypted to the partner's certificate, handed to the partner's mail
// server over implicit TLS 1.3, and acknowledged later by the partner's
// signed receipt (MDN) mailed back to our AS1 mail drop route.
const (
	as1SendProfile = "freightctl-as1-smtps-signed-mdn-v1"
	// The whole file, its base64 entity and the base64 envelope are held in
	// memory while one message is built.
	maxAS1File = 4 << 20
	// as1PartnerMDN is where the mail drop files the partner's receipt.
	as1PartnerMDN    = "as1-partner-mdn.mime"
	as1ReceiptOption = "signed-receipt-protocol=required, pkcs7-signature; signed-receipt-micalg=required, sha-256"
)

var (
	as1Mailbox = regexp.MustCompile(`^[A-Za-z0-9._%+-]{1,64}@[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$`)
	// Our From local part is the mail drop route that receives the receipt.
	as1Route = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
)

// AS1Destination is the partner's mail server: an IP address and port, the
// certificate name to verify, and a pinned CA file.
type AS1Destination struct {
	Address    string `json:"address"`
	ServerName string `json:"server_name"`
	CAFile     string `json:"ca_reference"`
	CASHA256   string `json:"ca_sha256"`
}

// AS1Definition is the distinct schema6 profile. Key and certificate values
// never appear: only protected references and SHA-256 pins.
// SignedEntitySHA256 is computed by freightctl when the delivery is created
// and must be empty in a request.
type AS1Definition struct {
	Destination                    AS1Destination            `json:"destination"`
	From                           string                    `json:"from"`
	To                             string                    `json:"to"`
	SignerCertificate              string                    `json:"signer_certificate_reference"`
	SignerCertificateSHA256        string                    `json:"signer_certificate_sha256"`
	SignerKey                      string                    `json:"signer_key_reference"`
	RecipientCertificate           string                    `json:"recipient_certificate_reference"`
	RecipientCertificateSHA256     string                    `json:"recipient_certificate_sha256"`
	ReceiptSignerCertificate       string                    `json:"receipt_signer_certificate_reference"`
	ReceiptSignerCertificateSHA256 string                    `json:"receipt_signer_certificate_sha256"`
	EnvelopeProfile                secure.AS2EnvelopeProfile `json:"envelope_profile"`
	ReceiptDirectory               string                    `json:"receipt_directory"`
	ReceiverContract               store.AS1ReceiverContract `json:"receiver_contract"`
	SignedEntitySHA256             string                    `json:"signed_entity_sha256,omitempty"`
}

func (a *AS1Definition) validShape() bool {
	if a == nil {
		return false
	}
	dest, c := a.Destination, a.ReceiverContract
	local, domain, _ := strings.Cut(a.From, "@")
	dir, err := vpath.Canonical(a.ReceiptDirectory)
	for _, ref := range []string{dest.CAFile, a.SignerCertificate, a.SignerKey, a.RecipientCertificate, a.ReceiptSignerCertificate} {
		if !secure.ValidAS2CertificateReference(ref) {
			return false
		}
	}
	return secure.ValidHTTPSPeer(dest.Address, dest.ServerName) && dispatchHashPattern.MatchString(dest.CASHA256) &&
		as1Mailbox.MatchString(a.From) && as1Route.MatchString(local) && domain != "" && as1Mailbox.MatchString(a.To) &&
		dispatchHashPattern.MatchString(a.SignerCertificateSHA256) && dispatchHashPattern.MatchString(a.RecipientCertificateSHA256) &&
		dispatchHashPattern.MatchString(a.ReceiptSignerCertificateSHA256) && a.EnvelopeProfile.Valid() &&
		err == nil && dir == a.ReceiptDirectory && dir != "/" && !vpath.ControlPath(dir) && len(dir) <= 512 &&
		c.Schema == 1 && dispatchHashPattern.MatchString(c.DocumentSHA256) && c.Acceptance == "smtp-250-queued" && c.Receipt == "signed-mdn-sha256"
}

// ValidRequest is the shape a caller may submit: no computed fields.
func (a *AS1Definition) ValidRequest() bool { return a.validShape() && a.SignedEntitySHA256 == "" }

// Valid is the stored definition: the signed entity hash is fixed.
func (a *AS1Definition) Valid() bool {
	return a.validShape() && dispatchHashPattern.MatchString(a.SignedEntitySHA256)
}

func (a *AS1Definition) envelopeProfile() string {
	if a.EnvelopeProfile == "" {
		return as2.EncryptedMessageProfile
	}
	return string(a.EnvelopeProfile)
}

func (a *AS1Definition) smimeType() string {
	if a.EnvelopeProfile == secure.AS2EnvelopeAES256CBC {
		return "enveloped-data"
	}
	return "authEnveloped-data"
}

func wrapBase64(data []byte) string {
	enc := base64.StdEncoding.EncodeToString(data)
	var b strings.Builder
	for len(enc) > 76 {
		b.WriteString(enc[:76] + "\r\n")
		enc = enc[76:]
	}
	b.WriteString(enc + "\r\n")
	return b.String()
}

// as1Entity is the signed MIME entity. It depends only on the file name and
// bytes, so its SHA-256 (the MIC the partner's receipt must quote) is fixed
// when the delivery is created.
func as1Entity(filename string, data []byte) []byte {
	return []byte("Content-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=\"" + filename +
		"\"\r\nContent-Transfer-Encoding: base64\r\n\r\n" + wrapBase64(data))
}

func as1MessageID(d *store.Delivery, spec *Definition) string {
	_, domain, _ := strings.Cut(spec.AS1.From, "@")
	return "<" + d.ID + "@" + domain + ">"
}

// as1ReceiptPath is the custody file the mail drop route writes when the
// partner's receipt for this message arrives.
func as1ReceiptPath(d *store.Delivery, spec *Definition) string {
	route, _, _ := strings.Cut(spec.AS1.From, "@")
	return spec.AS1.ReceiptDirectory + "/mail-" + secure.Digest([]byte(route + "\n" + as1MessageID(d, spec)))[:24] + "/" + as1PartnerMDN
}

func as1Effect(d *store.Delivery, spec *Definition) *store.OutboundDispatchEffect {
	a := spec.AS1
	return &store.OutboundDispatchEffect{Protocol: "as1-smtps", Address: a.Destination.Address, Filename: spec.Filename, FinalPath: a.To,
		AS1: &store.OutboundAS1Effect{Profile: as1SendProfile, ServerName: a.Destination.ServerName, CASHA256: a.Destination.CASHA256,
			CAReferenceHash: secure.Digest([]byte(a.Destination.CAFile)), From: a.From, To: a.To, MessageID: as1MessageID(d, spec),
			SignerPin: a.SignerCertificateSHA256, RecipientPin: a.RecipientCertificateSHA256, ReceiptPin: a.ReceiptSignerCertificateSHA256,
			EnvelopeProfile: a.envelopeProfile(), SignedEntitySHA256: a.SignedEntitySHA256, ReceiptDirectory: a.ReceiptDirectory,
			ReceiverContract: a.ReceiverContract}}
}

// as1Message is the complete RFC 5322 message: headers that ask for a
// signed SHA-256 receipt at our From address, then the S/MIME envelope.
func as1Message(d *store.Delivery, spec *Definition, envelope []byte, now time.Time) []byte {
	a := spec.AS1
	return []byte("Message-ID: " + as1MessageID(d, spec) + "\r\nDate: " + now.UTC().Format(time.RFC1123Z) +
		"\r\nFrom: <" + a.From + ">\r\nTo: <" + a.To + ">\r\nSubject: AS1 " + spec.Filename +
		"\r\nDisposition-Notification-To: <" + a.From + ">\r\nDisposition-Notification-Options: " + as1ReceiptOption +
		"\r\nMIME-Version: 1.0\r\nContent-Type: application/pkcs7-mime; smime-type=" + a.smimeType() + "; name=\"smime.p7m\"" +
		"\r\nContent-Disposition: attachment; filename=\"smime.p7m\"\r\nContent-Transfer-Encoding: base64\r\n\r\n" + wrapBase64(envelope))
}

// as1Seal reads the pinned signing and encryption material and seals the
// entity. A changed file or pin blocks the send.
func as1Seal(a *AS1Definition, entity []byte, now time.Time) ([]byte, as2.MessageObservation, error) {
	return sealEDI(a.SignerCertificate, a.SignerCertificateSHA256, a.SignerKey, a.RecipientCertificate, a.RecipientCertificateSHA256, a.EnvelopeProfile, entity, now)
}

// sealEDI signs a file entity with our pinned key and encrypts it to the
// partner's pinned certificate: the same S/MIME pouch for AS1 and AS3.
func sealEDI(signerCertificate, signerPin, signerKey, recipientCertificate, recipientPin string, profile secure.AS2EnvelopeProfile, entity []byte, now time.Time) ([]byte, as2.MessageObservation, error) {
	signer, err := secure.ReadSecret(signerCertificate, secure.MaxAS2Certificate)
	if err != nil {
		return nil, as2.MessageObservation{}, err
	}
	defer signer.Close()
	key, err := secure.ReadSecret(signerKey, secure.MaxAS2PrivateKey)
	if err != nil {
		return nil, as2.MessageObservation{}, err
	}
	defer key.Close()
	recipient, err := secure.ReadSecret(recipientCertificate, secure.MaxAS2Certificate)
	if err != nil {
		return nil, as2.MessageObservation{}, err
	}
	defer recipient.Close()
	return as2.SealEncryptedMessage(as2.MessageRequest{Schema: 1, RecipientPin: recipientPin, SignerPin: signerPin, EnvelopeProfile: profile},
		entity, recipient.Bytes, key.Bytes, signer.Bytes, now)
}

// as1ReceiptCertificate reads the partner's receipt certificate and checks
// its pin, so a send never starts when its receipt could not be verified.
func as1ReceiptCertificate(a *AS1Definition) (*secure.Secret, error) {
	return pinnedCertificate(a.ReceiptSignerCertificate, a.ReceiptSignerCertificateSHA256)
}

func pinnedCertificate(reference, pin string) (*secure.Secret, error) {
	cert, err := secure.ReadSecret(reference, secure.MaxAS2Certificate)
	if err != nil {
		return nil, err
	}
	if !secure.EqualString(secure.Digest(cert.Bytes), pin) {
		cert.Close()
		return nil, errAS1Material
	}
	return cert, nil
}

var errAS1Material = errors.New("AS1 certificate, key or CA reference changed")

// workAS1 commits the send intent after the server's 354 and before the
// first message byte. Before that point nothing can have been delivered, so
// failures are retryable or blocked. After it, every outcome is ambiguous
// until the partner's signed receipt is reconciled; there is no automatic
// resend, because the partner may already hold the message.
func (s *Service) workAS1(ctx context.Context, scope store.Scope, d *store.Delivery, spec *Definition, owner string, fence int64, check func() error, source *os.File) (*store.Delivery, error) {
	id, a := d.ID, spec.AS1
	if spec.Source.Size > maxAS1File {
		return s.transition(ctx, scope, id, owner, fence, "blocked", observation("as1_file_exceeds_message_budget"))
	}
	data := make([]byte, spec.Source.Size)
	if _, err := io.ReadFull(source, data); err != nil {
		return s.transition(ctx, scope, id, owner, fence, "retry", observation("source_read_failed"))
	}
	entity := secure.ProtectBytes(as1Entity(spec.Filename, data))
	defer entity.Close()
	secure.Clear(data)
	if secure.Digest(entity.Bytes) != a.SignedEntitySHA256 {
		return s.transition(ctx, scope, id, owner, fence, "blocked", observation("source_changed_during_delivery"))
	}
	now := time.Now()
	envelope, sealed, err := as1Seal(a, entity.Bytes, now)
	if err != nil || sealed.EntitySHA != a.SignedEntitySHA256 {
		return s.transition(ctx, scope, id, owner, fence, "blocked", observation("as1_signing_material_changed"))
	}
	receiptCert, err := as1ReceiptCertificate(a)
	if err != nil {
		return s.transition(ctx, scope, id, owner, fence, "blocked", observation("as1_receipt_certificate_changed"))
	}
	receiptCert.Close()
	message := as1Message(d, spec, envelope, now)
	ca, err := secure.ReadPinnedCA(a.Destination.CAFile, a.Destination.CASHA256)
	if err != nil {
		return s.transition(ctx, scope, id, owner, fence, "blocked", observation("as1_trust_reference_changed"))
	}
	_, domain, _ := strings.Cut(a.From, "@")
	conn, err := mailsend.Dial(ctx, mailsend.Destination{Address: a.Destination.Address, ServerName: a.Destination.ServerName, CAPEM: ca, Hello: domain})
	if err != nil {
		return s.transition(ctx, scope, id, owner, fence, "retry", observation("as1_receiver_unavailable"))
	}
	defer conn.Close()
	refused := func(err error, permanent, temporary string) (*store.Delivery, error) {
		var reply *mailsend.ReplyError
		if errors.As(err, &reply) && reply.Permanent() {
			return s.transition(ctx, scope, id, owner, fence, "blocked", observation(permanent))
		}
		return s.transition(ctx, scope, id, owner, fence, "retry", observation(temporary))
	}
	if err = conn.Envelope(ctx, a.From, a.To); err != nil {
		return refused(err, "as1_envelope_refused", "as1_envelope_deferred")
	}
	if err = check(); err != nil {
		return nil, err
	}
	if err = conn.BeginData(ctx); err != nil {
		return refused(err, "as1_data_refused", "as1_data_deferred")
	}
	d, err = s.transition(ctx, scope, id, owner, fence, "publishing", observation("as1_send_intent_committed"))
	if err != nil {
		return nil, err
	}
	ambiguous := func(code string) (*store.Delivery, error) {
		return s.transition(ctx, scope, id, owner, fence, "ambiguous", observation(code))
	}
	if err = check(); err != nil {
		return ambiguous("as1_send_authority_unconfirmed")
	}
	if _, err = conn.SendData(ctx, message); err != nil {
		var reply *mailsend.ReplyError
		if errors.As(err, &reply) {
			// A refusal after the content is definite under RFC 5321, but the
			// intent is already recorded; an operator decides, never a resend.
			return ambiguous("as1_message_refused_by_receiver")
		}
		return ambiguous("as1_message_reply_unconfirmed")
	}
	// The partner's server queued the message. Delivery is complete only when
	// the partner's signed receipt arrives and is reconciled. The expiry of
	// the certificate that server presented is kept until then, for the
	// receipt to record.
	return s.transition(ctx, scope, id, owner, fence, "ambiguous", as1Pending(conn.PeerCertificateNotAfter()))
}

// as1Pending is the waiting delivery's observation: the receipt is pending,
// and, when known, when the partner mail server's certificate expires.
func as1Pending(notAfter time.Time) json.RawMessage {
	o := map[string]string{"code": "as1_receipt_pending"}
	if text := receiverNotAfterText(notAfter); text != "" {
		o["receiver_certificate_not_after"] = text
	}
	b, _ := json.Marshal(o)
	return b
}

// as1HandoffNotAfter reads that expiry back from a waiting delivery, or ""
// when it is absent or not a UTC time to the second.
func as1HandoffNotAfter(d *store.Delivery) string {
	var o struct {
		Code     string `json:"code"`
		NotAfter string `json:"receiver_certificate_not_after"`
	}
	if d.State != "ambiguous" || json.Unmarshal(d.Observation, &o) != nil || o.Code != "as1_receipt_pending" || !as1NotAfter.MatchString(o.NotAfter) {
		return ""
	}
	return o.NotAfter
}

var as1NotAfter = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$`)

type as1ReceiptObservation struct {
	Code               string          `json:"code"`
	Protocol           string          `json:"protocol"`
	MessageID          string          `json:"message_id"`
	SizeBytes          int64           `json:"size_bytes"`
	SHA256             string          `json:"sha256"`
	SignedEntitySHA256 string          `json:"signed_entity_sha256"`
	MDN                as2.VerifiedMDN `json:"mdn"`
	MDNCaptureSHA256   string          `json:"mdn_capture_sha256"`
	// ReceiverNotAfter is when the certificate the partner's mail server
	// presented at the handoff expires (migration 175).
	ReceiverNotAfter string `json:"receiver_certificate_not_after,omitempty"`
}

func as1Receipt(d *store.Delivery, spec *Definition, mdn as2.VerifiedMDN, capture, notAfter string) json.RawMessage {
	result, _ := json.Marshal(as1ReceiptObservation{Code: "as1_signed_mdn_observed", Protocol: "as1-smtps", MessageID: as1MessageID(d, spec),
		SizeBytes: spec.Source.Size, SHA256: spec.Source.SHA256, SignedEntitySHA256: spec.AS1.SignedEntitySHA256, MDN: mdn, MDNCaptureSHA256: capture,
		ReceiverNotAfter: notAfter})
	return result
}

// canonicalAS1Receipt re-derives a stored success receipt from the
// definition and refuses one that differs in any field.
func canonicalAS1Receipt(d *store.Delivery, spec *Definition) (json.RawMessage, error) {
	var o as1ReceiptObservation
	if d.State != "succeeded" || json.Unmarshal(d.Observation, &o) != nil || !dispatchHashPattern.MatchString(o.MDNCaptureSHA256) {
		return nil, store.ErrState
	}
	m := o.MDN
	if m.Profile != as2.DispositionProfile || m.Disposition != "processed" || m.ContentMICStatus != "matched" ||
		m.ContentMIC != spec.AS1.SignedEntitySHA256 || m.SignerSHA256 != spec.AS1.ReceiptSignerCertificateSHA256 ||
		m.MessageIDSHA256 != secure.Digest([]byte(as1MessageID(d, spec))) || m.ErrorCode != "" ||
		m.ReceiverDurability != "unknown" || m.BusinessAcceptance != "unknown" {
		return nil, store.ErrState
	}
	if o.ReceiverNotAfter != "" && !as1NotAfter.MatchString(o.ReceiverNotAfter) {
		return nil, store.ErrState
	}
	canonical := as1Receipt(d, spec, m, o.MDNCaptureSHA256, o.ReceiverNotAfter)
	var actual, expected any
	if json.Unmarshal(d.Observation, &actual) != nil || json.Unmarshal(canonical, &expected) != nil || !reflect.DeepEqual(actual, expected) {
		return nil, store.ErrState
	}
	return canonical, nil
}

// observeAS1 only reads: the receipt the mail drop filed for this message.
// It succeeds only for a "processed" receipt signed by the pinned partner
// certificate that quotes exactly the signed entity's SHA-256.
func (s *Service) observeAS1(ctx context.Context, scope store.Scope, d *store.Delivery, spec *Definition, check func() error) (json.RawMessage, error) {
	if err := check(); err != nil {
		return nil, err
	}
	f, r, err := s.Custody.OpenPathReader(ctx, scope, as1ReceiptPath(d, spec))
	if err != nil {
		return nil, err
	}
	defer r.Close()
	if f.Size < 1 || f.Size > as2.MaxMDNCapture {
		return nil, store.ErrState
	}
	capture := make([]byte, f.Size)
	if _, err = io.ReadFull(io.NewSectionReader(r, 0, f.Size), capture); err != nil || secure.Digest(capture) != f.SHA256 {
		return nil, store.ErrState
	}
	cert, err := as1ReceiptCertificate(spec.AS1)
	if err != nil {
		return nil, err
	}
	defer cert.Close()
	expected := as2.ExpectedMDN{Schema: 1, OriginalMessageID: as1MessageID(d, spec), FinalRecipient: spec.AS1.To,
		ContentMIC: spec.AS1.SignedEntitySHA256, SignerPin: spec.AS1.ReceiptSignerCertificateSHA256}
	mdn, err := as2.VerifyMDNCapture(as2.DispositionProfile, expected, capture, cert.Bytes, time.Now())
	if err != nil {
		return nil, err
	}
	if mdn.Disposition != "processed" || mdn.ContentMICStatus != "matched" || mdn.ErrorCode != "" {
		return nil, as2.ErrMDN
	}
	return as1Receipt(d, spec, mdn, f.SHA256, as1HandoffNotAfter(d)), nil
}

// as1EntityDigest reads the accepted bytes once to fix the signed entity's
// SHA-256 in the definition.
func (s *Service) as1EntityDigest(ctx context.Context, scope store.Scope, file store.File, filename string) (string, error) {
	input, err := s.Custody.Disk.VerifiedContext(ctx, custody.Name(scope.Tenant, scope.Partner, file.ID), file.Size, file.SHA256)
	if err != nil {
		return "", err
	}
	defer input.Close()
	data := make([]byte, file.Size)
	if _, err = io.ReadFull(input, data); err != nil || secure.Digest(data) != file.SHA256 {
		return "", store.ErrState
	}
	entity := as1Entity(filename, data)
	secure.Clear(data)
	defer secure.Clear(entity)
	return secure.Digest(entity), nil
}
