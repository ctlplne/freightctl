package delivery

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/mail"
	"os"
	"path"
	"reflect"
	"regexp"
	"strings"
	"time"

	"github.com/ctlplne/freightctl/internal/as2"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/ftpsclient"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/ctlplne/freightctl/internal/vpath"
)

// AS3 (RFC 4823) sends one accepted file as one signed and encrypted
// message uploaded with STOR to the partner's FTPS server. RFC 4823 lets the
// sender collect the receipt (MDN) from the partner; this profile pins that
// pull mapping, the one freightctl's own AS3 route folders use: the partner
// leaves the signed receipt in a folder named from its route and the
// Message-ID, and we fetch it over the same FTPS account.
const (
	as3SendProfile = "freightctl-as3-ftps-signed-mdn-pull-v1"
	// The whole file, its base64 entity and the binary envelope are held in
	// memory while one message is built.
	maxAS3File = 4 << 20
	// as3MessageDomain is the right-hand side of every Message-ID we send.
	as3MessageDomain = "freightctl.as3"
	as3ReceiptName   = "as3-mdn.mime"
	// A signed receipt is a few KiB; the FTPS client never reads more.
	maxAS3Receipt = ftpsclient.MaxMetadata
)

var (
	// The AS3 names are compared exactly by the receiver (RFC 4823 5.1).
	as3SendName = regexp.MustCompile(`^[A-Za-z0-9!#$%&'*+./=?^_` + "`" + `{|}~-]{1,128}$`)
	// The partner's route name decides the folder its receipt appears in.
	as3PartnerRoute = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
)

// AS3Definition is the distinct schema7 profile. Key, password and
// certificate values never appear: only protected references and SHA-256
// pins. SignedEntitySHA256 is computed by freightctl when the delivery is
// created and must be empty in a request.
type AS3Definition struct {
	Destination                    secure.FTPSDestination    `json:"destination"`
	Directory                      string                    `json:"directory"`
	PartnerRoute                   string                    `json:"partner_route"`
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
	ReceiverContract               store.AS3ReceiverContract `json:"receiver_contract"`
	SignedEntitySHA256             string                    `json:"signed_entity_sha256,omitempty"`
}

func (a *AS3Definition) validShape() bool {
	if a == nil || secure.ValidateFTPSDestination(a.Destination) != nil {
		return false
	}
	c := a.ReceiverContract
	dir, err := vpath.Canonical(a.Directory)
	for _, ref := range []string{a.SignerCertificate, a.SignerKey, a.RecipientCertificate, a.ReceiptSignerCertificate} {
		if !secure.ValidAS2CertificateReference(ref) {
			return false
		}
	}
	// The partner's folder may be its account root ("/"): a partner account
	// confined to its AS3 route folder sees that folder as "/".
	return err == nil && dir == a.Directory && len(dir) <= 512 && !vpath.ControlPath(dir) &&
		as3PartnerRoute.MatchString(a.PartnerRoute) && as3SendName.MatchString(a.From) && as3SendName.MatchString(a.To) &&
		dispatchHashPattern.MatchString(a.SignerCertificateSHA256) && dispatchHashPattern.MatchString(a.RecipientCertificateSHA256) &&
		dispatchHashPattern.MatchString(a.ReceiptSignerCertificateSHA256) && a.EnvelopeProfile.Valid() &&
		c.Schema == 1 && dispatchHashPattern.MatchString(c.DocumentSHA256) && c.Acceptance == "ftp-226-stored" && c.Receipt == "signed-mdn-sha256-pull"
}

// ValidRequest is the shape a caller may submit: no computed fields.
func (a *AS3Definition) ValidRequest() bool { return a.validShape() && a.SignedEntitySHA256 == "" }

// Valid is the stored definition: the signed entity hash is fixed.
func (a *AS3Definition) Valid() bool {
	return a.validShape() && dispatchHashPattern.MatchString(a.SignedEntitySHA256)
}

func (a *AS3Definition) envelopeProfile() string {
	if a.EnvelopeProfile == "" {
		return as2.EncryptedMessageProfile
	}
	return string(a.EnvelopeProfile)
}

func (a *AS3Definition) smimeType() string {
	if a.EnvelopeProfile == secure.AS2EnvelopeAES256CBC {
		return "enveloped-data"
	}
	return "authEnveloped-data"
}

func as3MessageID(d *store.Delivery) string { return "<" + d.ID + "@" + as3MessageDomain + ">" }

// as3MessagePath is where STOR puts the message: one name per delivery in
// the partner's folder.
func as3MessagePath(d *store.Delivery, spec *Definition) string {
	return path.Join(spec.AS3.Directory, d.ID+".as3")
}

// as3ReceiptPath is where the partner leaves our receipt: the message folder
// a freightctl AS3 route names from its route and the Message-ID.
func as3ReceiptPath(d *store.Delivery, spec *Definition) string {
	a := spec.AS3
	return path.Join(a.Directory, "as3-"+secure.Digest([]byte(a.PartnerRoute + "\n" + as3MessageID(d)))[:24], as3ReceiptName)
}

// as3ReceiptAddress is the ftpurl RFC 4823 requires in
// Disposition-Notification-To. It names the partner's own folder: the
// receipt is left there for us to collect, never pushed to our server.
func as3ReceiptAddress(a *AS3Definition) string {
	scheme := "ftp://"
	if a.Destination.Mode == "implicit" {
		scheme = "ftps://"
	}
	_, port, _ := net.SplitHostPort(a.Destination.Address)
	return scheme + a.Destination.ServerName + ":" + port + a.Directory
}

func as3Effect(d *store.Delivery, spec *Definition) *store.OutboundDispatchEffect {
	a := spec.AS3
	dest := a.Destination
	return &store.OutboundDispatchEffect{Protocol: "as3-ftps", Address: dest.Address, User: dest.User, Directory: a.Directory, Filename: spec.Filename, FinalPath: as3MessagePath(d, spec),
		AS3: &store.OutboundAS3Effect{Profile: as3SendProfile, Mode: dest.Mode, ServerName: dest.ServerName, CASHA256: dest.CASHA256,
			CAReferenceHash: secure.Digest([]byte(dest.CAFile)), PasswordReferenceHash: secure.Digest([]byte(dest.PasswordFile)),
			From: a.From, To: a.To, MessageID: as3MessageID(d), PartnerRoute: a.PartnerRoute, ReceiptPath: as3ReceiptPath(d, spec),
			SignerPin: a.SignerCertificateSHA256, RecipientPin: a.RecipientCertificateSHA256, ReceiptPin: a.ReceiptSignerCertificateSHA256,
			EnvelopeProfile: a.envelopeProfile(), SignedEntitySHA256: a.SignedEntitySHA256, ReceiverContract: a.ReceiverContract}}
}

// as3Message is the complete AS3 message: headers that name both AS3
// parties and ask for a signed SHA-256 receipt, then the binary S/MIME
// envelope (RFC 4823 discourages a transfer encoding on FTP).
func as3Message(d *store.Delivery, spec *Definition, envelope []byte, now time.Time) []byte {
	a := spec.AS3
	head := "AS3-From: " + a.From + "\r\nAS3-To: " + a.To + "\r\nAS3-Version: 1.0\r\nMessage-ID: " + as3MessageID(d) +
		"\r\nDate: " + now.UTC().Format(time.RFC1123Z) + "\r\nSubject: AS3 " + spec.Filename +
		"\r\nDisposition-Notification-To: " + as3ReceiptAddress(a) + "\r\nDisposition-Notification-Options: " + as1ReceiptOption +
		"\r\nMIME-Version: 1.0\r\nContent-Type: application/pkcs7-mime; smime-type=" + a.smimeType() + "; name=\"smime.p7m\"" +
		"\r\nContent-Disposition: attachment; filename=\"smime.p7m\"\r\nContent-Transfer-Encoding: binary\r\n\r\n"
	return append([]byte(head), envelope...)
}

func as3Seal(a *AS3Definition, entity []byte, now time.Time) ([]byte, as2.MessageObservation, error) {
	return sealEDI(a.SignerCertificate, a.SignerCertificateSHA256, a.SignerKey, a.RecipientCertificate, a.RecipientCertificateSHA256, a.EnvelopeProfile, entity, now)
}

// workAS3 commits the store intent after the TLS login and before STOR.
// Before that point nothing can have been delivered, so failures are
// retryable or blocked. After it, every outcome is ambiguous until the
// partner's signed receipt is verified; there is no automatic resend,
// because the partner may already hold the message.
func (s *Service) workAS3(ctx context.Context, scope store.Scope, d *store.Delivery, spec *Definition, owner string, fence int64, check func() error, source *os.File) (*store.Delivery, error) {
	id, a := d.ID, spec.AS3
	if spec.Source.Size > maxAS3File {
		return s.transition(ctx, scope, id, owner, fence, "blocked", observation("as3_file_exceeds_message_budget"))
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
	envelope, sealed, err := as3Seal(a, entity.Bytes, now)
	if err != nil || sealed.EntitySHA != a.SignedEntitySHA256 {
		return s.transition(ctx, scope, id, owner, fence, "blocked", observation("as3_signing_material_changed"))
	}
	receiptCert, err := pinnedCertificate(a.ReceiptSignerCertificate, a.ReceiptSignerCertificateSHA256)
	if err != nil {
		return s.transition(ctx, scope, id, owner, fence, "blocked", observation("as3_receipt_certificate_changed"))
	}
	defer receiptCert.Close()
	message := as3Message(d, spec, envelope, now)
	client, err := ftpsclient.New(ctx, a.Destination, check)
	if err != nil {
		return s.transition(ctx, scope, id, owner, fence, "retry", observation("as3_receiver_unavailable"))
	}
	defer client.Close()
	d, err = s.transition(ctx, scope, id, owner, fence, "publishing", observation("as3_store_intent_committed"))
	if err != nil {
		// An unconfirmed commit may already be publishing. Never convert that
		// uncertainty into retry or send bytes without a confirmed intent.
		return nil, err
	}
	ambiguous := func(code string) (*store.Delivery, error) {
		return s.transition(ctx, scope, id, owner, fence, "ambiguous", observation(code))
	}
	if err = check(); err != nil {
		return ambiguous("as3_send_authority_unconfirmed")
	}
	result, err := client.StoreStage(as3MessagePath(d, spec), bytes.NewReader(message), int64(len(message)), 0, secure.Digest(message))
	if err != nil || !result.CompletionReplyObserved || result.BytesSent != int64(len(message)) {
		var reply *ftpsclient.ReplyError
		if errors.As(err, &reply) {
			// The receiver answered after the bytes left, so the intent is
			// already recorded; an operator decides, never a resend.
			return ambiguous("as3_message_refused_by_receiver")
		}
		return ambiguous("as3_store_outcome_uncertain")
	}
	// 226 means the partner's server stored the message. Delivery is complete
	// only when the partner's signed receipt verifies. A receiver that files
	// the receipt before its 226 (as freightctl does) completes it now.
	if err = check(); err != nil {
		return ambiguous("as3_receipt_pending")
	}
	observed, err := readAS3Receipt(client, d, spec, receiptCert.Bytes)
	if err != nil {
		return ambiguous("as3_receipt_pending")
	}
	if observed, err = withAS3ReceiverNotAfter(observed, receiverNotAfterText(client.PeerCertificateNotAfter())); err != nil {
		return ambiguous("as3_receipt_pending")
	}
	return s.transition(ctx, scope, id, owner, fence, "succeeded", observed)
}

type as3ReceiptObservation struct {
	Code               string          `json:"code"`
	Protocol           string          `json:"protocol"`
	MessageID          string          `json:"message_id"`
	SizeBytes          int64           `json:"size_bytes"`
	SHA256             string          `json:"sha256"`
	SignedEntitySHA256 string          `json:"signed_entity_sha256"`
	ReceiptPath        string          `json:"receipt_path"`
	MDN                as2.VerifiedMDN `json:"mdn"`
	MDNCaptureSHA256   string          `json:"mdn_capture_sha256"`
	// When the partner's FTPS certificate, as the session that stored the
	// message and read the receipt saw it, stops being valid (RFC 3339,
	// UTC, seconds). It is not part of the signed receipt.
	ReceiverNotAfter string `json:"receiver_certificate_not_after,omitempty"`
}

// withAS3ReceiverNotAfter records the partner certificate's expiry in a
// verified receipt; an empty value leaves the receipt as it is.
func withAS3ReceiverNotAfter(receipt json.RawMessage, notAfter string) (json.RawMessage, error) {
	if notAfter == "" {
		return receipt, nil
	}
	var o as3ReceiptObservation
	if err := json.Unmarshal(receipt, &o); err != nil {
		return nil, err
	}
	o.ReceiverNotAfter = notAfter
	return json.Marshal(o)
}

func as3Receipt(d *store.Delivery, spec *Definition, mdn as2.VerifiedMDN, capture string) json.RawMessage {
	result, _ := json.Marshal(as3ReceiptObservation{Code: "as3_signed_mdn_observed", Protocol: "as3-ftps", MessageID: as3MessageID(d),
		SizeBytes: spec.Source.Size, SHA256: spec.Source.SHA256, SignedEntitySHA256: spec.AS3.SignedEntitySHA256, ReceiptPath: as3ReceiptPath(d, spec),
		MDN: mdn, MDNCaptureSHA256: capture})
	return result
}

// canonicalAS3Receipt re-derives a stored success receipt from the
// definition and refuses one that differs in any field.
func canonicalAS3Receipt(d *store.Delivery, spec *Definition) (json.RawMessage, error) {
	var o as3ReceiptObservation
	if d.State != "succeeded" || json.Unmarshal(d.Observation, &o) != nil || !dispatchHashPattern.MatchString(o.MDNCaptureSHA256) {
		return nil, store.ErrState
	}
	m := o.MDN
	if m.Profile != as2.DispositionProfile || m.Disposition != "processed" || m.ContentMICStatus != "matched" ||
		m.ContentMIC != spec.AS3.SignedEntitySHA256 || m.SignerSHA256 != spec.AS3.ReceiptSignerCertificateSHA256 ||
		m.MessageIDSHA256 != secure.Digest([]byte(as3MessageID(d))) || m.ErrorCode != "" ||
		m.ReceiverDurability != "unknown" || m.BusinessAcceptance != "unknown" {
		return nil, store.ErrState
	}
	// The partner certificate's expiry is what the session saw, not part of
	// the signed receipt, so it is carried over once its shape is checked.
	if o.ReceiverNotAfter != "" && !receiverNotAfterShape.MatchString(o.ReceiverNotAfter) {
		return nil, store.ErrState
	}
	canonical, err := withAS3ReceiverNotAfter(as3Receipt(d, spec, m, o.MDNCaptureSHA256), o.ReceiverNotAfter)
	if err != nil {
		return nil, store.ErrState
	}
	var actual, expected any
	if json.Unmarshal(d.Observation, &actual) != nil || json.Unmarshal(canonical, &expected) != nil || !reflect.DeepEqual(actual, expected) {
		return nil, store.ErrState
	}
	return canonical, nil
}

// verifyAS3Receipt accepts only a "processed" receipt signed by the pinned
// partner certificate that quotes exactly the signed entity's SHA-256 and
// carries the two AS3 names reversed.
func verifyAS3Receipt(d *store.Delivery, spec *Definition, capture, certificate []byte, now time.Time) (json.RawMessage, error) {
	a := spec.AS3
	m, err := mail.ReadMessage(bytes.NewReader(capture))
	if err != nil {
		return nil, as2.ErrMDN
	}
	from, to := m.Header["As3-From"], m.Header["As3-To"]
	if len(from) != 1 || len(to) != 1 || strings.TrimSpace(from[0]) != a.To || strings.TrimSpace(to[0]) != a.From {
		return nil, as2.ErrMDN
	}
	expected := as2.ExpectedMDN{Schema: 1, OriginalMessageID: as3MessageID(d), FinalRecipient: a.To,
		ContentMIC: a.SignedEntitySHA256, SignerPin: a.ReceiptSignerCertificateSHA256}
	mdn, err := as2.VerifyMDNCapture(as2.DispositionProfile, expected, capture, certificate, now)
	if err != nil {
		return nil, err
	}
	if mdn.Disposition != "processed" || mdn.ContentMICStatus != "matched" || mdn.ErrorCode != "" {
		return nil, as2.ErrMDN
	}
	return as3Receipt(d, spec, mdn, secure.Digest(capture)), nil
}

func readAS3Receipt(client *ftpsclient.Client, d *store.Delivery, spec *Definition, certificate []byte) (json.RawMessage, error) {
	capture, err := client.ReadBounded(as3ReceiptPath(d, spec), maxAS3Receipt)
	if err != nil {
		return nil, err
	}
	defer secure.Clear(capture)
	return verifyAS3Receipt(d, spec, capture, certificate, time.Now())
}

// observeAS3 only reads: it logs in to the partner's server and fetches the
// receipt the partner left for this message.
func observeAS3(ctx context.Context, d *store.Delivery, spec *Definition, check func() error) (json.RawMessage, error) {
	a := spec.AS3
	cert, err := pinnedCertificate(a.ReceiptSignerCertificate, a.ReceiptSignerCertificateSHA256)
	if err != nil {
		return nil, err
	}
	defer cert.Close()
	client, err := ftpsclient.New(ctx, a.Destination, check)
	if err != nil {
		return nil, err
	}
	defer client.Close()
	return readAS3Receipt(client, d, spec, cert.Bytes)
}
