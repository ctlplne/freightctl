package delivery

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
)

const (
	as4Profile     = "freightctl-as4-push-signed-nrr-v1"
	as4PullProfile = "freightctl-as4-pull-offer-signed-nrr-v1"
)

// AS4PullOffer offers the message on a message partition channel instead
// of pushing it: one partner collects it with a PullRequest signed by the
// pinned puller certificate, then posts its signed receipt back.
type AS4PullOffer struct {
	MPC        string `json:"mpc"`
	PullerCert string `json:"puller_certificate_reference"`
	PullerPin  string `json:"puller_certificate_sha256"`
}

func validAS4Pull(p *AS4PullOffer, k secure.AS4Keys) bool {
	// The partner usually signs its pulls and its receipts with one key, so
	// the puller may be the receipt signer; it is never freightctl itself.
	return p != nil && secure.ValidAS4Token(p.MPC) && secure.ValidAS2CertificateReference(p.PullerCert) && dispatchHashPattern.MatchString(p.PullerPin) &&
		p.PullerPin != k.SignerPin && p.PullerCert != k.SignerKey && p.PullerCert != k.SignerCertificate
}

// validAS4Route is exactly one of a pinned push endpoint or a pull offer.
func validAS4Route(d secure.AS4Destination, p *AS4PullOffer, k secure.AS4Keys) bool {
	if p != nil {
		return d == (secure.AS4Destination{}) && validAS4Pull(p, k)
	}
	return d.Valid()
}

// AS4Request is what an operator asks for: the endpoint, the key and
// certificate references, the two parties and the business collaboration.
// The message identity is minted by freightctl when the delivery is created.
type AS4Request struct {
	Destination      secure.AS4Destination     `json:"destination,omitzero"`
	Pull             *AS4PullOffer             `json:"pull,omitempty"`
	Keys             secure.AS4Keys            `json:"keys"`
	From             secure.AS4Party           `json:"from"`
	To               secure.AS4Party           `json:"to"`
	Agreement        string                    `json:"agreement"`
	Service          string                    `json:"service"`
	ServiceType      string                    `json:"service_type"`
	Action           string                    `json:"action"`
	ConversationID   string                    `json:"conversation_id"`
	PayloadMIME      string                    `json:"payload_mime_type"`
	ReceiverContract store.AS4ReceiverContract `json:"receiver_contract"`
}

// AS4Definition is the distinct schema12 profile: one accepted file pushed
// as the only attachment of one signed AS4 user message, answered by a
// signed non-repudiation receipt in the same HTTP response. The message
// identity and timestamp are fixed here, so every attempt signs and sends
// identical bytes.
type AS4Definition struct {
	Destination      secure.AS4Destination     `json:"destination,omitzero"`
	Pull             *AS4PullOffer             `json:"pull,omitempty"`
	Keys             secure.AS4Keys            `json:"keys"`
	Message          secure.AS4UserMessage     `json:"message"`
	ReceiverContract store.AS4ReceiverContract `json:"receiver_contract"`
}

// The receiver contract's payload promise: the attachment is the accepted
// octets, or one gzip member (AS4 compression) that the receiver
// decompresses to exactly the accepted octets before its operator sees it.
const (
	AS4PayloadExact = "octet-stream-exact-bytes"
	AS4PayloadGzip  = "gzip-decompressed-exact-bytes"
)

// The receiver contract's receipt promise: the signed receipt in the HTTP
// response, or posted back afterwards (callback) to this station's AS4
// receipt counter.
const (
	AS4ReceiptResponse = "signed-nrr-response"
	AS4ReceiptCallback = "signed-nrr-callback"
)

func validAS4Contract(c store.AS4ReceiverContract) bool {
	return c.Schema == 1 && dispatchHashPattern.MatchString(c.DocumentSHA256) && (c.Receipt == AS4ReceiptResponse || c.Receipt == AS4ReceiptCallback) &&
		c.Duplicates == "duplicate-elimination" && (c.Payload == AS4PayloadExact || c.Payload == AS4PayloadGzip)
}

// validAS4Encryption: the contract names the partner's encryption
// certificate exactly when the keys reference it, by the same pin, distinct
// from the TLS CA; pushed only (an offered pull is never encrypted), and
// the payload fits the encrypted bound (AES-GCM is sealed whole).
func validAS4Encryption(c store.AS4ReceiverContract, d secure.AS4Destination, p *AS4PullOffer, k secure.AS4Keys, size int64) bool {
	if c.Receipt == AS4ReceiptCallback && p != nil {
		return false // an offered pull answers with its own receipt
	}
	if c.EncryptedTo == "" {
		return k.EncryptionPin == ""
	}
	return c.EncryptedTo == k.EncryptionPin && p == nil && c.EncryptedTo != d.CASHA256 && k.EncryptionCertificate != d.CAFile &&
		size <= secure.MaxAS4EncryptedPayload
}

// message returns the message this request would send for a source, with
// the given identity.
func (r *AS4Request) message(source store.File, messageID, payloadID, timestamp string) secure.AS4UserMessage {
	return secure.AS4UserMessage{
		MessageID: messageID, Timestamp: timestamp, From: r.From, To: r.To,
		Agreement: r.Agreement, Service: r.Service, ServiceType: r.ServiceType, Action: r.Action, ConversationID: r.ConversationID,
		PayloadID: payloadID, PayloadMIME: r.PayloadMIME, PayloadSHA256: source.SHA256, PayloadSize: source.Size,
	}
}

func (r *AS4Request) Valid() bool {
	placeholder := store.File{SHA256: "0000000000000000000000000000000000000000000000000000000000000000"}
	return r != nil && validAS4Route(r.Destination, r.Pull, r.Keys) && r.Keys.Valid() && validAS4Contract(r.ReceiverContract) &&
		validAS4Encryption(r.ReceiverContract, r.Destination, r.Pull, r.Keys, 0) &&
		r.message(placeholder, "m-placeholder@freightctl.invalid", "p-placeholder@freightctl.invalid", "2026-01-01T00:00:00.000Z").Valid()
}

func (a *AS4Definition) Valid(source store.File) bool {
	if a == nil {
		return false
	}
	m := a.Message
	return validAS4Route(a.Destination, a.Pull, a.Keys) && a.Keys.Valid() && validAS4Contract(a.ReceiverContract) && m.Valid() &&
		validAS4Encryption(a.ReceiverContract, a.Destination, a.Pull, a.Keys, source.Size) &&
		m.PayloadSHA256 == source.SHA256 && m.PayloadSize == source.Size
}

// mintAS4Identity fixes the message identity after the replay check, so a
// replayed request returns the original delivery and its original ids.
func mintAS4Identity(definition *Definition, now time.Time) {
	if definition.AS4 == nil || definition.AS4.Message.MessageID != "" {
		return
	}
	m := &definition.AS4.Message
	m.MessageID, m.PayloadID = secure.NewAS4MessageID("m"), secure.NewAS4MessageID("p")
	m.Timestamp = now.UTC().Format("2006-01-02T15:04:05.000Z")
}

func as4Effect(spec *Definition) *store.OutboundDispatchEffect {
	a := spec.AS4
	m := a.Message
	profile, mpc, puller := as4Profile, "", ""
	if a.Pull != nil {
		profile, mpc, puller = as4PullProfile, a.Pull.MPC, a.Pull.PullerPin
	}
	return &store.OutboundDispatchEffect{Protocol: "as4", Address: a.Destination.Address, Filename: spec.Filename, FinalPath: m.MessageID,
		AS4: &store.OutboundAS4Effect{Profile: profile, MPC: mpc, PullerPin: puller, ServerName: a.Destination.ServerName, Path: a.Destination.Path, CASHA256: a.Destination.CASHA256,
			From: m.From.ID, FromRole: m.From.Role, To: m.To.ID, ToRole: m.To.Role, Agreement: m.Agreement, Service: m.Service,
			ServiceType: m.ServiceType, Action: m.Action, PayloadMIME: m.PayloadMIME,
			SignerPin: a.Keys.SignerPin, ReceiverPin: a.Keys.ReceiverPin, ReceiverContract: a.ReceiverContract}}
}

type as4Outcome struct {
	ReceiptID  string                `json:"receipt_message_id"`
	SHA256     string                `json:"receipt_sha256"`
	References []secure.AS4Reference `json:"non_repudiation_references"`
	// Under the gzip contract, the member that was signed and sent.
	CompressedSHA256 string `json:"compressed_sha256,omitempty"`
	CompressedSize   int64  `json:"compressed_size_bytes,omitempty"`
	// When the receiver's TLS certificate, as the POST that brought the
	// receipt back saw it, stops being valid (RFC 3339, UTC, seconds): the
	// warning Attention gives before deliveries fail on it. Never set for a
	// pulled message or a receipt that came back by callback.
	ReceiverNotAfter string `json:"receiver_certificate_not_after,omitempty"`
}

// withReceiverNotAfter records the expiry of the certificate the POST saw.
func (o as4Outcome) withReceiverNotAfter(notAfter time.Time) as4Outcome {
	if !notAfter.IsZero() {
		o.ReceiverNotAfter = notAfter.UTC().Format(time.RFC3339)
	}
	return o
}

func as4Receipt(spec *Definition, o as4Outcome, reconciled bool) json.RawMessage {
	a := spec.AS4
	value := map[string]any{"code": "as4_receipt_verified", "protocol": "as4", "server_name": a.Destination.ServerName, "path": a.Destination.Path,
		"message_id": a.Message.MessageID, "receipt_message_id": o.ReceiptID, "receipt_sha256": o.SHA256,
		"non_repudiation_references": o.References, "receiver_certificate_sha256": a.Keys.ReceiverPin,
		"size_bytes": spec.Source.Size, "sha256": spec.Source.SHA256, "reconciled": reconciled, "business_acceptance": "unknown"}
	if a.ReceiverContract.Payload == AS4PayloadGzip {
		value["compressed_sha256"], value["compressed_size_bytes"] = o.CompressedSHA256, o.CompressedSize
	}
	if o.ReceiverNotAfter != "" {
		value["receiver_certificate_not_after"] = o.ReceiverNotAfter
	}
	// A pulled message reached no endpoint of ours: the receipt names the
	// channel it was collected from.
	if a.Pull != nil {
		delete(value, "server_name")
		delete(value, "path")
		value["mpc"] = a.Pull.MPC
	}
	result, _ := json.Marshal(value)
	return result
}

func historicalAS4Outcome(raw json.RawMessage) (as4Outcome, bool, error) {
	var h struct {
		as4Outcome
		Reconciled *bool `json:"reconciled"`
	}
	if json.Unmarshal(raw, &h) != nil || h.Reconciled == nil || h.ReceiptID == "" ||
		(h.ReceiverNotAfter != "" && !receiverNotAfterShape.MatchString(h.ReceiverNotAfter)) {
		return as4Outcome{}, false, store.ErrState
	}
	return h.as4Outcome, *h.Reconciled, nil
}

// as4Payload is what one attempt attaches: the accepted file itself, or
// under the gzip contract a private temporary file holding it as one gzip
// member. Close releases and removes the temporary file.
type as4Payload struct {
	file    *os.File
	sha256  string
	size    int64
	cleanup func()
}

func (p *as4Payload) Close() {
	if p != nil && p.cleanup != nil {
		p.cleanup()
	}
}

// ErrAS4Source means the accepted file no longer reads as its accepted
// SHA-256 and size, so nothing may be compressed and sent from it.
var ErrAS4Source = errors.New("AS4 source differs from the accepted bytes")

// gzipAS4 writes the accepted bytes as one gzip member with an empty header
// (no name, no time), so the same bytes always compress to the same member
// with this binary. The source is hashed while it is read and must be
// exactly the accepted file.
func gzipAS4(source *os.File, accepted store.File) (*as4Payload, error) {
	out, err := os.CreateTemp("", "freightctl-as4-gzip-*")
	if err != nil {
		return nil, err
	}
	p := &as4Payload{file: out, cleanup: func() { out.Close(); os.Remove(out.Name()) }}
	in, outHash := secure.NewDigest(), secure.NewDigest()
	counted := &countingWriter{w: io.MultiWriter(out, outHash)}
	z, err := gzip.NewWriterLevel(counted, gzip.DefaultCompression)
	if err == nil {
		var n int64
		n, err = io.Copy(z, io.TeeReader(io.NewSectionReader(source, 0, accepted.Size+1), in))
		if cerr := z.Close(); err == nil {
			err = cerr
		}
		if err == nil && (n != accepted.Size || fmt.Sprintf("%x", in.Sum(nil)) != accepted.SHA256) {
			err = ErrAS4Source
		}
	}
	if err == nil {
		err = out.Sync()
	}
	if err != nil {
		p.Close()
		return nil, err
	}
	p.sha256, p.size = fmt.Sprintf("%x", outHash.Sum(nil)), counted.n
	return p, nil
}

type countingWriter struct {
	w io.Writer
	n int64
}

func (c *countingWriter) Write(b []byte) (int, error) {
	n, err := c.w.Write(b)
	c.n += int64(n)
	return n, err
}

// as4Send prepares one attempt. Under the gzip contract the signed message
// describes the gzip member (its digest is what the signature and the
// receipt's attachment reference cover) and carries the signed
// CompressionType property; the definition keeps the accepted digest.
func as4Send(spec *Definition, source *os.File, check func() error) (*secure.AS4Send, *as4Payload, error) {
	m, payload, err := as4Message(spec, source)
	if err != nil {
		return nil, nil, err
	}
	send, err := secure.NewAS4Send(spec.AS4.Destination, spec.AS4.Keys, m, payload.file, check, time.Now())
	if err != nil {
		payload.Close()
		return nil, nil, err
	}
	if spec.AS4.ReceiverContract.Receipt == AS4ReceiptCallback {
		send.ExpectCallback()
	}
	return send, payload, nil
}

// as4Message is the message one attempt signs and the bytes it attaches.
func as4Message(spec *Definition, source *os.File) (secure.AS4UserMessage, *as4Payload, error) {
	a := spec.AS4
	payload := &as4Payload{file: source, sha256: spec.Source.SHA256, size: spec.Source.Size}
	m := a.Message
	if a.ReceiverContract.Payload == AS4PayloadGzip {
		var err error
		if payload, err = gzipAS4(source, spec.Source); err != nil {
			return m, nil, err
		}
		m.Compression, m.PayloadSHA256, m.PayloadSize = secure.AS4Gzip, payload.sha256, payload.size
	}
	return m, payload, nil
}

func (p *as4Payload) outcome(spec *Definition, receipt *secure.AS4Receipt, references []secure.AS4Reference) as4Outcome {
	o := as4Outcome{ReceiptID: receipt.MessageID, SHA256: receipt.SHA256, References: references}
	if spec.AS4.ReceiverContract.Payload == AS4PayloadGzip {
		o.CompressedSHA256, o.CompressedSize = p.sha256, p.size
	}
	return o
}

// workAS4 signs before anything leaves: a changed key or certificate
// reference blocks the delivery with nothing sent. The send intent is
// committed before the one HTTP request; after it, any answer that is not
// a valid signed receipt for exactly these bytes is ambiguous, and
// reconciliation resends the identical message, which the receiver's
// duplicate elimination answers with a receipt again.
func (s *Service) workAS4(ctx context.Context, scope store.Scope, d *store.Delivery, spec *Definition, owner string, fence int64, check func() error, source *os.File) (*store.Delivery, error) {
	id := d.ID
	if spec.AS4.Pull != nil {
		return s.offerAS4(ctx, scope, d, spec, owner, fence, check, source)
	}
	send, payload, err := as4Send(spec, source, check)
	if errors.Is(err, secure.ErrAS4Trust) {
		return s.transition(ctx, scope, id, owner, fence, "blocked", observation("as4_trust_reference_changed"))
	} else if errors.Is(err, ErrAS4Source) {
		return s.transition(ctx, scope, id, owner, fence, "blocked", observation("as4_source_changed"))
	} else if err != nil {
		return s.transition(ctx, scope, id, owner, fence, "blocked", observation("as4_message_refused"))
	}
	defer payload.Close()
	if _, err = s.transition(ctx, scope, id, owner, fence, "publishing", observation("as4_send_intent_committed")); err != nil {
		return nil, err
	}
	ambiguous := func(code string) (*store.Delivery, error) {
		return s.transition(ctx, scope, id, owner, fence, "ambiguous", observation(code))
	}
	if err = check(); err != nil {
		return ambiguous("as4_send_authority_unconfirmed")
	}
	receipt, err := send.Post(ctx)
	var signal *secure.AS4ErrorSignal
	switch {
	case errors.Is(err, secure.ErrAS4ReceiptPending):
		// Taken; the signed receipt is posted back to the receipt counter,
		// which completes the delivery (AcceptAS4CallbackReceipt).
		return ambiguous(as4ReceiptPending)
	case errors.As(err, &signal):
		return ambiguous("as4_receiver_error_signal")
	case errors.Is(err, secure.ErrAS4Receipt):
		return ambiguous("as4_receipt_invalid")
	case err != nil:
		return ambiguous("as4_receipt_missing")
	}
	// The receipt repeated exactly the signed references (as a set); the
	// record keeps them in the order they were signed.
	outcome := payload.outcome(spec, receipt, send.Prepared().References).withReceiverNotAfter(send.PeerCertificateNotAfter())
	return s.transition(ctx, scope, id, owner, fence, "succeeded", as4Receipt(spec, outcome, false))
}

// observeAS4 resends the identical signed message (AS4 reception
// awareness). The receiver contract promises duplicate elimination by
// message id, so the resend cannot deliver twice; only a valid signed
// receipt for exactly these bytes resolves the delivery.
func (s *Service) observeAS4(ctx context.Context, scope store.Scope, d *store.Delivery, spec *Definition, check func() error) (json.RawMessage, error) {
	if spec.AS4.Pull != nil {
		// An offered message is confirmed only by the partner's own
		// receipt, which arrives when it pulls; nothing can be observed.
		return nil, ErrAS4PullPending
	}
	_, source, err := s.Custody.Download(ctx, scope, d.FileID)
	if err != nil {
		return nil, err
	}
	defer source.Close()
	send, payload, err := as4Send(spec, source, check)
	if err != nil {
		return nil, err
	}
	defer payload.Close()
	receipt, err := send.Post(ctx)
	if err != nil {
		return nil, err
	}
	outcome := payload.outcome(spec, receipt, send.Prepared().References).withReceiverNotAfter(send.PeerCertificateNotAfter())
	return as4Receipt(spec, outcome, true), nil
}
