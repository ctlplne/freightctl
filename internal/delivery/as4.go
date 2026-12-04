package delivery

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
)

const as4Profile = "freightctl-as4-push-signed-nrr-v1"

// AS4Request is what an operator asks for: the endpoint, the key and
// certificate references, the two parties and the business collaboration.
// The message identity is minted by freightctl when the delivery is created.
type AS4Request struct {
	Destination      secure.AS4Destination     `json:"destination"`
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
	Destination      secure.AS4Destination     `json:"destination"`
	Keys             secure.AS4Keys            `json:"keys"`
	Message          secure.AS4UserMessage     `json:"message"`
	ReceiverContract store.AS4ReceiverContract `json:"receiver_contract"`
}

func validAS4Contract(c store.AS4ReceiverContract) bool {
	return c.Schema == 1 && dispatchHashPattern.MatchString(c.DocumentSHA256) && c.Receipt == "signed-nrr-response" &&
		c.Duplicates == "duplicate-elimination" && c.Payload == "octet-stream-exact-bytes"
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
	return r != nil && r.Destination.Valid() && r.Keys.Valid() && validAS4Contract(r.ReceiverContract) &&
		r.message(placeholder, "m-placeholder@freightctl.invalid", "p-placeholder@freightctl.invalid", "2026-01-01T00:00:00.000Z").Valid()
}

func (a *AS4Definition) Valid(source store.File) bool {
	if a == nil {
		return false
	}
	m := a.Message
	return a.Destination.Valid() && a.Keys.Valid() && validAS4Contract(a.ReceiverContract) && m.Valid() &&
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
	return &store.OutboundDispatchEffect{Protocol: "as4", Address: a.Destination.Address, Filename: spec.Filename, FinalPath: m.MessageID,
		AS4: &store.OutboundAS4Effect{Profile: as4Profile, ServerName: a.Destination.ServerName, Path: a.Destination.Path, CASHA256: a.Destination.CASHA256,
			From: m.From.ID, FromRole: m.From.Role, To: m.To.ID, ToRole: m.To.Role, Agreement: m.Agreement, Service: m.Service,
			ServiceType: m.ServiceType, Action: m.Action, PayloadMIME: m.PayloadMIME,
			SignerPin: a.Keys.SignerPin, ReceiverPin: a.Keys.ReceiverPin, ReceiverContract: a.ReceiverContract}}
}

type as4Outcome struct {
	ReceiptID  string                `json:"receipt_message_id"`
	SHA256     string                `json:"receipt_sha256"`
	References []secure.AS4Reference `json:"non_repudiation_references"`
}

func as4Receipt(spec *Definition, o as4Outcome, reconciled bool) json.RawMessage {
	a := spec.AS4
	value := map[string]any{"code": "as4_receipt_verified", "protocol": "as4", "server_name": a.Destination.ServerName, "path": a.Destination.Path,
		"message_id": a.Message.MessageID, "receipt_message_id": o.ReceiptID, "receipt_sha256": o.SHA256,
		"non_repudiation_references": o.References, "receiver_certificate_sha256": a.Keys.ReceiverPin,
		"size_bytes": spec.Source.Size, "sha256": spec.Source.SHA256, "reconciled": reconciled, "business_acceptance": "unknown"}
	result, _ := json.Marshal(value)
	return result
}

func historicalAS4Outcome(raw json.RawMessage) (as4Outcome, bool, error) {
	var h struct {
		as4Outcome
		Reconciled *bool `json:"reconciled"`
	}
	if json.Unmarshal(raw, &h) != nil || h.Reconciled == nil || h.ReceiptID == "" {
		return as4Outcome{}, false, store.ErrState
	}
	return h.as4Outcome, *h.Reconciled, nil
}

func as4Send(spec *Definition, source *os.File, check func() error) (*secure.AS4Send, error) {
	a := spec.AS4
	return secure.NewAS4Send(a.Destination, a.Keys, a.Message, source, check, time.Now())
}

// workAS4 signs before anything leaves: a changed key or certificate
// reference blocks the delivery with nothing sent. The send intent is
// committed before the one HTTP request; after it, any answer that is not
// a valid signed receipt for exactly these bytes is ambiguous, and
// reconciliation resends the identical message, which the receiver's
// duplicate elimination answers with a receipt again.
func (s *Service) workAS4(ctx context.Context, scope store.Scope, d *store.Delivery, spec *Definition, owner string, fence int64, check func() error, source *os.File) (*store.Delivery, error) {
	id := d.ID
	send, err := as4Send(spec, source, check)
	if errors.Is(err, secure.ErrAS4Trust) {
		return s.transition(ctx, scope, id, owner, fence, "blocked", observation("as4_trust_reference_changed"))
	} else if err != nil {
		return s.transition(ctx, scope, id, owner, fence, "blocked", observation("as4_message_refused"))
	}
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
	case errors.As(err, &signal):
		return ambiguous("as4_receiver_error_signal")
	case errors.Is(err, secure.ErrAS4Receipt):
		return ambiguous("as4_receipt_invalid")
	case err != nil:
		return ambiguous("as4_receipt_missing")
	}
	// The receipt repeated exactly the signed references (as a set); the
	// record keeps them in the order they were signed.
	return s.transition(ctx, scope, id, owner, fence, "succeeded", as4Receipt(spec, as4Outcome{ReceiptID: receipt.MessageID, SHA256: receipt.SHA256, References: send.Prepared().References}, false))
}

// observeAS4 resends the identical signed message (AS4 reception
// awareness). The receiver contract promises duplicate elimination by
// message id, so the resend cannot deliver twice; only a valid signed
// receipt for exactly these bytes resolves the delivery.
func (s *Service) observeAS4(ctx context.Context, scope store.Scope, d *store.Delivery, spec *Definition, check func() error) (json.RawMessage, error) {
	_, source, err := s.Custody.Download(ctx, scope, d.FileID)
	if err != nil {
		return nil, err
	}
	defer source.Close()
	send, err := as4Send(spec, source, check)
	if err != nil {
		return nil, err
	}
	receipt, err := send.Post(ctx)
	if err != nil {
		return nil, err
	}
	return as4Receipt(spec, as4Outcome{ReceiptID: receipt.MessageID, SHA256: receipt.SHA256, References: send.Prepared().References}, true), nil
}
