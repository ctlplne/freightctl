package delivery

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"reflect"
	"time"

	"github.com/ctlplne/freightctl/internal/as2"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/jackc/pgx/v5/pgconn"
)

const (
	as2DeliveryProfile               = "freightctl-as2-https-sync-mdn-v1"
	as2AsyncDeliveryProfile          = "freightctl-as2-https-async-mdn-v1"
	as2CanonicalAsyncDeliveryProfile = "freightctl-as2-https-async-mdn-canonical-crlf-v1"
)

type AS2Selection struct {
	PreparedID        string                     `json:"prepared_id"`
	PreparationSHA256 string                     `json:"preparation_sha256"`
	CAReference       string                     `json:"ca_reference"`
	ReceiptReference  string                     `json:"receipt_signer_certificate_reference"`
	ReceiptPin        string                     `json:"receipt_signer_certificate_sha256"`
	ReceiptURL        string                     `json:"receipt_delivery_option,omitempty"`
	ReceiptProfile    string                     `json:"receipt_profile,omitempty"`
	ReceiverContract  *store.AS2ReceiverContract `json:"receiver_contract,omitempty"`
	ReceiptRollover   *AS2ReceiptRollover        `json:"receipt_signer_rollover,omitempty"`
}

type AS2Definition struct {
	Profile          string                     `json:"profile"`
	Message          store.AS2DispatchMessage   `json:"message"`
	Target           AS2Target                  `json:"target"`
	From             string                     `json:"as2_from"`
	To               string                     `json:"as2_to"`
	SignerPin        string                     `json:"signer_certificate_sha256"`
	RecipientPin     string                     `json:"recipient_certificate_sha256"`
	CAReference      string                     `json:"ca_reference"`
	ReceiptReference string                     `json:"receipt_signer_certificate_reference"`
	ReceiptPin       string                     `json:"receipt_signer_certificate_sha256"`
	ReceiptURL       string                     `json:"receipt_delivery_option,omitempty"`
	ReceiverContract *store.AS2ReceiverContract `json:"receiver_contract,omitempty"`
	ReceiptRollover  *AS2ReceiptRollover        `json:"receipt_signer_rollover,omitempty"`
}

func (a *AS2Definition) postRequest() secure.AS2PostRequest {
	m := a.Message
	return secure.AS2PostRequest{
		Address: a.Target.Address, ServerName: a.Target.ServerName, Target: a.Target.Path,
		CARef: a.CAReference, CASHA256: a.Target.CASHA256, From: a.From, To: a.To,
		MessageID: m.MessageID, Date: m.Date, EnvelopeSHA256: m.EnvelopeSHA256, EnvelopeSize: m.EnvelopeSize,
		ReceiptURL: a.ReceiptURL, EnvelopeProfile: m.EnvelopeProfile,
	}
}

func (a *AS2Definition) valid() bool {
	return a != nil && ((a.Profile == as2DeliveryProfile && a.ReceiptURL == "") ||
		((a.Profile == as2AsyncDeliveryProfile || a.Profile == as2CanonicalAsyncDeliveryProfile) && a.ReceiptURL != "")) && a.postRequest().Valid() &&
		store.ValidID(a.Message.PreparedID) && a.Message.MessageID == "<"+a.Message.PreparedID+"@freightctl.invalid>" &&
		as2SHA256.MatchString(a.Message.PreparationSHA256) && as2SHA256.MatchString(a.Message.SignedEntitySHA256) &&
		as2SHA256.MatchString(a.SignerPin) && as2SHA256.MatchString(a.RecipientPin) &&
		secure.ValidAS2CertificateReference(a.ReceiptReference) && as2SHA256.MatchString(a.ReceiptPin) &&
		a.ReceiptRollover.valid(a.ReceiptPin) &&
		validAS2ReceiverContract(a.ReceiverContract, a.ReceiptURL)
}

func (s *Service) createAS2Delivery(ctx context.Context, scope store.Scope, key string, r Request) (*Result, error) {
	selected := r.AS2
	if !keyPattern.MatchString(key) || !store.ValidID(r.FileID) || !store.ValidID(selected.PreparedID) ||
		!as2SHA256.MatchString(selected.PreparationSHA256) || !as2SHA256.MatchString(selected.ReceiptPin) ||
		!secure.ValidAS2CertificateReference(selected.CAReference) || !secure.ValidAS2CertificateReference(selected.ReceiptReference) ||
		(selected.ReceiptURL != "" && !secure.ValidAS2ReceiptURL(selected.ReceiptURL)) ||
		(selected.ReceiptProfile != "" && (selected.ReceiptProfile != as2.CanonicalDispositionProfile || selected.ReceiptURL == "")) ||
		!validAS2ReceiverContract(selected.ReceiverContract, selected.ReceiptURL) ||
		!selected.ReceiptRollover.valid(selected.ReceiptPin) ||
		r.FTPS != nil || r.DAV != nil || r.JetStream != nil || r.AS1 != nil || r.AS3 != nil || r.S3 != nil || r.AzureBlob != nil || r.GCS != nil || r.SMB != nil || r.AS4 != nil || r.OFTP2 != nil || r.PeSIT != nil || r.GraphDrive != nil || r.Address != "" || r.User != "" || r.Directory != "" || r.Filename != "" ||
		r.HostPublicFile != "" || r.KeyFile != "" || r.KeyPublicFile != "" {
		return nil, ErrInput
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	t, err := s.Custody.DB.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(context.Background())
	if err = require(t, true); err != nil {
		return nil, err
	}
	record, err := t.AS2Preparation(ctx, selected.PreparedID)
	if err != nil {
		return nil, err
	}
	if record.DefinitionSHA256 != selected.PreparationSHA256 {
		return nil, store.ErrRevision
	}
	var original as2PreparationDefinition
	if json.Unmarshal(record.Definition, &original) != nil || original.Schema != 1 ||
		!validAS2Preparation(original.Request) || original.Request.FileID != r.FileID || original.Source.ID != r.FileID {
		return nil, store.ErrState
	}
	if original.Source.Size > s.Custody.MaxFile {
		return nil, store.ErrLimit
	}
	if err = s.verifyAS2Preparation(ctx, t, record, original); err != nil {
		return nil, err
	}
	wire := &AS2Definition{
		Profile: as2DeliveryProfile,
		Message: store.AS2DispatchMessage{PreparedID: record.ID, PreparationSHA256: record.DefinitionSHA256,
			MessageID: record.MessageID, Date: record.Date, EnvelopeSize: record.EnvelopeSize,
			EnvelopeSHA256: record.EnvelopeSHA256, SignedEntitySHA256: record.SignedEntitySHA256, EnvelopeProfile: original.Request.EnvelopeProfile},
		Target: original.Request.Target, From: original.Request.From, To: original.Request.To,
		SignerPin: original.Request.SignerPin, RecipientPin: original.Request.RecipientPin,
		CAReference: selected.CAReference, ReceiptReference: selected.ReceiptReference, ReceiptPin: selected.ReceiptPin,
		ReceiptURL: selected.ReceiptURL, ReceiverContract: selected.ReceiverContract,
		ReceiptRollover: selected.ReceiptRollover,
	}
	if wire.ReceiptURL != "" {
		wire.Profile = as2AsyncDeliveryProfile
		if selected.ReceiptProfile == as2.CanonicalDispositionProfile {
			wire.Profile = as2CanonicalAsyncDeliveryProfile
		}
	}
	if !wire.valid() {
		return nil, store.ErrState
	}
	draft := Definition{Schema: 4, Source: original.Source, StorageID: original.StorageID, Root: t.Root, Authority: t.AuthorityRevision, AS2: wire}
	return s.saveDraft(ctx, t, key, draft)
}

func as2DeliveryDuplicate(err error) bool {
	var sql *pgconn.PgError
	return errors.As(err, &sql) && sql.Code == "23505" && sql.ConstraintName == "delivery_as2_one_intent_per_message"
}

func as2Effect(a *AS2Definition) *store.OutboundDispatchEffect {
	return &store.OutboundDispatchEffect{Protocol: "as2", Address: a.Target.Address, FinalPath: a.Target.Path, AS2: &store.OutboundAS2Effect{
		Profile: a.Profile, Message: a.Message, From: a.From, To: a.To, ServerName: a.Target.ServerName,
		CASHA256: a.Target.CASHA256, CAReferenceHash: secure.Digest([]byte(a.CAReference)), SignerPin: a.SignerPin,
		RecipientPin: a.RecipientPin, ReceiptPin: a.ReceiptPin, ReceiptReferenceHash: secure.Digest([]byte(a.ReceiptReference)),
		ReceiptURL: a.ReceiptURL, ReceiverContract: a.ReceiverContract,
		ReceiptRollover: a.ReceiptRollover.effect(),
	}}
}

type as2ReceiptObservation struct {
	Code           string          `json:"code"`
	PreparedID     string          `json:"prepared_id"`
	EnvelopeSHA256 string          `json:"envelope_sha256"`
	MDN            as2.VerifiedMDN `json:"mdn"`
	CallbackSHA256 string          `json:"callback_request_sha256,omitempty"`
	// ReceiverNotAfter is when the receiver's TLS certificate, as the
	// synchronous POST saw it, stops being valid (RFC 3339, UTC, seconds):
	// the warning Attention gives before deliveries fail on it.
	ReceiverNotAfter string `json:"receiver_certificate_not_after,omitempty"`
}

func canonicalAS2Receipt(d *store.Delivery, spec *AS2Definition) (json.RawMessage, error) {
	var o as2ReceiptObservation
	if d.State != "succeeded" || json.Unmarshal(d.Observation, &o) != nil ||
		o.Code != "as2_signed_mdn_observed" || o.PreparedID != spec.Message.PreparedID || o.EnvelopeSHA256 != spec.Message.EnvelopeSHA256 ||
		(o.CallbackSHA256 != "" && !as2SHA256.MatchString(o.CallbackSHA256)) {
		return nil, store.ErrState
	}
	m := o.MDN
	if m.Profile != spec.receiptProfile() || m.Disposition != "processed" ||
		m.MessageIDSHA256 != secure.Digest([]byte(spec.Message.MessageID)) || !spec.knowsReceiptSigner(m.SignerSHA256) ||
		m.ContentMICStatus != "matched" || m.ContentMIC != spec.Message.SignedEntitySHA256 || m.ErrorCode != "" ||
		!as2SHA256.MatchString(m.ReportSHA256) || !as2SHA256.MatchString(m.SignatureSHA256) ||
		m.ReceiverDurability != "unknown" || m.BusinessAcceptance != "unknown" {
		return nil, store.ErrState
	}
	// Stored JSONB may reorder fields. Compare the same parsed values to
	// exclude unrecognized fields before copying into the operator's export.
	canonical, err := json.Marshal(o)
	if err != nil {
		return nil, err
	}
	var actual, expected any
	if json.Unmarshal(d.Observation, &actual) != nil || json.Unmarshal(canonical, &expected) != nil {
		return nil, store.ErrState
	}
	if !reflect.DeepEqual(actual, expected) {
		return nil, store.ErrState
	}
	return canonical, nil
}

func (s *Service) workAS2(ctx context.Context, scope store.Scope, d *store.Delivery, spec *AS2Definition, owner string, fence int64, check func() error) (*store.Delivery, error) {
	message := spec.Message
	f, err := s.Custody.Disk.VerifiedContext(ctx, custody.Name(scope.Tenant, scope.Partner, message.PreparedID), message.EnvelopeSize, message.EnvelopeSHA256)
	if err != nil {
		return s.transition(ctx, scope, d.ID, owner, fence, "blocked", observation("as2_envelope_not_verified"))
	}
	defer f.Close()
	envelope := secure.ProtectBytes(make([]byte, int(message.EnvelopeSize)))
	defer envelope.Close()
	if _, err = io.ReadFull(f, envelope.Bytes); err != nil || secure.Digest(envelope.Bytes) != message.EnvelopeSHA256 {
		return s.transition(ctx, scope, d.ID, owner, fence, "blocked", observation("as2_envelope_not_verified"))
	}
	certificates := spec.openReceiptCertificates()
	defer certificates.close()
	now := time.Now()
	if spec.ReceiptRollover != nil {
		now, err = s.as2ReceiptTime(ctx, scope)
		if err != nil {
			return nil, err
		}
	}
	if !certificates.canVerify(spec, now) {
		return s.transition(ctx, scope, d.ID, owner, fence, "retry", observation("as2_receipt_signer_unavailable"))
	}
	post, err := secure.NewAS2Post(spec.postRequest(), check)
	if err != nil {
		return s.transition(ctx, scope, d.ID, owner, fence, "retry", observation("as2_https_identity_unavailable"))
	}
	if err = check(); err != nil {
		return nil, err
	}
	posting, err := s.transition(ctx, scope, d.ID, owner, fence, "publishing", observation("as2_post_intent_committed"))
	if err != nil {
		return nil, err
	}
	if posting.State != "publishing" {
		return posting, nil
	}
	contentType, body, err := post.Post(ctx, envelope.Bytes, as2.MaxSignedMDN)
	if err != nil {
		return s.transition(ctx, scope, d.ID, owner, fence, "ambiguous", observation("as2_http_reply_unconfirmed"))
	}
	defer secure.Clear(body)
	if spec.ReceiptURL != "" {
		return s.transition(ctx, scope, d.ID, owner, fence, "ambiguous", observation("as2_async_receipt_pending"))
	}
	return s.captureAS2Reply(ctx, scope, d.ID, owner, fence, contentType, body, certificates, post.PeerCertificateNotAfter())
}
