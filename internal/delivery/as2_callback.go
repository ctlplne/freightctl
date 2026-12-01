package delivery

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/ctlplne/freightctl/internal/as2"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/store"
)

var (
	ErrAS2CallbackPending = errors.New("AS2 delivery is still publishing")
	ErrAS2CallbackReceipt = errors.New("AS2 callback failed verification for the selected delivery")
)

type AS2CallbackTarget struct {
	DeliveryID, DefinitionHash string
}

func (s *Service) CheckAS2CallbackTarget(ctx context.Context, scope store.Scope, target AS2CallbackTarget) error {
	t, _, _, err := s.beginAS2Callback(ctx, scope, target, false)
	if err != nil {
		return err
	}
	defer t.Tx.Rollback(ctx)
	return t.Tx.Commit(ctx)
}

func (s *Service) beginAS2Callback(ctx context.Context, scope store.Scope, target AS2CallbackTarget, lock bool) (*store.Transaction, *store.Delivery, *Definition, error) {
	if !store.ValidID(target.DeliveryID) || !as2SHA256.MatchString(target.DefinitionHash) {
		return nil, nil, nil, ErrInput
	}
	t, d, spec, err := s.begin(ctx, scope, target.DeliveryID, lock)
	if err != nil {
		return nil, nil, nil, err
	}
	if d.DefinitionHash != target.DefinitionHash || spec.AS2 == nil {
		t.Tx.Rollback(ctx)
		return nil, nil, nil, store.ErrRevision
	}
	if err = s.storage(spec); err != nil {
		t.Tx.Rollback(ctx)
		return nil, nil, nil, err
	}
	return t, d, spec, nil
}

// AcceptAS2Callback records a signed outcome for one already ambiguous
// attempt. The original worker owns active publication.
func (s *Service) AcceptAS2Callback(ctx context.Context, scope store.Scope, target AS2CallbackTarget, h as2.CallbackHeaders, body []byte) error {
	t, d, spec, err := s.beginAS2Callback(ctx, scope, target, true)
	if err != nil {
		return err
	}
	defer t.Tx.Rollback(ctx)
	a := spec.AS2
	if h.From != a.To || h.To != a.From {
		return store.ErrForbidden
	}
	callbackID, valid := as2.MessageIDIdentity(h.MessageID)
	originalID, _ := as2.MessageIDIdentity(a.Message.MessageID)
	if !valid || callbackID == originalID {
		return ErrAS2CallbackReceipt
	}
	if d.State == "publishing" {
		return ErrAS2CallbackPending
	}
	if d.State != "ambiguous" && d.State != "succeeded" {
		return store.ErrState
	}
	wire, err := as2.CaptureMDN(h.ContentType, body)
	if err != nil {
		return ErrAS2CallbackReceipt
	}
	defer secure.Clear(wire)
	digest := secure.Digest(wire)
	callbackHash, err := as2CallbackRequestHash(h, digest, false)
	if err != nil {
		return err
	}
	if err = recheckAS2Authority(ctx, t, d.FileID); err != nil {
		return err
	}
	if err = t.CheckExecutionBinding(ctx, spec.Binding); err != nil {
		return err
	}
	if err = t.CheckOutboundDispatch(ctx, d.ID); err != nil {
		return err
	}
	var prior as2ReceiptObservation
	if json.Unmarshal(d.Observation, &prior) != nil {
		return store.ErrState
	}
	if d.State == "succeeded" || prior.CallbackSHA256 != "" {
		legacyHash, hashErr := as2CallbackRequestHash(h, digest, true)
		if hashErr != nil {
			return hashErr
		}
		return s.replayAS2Callback(ctx, t, d, prior, callbackHash, legacyHash, digest)
	}
	switch prior.Code {
	case "as2_http_reply_unconfirmed", "as2_signed_mdn_unconfirmed", "as2_receipt_retention_unavailable",
		"worker_lost_during_publication", "as2_async_receipt_pending", as2ReplayAbandoned:
	default:
		return store.ErrConflict
	}
	certificates := a.openReceiptCertificates()
	defer certificates.close()
	now, err := t.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	proof, signer, err := certificates.verify(a, wire, now)
	if err != nil {
		return err
	}
	obs, err := json.Marshal(as2ReceiptObservation{Code: "as2_signed_mdn_observed", PreparedID: a.Message.PreparedID,
		EnvelopeSHA256: a.Message.EnvelopeSHA256, MDN: proof, CallbackSHA256: callbackHash})
	if err != nil {
		return err
	}
	previous := d.Revision
	d.Revision++
	d.Observation = obs
	if proof.Disposition == "processed" {
		d.State = "succeeded"
	}
	kept, err := s.stageAS2Receipt(ctx, t, d, wire, proof.SignerSHA256, now)
	if err != nil {
		return err
	}
	if err = t.SaveDelivery(ctx, d, previous); err != nil {
		return err
	}
	if err = t.SaveAS2ReceiptCapture(ctx, kept, signer); err != nil {
		return err
	}
	return t.Tx.Commit(ctx)
}

// HTTP Date is validated on arrival but not part of a receipt's identity.
// Stock peers can regenerate it when the identical signed MDN is retried.
// The old hash is retained only to replay receipts committed before this rule.
func as2CallbackRequestHash(h as2.CallbackHeaders, captureDigest string, legacy bool) (string, error) {
	schema := 2
	if legacy {
		schema = 1
	} else {
		h.Date = ""
	}
	bound, err := json.Marshal(struct {
		Schema  int
		Headers as2.CallbackHeaders
		Capture string
	}{schema, h, captureDigest})
	if err != nil {
		return "", err
	}
	return secure.Digest(bound), nil
}

func (s *Service) replayAS2Callback(ctx context.Context, t *store.Transaction, d *store.Delivery, prior as2ReceiptObservation, callbackHash, legacyHash, digest string) error {
	if prior.CallbackSHA256 != callbackHash && prior.CallbackSHA256 != legacyHash {
		return store.ErrConflict
	}
	evidence, err := t.AS2ReceiptCapture(ctx, d.ID)
	if err != nil {
		return err
	}
	defer secure.Clear(evidence.SignerDER)
	c := evidence.Capture
	if c.DefinitionHash != d.DefinitionHash || c.CapturedRevision != d.Revision || c.Fence != d.Fence ||
		c.SHA256 != digest || c.SignerSHA256 != prior.MDN.SignerSHA256 {
		return store.ErrState
	}
	name := custody.Name(t.Scope.Tenant, t.Scope.Partner, c.ObjectID)
	f, err := s.Custody.Disk.VerifiedContext(ctx, name, c.Size, c.SHA256)
	if err != nil {
		return err
	}
	defer f.Close()
	return t.Tx.Commit(ctx)
}
