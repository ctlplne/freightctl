package delivery

import (
	"context"
	"encoding/json"
	"io"
	"regexp"
	"time"

	"github.com/ctlplne/freightctl/internal/as2"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/store"
)

type AS2ReceiptExport struct {
	Capture store.AS2ReceiptCapture `json:"capture"`
	Receipt as2.VerifiedMDN         `json:"receipt"`
}

// receiverNotAfterShape is the receiver certificate expiry's shape in a
// receipt: a UTC time to the second.
var receiverNotAfterShape = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$`)

// historicalReceiverNotAfter reads a stored receipt's certificate expiry
// back: absent is zero, and anything but a UTC time to the second is
// refused rather than carried.
func historicalReceiverNotAfter(v *string) (time.Time, bool) {
	if v == nil {
		return time.Time{}, true
	}
	if !receiverNotAfterShape.MatchString(*v) {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339, *v)
	return t, err == nil
}

// receiverNotAfterText is how a receipt records when the receiver's TLS
// certificate expires: RFC 3339 in UTC to the second, or empty when no
// certificate was seen.
func receiverNotAfterText(notAfter time.Time) string {
	if notAfter.IsZero() {
		return ""
	}
	return notAfter.UTC().Format(time.RFC3339)
}

func (a *AS2Definition) expectedMDN(pin string) as2.ExpectedMDN {
	return as2.ExpectedMDN{Schema: 1, OriginalMessageID: a.Message.MessageID, FinalRecipient: a.To,
		ContentMIC: a.Message.SignedEntitySHA256, SignerPin: pin}
}

func (s *Service) captureAS2Reply(ctx context.Context, scope store.Scope, id, owner string, fence int64, contentType string, body []byte, certificates as2ReceiptCertificates, receiverNotAfter time.Time) (*store.Delivery, error) {
	t, d, spec, err := s.begin(ctx, scope, id, true)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	if spec.AS2 == nil {
		return nil, store.ErrState
	}
	verifiedAt, err := t.DatabaseTime(ctx)
	if err != nil {
		return nil, err
	}
	capture, err := as2.CaptureMDN(contentType, body)
	var proof as2.VerifiedMDN
	var signer []byte
	if err == nil {
		defer secure.Clear(capture)
		proof, signer, err = certificates.verify(spec.AS2, capture, verifiedAt)
	}
	verified := err == nil
	next, obs := "ambiguous", observation("as2_signed_mdn_unconfirmed")
	if verified {
		if err = recheckAS2Authority(ctx, t, d.FileID); err != nil {
			return nil, err
		}
		if proof.Disposition == "processed" {
			next = "succeeded"
		}
		o := as2ReceiptObservation{Code: "as2_signed_mdn_observed", PreparedID: spec.AS2.Message.PreparedID,
			EnvelopeSHA256: spec.AS2.Message.EnvelopeSHA256, MDN: proof}
		if !receiverNotAfter.IsZero() {
			o.ReceiverNotAfter = receiverNotAfter.UTC().Format(time.RFC3339)
		}
		obs, err = json.Marshal(o)
		if err != nil {
			return nil, err
		}
	}
	previous := d.Revision
	if err = s.prepareTransition(ctx, t, d, spec, owner, fence, next, obs); err != nil {
		return nil, err
	}
	var kept *store.AS2ReceiptCapture
	if verified {
		kept, err = s.stageAS2Receipt(ctx, t, d, capture, proof.SignerSHA256, verifiedAt)
		if err != nil {
			// The peer may already have acted. Failed or uncertain custody
			// cannot produce success, receipt evidence or a resend.
			d.State, d.Observation = "ambiguous", observation("as2_receipt_retention_unavailable")
		}
	}
	if err = t.SaveDelivery(ctx, d, previous); err != nil {
		return nil, err
	}
	if kept != nil {
		if err = t.SaveAS2ReceiptCapture(ctx, kept, signer); err != nil {
			return nil, err
		}
	}
	return d, t.Tx.Commit(ctx)
}

func (s *Service) stageAS2Receipt(ctx context.Context, t *store.Transaction, d *store.Delivery, wire []byte, pin string, verifiedAt time.Time) (*store.AS2ReceiptCapture, error) {
	if err := t.TryCustodyGeneration(ctx); err != nil {
		return nil, err
	}
	size := int64(len(wire))
	if err := s.Custody.Disk.Capacity(size, s.Custody.MaxStored); err != nil {
		return nil, err
	}
	id := secure.NewID()
	written, digest, err := s.Custody.Disk.StageGenerated(ctx, custody.Name(t.Scope.Tenant, t.Scope.Partner, id), size, func(out io.Writer) error {
		_, err := out.Write(wire)
		return err
	})
	if err != nil {
		return nil, err
	}
	if written != size || digest != secure.Digest(wire) {
		return nil, store.ErrState
	}
	return &store.AS2ReceiptCapture{DeliveryID: d.ID, CapturedRevision: d.Revision, Fence: d.Fence, DefinitionHash: d.DefinitionHash,
		ObjectID: id, Size: size, SHA256: digest, SignerSHA256: pin, VerifiedAt: verifiedAt}, nil
}

// ExportAS2Receipt re-verifies the historical signature before writing bytes to
// a private output stage. The caller publishes it after the audit commit.
func (s *Service) ExportAS2Receipt(ctx context.Context, scope store.Scope, ref ReceiptReference, out io.Writer) (*AS2ReceiptExport, error) {
	if !store.ValidID(ref.ID) || !as2SHA256.MatchString(ref.Hash) || ref.Revision < 1 || out == nil {
		return nil, ErrInput
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	t, d, spec, err := s.begin(ctx, scope, ref.ID, true)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	if d.Revision != ref.Revision || d.DefinitionHash != ref.Hash {
		return nil, store.ErrRevision
	}
	if spec.AS2 == nil {
		return nil, store.ErrNotFound
	}
	if err = t.FileAvailable(ctx, d.FileID); err != nil {
		return nil, err
	}
	if err = s.storage(spec); err != nil {
		return nil, err
	}
	evidence, err := t.AS2ReceiptCapture(ctx, d.ID)
	if err != nil {
		return nil, err
	}
	defer secure.Clear(evidence.SignerDER)
	c := evidence.Capture
	if c.DeliveryID != d.ID || c.DefinitionHash != d.DefinitionHash || c.CapturedRevision > d.Revision || c.Fence != d.Fence ||
		!spec.AS2.allowsReceiptSigner(c.SignerSHA256, c.VerifiedAt) || c.Size < 1 || c.Size > as2.MaxMDNCapture {
		return nil, store.ErrState
	}
	f, err := s.Custody.Disk.VerifiedContext(ctx, custody.Name(scope.Tenant, scope.Partner, c.ObjectID), c.Size, c.SHA256)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	wire := secure.ProtectBytes(make([]byte, int(c.Size)))
	defer wire.Close()
	if _, err = io.ReadFull(f, wire.Bytes); err != nil || secure.Digest(wire.Bytes) != c.SHA256 {
		return nil, custody.ErrIntegrity
	}
	proof, err := as2.VerifyMDNCapture(spec.AS2.receiptProfile(), spec.AS2.expectedMDN(c.SignerSHA256), wire.Bytes, evidence.SignerDER, c.VerifiedAt)
	if err != nil {
		return nil, err
	}
	var recorded as2ReceiptObservation
	if json.Unmarshal(evidence.Observation, &recorded) != nil ||
		(recorded.CallbackSHA256 != "" && !as2SHA256.MatchString(recorded.CallbackSHA256)) ||
		(recorded.ReceiverNotAfter != "" && !receiverNotAfterShape.MatchString(recorded.ReceiverNotAfter)) {
		return nil, store.ErrState
	}
	// The receiver's certificate expiry is what the POST saw, not part of
	// the signed receipt, so it is carried over once its shape is checked.
	expected := as2ReceiptObservation{Code: "as2_signed_mdn_observed", PreparedID: spec.AS2.Message.PreparedID,
		EnvelopeSHA256: spec.AS2.Message.EnvelopeSHA256, MDN: proof, CallbackSHA256: recorded.CallbackSHA256, ReceiverNotAfter: recorded.ReceiverNotAfter}
	if recorded != expected {
		return nil, store.ErrState
	}
	if err = recheckAS2Authority(ctx, t, d.FileID); err != nil {
		return nil, err
	}
	n, err := out.Write(wire.Bytes)
	if err != nil {
		return nil, err
	}
	if n != len(wire.Bytes) {
		return nil, io.ErrShortWrite
	}
	if _, err = t.Append(ctx, "AS2ReceiptExportPrepared", d.ID, c); err != nil {
		return nil, err
	}
	if err = t.Tx.Commit(ctx); err != nil {
		return nil, err
	}
	return &AS2ReceiptExport{Capture: c, Receipt: proof}, nil
}
