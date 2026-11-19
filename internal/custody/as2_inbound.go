package custody

import (
	"context"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/ctlplne/freightctl/internal/as2"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/ctlplne/freightctl/internal/vpath"
)

type AS2InboundReply struct {
	OutcomeID string
	Receipt   store.AS2InboundReceipt
	Body      []byte
}

// AS2ReceiveAdmission carries the original Message-ID and the cutoff of the
// pair that authenticated the request. A zero cutoff selects the current pair.
type AS2ReceiveAdmission struct {
	OriginalID         string
	PreviousReceiptPin string
	ReceiveUntil       time.Time
}

type as2Acceptance struct {
	binding   store.AS2InboundBinding
	actor     string
	sign      func(time.Time, bool) (string, []byte, error)
	admission AS2ReceiveAdmission
	reply     *AS2InboundReply
}

// AcceptAS2 receives the already authenticated payload from the native AS2
// handler. Custody and the exact reply commit together under ordinary intake,
// namespace, storage and authority rules.
func (s *Service) AcceptAS2(ctx context.Context, scope store.Scope, actor string, b store.AS2InboundBinding, size int64, digest string, body io.Reader,
	admission AS2ReceiveAdmission, sign func(time.Time, bool) (string, []byte, error)) (*AS2InboundReply, error) {
	if !validAS2InboundBinding(b, actor, admission, sign != nil) || body == nil || s.Disk == nil {
		return nil, ErrInput
	}
	inbound := &as2Acceptance{binding: b, actor: actor, sign: sign, admission: admission}
	mode := uint32(0600)
	_, _, err := s.accept(ctx, scope, b.Key(), size, digest, body, acceptanceOptions{target: &UploadTarget{Path: b.Target, Mode: &mode}, as2: inbound})
	if err != nil {
		if inbound.reply != nil {
			secure.Clear(inbound.reply.Body)
		}
		return nil, err
	}
	if inbound.reply == nil {
		return nil, store.ErrState
	}
	return inbound.reply, nil
}

func validAS2InboundBinding(b store.AS2InboundBinding, actor string, admission AS2ReceiveAdmission, inline bool) bool {
	target, err := vpath.Canonical(b.Target)
	id, validID := as2.MessageIDIdentity(admission.OriginalID)
	previousPin := admission.PreviousReceiptPin
	synchronous := b.Profile == as2.ReceiveProfile && b.CallbackRoute == "" && inline
	asynchronous := b.Profile == as2.AsyncReceiveProfile && digestPattern.MatchString(b.CallbackRoute) && !inline
	return err == nil && target == b.Target && target != "/" && !vpath.ControlPath(target) && store.ValidID(actor) &&
		(synchronous || asynchronous) && validID && secure.Digest([]byte(id)) == b.MessageIDHash &&
		(previousPin == "" || (previousPin != b.ReceiptPin && digestPattern.MatchString(previousPin)))
}

func (a *as2Acceptance) authorize(ctx context.Context, t *store.Transaction, s *Service, rejection bool) error {
	if t.Root != "/" || t.Actor != a.actor || t.AuthorityRevision != a.binding.Authority || s.Disk.Identity() != a.binding.StorageID {
		return store.ErrUnauthorized
	}
	if err := t.ConnectionAuthorityFence(ctx); err != nil {
		return err
	}
	if err := t.Reauthorize(ctx); err != nil {
		return err
	}
	if a.binding.CallbackRoute != "" {
		if err := t.Require("deliver"); err != nil {
			return err
		}
	}
	if err := t.CheckAS2InboundEnvelope(ctx, a.binding, rejection); err != nil {
		return err
	}
	if err := a.checkReceiveWindow(ctx, t); err != nil {
		return err
	}
	if a.admission.PreviousReceiptPin == "" {
		return nil
	}
	prior, err := t.AS2Inbound(ctx, a.binding.Key())
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	// Preserve the committed pin only for an exact replay of the original
	// binding. New work always keeps the current pin.
	bound := a.binding
	bound.ReceiptPin = a.admission.PreviousReceiptPin
	if prior.Binding == bound {
		a.binding = bound
	}
	return nil
}

func (a *as2Acceptance) checkReceiveWindow(ctx context.Context, t *store.Transaction) error {
	until := a.admission.ReceiveUntil
	if until.IsZero() {
		return nil
	}
	now, err := t.DatabaseTime(ctx)
	if err == nil && !now.Before(until) {
		return store.ErrUnauthorized
	}
	return err
}

func (a *as2Acceptance) recover(ctx context.Context, t *store.Transaction, s *Service, prior *store.File) error {
	record, err := t.AS2Inbound(ctx, a.binding.Key())
	if err != nil {
		return err
	}
	if record.Binding != a.binding || record.File != *prior || record.Rejection != nil {
		return store.ErrState
	}
	accepted, err := s.Disk.VerifiedContext(ctx, Name(t.Scope.Tenant, t.Scope.Partner, prior.ID), prior.Size, prior.SHA256)
	if err != nil {
		return err
	}
	if err = accepted.Close(); err != nil {
		return err
	}
	if a.binding.CallbackRoute != "" {
		return a.recoverAsync(ctx, t, record.OutcomeID())
	}
	body, err := s.readAS2InboundReceipt(ctx, t, record.Receipt)
	if err != nil {
		return err
	}
	a.reply = &AS2InboundReply{OutcomeID: prior.ID, Receipt: record.Receipt, Body: body}
	return t.Reauthorize(ctx)
}

func (a *as2Acceptance) recoverAsync(ctx context.Context, t *store.Transaction, outcomeID string) error {
	job, err := t.AS2InboundCallback(ctx, outcomeID, false)
	if err != nil {
		return err
	}
	if job.OriginalMessageID != a.admission.OriginalID || job.CallbackRoute != a.binding.CallbackRoute || job.State == "cancelled" {
		return store.ErrConflict
	}
	a.reply = &AS2InboundReply{OutcomeID: outcomeID}
	return t.Reauthorize(ctx)
}

func (s *Service) readAS2InboundReceipt(ctx context.Context, t *store.Transaction, receipt store.AS2InboundReceipt) ([]byte, error) {
	if receipt.Size < 1 || receipt.Size > as2.MaxSignedMDN {
		return nil, store.ErrState
	}
	f, err := s.Disk.VerifiedContext(ctx, Name(t.Scope.Tenant, t.Scope.Partner, receipt.ObjectID), receipt.Size, receipt.SHA256)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	body := make([]byte, int(receipt.Size))
	if _, err = io.ReadFull(f, body); err != nil || secure.Digest(body) != receipt.SHA256 {
		secure.Clear(body)
		return nil, ErrIntegrity
	}
	return body, nil
}

func (a *as2Acceptance) finish(ctx context.Context, t *store.Transaction, s *Service, f *store.File, held bool) error {
	if err := t.Reauthorize(ctx); err != nil {
		return err
	}
	if err := a.checkReceiveWindow(ctx, t); err != nil {
		return err
	}
	record := &store.AS2Inbound{Binding: a.binding, File: *f, Held: held}
	if a.binding.CallbackRoute != "" {
		return a.queueCallback(ctx, t, record)
	}
	now, err := t.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	typ, body, err := a.sign(now, held)
	if err != nil {
		return err
	}
	// The ordinary file accept transaction already owns the custody lock.
	receipt, err := s.sealAS2InboundReceipt(ctx, t, typ, body, now)
	if err != nil {
		secure.Clear(body)
		return err
	}
	record.Receipt = *receipt
	if err = t.SaveAS2Inbound(ctx, record); err != nil {
		secure.Clear(body)
		return err
	}
	a.reply = &AS2InboundReply{OutcomeID: f.ID, Receipt: *receipt, Body: body}
	return nil
}

func (a *as2Acceptance) queueCallback(ctx context.Context, t *store.Transaction, record *store.AS2Inbound) error {
	if err := t.SaveAS2Inbound(ctx, record); err != nil {
		return err
	}
	if err := t.QueueAS2InboundCallback(ctx, *record, a.admission.OriginalID); err != nil {
		return err
	}
	a.reply = &AS2InboundReply{OutcomeID: record.OutcomeID()}
	return nil
}

func (s *Service) sealAS2InboundReceipt(ctx context.Context, t *store.Transaction, typ string, body []byte, now time.Time) (*store.AS2InboundReceipt, error) {
	size := int64(len(body))
	if size < 1 || size > as2.MaxSignedMDN {
		return nil, store.ErrLimit
	}
	if err := s.Disk.Capacity(size, s.MaxStored); err != nil {
		return nil, err
	}
	id := secure.NewID()
	written, digest, err := s.Disk.StageGenerated(ctx, Name(t.Scope.Tenant, t.Scope.Partner, id), size, func(output io.Writer) error {
		_, err := output.Write(body)
		return err
	})
	if err != nil {
		return nil, err
	}
	if written != size || digest != secure.Digest(body) {
		return nil, ErrIntegrity
	}
	return &store.AS2InboundReceipt{ObjectID: id, Date: now.Format(http.TimeFormat), ContentType: typ, Size: size, SHA256: digest}, nil
}
