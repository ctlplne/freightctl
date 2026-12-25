package custody

import (
	"context"
	"encoding/json"
	"time"

	"github.com/ctlplne/freightctl/internal/as2"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/egress"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/ctlplne/freightctl/internal/tracecontext"
)

type AS2InboundCallbackRoute struct {
	Destination secure.AS2ReceiptDestination
	Actor       string
	Authority   int64
	From        string
	To          string
	Signing     as2.ReceiptSigningPolicy
}

func (route AS2InboundCallbackRoute) Digest() string {
	wire, _ := json.Marshal(route.Destination)
	return secure.Digest(append([]byte("as2-inbound-callback-v1\x00"), wire...))
}

func (s *Service) beginAS2InboundCallback(ctx context.Context, scope store.Scope, outcomeID string, route AS2InboundCallbackRoute, lock bool) (*store.Transaction, *store.AS2InboundCallback, error) {
	if !store.ValidID(outcomeID) || !route.Destination.Valid() {
		return nil, nil, ErrInput
	}
	t, err := s.DB.Begin(ctx, scope)
	if err != nil {
		return nil, nil, err
	}
	job, err := s.scopedAS2InboundCallback(ctx, t, outcomeID, route, lock)
	if err != nil {
		t.Tx.Rollback(ctx)
		return nil, nil, err
	}
	return t, job, nil
}

func (s *Service) scopedAS2InboundCallback(ctx context.Context, t *store.Transaction, outcomeID string, route AS2InboundCallbackRoute, lock bool) (*store.AS2InboundCallback, error) {
	if err := t.ConnectionAuthorityFence(ctx); err != nil {
		return nil, err
	}
	if err := t.Reauthorize(ctx); err != nil {
		return nil, err
	}
	if t.Root != "/" || t.Actor != route.Actor || t.AuthorityRevision != route.Authority || !t.Has("write") || !t.Has("deliver") {
		return nil, store.ErrForbidden
	}
	job, err := t.AS2InboundCallback(ctx, outcomeID, lock)
	if err != nil {
		return nil, err
	}
	b := job.Inbound.Binding
	if b.Profile != as2.AsyncReceiveProfile || b.Authority != route.Authority || b.From != route.From || b.To != route.To ||
		job.CallbackRoute != route.Digest() ||
		b.StorageID != s.Disk.Identity() {
		return nil, store.ErrRevision
	}
	if job.Inbound.Rejection != nil {
		if job.Inbound.Rejection.ID != job.RejectionID || job.Inbound.Rejection.ErrorCode != as2.UnsupportedPayloadCode {
			return nil, store.ErrState
		}
	} else {
		if err = t.FileReceiptAccessible(ctx, job.FileID); err != nil {
			return nil, err
		}
	}
	return job, s.Disk.CheckIdentity()
}

// AcknowledgeAS2Inbound makes dispatch eligible after the transport response
// has been flushed. Exact repeats leave the existing job revision in place.
func (s *Service) AcknowledgeAS2Inbound(ctx context.Context, scope store.Scope, fileID string, route AS2InboundCallbackRoute) error {
	t, job, err := s.beginAS2InboundCallback(ctx, scope, fileID, route, true)
	if err != nil {
		return err
	}
	defer t.Tx.Rollback(ctx)
	if job.State == "awaiting_ack" {
		job.State = "ready"
		if err = t.SaveAS2InboundCallback(ctx, job); err != nil {
			return err
		}
	}
	return t.Tx.Commit(ctx)
}

func (s *Service) AS2InboundCallbackStatus(ctx context.Context, scope store.Scope, fileID string, route AS2InboundCallbackRoute) (*store.AS2InboundCallback, error) {
	t, job, err := s.beginAS2InboundCallback(ctx, scope, fileID, route, false)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	return job, t.Tx.Commit(ctx)
}

func (s *Service) CancelAS2InboundCallback(ctx context.Context, scope store.Scope, fileID string, route AS2InboundCallbackRoute, revision int64) (*store.AS2InboundCallback, error) {
	t, job, err := s.beginAS2InboundCallback(ctx, scope, fileID, route, true)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	if job.Revision != revision {
		return nil, store.ErrRevision
	}
	if job.State != "awaiting_ack" && job.State != "ready" {
		return nil, store.ErrState
	}
	job.State = "cancelled"
	if err = t.SaveAS2InboundCallback(ctx, job); err != nil {
		return nil, err
	}
	return job, t.Tx.Commit(ctx)
}

func (s *Service) WorkAS2InboundCallback(ctx context.Context, scope store.Scope, outcomeID string, route AS2InboundCallbackRoute,
	sign func(as2.ExpectedMDN, time.Time, bool, bool) (string, []byte, error)) (*store.AS2InboundCallback, error) {
	if sign == nil {
		return nil, ErrInput
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	t, job, err := s.beginAS2InboundCallback(ctx, scope, outcomeID, route, true)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	switch job.State {
	case "acknowledged", "ambiguous", "cancelled":
		return job, t.Tx.Commit(ctx)
	case "publishing":
		now, err := t.DatabaseTime(ctx)
		if err != nil {
			return nil, err
		}
		if job.LeaseUntil.After(now) {
			return job, t.Tx.Commit(ctx)
		}
		job.State, job.LeaseOwner, job.LeaseUntil = "ambiguous", "", nil
		if err = t.SaveAS2InboundCallback(ctx, job); err != nil {
			return nil, err
		}
		return job, t.Tx.Commit(ctx)
	case "ready":
	default:
		return nil, store.ErrState
	}
	post, err := secure.NewAS2ReceiptPost(route.Destination)
	if err != nil {
		return nil, err
	}
	b, file := job.Inbound.Binding, job.Inbound.File
	original, valid := as2.MessageIDIdentity(job.OriginalMessageID)
	if !valid || secure.Digest([]byte(original)) != b.MessageIDHash {
		return nil, store.ErrState
	}
	if job.Inbound.Rejection == nil {
		input, err := s.Disk.VerifiedContext(ctx, Name(scope.Tenant, scope.Partner, file.ID), file.Size, file.SHA256)
		if err != nil {
			return nil, err
		}
		if err = input.Close(); err != nil {
			return nil, err
		}
	}
	now, err := t.DatabaseTime(ctx)
	if err != nil {
		return nil, err
	}
	if !route.Signing.Allows(b.ReceiptPin, now) {
		return nil, store.ErrRevision
	}
	expected := as2.ExpectedMDN{Schema: 1, OriginalMessageID: job.OriginalMessageID, FinalRecipient: b.To, ContentMIC: b.MIChash, SignerPin: b.ReceiptPin}
	contentType, body, err := sign(expected, now, job.Inbound.Held, job.Inbound.Rejection != nil)
	defer secure.Clear(body)
	if err != nil {
		return nil, err
	}
	if err = s.StorageTurn(ctx, t); err != nil {
		return nil, err
	}
	job.Receipt, err = s.sealAS2InboundReceipt(ctx, t, contentType, body, now)
	if err != nil {
		return nil, err
	}
	now, err = t.DatabaseTime(ctx)
	if err != nil {
		return nil, err
	}
	until := now.Add(30 * time.Second)
	job.State, job.LeaseOwner, job.LeaseUntil = "publishing", secure.NewID(), &until
	if err = t.SaveAS2InboundCallback(ctx, job); err != nil {
		return nil, err
	}
	if err = t.Tx.Commit(ctx); err != nil {
		return nil, err
	}
	check := func() error {
		currentTx, current, err := s.beginAS2InboundCallback(ctx, scope, outcomeID, route, false)
		if err != nil {
			return err
		}
		defer currentTx.Tx.Rollback(ctx)
		now, err := currentTx.DatabaseTime(ctx)
		if err != nil {
			return err
		}
		if !sameAS2CallbackLease(job, current) || !current.LeaseUntil.After(now) || !route.Signing.Allows(b.ReceiptPin, now) {
			return store.ErrRevision
		}
		return currentTx.Tx.Commit(ctx)
	}
	r := job.Receipt
	traced, _, finishSpan := tracecontext.Outbound(ctx, tracecontext.AS2ReceiptCallback)
	result := post.Post(egress.Configured(traced), secure.AS2ReceiptRequest{From: b.To, To: b.From, MessageID: "<" + r.ObjectID + "@freightctl.invalid>",
		Date: r.Date, ContentType: r.ContentType, SHA256: r.SHA256, Size: r.Size}, body, check)
	finishSpan(result != nil)
	finish, done := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer done()
	return s.finishAS2InboundCallback(finish, scope, route, job, result == nil)
}

func sameAS2CallbackLease(expected, current *store.AS2InboundCallback) bool {
	return current.State == "publishing" && current.LeaseUntil != nil && expected.Revision == current.Revision &&
		expected.LeaseOwner == current.LeaseOwner && expected.CallbackRoute == current.CallbackRoute &&
		current.Receipt != nil && *expected.Receipt == *current.Receipt
}

func (s *Service) finishAS2InboundCallback(ctx context.Context, scope store.Scope, route AS2InboundCallbackRoute, expected *store.AS2InboundCallback, acknowledged bool) (*store.AS2InboundCallback, error) {
	t, job, err := s.beginAS2InboundCallback(ctx, scope, expected.Inbound.OutcomeID(), route, true)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	if !sameAS2CallbackLease(expected, job) {
		return nil, store.ErrRevision
	}
	now, err := t.DatabaseTime(ctx)
	if err != nil {
		return nil, err
	}
	job.State = "ambiguous"
	if acknowledged && job.LeaseUntil.After(now) {
		job.State = "acknowledged"
	}
	job.LeaseOwner, job.LeaseUntil = "", nil
	if err = t.SaveAS2InboundCallback(ctx, job); err != nil {
		return nil, err
	}
	return job, t.Tx.Commit(ctx)
}
