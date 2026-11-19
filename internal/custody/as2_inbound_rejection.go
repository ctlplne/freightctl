package custody

import (
	"context"
	"errors"
	"time"

	"github.com/ctlplne/freightctl/internal/as2"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
)

// RejectUnsupportedAS2 stores the signed processing error for authenticated
// MIME that cannot be used as a file. Asynchronous responses queue signing.
func (s *Service) RejectUnsupportedAS2(ctx context.Context, scope store.Scope, actor string, b store.AS2InboundBinding,
	admission AS2ReceiveAdmission, sign func(time.Time) (string, []byte, error)) (*AS2InboundReply, error) {
	if !validAS2InboundBinding(b, actor, admission, sign != nil) || s.Disk == nil {
		return nil, ErrInput
	}
	t, err := s.DB.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	a := as2Acceptance{binding: b, actor: actor, admission: admission}
	if err = a.authorize(ctx, t, s, true); err != nil {
		return nil, err
	}
	if err = t.Require("write"); err != nil {
		return nil, err
	}
	record, err := t.AS2Inbound(ctx, b.Key())
	var body []byte
	defer func() {
		if err != nil {
			secure.Clear(body)
		}
	}()
	switch {
	case err == nil:
		if record.Binding != a.binding || record.File.ID != "" || record.Rejection == nil || record.Rejection.ErrorCode != as2.UnsupportedPayloadCode {
			return nil, store.ErrConflict
		}
		if b.CallbackRoute != "" {
			err = a.recoverAsync(ctx, t, record.OutcomeID())
		} else {
			body, err = s.readAS2InboundReceipt(ctx, t, record.Receipt)
		}
	case errors.Is(err, store.ErrNotFound):
		record = &store.AS2Inbound{Binding: b,
			Rejection: &store.AS2InboundRejection{ID: secure.NewID(), ErrorCode: as2.UnsupportedPayloadCode}}
		if b.CallbackRoute != "" {
			if err = t.CheckAS2InboundCallbackCapacity(ctx); err == nil {
				err = a.queueCallback(ctx, t, record)
			}
		} else {
			body, err = s.sealAS2Rejection(ctx, t, record, sign)
		}
	}
	if err != nil {
		return nil, err
	}
	if err = t.Reauthorize(ctx); err != nil {
		return nil, err
	}
	if err = a.checkReceiveWindow(ctx, t); err != nil {
		return nil, err
	}
	if err = t.Tx.Commit(ctx); err != nil {
		return nil, err
	}
	if a.reply != nil {
		return a.reply, nil
	}
	return &AS2InboundReply{OutcomeID: record.OutcomeID(), Receipt: record.Receipt, Body: body}, nil
}

func (s *Service) sealAS2Rejection(ctx context.Context, t *store.Transaction, record *store.AS2Inbound,
	sign func(time.Time) (string, []byte, error)) ([]byte, error) {
	if err := t.TryCustodyGeneration(ctx); err != nil {
		return nil, err
	}
	now, err := t.DatabaseTime(ctx)
	if err != nil {
		return nil, err
	}
	typ, body, err := sign(now)
	if err != nil {
		secure.Clear(body)
		return nil, err
	}
	receipt, err := s.sealAS2InboundReceipt(ctx, t, typ, body, now)
	if err != nil {
		secure.Clear(body)
		return nil, err
	}
	record.Receipt = *receipt
	if err = t.SaveAS2Inbound(ctx, record); err != nil {
		secure.Clear(body)
		return nil, err
	}
	return body, nil
}
