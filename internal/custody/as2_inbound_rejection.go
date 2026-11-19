package custody

import (
	"context"
	"errors"
	"time"

	"github.com/ctlplne/freightctl/internal/as2"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/ctlplne/freightctl/internal/vpath"
)

// RejectUnsupportedAS2 stores the signed processing error for authenticated
// MIME that cannot be used as a file. Replays use the committed receipt.
func (s *Service) RejectUnsupportedAS2(ctx context.Context, scope store.Scope, actor string, b store.AS2InboundBinding,
	sign func(time.Time) (string, []byte, error)) (*AS2InboundReply, error) {
	target, err := vpath.Canonical(b.Target)
	if err != nil || target != b.Target || target == "/" || vpath.ControlPath(target) || s.Disk == nil ||
		b.Profile != as2.ReceiveProfile || b.CallbackRoute != "" || !store.ValidID(actor) || sign == nil {
		return nil, ErrInput
	}
	t, err := s.DB.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	a := as2Acceptance{binding: b, actor: actor}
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
		if record.Binding != b || record.File.ID != "" || record.Rejection == nil || record.Rejection.ErrorCode != as2.UnsupportedPayloadCode {
			return nil, store.ErrConflict
		}
		body, err = s.readAS2InboundReceipt(ctx, t, record.Receipt)
	case errors.Is(err, store.ErrNotFound):
		record, body, err = s.sealAS2Rejection(ctx, t, b, sign)
	}
	if err != nil {
		return nil, err
	}
	if err = t.Reauthorize(ctx); err != nil {
		return nil, err
	}
	if err = t.Tx.Commit(ctx); err != nil {
		return nil, err
	}
	return &AS2InboundReply{Receipt: record.Receipt, Body: body}, nil
}

func (s *Service) sealAS2Rejection(ctx context.Context, t *store.Transaction, b store.AS2InboundBinding,
	sign func(time.Time) (string, []byte, error)) (*store.AS2Inbound, []byte, error) {
	if err := t.TryCustodyGeneration(ctx); err != nil {
		return nil, nil, err
	}
	now, err := t.DatabaseTime(ctx)
	if err != nil {
		return nil, nil, err
	}
	typ, body, err := sign(now)
	if err != nil {
		secure.Clear(body)
		return nil, nil, err
	}
	receipt, err := s.sealAS2InboundReceipt(ctx, t, typ, body, now)
	if err != nil {
		secure.Clear(body)
		return nil, nil, err
	}
	record := &store.AS2Inbound{Binding: b, Receipt: *receipt,
		Rejection: &store.AS2InboundRejection{ID: secure.NewID(), ErrorCode: as2.UnsupportedPayloadCode}}
	if err = t.SaveAS2Inbound(ctx, record); err != nil {
		secure.Clear(body)
		return nil, nil, err
	}
	return record, body, nil
}
