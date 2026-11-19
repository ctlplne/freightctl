package custody

import (
	"context"
	"io"
	"net/http"
	"time"

	"github.com/ctlplne/freightctl/internal/as2"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/ctlplne/freightctl/internal/vpath"
)

type AS2InboundReply struct {
	Receipt store.AS2InboundReceipt
	Body    []byte
}

type as2Acceptance struct {
	binding store.AS2InboundBinding
	actor   string
	sign    func(time.Time, bool) (string, []byte, error)
	reply   *AS2InboundReply
}

// AcceptAS2 receives the already authenticated payload from the native AS2
// handler. Custody and the exact reply commit together under ordinary intake,
// namespace, storage and authority rules.
func (s *Service) AcceptAS2(ctx context.Context, scope store.Scope, actor string, b store.AS2InboundBinding, size int64, digest string, body io.Reader,
	sign func(time.Time, bool) (string, []byte, error)) (*AS2InboundReply, error) {
	canonical, err := vpath.Canonical(b.Target)
	if err != nil || canonical != b.Target || canonical == "/" || vpath.ControlPath(canonical) ||
		!store.ValidID(actor) || body == nil || sign == nil || s.Disk == nil {
		return nil, ErrInput
	}
	inbound := &as2Acceptance{binding: b, actor: actor, sign: sign}
	mode := uint32(0600)
	_, _, err = s.accept(ctx, scope, b.Key(), size, digest, body, acceptanceOptions{target: &UploadTarget{Path: b.Target, Mode: &mode}, as2: inbound})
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

func (a *as2Acceptance) authorize(ctx context.Context, t *store.Transaction, s *Service) error {
	if t.Root != "/" || t.Actor != a.actor || t.AuthorityRevision != a.binding.Authority || s.Disk.Identity() != a.binding.StorageID {
		return store.ErrUnauthorized
	}
	if err := t.ConnectionAuthorityFence(ctx); err != nil {
		return err
	}
	if err := t.Reauthorize(ctx); err != nil {
		return err
	}
	return t.CheckAS2InboundEnvelope(ctx, a.binding)
}

func (a *as2Acceptance) recover(ctx context.Context, t *store.Transaction, s *Service, prior *store.File) error {
	record, err := t.AS2Inbound(ctx, a.binding.Key())
	if err != nil {
		return err
	}
	if record.Binding != a.binding || record.File != *prior || record.Receipt.Size < 1 || record.Receipt.Size > as2.MaxSignedMDN {
		return store.ErrState
	}
	accepted, err := s.Disk.VerifiedContext(ctx, Name(t.Scope.Tenant, t.Scope.Partner, prior.ID), prior.Size, prior.SHA256)
	if err != nil {
		return err
	}
	if err = accepted.Close(); err != nil {
		return err
	}
	f, err := s.Disk.VerifiedContext(ctx, Name(t.Scope.Tenant, t.Scope.Partner, record.Receipt.ObjectID), record.Receipt.Size, record.Receipt.SHA256)
	if err != nil {
		return err
	}
	defer f.Close()
	body := make([]byte, int(record.Receipt.Size))
	if _, err = io.ReadFull(f, body); err != nil || secure.Digest(body) != record.Receipt.SHA256 {
		secure.Clear(body)
		return ErrIntegrity
	}
	a.reply = &AS2InboundReply{Receipt: record.Receipt, Body: body}
	return t.Reauthorize(ctx)
}

func (a *as2Acceptance) finish(ctx context.Context, t *store.Transaction, s *Service, f *store.File, held bool) error {
	if err := t.Reauthorize(ctx); err != nil {
		return err
	}
	now, err := t.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	typ, body, err := a.sign(now, held)
	if err != nil {
		return err
	}
	size := int64(len(body))
	if size < 1 || size > as2.MaxSignedMDN {
		return store.ErrLimit
	}
	// The ordinary file accept transaction already owns the custody lock.
	if err = s.Disk.Capacity(size, s.MaxStored); err != nil {
		return err
	}
	id := secure.NewID()
	written, digest, err := s.Disk.StageGenerated(ctx, Name(t.Scope.Tenant, t.Scope.Partner, id), size, func(output io.Writer) error {
		_, err := output.Write(body)
		return err
	})
	if err != nil {
		return err
	}
	if written != size || digest != secure.Digest(body) {
		return ErrIntegrity
	}
	receipt := store.AS2InboundReceipt{ObjectID: id, Date: now.Format(http.TimeFormat), ContentType: typ, Size: size, SHA256: digest}
	if err = t.SaveAS2Inbound(ctx, &store.AS2Inbound{Binding: a.binding, File: *f, Held: held, Receipt: receipt}); err != nil {
		return err
	}
	a.reply = &AS2InboundReply{Receipt: receipt, Body: body}
	return nil
}
