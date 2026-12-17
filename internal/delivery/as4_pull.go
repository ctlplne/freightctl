package delivery

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
)

// ErrAS4PullPending means an offered message has no receipt yet: only the
// partner's own signed receipt, posted after it pulls, can confirm it.
var ErrAS4PullPending = errors.New("AS4 message offered for pull; only the partner's receipt confirms it")

// ErrAS4PullReceipt means a receipt does not verify for any message
// offered on this channel to this puller.
var ErrAS4PullReceipt = errors.New("AS4 receipt does not match an offered message")

const as4PullOffered = "as4_pull_offered"

// as4ReceiptPending is a pushed message taken under a callback receipt
// agreement, its signed receipt not yet posted back.
const as4ReceiptPending = "as4_receipt_pending"

// offerAS4 puts the message on its channel. Trust and the exact source are
// checked and the message is signed first, so a changed key or certificate
// reference blocks the delivery with nothing offered. After the committed
// intent the delivery is ambiguous until the partner pulls and posts its
// signed receipt: like a parcel left at the counter, it is out of our hands
// but not yet signed for.
func (s *Service) offerAS4(ctx context.Context, scope store.Scope, d *store.Delivery, spec *Definition, owner string, fence int64, check func() error, source *os.File) (*store.Delivery, error) {
	id := d.ID
	m, payload, err := as4Message(spec, source)
	if errors.Is(err, ErrAS4Source) {
		return s.transition(ctx, scope, id, owner, fence, "blocked", observation("as4_source_changed"))
	} else if err != nil {
		return s.transition(ctx, scope, id, owner, fence, "blocked", observation("as4_message_refused"))
	}
	defer payload.Close()
	if _, _, err = secure.PrepareAS4Offer(spec.AS4.Keys, m, time.Now()); errors.Is(err, secure.ErrAS4Trust) {
		return s.transition(ctx, scope, id, owner, fence, "blocked", observation("as4_trust_reference_changed"))
	} else if err != nil {
		return s.transition(ctx, scope, id, owner, fence, "blocked", observation("as4_message_refused"))
	}
	if _, err = s.transition(ctx, scope, id, owner, fence, "publishing", observation("as4_send_intent_committed")); err != nil {
		return nil, err
	}
	if err = check(); err != nil {
		return s.transition(ctx, scope, id, owner, fence, "ambiguous", observation("as4_send_authority_unconfirmed"))
	}
	return s.transition(ctx, scope, id, owner, fence, "ambiguous", observation(as4PullOffered))
}

// AS4PullOffers lists the deliveries offered on a channel to one pinned
// puller, oldest message first.
func (s *Service) AS4PullOffers(ctx context.Context, scope store.Scope, mpc, pullerPin string, limit int) ([]string, error) {
	t, err := s.Custody.DB.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	if err = require(t, false); err != nil {
		return nil, err
	}
	ids, err := t.AS4PullOffers(ctx, mpc, pullerPin, limit)
	if err != nil {
		return nil, err
	}
	return ids, t.Tx.Commit(ctx)
}

// AS4Offer is one offered message ready to stream as the answer to a pull:
// the identical signed MIME message a push would send.
type AS4Offer struct {
	DeliveryID  string
	MessageID   string
	ContentType string
	Size        int64
	Body        io.Reader
	close       func()
}

func (o *AS4Offer) Close() {
	if o != nil && o.close != nil {
		o.close()
	}
}

func offeredOn(d *store.Delivery, spec *Definition, mpc, pullerPin string) bool {
	if spec.AS4 == nil || spec.AS4.Pull == nil || spec.AS4.Pull.MPC != mpc || spec.AS4.Pull.PullerPin != pullerPin {
		return false
	}
	var o struct {
		Code string `json:"code"`
	}
	return d.State == "ambiguous" && json.Unmarshal(d.Observation, &o) == nil && o.Code == as4PullOffered
}

// OpenAS4Offer rechecks the delivery's current authority, approval and
// source release, then re-signs the offered message (deterministically,
// byte for byte the same) and opens it for streaming.
func (s *Service) OpenAS4Offer(ctx context.Context, scope store.Scope, id, mpc, pullerPin string) (*AS4Offer, error) {
	t, d, spec, err := s.begin(ctx, scope, id, false)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	if err = require(t, false); err != nil {
		return nil, err
	}
	if !offeredOn(d, spec, mpc, pullerPin) {
		return nil, store.ErrState
	}
	if err = t.CheckOutboundDispatch(ctx, d.ID); err != nil {
		return nil, err
	}
	if err = t.FileAccessible(ctx, d.FileID); err != nil {
		return nil, err
	}
	if err = t.Tx.Commit(ctx); err != nil {
		return nil, err
	}
	_, source, err := s.Custody.Download(ctx, scope, d.FileID)
	if err != nil {
		return nil, err
	}
	m, payload, err := as4Message(spec, source)
	if err != nil {
		source.Close()
		return nil, err
	}
	release := func() { payload.Close(); source.Close() }
	prepared, _, err := secure.PrepareAS4Offer(spec.AS4.Keys, m, time.Now())
	if err != nil {
		release()
		return nil, err
	}
	before, after := secure.AS4MIMEFraming(m, prepared)
	_, contentType := secure.AS4MIME(m)
	body := io.MultiReader(bytes.NewReader(before), io.NewSectionReader(payload.file, 0, m.PayloadSize), bytes.NewReader(after))
	return &AS4Offer{DeliveryID: d.ID, MessageID: m.MessageID, ContentType: contentType, Size: int64(len(before)) + m.PayloadSize + int64(len(after)),
		Body: body, close: release}, nil
}

// AcceptAS4PullReceipt completes the offered delivery whose message the
// receipt refers to, once the receipt verifies against the pinned
// receiver certificate and repeats exactly the signed references. Only
// deliveries still waiting for a receipt match; a repeated receipt for a
// completed one is ErrAS4PullReceipt.
func (s *Service) AcceptAS4PullReceipt(ctx context.Context, scope store.Scope, mpc, pullerPin, refTo string, envelope []byte) (string, error) {
	ids, err := s.AS4PullOffers(ctx, scope, mpc, pullerPin, 1000)
	if err != nil {
		return "", err
	}
	for _, id := range ids {
		t, d, spec, err := s.begin(ctx, scope, id, true)
		if err != nil {
			return "", err
		}
		if spec.AS4 == nil || spec.AS4.Message.MessageID != refTo {
			t.Tx.Rollback(ctx)
			continue
		}
		err = s.completeAS4Pull(ctx, t, d, spec, mpc, pullerPin, envelope)
		t.Tx.Rollback(ctx)
		return id, err
	}
	return "", ErrAS4PullReceipt
}

func (s *Service) completeAS4Pull(ctx context.Context, t *store.Transaction, d *store.Delivery, spec *Definition, mpc, pullerPin string, envelope []byte) error {
	if err := require(t, false); err != nil {
		return err
	}
	if !offeredOn(d, spec, mpc, pullerPin) {
		return store.ErrState
	}
	_, source, err := s.Custody.Download(ctx, t.Scope, d.FileID)
	if err != nil {
		return err
	}
	defer source.Close()
	m, payload, err := as4Message(spec, source)
	if err != nil {
		return err
	}
	defer payload.Close()
	now := time.Now()
	prepared, receiver, err := secure.PrepareAS4Offer(spec.AS4.Keys, m, now)
	if err != nil {
		return err
	}
	receipt, err := secure.VerifyAS4Receipt(envelope, m, prepared, receiver, spec.AS4.Keys.ReceiverPin, now)
	if err != nil {
		return ErrAS4PullReceipt
	}
	previous := d.Revision
	d.Revision++
	d.State = "succeeded"
	d.Observation = as4Receipt(spec, payload.outcome(spec, receipt, prepared.References), false)
	if err = t.SaveDelivery(ctx, d, previous); err != nil {
		return err
	}
	return t.Tx.Commit(ctx)
}

// AcceptAS4CallbackReceipt completes a pushed delivery whose signed
// receipt the partner posted back (callback agreement): the delivery
// waiting for exactly this message id, and a receipt signed by its pinned
// receiver certificate over exactly the references freightctl signed.
// Anything else changes nothing (ErrAS4PullReceipt).
func (s *Service) AcceptAS4CallbackReceipt(ctx context.Context, scope store.Scope, refTo string, envelope []byte) (string, error) {
	t, err := s.Custody.DB.Begin(ctx, scope)
	if err != nil {
		return "", err
	}
	id, err := t.AS4CallbackPending(ctx, refTo)
	t.Tx.Rollback(ctx)
	if errors.Is(err, store.ErrNotFound) {
		return "", ErrAS4PullReceipt
	} else if err != nil {
		return "", err
	}
	t, d, spec, err := s.begin(ctx, scope, id, true)
	if err != nil {
		return "", err
	}
	defer t.Tx.Rollback(ctx)
	if err = require(t, false); err != nil {
		return "", err
	}
	var o struct {
		Code string `json:"code"`
	}
	if spec.AS4 == nil || spec.AS4.Pull != nil || spec.AS4.Message.MessageID != refTo || spec.AS4.ReceiverContract.Receipt != AS4ReceiptCallback ||
		d.State != "ambiguous" || json.Unmarshal(d.Observation, &o) != nil || o.Code != as4ReceiptPending {
		return "", store.ErrState
	}
	_, source, err := s.Custody.Download(ctx, t.Scope, d.FileID)
	if err != nil {
		return "", err
	}
	defer source.Close()
	m, payload, err := as4Message(spec, source)
	if err != nil {
		return "", err
	}
	defer payload.Close()
	now := time.Now()
	prepared, receiver, err := secure.PrepareAS4Offer(spec.AS4.Keys, m, now)
	if err != nil {
		return "", err
	}
	receipt, err := secure.VerifyAS4Receipt(envelope, m, prepared, receiver, spec.AS4.Keys.ReceiverPin, now)
	if err != nil {
		return "", ErrAS4PullReceipt
	}
	previous := d.Revision
	d.Revision++
	d.State = "succeeded"
	d.Observation = as4Receipt(spec, payload.outcome(spec, receipt, prepared.References), false)
	if err = t.SaveDelivery(ctx, d, previous); err != nil {
		return "", err
	}
	return id, t.Tx.Commit(ctx)
}
