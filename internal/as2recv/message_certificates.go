package as2recv

import (
	"context"
	"errors"
	"time"

	"github.com/ctlplne/freightctl/internal/as2"
	secure "github.com/ctlplne/freightctl/internal/crypto"
)

// MessageCertificates is one complete pair for a configured trading partner.
// Each opening uses the recipient and sender pins from the same pair.
type MessageCertificates struct {
	SenderCert    string `json:"sender_certificate_reference"`
	SenderPin     string `json:"sender_certificate_sha256"`
	RecipientCert string `json:"recipient_certificate_reference"`
	RecipientKey  string `json:"recipient_key_reference"`
	RecipientPin  string `json:"recipient_certificate_sha256"`
}

type PreviousMessageCertificates struct {
	MessageCertificates
	ReceiveUntil string `json:"receive_until"`
}

func (p MessageCertificates) valid() bool {
	return secure.ValidAS2CertificateReference(p.SenderCert) && validPin(p.SenderPin) &&
		secure.ValidAS2CertificateReference(p.RecipientCert) && secure.ValidAS2CertificateReference(p.RecipientKey) && validPin(p.RecipientPin)
}

func (h *Handler) open(ctx context.Context, envelope []byte) (*secure.Secret, as2.MessageObservation, time.Time, error) {
	current := MessageCertificates{SenderCert: h.cfg.SenderCert, SenderPin: h.cfg.SenderPin,
		RecipientCert: h.cfg.RecipientCert, RecipientKey: h.cfg.RecipientKey, RecipientPin: h.cfg.RecipientPin}
	signed, observed, currentErr := current.open(h.cfg.EnvelopeProfile, envelope, time.Now())
	previous := h.cfg.PreviousMessageCertificates
	if currentErr == nil || previous == nil {
		return signed, observed, time.Time{}, currentErr
	}
	now, err := h.receiveTime(ctx)
	if err != nil {
		return nil, as2.MessageObservation{}, time.Time{}, err
	}
	if !now.Before(h.previousMessageUntil) {
		return nil, as2.MessageObservation{}, time.Time{}, currentErr
	}
	signed, observed, err = previous.open(h.cfg.EnvelopeProfile, envelope, now)
	if err == nil {
		return signed, observed, h.previousMessageUntil, nil
	}
	// Prefer a local availability error when either configured pair could
	// not load its material. Wire or certificate failures stay opaque.
	if !errors.Is(currentErr, as2.ErrEncryptedMessage) {
		err = currentErr
	}
	return nil, as2.MessageObservation{}, time.Time{}, err
}

func (h *Handler) receiveTime(ctx context.Context) (time.Time, error) {
	t, err := h.custody.DB.Begin(ctx, h.scope)
	if err != nil {
		return time.Time{}, err
	}
	defer t.Tx.Rollback(ctx)
	return t.DatabaseTime(ctx)
}

func (p MessageCertificates) open(profile secure.AS2EnvelopeProfile, envelope []byte, now time.Time) (*secure.Secret, as2.MessageObservation, error) {
	sender, err := secure.ReadSecret(p.SenderCert, secure.MaxAS2Certificate)
	if err != nil {
		return nil, as2.MessageObservation{}, err
	}
	defer sender.Close()
	recipient, err := secure.ReadSecret(p.RecipientCert, secure.MaxAS2Certificate)
	if err != nil {
		return nil, as2.MessageObservation{}, err
	}
	defer recipient.Close()
	key, err := secure.ReadSecret(p.RecipientKey, secure.MaxAS2PrivateKey)
	if err != nil {
		return nil, as2.MessageObservation{}, err
	}
	defer key.Close()
	return as2.OpenEncryptedMessage(as2.MessageRequest{Schema: 1, RecipientPin: p.RecipientPin, SignerPin: p.SenderPin, EnvelopeProfile: profile},
		envelope, recipient.Bytes, key.Bytes, sender.Bytes, now)
}
