package delivery

import (
	"context"
	"errors"
	"time"

	"github.com/ctlplne/freightctl/internal/as2"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
)

type AS2ReceiptRollover struct {
	SuccessorReference  string `json:"successor_certificate_reference"`
	SuccessorPin        string `json:"successor_certificate_sha256"`
	AcceptFrom          string `json:"accept_from"`
	PreviousVerifyUntil string `json:"previous_verify_until"`
}

func (r *AS2ReceiptRollover) valid(primary string) bool {
	if r == nil {
		return true
	}
	from, fromErr := time.Parse(time.RFC3339, r.AcceptFrom)
	until, untilErr := time.Parse(time.RFC3339, r.PreviousVerifyUntil)
	return secure.ValidAS2CertificateReference(r.SuccessorReference) && as2SHA256.MatchString(r.SuccessorPin) &&
		r.SuccessorPin != primary && fromErr == nil && untilErr == nil && from.Year() > 0 && !from.IsZero() &&
		from.UTC().Format(time.RFC3339) == r.AcceptFrom && until.UTC().Format(time.RFC3339) == r.PreviousVerifyUntil && !until.Before(from)
}

func (r *AS2ReceiptRollover) effect() *store.AS2ReceiptRollover {
	if r == nil {
		return nil
	}
	return &store.AS2ReceiptRollover{SuccessorPin: r.SuccessorPin, SuccessorReferenceHash: secure.Digest([]byte(r.SuccessorReference)),
		AcceptFrom: r.AcceptFrom, PreviousVerifyUntil: r.PreviousVerifyUntil}
}

func (a *AS2Definition) knowsReceiptSigner(pin string) bool {
	return pin == a.ReceiptPin || (a.ReceiptRollover != nil && pin == a.ReceiptRollover.SuccessorPin)
}

func (a *AS2Definition) receiptProfile() string {
	if a.Profile == as2CanonicalAsyncDeliveryProfile {
		return as2.CanonicalDispositionProfile
	}
	return as2.DispositionProfile
}

func (a *AS2Definition) allowsReceiptSigner(pin string, now time.Time) bool {
	r := a.ReceiptRollover
	if r == nil {
		return pin == a.ReceiptPin
	}
	if pin == a.ReceiptPin {
		until, err := time.Parse(time.RFC3339, r.PreviousVerifyUntil)
		return err == nil && now.Before(until)
	}
	from, err := time.Parse(time.RFC3339, r.AcceptFrom)
	return pin == r.SuccessorPin && err == nil && !now.Before(from)
}

type as2ReceiptCertificate struct {
	pin    string
	secret *secure.Secret
}

type as2ReceiptCertificates []as2ReceiptCertificate

var errAS2ReceiptSignerUnavailable = errors.New("AS2 receipt signing certificate unavailable")

func (a *AS2Definition) openReceiptCertificates() as2ReceiptCertificates {
	certificates := make(as2ReceiptCertificates, 0, 2)
	load := func(ref, pin string) {
		if secret, err := secure.ReadSecret(ref, secure.MaxAS2Certificate); err == nil {
			certificates = append(certificates, as2ReceiptCertificate{pin, secret})
		}
	}
	load(a.ReceiptReference, a.ReceiptPin)
	if r := a.ReceiptRollover; r != nil {
		load(r.SuccessorReference, r.SuccessorPin)
	}
	return certificates
}

func (c as2ReceiptCertificates) close() {
	for _, candidate := range c {
		candidate.secret.Close()
	}
}

func (c as2ReceiptCertificates) canVerify(spec *AS2Definition, now time.Time) bool {
	for _, candidate := range c {
		if spec.allowsReceiptSigner(candidate.pin, now) &&
			secure.ValidateAS2SigningCertificate(candidate.secret.Bytes, candidate.pin, now) == nil {
			return true
		}
	}
	return false
}

func (c as2ReceiptCertificates) verify(spec *AS2Definition, capture []byte, now time.Time) (as2.VerifiedMDN, []byte, error) {
	if len(c) == 0 {
		return as2.VerifiedMDN{}, nil, errAS2ReceiptSignerUnavailable
	}
	for _, candidate := range c {
		if !spec.allowsReceiptSigner(candidate.pin, now) {
			continue
		}
		proof, err := as2.VerifyMDNCapture(spec.receiptProfile(), spec.expectedMDN(candidate.pin), capture, candidate.secret.Bytes, now)
		if err == nil {
			return proof, candidate.secret.Bytes, nil
		}
	}
	return as2.VerifiedMDN{}, nil, ErrAS2CallbackReceipt
}

func (s *Service) as2ReceiptTime(ctx context.Context, scope store.Scope) (time.Time, error) {
	t, err := s.Custody.DB.Begin(ctx, scope)
	if err != nil {
		return time.Time{}, err
	}
	defer t.Tx.Rollback(ctx)
	return t.DatabaseTime(ctx)
}
