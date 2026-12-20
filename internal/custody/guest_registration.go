package custody

import (
	"context"
	"errors"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
)

// GuestRegistrationScope resolves a sign-up form link to its inviter's
// current credential carrying the authority revision recorded when the form
// was published, and proves that credential still authenticates. A form
// never outlives its inviter's authority.
func (s *Service) GuestRegistrationScope(ctx context.Context, tenant, partner, id, secret string) (store.Scope, error) {
	digest, ok := secure.ShareSecretDigest(secret)
	if !ok {
		return store.Scope{}, store.ErrRegistrationFormNotFound
	}
	scope, err := s.DB.GuestRegistrationScope(ctx, tenant, partner, id, digest)
	if err != nil {
		return store.Scope{}, err
	}
	t, err := s.registrationTransaction(ctx, scope)
	if err != nil {
		return store.Scope{}, err
	}
	t.Tx.Rollback(ctx)
	return scope, nil
}

func (s *Service) registrationTransaction(ctx context.Context, scope store.Scope) (*store.Transaction, error) {
	t, err := s.DB.Begin(ctx, scope)
	if errors.Is(err, store.ErrUnauthorized) {
		return nil, store.ErrRegistrationUnavailable
	}
	return t, err
}

// PublicGuestRegistrationForm shows an open sign-up form to its link holder.
func (s *Service) PublicGuestRegistrationForm(ctx context.Context, scope store.Scope, id string) (*store.PublicGuestRegistrationForm, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	t, err := s.registrationTransaction(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	return t.PublicGuestRegistrationForm(ctx, id)
}

// SubmitGuestRegistration records one request for access. The claim comes
// back once in a protected buffer the caller shows to the person and closes;
// a replay of the same key returns the request without it.
func (s *Service) SubmitGuestRegistration(ctx context.Context, scope store.Scope, id, key string, in store.GuestRegistrationInput, proofBits int) (*store.GuestRegistrationReceipt, *secure.Secret, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	t, err := s.registrationTransaction(ctx, scope)
	if err != nil {
		return nil, nil, err
	}
	defer t.Tx.Rollback(ctx)
	receipt, claim, err := t.SubmitGuestRegistration(ctx, id, key, in, proofBits)
	if err != nil || receipt.Replayed {
		return receipt, nil, err
	}
	if err = t.Tx.Commit(ctx); err != nil {
		claim.Close()
		return nil, nil, err
	}
	return receipt, claim, nil
}

// GuestRegistrationStatus shows a claim's holder what happened to their
// request.
func (s *Service) GuestRegistrationStatus(ctx context.Context, tenant, partner, id, claim string) (*store.GuestRegistrationStatus, error) {
	digest, ok := secure.ShareSecretDigest(claim)
	if !ok {
		return nil, store.ErrRegistrationNotFound
	}
	return s.DB.GuestRegistrationStatus(ctx, tenant, partner, id, digest)
}
