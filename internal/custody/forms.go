package custody

import (
	"context"
	"errors"
	"io"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
)

// FormScope resolves a form link to its owner's credential and proves that
// credential still authenticates. A form never outlives its owner's
// authority: a rotated, revoked or changed owner makes the link unavailable.
func (s *Service) FormScope(ctx context.Context, tenant, partner, id, secret string) (store.Scope, error) {
	digest, ok := secure.ShareSecretDigest(secret)
	if !ok {
		return store.Scope{}, store.ErrFormNotFound
	}
	scope, err := s.DB.FormScope(ctx, tenant, partner, id, digest)
	if err != nil {
		return store.Scope{}, err
	}
	t, err := s.DB.Begin(ctx, scope)
	if errors.Is(err, store.ErrUnauthorized) {
		return store.Scope{}, store.ErrFormUnavailable
	}
	if err != nil {
		return store.Scope{}, err
	}
	t.Tx.Rollback(ctx)
	return scope, nil
}

func (s *Service) formTransaction(ctx context.Context, scope store.Scope) (*store.Transaction, error) {
	t, err := s.DB.Begin(ctx, scope)
	if errors.Is(err, store.ErrUnauthorized) {
		return nil, store.ErrFormUnavailable
	}
	return t, err
}

// PublicForm returns the questions and file limits of an open form.
func (s *Service) PublicForm(ctx context.Context, scope store.Scope, id string) (*store.PublicForm, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	t, err := s.formTransaction(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	return t.PublicForm(ctx, id)
}

// ReceiveFormSubmission records validated answers and the declared file.
func (s *Service) ReceiveFormSubmission(ctx context.Context, scope store.Scope, id, key string, in store.SubmissionInput) (*store.SubmissionReceipt, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	// A file the server could never store is refused before a submission is
	// recorded, so it neither counts toward the form's limit nor waits
	// forever for bytes that would be refused. The form's own limit may be
	// larger when it was published before the server's was lowered.
	if in.FileSize > s.MaxFile {
		return nil, store.ErrFormFileTooLarge
	}
	t, err := s.formTransaction(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	receipt, err := t.ReceiveSubmission(ctx, id, key, in)
	if err != nil {
		return nil, err
	}
	if receipt.Replayed {
		return receipt, nil
	}
	return receipt, t.Tx.Commit(ctx)
}

// AcceptFormSubmission stores the submission's bytes in the form's inbox,
// verifying their exact length and SHA-256 against the declaration, and then
// records the acceptance. Both steps are idempotent per submission, so a
// retry after a lost reply or a crash between them finishes without a second
// copy. A submission already accepted reads no body.
func (s *Service) AcceptFormSubmission(ctx context.Context, scope store.Scope, formID, id string, size int64, body io.Reader) (*store.Form, *store.Submission, error) {
	t, err := s.formTransaction(ctx, scope)
	if err != nil {
		return nil, nil, err
	}
	f, sub, err := t.FormSubmission(ctx, formID, id, false)
	t.Tx.Rollback(ctx)
	if err != nil {
		return nil, nil, err
	}
	if sub.State != "received" {
		return f, sub, nil
	}
	if size != sub.FileSize {
		return nil, nil, store.ErrFormFile
	}
	if size > s.MaxFile {
		return nil, nil, store.ErrFormFileTooLarge
	}
	path := store.SubmissionPath(f, sub)
	file, _, err := s.AcceptAt(ctx, scope, "form-submission-"+id, size, sub.FileSHA256, body, UploadTarget{Path: path, RequireAbsent: true})
	if err != nil {
		return nil, nil, err
	}
	t, err = s.formTransaction(ctx, scope)
	if err != nil {
		return nil, nil, err
	}
	defer t.Tx.Rollback(ctx)
	if err = t.AcceptSubmission(ctx, formID, id, file.ID, path); err != nil && !errors.Is(err, store.ErrSubmissionState) {
		return nil, nil, err
	} else if errors.Is(err, store.ErrSubmissionState) {
		t.Tx.Rollback(ctx)
		if t, err = s.formTransaction(ctx, scope); err != nil {
			return nil, nil, err
		}
		defer t.Tx.Rollback(ctx)
		f, sub, err = t.FormSubmission(ctx, formID, id, false)
		if err != nil {
			return nil, nil, err
		}
		if sub.State == "received" {
			return nil, nil, store.ErrSubmissionState
		}
		return f, sub, nil
	}
	f, sub, err = t.FormSubmission(ctx, formID, id, false)
	if err != nil {
		return nil, nil, err
	}
	return f, sub, t.Tx.Commit(ctx)
}

// StartFormSubmission records the run started for an accepted submission.
func (s *Service) StartFormSubmission(ctx context.Context, scope store.Scope, formID, id, runID string) (*store.Submission, error) {
	t, err := s.formTransaction(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	if err = t.StartSubmission(ctx, formID, id, runID); err != nil {
		return nil, err
	}
	_, sub, err := t.FormSubmission(ctx, formID, id, false)
	if err != nil {
		return nil, err
	}
	return sub, t.Tx.Commit(ctx)
}
