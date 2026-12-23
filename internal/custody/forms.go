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

// AcceptFormSubmission stores the submission's bytes for the form's inbox,
// verifying their exact length and SHA-256 against the declaration, and
// records the acceptance in the same transaction: there is never a file
// without its submission, nor the other way round. Where intake checks hold
// new files, its place in the inbox is reserved until a release. Nothing is
// read for a submission already accepted, or one that no longer can be.
func (s *Service) AcceptFormSubmission(ctx context.Context, scope store.Scope, formID, id string, size int64, body io.Reader) (*store.Submission, error) {
	key := "form-submission-" + id
	t, err := s.formTransaction(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	f, sub, err := t.FormSubmission(ctx, formID, id, false)
	if err != nil || sub.State != "received" {
		return sub, err
	}
	if err = t.SubmissionAcceptable(ctx, f, sub); err != nil {
		return nil, err
	}
	path := store.SubmissionPath(f, sub)
	// Servers before migration 193 stored the file first and recorded the
	// submission after it, and could stop, or be refused, in between. Such a
	// file is used now instead of being asked for again.
	stored, err := t.AcceptedFile(ctx, key)
	if err != nil {
		return nil, err
	}
	if stored != nil {
		// Or another request for this submission stored it and finished
		// since the submission was read. It is read again under its lock,
		// so that this one says so instead of recording it a second time.
		if _, sub, err = t.FormSubmission(ctx, formID, id, true); err != nil || sub.State != "received" {
			return sub, err
		}
		if err = t.AcceptSubmission(ctx, formID, id, stored.ID, path); err != nil {
			return nil, err
		}
		if err = t.Tx.Commit(ctx); err != nil {
			return nil, err
		}
	} else {
		ticket, _, err := t.SubmissionUploads(ctx, id)
		if err != nil {
			return nil, err
		}
		t.Tx.Rollback(ctx)
		if size != sub.FileSize {
			return nil, store.ErrFormFile
		}
		if size > s.MaxFile {
			return nil, store.ErrFormFileTooLarge
		}
		// A second request for the same submission, sent at the same time,
		// finds the first one's file under this key and changes nothing.
		if _, _, err = s.accept(ctx, scope, key, size, sub.FileSHA256, body, acceptanceOptions{target: &UploadTarget{Path: path},
			bind: func(ctx context.Context, t *store.Transaction, file *store.File) error {
				return t.AcceptSubmission(ctx, formID, id, file.ID, path)
			}}); err != nil {
			return nil, err
		}
		if ticket != "" {
			// It came whole after all, so the pieces sent before are useless.
			// If this fails, the ticket ends by itself.
			_, _ = s.AbortUpload(ctx, scope, ticket, "submission-whole-"+ticket)
		}
	}
	if t, err = s.formTransaction(ctx, scope); err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	if _, sub, err = t.FormSubmission(ctx, formID, id, false); err != nil {
		return nil, err
	}
	if sub.State == "received" {
		return nil, store.ErrSubmissionState
	}
	return sub, nil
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
