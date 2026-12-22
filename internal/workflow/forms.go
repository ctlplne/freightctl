package workflow

import (
	"context"
	"encoding/json"
	"errors"
	"io"

	"github.com/ctlplne/freightctl/internal/store"
)

// FormSubmissionResult is the submitter's view after the bytes arrive: the
// submission's state and, once started, that a run exists. It never shows
// the owner's workflow, inbox or run details.
type FormSubmissionResult struct {
	ID         string `json:"id"`
	Ordinal    int    `json:"ordinal"`
	State      string `json:"state"`
	FileName   string `json:"file_name"`
	FileSize   int64  `json:"file_size"`
	FileSHA256 string `json:"file_sha256"`
}

// CompleteFormSubmission stores a submission's exact bytes and starts the
// form's approved workflow on them, under the form owner's scope. Each step
// is idempotent per submission: the bytes are accepted once, the run is
// created once (its key is derived from the submission) and the start is
// recorded once, so a retry after any crash or lost reply converges on one
// file and one run.
//
// Once the bytes are stored the submitter's part is done, so a workflow that
// may not start yet, or no longer, is not their error: the submission stays
// accepted and its owner sees why. Only an outage is answered as one, since
// trying again helps there.
func (s *Service) CompleteFormSubmission(ctx context.Context, scope store.Scope, formID, id string, size int64, body io.Reader) (*FormSubmissionResult, error) {
	sub, err := s.Custody.AcceptFormSubmission(ctx, scope, formID, id, size, body)
	return s.startAccepted(ctx, scope, formID, id, sub, err)
}

// CompleteFormUpload does the same for a file that came in pieces.
func (s *Service) CompleteFormUpload(ctx context.Context, scope store.Scope, formID, id string) (*FormSubmissionResult, error) {
	sub, err := s.Custody.CompleteSubmission(ctx, scope, formID, id)
	return s.startAccepted(ctx, scope, formID, id, sub, err)
}

func (s *Service) startAccepted(ctx context.Context, scope store.Scope, formID, id string, sub *store.Submission, err error) (*FormSubmissionResult, error) {
	if err != nil {
		return nil, err
	}
	if sub.State == "accepted" {
		started, err := s.StartFormSubmission(ctx, scope, formID, id)
		if err == nil {
			sub = started
		} else if !startRefused(err) {
			return nil, err
		}
	}
	return &FormSubmissionResult{ID: sub.ID, Ordinal: sub.Ordinal, State: sub.State, FileName: sub.FileName, FileSize: sub.FileSize, FileSHA256: sub.FileSHA256}, nil
}

// startRefused says that a workflow was not started for a reason its owner
// has to deal with: the file waits for its checks, or the workflow, one of
// its connections or the owner's access changed.
func startRefused(err error) bool {
	for _, refusal := range []error{store.ErrSubmissionHeld, store.ErrState, store.ErrRevision, store.ErrForbidden, store.ErrUnauthorized, store.ErrNotFound, store.ErrFileDeleted, store.ErrLimit, ErrInput, ErrRouting} {
		if errors.Is(err, refusal) {
			return true
		}
	}
	return false
}

// StartReleasedSubmission starts the workflow a secure form promised for this
// file, now that intake checks released it. It does nothing for a file that
// came any other way, and starting twice starts one run.
func (s *Service) StartReleasedSubmission(ctx context.Context, scope store.Scope, file string) error {
	t, err := s.Custody.DB.Begin(ctx, scope)
	if err != nil {
		return err
	}
	formID, id, err := t.AcceptedSubmission(ctx, file)
	t.Tx.Rollback(ctx)
	if err != nil || id == "" {
		return err
	}
	_, err = s.StartFormSubmission(ctx, scope, formID, id)
	return err
}

// StartFormSubmission finishes an accepted submission whose run was not yet
// recorded: right after its file arrived, once a check released the file, or
// for the form's owner after a crash in between. It is a no-op for a started
// submission. It reads the submission afresh, after whatever was committed
// before the call, so an acceptance and a release at the same moment cannot
// both leave the start to the other.
func (s *Service) StartFormSubmission(ctx context.Context, scope store.Scope, formID, id string) (*store.Submission, error) {
	t, err := s.Custody.DB.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	f, sub, err := t.FormSubmission(ctx, formID, id, false)
	t.Tx.Rollback(ctx)
	if err != nil {
		return nil, err
	}
	switch sub.State {
	case "started":
		return sub, nil
	case "received":
		return nil, store.ErrSubmissionState
	}
	if sub.FileCheck != "" {
		return nil, store.ErrSubmissionHeld
	}
	return s.startFormSubmission(ctx, scope, f, sub)
}

func (s *Service) startFormSubmission(ctx context.Context, scope store.Scope, f *store.Form, sub *store.Submission) (*store.Submission, error) {
	result, err := s.Run(ctx, scope, "form-run-"+sub.ID, RunRequest{Workflow: Reference{ID: f.Workflow.ID, Version: f.Workflow.Version, Hash: f.Workflow.Hash}, FileID: sub.FileID})
	if err != nil {
		return nil, err
	}
	var run struct {
		ID string `json:"id"`
	}
	if json.Unmarshal(result.Resource, &run) != nil || !store.ValidID(run.ID) {
		return nil, store.ErrIsolation
	}
	return s.Custody.StartFormSubmission(ctx, scope, f.ID, sub.ID, run.ID)
}
