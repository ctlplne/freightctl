package workflow

import (
	"context"
	"encoding/json"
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
func (s *Service) CompleteFormSubmission(ctx context.Context, scope store.Scope, formID, id string, size int64, body io.Reader) (*FormSubmissionResult, error) {
	f, sub, err := s.Custody.AcceptFormSubmission(ctx, scope, formID, id, size, body)
	if err != nil {
		return nil, err
	}
	if sub.State == "accepted" {
		if sub, err = s.startFormSubmission(ctx, scope, f, sub); err != nil {
			return nil, err
		}
	}
	return &FormSubmissionResult{ID: sub.ID, Ordinal: sub.Ordinal, State: sub.State, FileName: sub.FileName, FileSize: sub.FileSize, FileSHA256: sub.FileSHA256}, nil
}

// StartFormSubmission finishes an accepted submission whose run was not yet
// recorded, for the form's owner (for example after a crash between the
// two steps). It is a no-op for a started submission.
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
