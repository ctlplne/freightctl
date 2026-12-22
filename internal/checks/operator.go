package checks

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
)

// operate answers how an account that manages intake reaches a held file it
// does not own: err says that the file is not its own, and the returned
// scope takes the owner's place (store/intake_operator.go). An operator's
// request keys are kept apart from the owner's.
func (s *Service) operate(ctx context.Context, scope store.Scope, id, key string, err error) (store.Scope, string, bool) {
	if !errors.Is(err, store.ErrNotFound) || scope.CheckOwner != "" || !store.ValidID(id) {
		return scope, "", false
	}
	t, err := s.begin(ctx, scope)
	if err != nil {
		return scope, "", false
	}
	defer t.Tx.Rollback(ctx)
	if !t.ActsOnChecks() {
		return scope, "", false
	}
	owner, err := t.CheckOwner(ctx, id)
	if err != nil || owner == t.Actor {
		return scope, "", false
	}
	scope.CheckOwner = owner
	return scope, "operated:" + secure.Digest([]byte(t.Actor+"\x00"+key)), true
}

// Worker checks held files as they arrive, for every account, so that nobody
// has to start each check. It works with the credential of one account that
// manages intake and may run checks. Releasing what passed is a decision of
// its own: only with Release, and only if the account may release.
type Worker struct {
	Checks  *Service
	Scope   store.Scope
	Release bool
	// skipped files could not be started, for example because a signature is
	// still missing, and are left alone until then.
	skipped map[string]time.Time
}

// WorkResult counts what one pass did.
type WorkResult struct {
	Checked  int `json:"checked"`
	Passed   int `json:"passed"`
	Rejected int `json:"rejected"`
	Failed   int `json:"failed"`
	Released int `json:"released"`
	// Waiting files need something else first: a signature, an owner whose
	// account still has the same rights, or a person.
	Waiting int `json:"waiting"`
}

const (
	workPage  = 100
	skipAgain = 10 * time.Minute
)

// Once goes through everything that waits, the oldest first.
func (w *Worker) Once(ctx context.Context) (*WorkResult, error) {
	if w.skipped == nil {
		w.skipped = map[string]time.Time{}
	}
	for file, until := range w.skipped {
		if time.Now().After(until) {
			delete(w.skipped, file)
		}
	}
	result := &WorkResult{}
	var last *store.WaitingCheck
	for {
		page, err := w.waiting(ctx, last)
		if err != nil {
			return result, err
		}
		for _, file := range page {
			if err = w.work(ctx, file, result); err != nil {
				return result, err
			}
		}
		if len(page) < workPage {
			return result, nil
		}
		last = &page[len(page)-1]
	}
}

func (w *Worker) waiting(ctx context.Context, after *store.WaitingCheck) ([]store.WaitingCheck, error) {
	grants := []string{"read", "check_run"}
	if w.Release {
		grants = append(grants, "write", "check_release")
	}
	t, err := w.Checks.begin(ctx, w.Scope, grants...)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	return t.WaitingChecks(ctx, w.Release, after, workPage)
}

func (w *Worker) work(ctx context.Context, file store.WaitingCheck, result *WorkResult) error {
	if _, skip := w.skipped[file.FileID]; skip {
		result.Waiting++
		return nil
	}
	if file.State != "passed" {
		if _, err := w.Checks.Run(ctx, w.Scope, file.FileID, "check-worker-"+secure.NewID()); err != nil {
			return w.leave(ctx, file, result, err)
		}
		result.Checked++
	}
	view, err := w.Checks.Get(ctx, w.Scope, file.FileID)
	if err != nil {
		return w.leave(ctx, file, result, err)
	}
	switch check := view.Check; check.State {
	case "rejected":
		result.Rejected++
	case "failed":
		result.Failed++
	case "passed":
		if file.State != "passed" {
			result.Passed++
		}
		if !w.Release {
			return nil
		}
		var binding store.CheckBinding
		if json.Unmarshal(check.Binding, &binding) != nil {
			return store.ErrState
		}
		if _, err = w.Checks.Release(ctx, w.Scope, file.FileID, fmt.Sprintf("check-worker-%s-%d", file.FileID, check.Revision),
			ReleaseDecision{SHA256: binding.File.SHA256, PolicyHash: check.PolicyHash, ReportHash: check.ReportHash, Revision: check.Revision}); err != nil {
			return w.leave(ctx, file, result, err)
		}
		result.Released++
	}
	return nil
}

// leave decides what an error means: one file that has to wait for something
// else must not stop the others, but losing the database or the worker's own
// rights ends the pass.
func (w *Worker) leave(ctx context.Context, file store.WaitingCheck, result *WorkResult, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	for _, own := range []error{store.ErrState, store.ErrRevision, store.ErrNotFound, store.ErrLimit, store.ErrUnauthorized, store.ErrForbidden, store.ErrExists} {
		if errors.Is(err, own) {
			result.Waiting++
			if !errors.Is(err, store.ErrLimit) {
				w.skipped[file.FileID] = time.Now().Add(skipAgain)
			}
			return nil
		}
	}
	return err
}

// Run works in passes until ctx ends.
func (w *Worker) Run(ctx context.Context, poll time.Duration, report func(*WorkResult), failed func(error)) error {
	for {
		result, err := w.Once(ctx)
		if ctx.Err() != nil {
			return nil
		}
		if errors.Is(err, store.ErrUnauthorized) || errors.Is(err, store.ErrForbidden) {
			return err // this worker's own account lost its rights
		}
		if err != nil {
			failed(err)
		} else if result.Checked+result.Released > 0 {
			report(result)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(poll):
		}
	}
}
