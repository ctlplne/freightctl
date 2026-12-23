package custody

import (
	"context"
	"errors"
	"time"

	"github.com/ctlplne/freightctl/internal/store"
)

// RetentionWorker applies the retention policy by itself: what expired is
// deleted without anybody asking for each sweep, like a cleaner who comes
// every night with the same instructions. It works with the credential of
// one account that may delete files, and by the same rules as a sweep.
type RetentionWorker struct {
	Service *Service
	Scope   store.Scope
	Page    int // files per sweep; 100 if zero
}

// retentionBy is the key prefix; a repeated deletion is the same one.
const retentionBy = "retention-worker"

// Once deletes everything that is due now.
func (w *RetentionWorker) Once(ctx context.Context) (*SweepResult, error) {
	limit := w.Page
	if limit == 0 {
		limit = 100
	}
	all := &SweepResult{Deleted: []string{}, Skipped: map[string]string{}}
	for {
		page, err := w.Service.SweepExpiredFiles(ctx, w.Scope, retentionBy, limit)
		if page != nil {
			all.Deleted = append(all.Deleted, page.Deleted...)
			for id, reason := range page.Skipped {
				all.Skipped[id] = reason
			}
		}
		// What has to stay would come again for ever.
		if err != nil || len(page.Deleted) == 0 {
			return all, err
		}
	}
}

// Run repeats that until ctx ends. It gives up only when its own account may
// not delete files any more.
func (w *RetentionWorker) Run(ctx context.Context, poll time.Duration, report func(*SweepResult), failed func(error)) error {
	for {
		result, err := w.Once(ctx)
		if result != nil && len(result.Deleted)+len(result.Skipped) > 0 {
			report(result)
		}
		if ctx.Err() != nil {
			return nil
		}
		if errors.Is(err, store.ErrUnauthorized) || errors.Is(err, store.ErrForbidden) {
			return err
		}
		if err != nil {
			failed(err)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(poll):
		}
	}
}
