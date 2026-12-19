package workflow

import (
	"context"

	"github.com/ctlplne/freightctl/internal/store"
)

// RunTimelineView is a run's timeline (store/run_timeline.go) with its
// outcome: the strongest recipient result the run has observed, as its
// status reports it, such as succeeded with every integrity receipt
// observed.
type RunTimelineView struct {
	store.RunTimeline
	Outcome RunOutcome `json:"outcome"`
}

// RunOutcome is a run's observed state and why.
type RunOutcome struct {
	State  string `json:"state"`
	Reason string `json:"reason"`
}

// RunTimeline reads one of the caller's runs from expected arrival to its
// outcome, with the same permissions as its status.
func (s *Service) RunTimeline(ctx context.Context, scope store.Scope, id string) (*RunTimelineView, error) {
	t, err := s.beginWorkflow(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	view, err := s.readRunStatus(ctx, t, id)
	if err != nil {
		return nil, err
	}
	timeline, err := t.RunTimeline(ctx, id)
	if err != nil {
		return nil, err
	}
	return &RunTimelineView{RunTimeline: *timeline, Outcome: RunOutcome{State: view.ObservedState, Reason: view.ObservedReason}}, t.Tx.Commit(ctx)
}
