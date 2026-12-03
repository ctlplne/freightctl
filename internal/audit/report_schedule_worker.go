package audit

import (
	"context"
	"errors"
	"time"

	"github.com/ctlplne/freightctl/internal/store"
)

// ScheduledReportOutcome is one observable step of unattended report work.
// "completed" means a signed result and schedule advance committed together;
// "missed" means expired windows were journaled, never counted as successes;
// "contended" means another worker or a newer revision owns the instant;
// "run_failed" leaves the lease to expire so a later worker can retry within
// grace, after which the window is recorded as missed.
type ScheduledReportOutcome struct {
	State      string     `json:"state"`
	ScheduleID string     `json:"schedule_id"`
	Due        *time.Time `json:"due,omitempty"`
	NextDue    *time.Time `json:"next_due,omitempty"`
	Missed     int64      `json:"missed,omitempty"`
	ResultID   string     `json:"result_id,omitempty"`
	Total      int64      `json:"total,omitempty"`
	Reason     string     `json:"reason,omitempty"`
}

// WorkDueActivityReports performs one bounded pass over the caller's due
// schedules. Lost authority stops the worker instead of being retried.
func (s *Service) WorkDueActivityReports(ctx context.Context, scope store.Scope, worker string, lease time.Duration, limit int) ([]ScheduledReportOutcome, error) {
	if s == nil || s.DB == nil || !store.ValidID(worker) || limit < 1 || limit > 100 {
		return nil, store.ErrExchangeInput
	}
	ids, err := s.DB.DueActivityReportSchedules(ctx, scope, limit)
	if err != nil {
		return nil, err
	}
	out := make([]ScheduledReportOutcome, 0, len(ids))
	for _, id := range ids {
		// A missed-window record may expose an immediately eligible due instant,
		// so each schedule gets at most one record plus one run per pass.
		for attempt := 0; attempt < 2; attempt++ {
			if ctx.Err() != nil {
				return out, nil
			}
			claim, err := s.DB.ClaimActivityReportSchedule(ctx, scope, id, worker, lease)
			if errors.Is(err, store.ErrState) || errors.Is(err, store.ErrRevision) || errors.Is(err, store.ErrConflict) {
				if attempt == 0 {
					out = append(out, ScheduledReportOutcome{State: "contended", ScheduleID: id})
				}
				break
			}
			if err != nil {
				return out, err
			}
			if claim.Missed > 0 {
				out = append(out, ScheduledReportOutcome{State: "missed", ScheduleID: id, NextDue: &claim.NextDue, Missed: claim.Missed})
				continue
			}
			result, err := s.RunClaimedActivityReport(ctx, scope, *claim)
			if errors.Is(err, store.ErrUnauthorized) || errors.Is(err, store.ErrForbidden) || errors.Is(err, ErrUnconfigured) {
				return out, err
			}
			if err != nil {
				out = append(out, ScheduledReportOutcome{State: "run_failed", ScheduleID: id, Due: &claim.Due, Reason: "signed_run_not_committed_lease_will_expire"})
				break
			}
			out = append(out, ScheduledReportOutcome{State: "completed", ScheduleID: id, Due: &result.Due, ResultID: result.ID, Total: result.Total})
			break
		}
	}
	return out, nil
}

// ScheduledActivityReportResult returns retained signed bytes with the exact
// selectors the saved definition fixes at that due instant, so a recipient can
// recount independently instead of trusting this service's summary.
func (s *Service) ScheduledActivityReportResult(ctx context.Context, scope store.Scope, id string, due time.Time) (store.ActivityReportRequest, *store.ActivityReportScheduleResult, error) {
	if s == nil || s.DB == nil {
		return store.ActivityReportRequest{}, nil, store.ErrExchangeInput
	}
	result, err := s.DB.ActivityReportScheduleResult(ctx, scope, id, due)
	if err != nil {
		return store.ActivityReportRequest{}, nil, err
	}
	schedule, err := s.DB.ActivityReportSchedule(ctx, scope, id)
	if err != nil {
		return store.ActivityReportRequest{}, nil, err
	}
	definition, err := s.DB.ActivityReportDefinition(ctx, scope, schedule.DefinitionID)
	if err != nil {
		return store.ActivityReportRequest{}, nil, err
	}
	if definition.Hash != result.DefinitionHash || schedule.DefinitionHash != result.DefinitionHash {
		return store.ActivityReportRequest{}, nil, store.ErrRevision
	}
	request, err := definition.ActivityReportDefinitionInput.At(result.Due)
	if err != nil {
		return store.ActivityReportRequest{}, nil, err
	}
	return request, result, nil
}
