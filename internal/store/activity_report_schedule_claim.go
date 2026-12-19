package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// A claim is a lease on one frozen due instant. Missed reports have no lease;
// their count and next due time are journaled together instead.
type ActivityReportScheduleClaim struct {
	ScheduleID        string     `json:"schedule_id"`
	DefinitionID      string     `json:"definition_id"`
	DefinitionHash    string     `json:"definition_hash"`
	Due               time.Time  `json:"due,omitempty"`
	NextDue           time.Time  `json:"next_due"`
	Missed            int64      `json:"missed"`
	LeaseOwner        string     `json:"lease_owner,omitempty"`
	LeaseUntil        *time.Time `json:"lease_until,omitempty"`
	Fence             int64      `json:"fence"`
	Revision          int64      `json:"revision"`
	AuthorityRevision int64      `json:"authority_revision"`
	EventID           string     `json:"event_id"`
}

func (s *Store) ClaimActivityReportSchedule(ctx context.Context, scope Scope, id, worker string, lease time.Duration) (*ActivityReportScheduleClaim, error) {
	if !ValidID(id) || !ValidID(worker) || lease < 2*time.Second || lease > 120*time.Second || lease%time.Second != 0 {
		return nil, ErrExchangeInput
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	t, err := s.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	if err = t.reportDefinitionAuthority(); err != nil {
		return nil, err
	}
	item, err := scanActivityReportSchedule(t.Tx.QueryRow(ctx, `SELECT `+activityReportScheduleColumns+` FROM activity_report_schedules WHERE actor_id=$1 AND schedule_id=$2 FOR UPDATE`, t.Actor, id))
	if err != nil {
		return nil, err
	}
	if item.State != "active" || item.AuthorityRevision != t.AuthorityRevision {
		return nil, ErrState
	}
	// A paused partner starts no scheduled report; the schedule's windows
	// are counted as missed once it is resumed, as after any outage.
	if paused, err := t.AutomationPaused(ctx); err != nil || paused {
		if err == nil {
			err = ErrState
		}
		return nil, err
	}
	var leaseOwner string
	var leaseUntil, claimedDue *time.Time
	err = t.Tx.QueryRow(ctx, `SELECT coalesce(lease_owner::text,''),lease_until,claimed_due FROM activity_report_schedules WHERE actor_id=$1 AND schedule_id=$2`, t.Actor, id).Scan(&leaseOwner, &leaseUntil, &claimedDue)
	if err != nil {
		return nil, err
	}
	now, err := t.DatabaseTime(ctx)
	if err != nil {
		return nil, err
	}
	if leaseOwner != "" && (leaseUntil == nil || leaseUntil.After(now)) {
		return nil, ErrState
	}
	next, missed, run, err := ActivityReportScheduleDue(item.ActivityReportScheduleInput, item.NextDue, now)
	if err != nil {
		return nil, err
	}
	if !run && missed == 0 {
		return nil, ErrState
	}
	if err = t.Reauthorize(ctx); err != nil {
		return nil, err
	}
	if err = t.reportDefinitionAuthority(); err != nil {
		return nil, err
	}
	result := &ActivityReportScheduleClaim{ScheduleID: id, DefinitionID: item.DefinitionID, DefinitionHash: item.DefinitionHash,
		NextDue: next, Missed: missed, Fence: item.Fence + 1, Revision: item.Revision + 1, AuthorityRevision: item.AuthorityRevision}
	var event string
	var tag pgconn.CommandTag
	if missed > 0 {
		event, err = t.Append(ctx, "ActivityReportScheduleWindowsMissed", id, map[string]any{
			"old_revision": item.Revision, "revision": result.Revision, "old_due_us": item.NextDue.UnixMicro(),
			"next_due_us": next.UnixMicro(), "missed": missed, "fence": result.Fence, "authority_revision": result.AuthorityRevision,
		})
		if err != nil {
			return nil, err
		}
		tag, err = t.Tx.Exec(ctx, `UPDATE activity_report_schedules SET next_due=$1,revision=$2,fence=$3,lease_owner=NULL,lease_until=NULL,claimed_due=NULL,changed_event_id=$4 WHERE actor_id=$5 AND schedule_id=$6 AND revision=$7`, next, result.Revision, result.Fence, event, t.Actor, id, item.Revision)
	} else {
		until := now.Add(lease)
		result.Due = item.NextDue
		result.LeaseOwner = worker
		result.LeaseUntil = &until
		event, err = t.Append(ctx, "ActivityReportScheduleClaimed", id, map[string]any{
			"old_revision": item.Revision, "revision": result.Revision, "due_us": item.NextDue.UnixMicro(),
			"lease_owner": worker, "lease_until_us": until.UnixMicro(), "fence": result.Fence, "authority_revision": result.AuthorityRevision,
		})
		if err != nil {
			return nil, err
		}
		tag, err = t.Tx.Exec(ctx, `UPDATE activity_report_schedules SET revision=$1,fence=$2,lease_owner=$3,lease_until=$4,claimed_due=$5,changed_event_id=$6 WHERE actor_id=$7 AND schedule_id=$8 AND revision=$9`, result.Revision, result.Fence, worker, until, item.NextDue, event, t.Actor, id, item.Revision)
	}
	if err != nil {
		return nil, err
	}
	if tag.RowsAffected() != 1 {
		return nil, ErrRevision
	}
	result.EventID = event
	if err = t.Tx.Commit(ctx); err != nil {
		return nil, err
	}
	return result, nil
}

// AssertActivityReportScheduleClaim is the commit-time fence for a signed run.
// The later result writer must call it inside its own transaction, then commit
// the outcome and schedule transition together; a lease alone is not success.
func (t *Transaction) AssertActivityReportScheduleClaim(ctx context.Context, claim ActivityReportScheduleClaim) error {
	if !ValidID(claim.ScheduleID) || !ValidID(claim.LeaseOwner) || !ValidID(claim.DefinitionID) ||
		claim.Fence < 1 || claim.Revision < 2 || claim.Due.IsZero() || claim.AuthorityRevision != t.AuthorityRevision {
		return ErrExchangeInput
	}
	if err := t.Reauthorize(ctx); err != nil {
		return err
	}
	if err := t.reportDefinitionAuthority(); err != nil {
		return err
	}
	var currentFence int64
	err := t.Tx.QueryRow(ctx, `SELECT fence FROM activity_report_schedules WHERE actor_id=$1 AND schedule_id=$2 AND state='active' AND authority_revision=$3 AND fence=$4 AND lease_owner=$5 AND claimed_due=$6 AND lease_until>clock_timestamp() AND definition_id=$7 AND definition_hash=$8 AND revision=$9 FOR UPDATE`, t.Actor, claim.ScheduleID, t.AuthorityRevision, claim.Fence, claim.LeaseOwner, claim.Due, claim.DefinitionID, claim.DefinitionHash, claim.Revision).Scan(&currentFence)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrRevision
	}
	if err != nil {
		return err
	}
	if currentFence != claim.Fence {
		return ErrRevision
	}
	return nil
}

// DueActivityReportSchedules lists this actor's active schedules whose current
// due instant has arrived and whose lease is free or expired, none while the
// partner's automation is paused (migration 173). It only names candidates:
// ClaimActivityReportSchedule rechecks every condition under lock.
func (s *Store) DueActivityReportSchedules(ctx context.Context, scope Scope, limit int) ([]string, error) {
	if limit < 1 || limit > 100 {
		return nil, ErrLimit
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	t, err := s.begin(ctx, scope, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	if err = t.reportDefinitionAuthority(); err != nil {
		return nil, err
	}
	rows, err := t.Tx.Query(ctx, `SELECT schedule_id::text FROM activity_report_schedules WHERE actor_id=$1 AND state='active' AND authority_revision=$2 AND next_due<=clock_timestamp()
		AND NOT freightctl_partner_automation_paused(tenant_id,partner_id) AND (lease_owner IS NULL OR lease_until<=clock_timestamp()) ORDER BY next_due,schedule_id LIMIT $3`, t.Actor, t.AuthorityRevision, limit)
	if err != nil {
		return nil, err
	}
	ids := make([]string, 0, limit)
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			rows.Close()
			return nil, err
		}
		ids = append(ids, id)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return nil, err
	}
	if err = t.Reauthorize(ctx); err != nil {
		return nil, err
	}
	if err = t.reportDefinitionAuthority(); err != nil {
		return nil, err
	}
	return ids, t.Tx.Commit(ctx)
}
