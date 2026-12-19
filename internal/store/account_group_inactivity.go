package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// Account inactivity per group (migration 174): an active account group may
// carry its own, stricter unused-accounts rule.
//
// ELI5: the partner's rule says "unused for N days, stop". A group of
// contractors can be given 30 days while everyone else keeps 90. An account
// stops at the earliest date any of its rules gives, so a group rule only
// ever makes things stricter. Account managers are never stopped; turning
// the group's rule off, retiring the group or taking an account out of it
// lifts that rule at once.

// AccountGroupInactivity is one group's rule. InactiveDays is nil while it
// is off; Revision is 0 until a manager first sets it. Stopped counts the
// group's members it stops right now, and StoppingSoon those it stops
// within SoonDays unless they are used first.
type AccountGroupInactivity struct {
	GroupID        string     `json:"group_id"`
	InactiveDays   *int       `json:"inactive_days"`
	EnabledAt      *time.Time `json:"enabled_at"`
	Revision       int64      `json:"revision"`
	ChangedBy      *string    `json:"changed_by"`
	ChangedEventID *string    `json:"changed_event_id"`
	Stopped        int        `json:"stopped_accounts"`
	StoppingSoon   int        `json:"stopping_within_7_days"`
	ObservedAt     time.Time  `json:"observed_at"`
}

type AccountGroupInactivityResult struct {
	Rule     AccountGroupInactivity `json:"rule"`
	Replayed bool                   `json:"replayed"`
}

func (t *Transaction) groupInactivityRule(ctx context.Context, group string, lock bool) (*AccountGroupInactivity, string, error) {
	var state string
	q := `SELECT state FROM account_groups WHERE group_id=$1`
	if lock {
		q += ` FOR UPDATE`
	}
	if err := t.Tx.QueryRow(ctx, q, group).Scan(&state); errors.Is(err, pgx.ErrNoRows) {
		return nil, "", ErrNotFound
	} else if err != nil {
		return nil, "", err
	}
	r := &AccountGroupInactivity{GroupID: group}
	q = `SELECT inactive_days,enabled_at,revision,changed_by::text,changed_event_id::text FROM account_group_inactivity_policies WHERE group_id=$1`
	if lock {
		q += ` FOR UPDATE`
	}
	err := t.Tx.QueryRow(ctx, q, group).Scan(&r.InactiveDays, &r.EnabledAt, &r.Revision, &r.ChangedBy, &r.ChangedEventID)
	if errors.Is(err, pgx.ErrNoRows) {
		err = nil
	}
	if err != nil {
		return nil, "", err
	}
	if r.InactiveDays != nil && state == "active" {
		if r.Stopped, err = t.groupWouldStop(ctx, group, *r.InactiveDays, r.EnabledAt); err != nil {
			return nil, "", err
		}
		var within int
		if within, err = t.groupWouldStop(ctx, group, *r.InactiveDays-SoonDays, r.EnabledAt); err != nil {
			return nil, "", err
		}
		r.StoppingSoon = within - r.Stopped
	}
	if err = t.Tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&r.ObservedAt); err != nil {
		return nil, "", err
	}
	r.ObservedAt = r.ObservedAt.UTC()
	if r.EnabledAt != nil {
		enabled := r.EnabledAt.UTC()
		r.EnabledAt = &enabled
	}
	return r, state, nil
}

// groupWouldStop counts the group's live members, other than account
// managers, whose stamp and the rule's start (now, for a rule being turned
// on) are both at least days old.
func (t *Transaction) groupWouldStop(ctx context.Context, group string, days int, enabled *time.Time) (int, error) {
	var n int
	err := t.Tx.QueryRow(ctx, `SELECT count(*) FROM account_groups g JOIN credentials c ON c.actor_id=ANY(g.members)
		LEFT JOIN account_activity y ON (y.tenant_id,y.partner_id,y.actor_id)=(c.tenant_id,c.partner_id,c.actor_id)
		WHERE g.group_id=$1 AND g.state='active' AND c.revoked_at IS NULL AND (c.expires_at IS NULL OR c.expires_at>clock_timestamp())
		 AND NOT (c.namespace_root='/' AND c.permissions @> ARRAY['admin','accounts_manage']::text[])
		 AND GREATEST(coalesce($2::timestamptz,clock_timestamp()),y.last_used_at)<=clock_timestamp()-make_interval(days=>$3::int)`, group, enabled, days).Scan(&n)
	return n, err
}

// AccountGroupInactivity reads one group's rule. With preview between the
// bounds it also says how many of its members that many days would stop at
// once. Account managers only.
func (s *Store) AccountGroupInactivity(ctx context.Context, scope Scope, group string, preview int) (*AccountGroupInactivity, *AccountInactivityPreview, error) {
	if !ValidID(group) || (preview != 0 && (preview < MinInactiveDays || preview > MaxInactiveDays)) {
		return nil, nil, ErrInactivityInput
	}
	t, err := s.Begin(ctx, scope)
	if err != nil {
		return nil, nil, err
	}
	defer t.Tx.Rollback(ctx)
	if err = t.requireAccountManager(); err != nil {
		return nil, nil, err
	}
	r, _, err := t.groupInactivityRule(ctx, group, false)
	if err != nil {
		return nil, nil, err
	}
	var p *AccountInactivityPreview
	if preview != 0 {
		p = &AccountInactivityPreview{InactiveDays: preview}
		if p.WouldStop, err = t.groupWouldStop(ctx, group, preview, r.EnabledAt); err != nil {
			return nil, nil, err
		}
	}
	return r, p, t.Tx.Commit(ctx)
}

// SetAccountGroupInactivity turns a group's rule on, changes its days or
// turns it off, as the next revision, with an AccountGroupInactivityChanged
// event in the same transaction. Only an active group is given a rule; a
// retired group's rule can still be turned off. Repeating the request that
// made the current revision answers it again as a replay. Account managers
// only.
func (s *Store) SetAccountGroupInactivity(ctx context.Context, scope Scope, group string, c AccountInactivityCommand) (*AccountGroupInactivityResult, error) {
	if !ValidID(group) || c.ExpectedRevision < 0 || (c.InactiveDays != nil && (*c.InactiveDays < MinInactiveDays || *c.InactiveDays > MaxInactiveDays)) {
		return nil, ErrInactivityInput
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	t, err := s.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	if err = t.requireAccountManager(); err != nil {
		return nil, err
	}
	current, state, err := t.groupInactivityRule(ctx, group, true)
	if err != nil {
		return nil, err
	}
	same := (current.InactiveDays == nil) == (c.InactiveDays == nil) && (c.InactiveDays == nil || *current.InactiveDays == *c.InactiveDays)
	if current.Revision == c.ExpectedRevision+1 && same && current.ChangedBy != nil && *current.ChangedBy == t.Actor {
		return &AccountGroupInactivityResult{Rule: *current, Replayed: true}, t.Tx.Commit(ctx)
	}
	if current.Revision != c.ExpectedRevision {
		return nil, ErrRevision
	}
	if c.InactiveDays != nil && state != "active" {
		return nil, ErrState
	}
	next := current.Revision + 1
	event, err := t.Append(ctx, "AccountGroupInactivityChanged", group, map[string]any{"group_id": group, "inactive_days": c.InactiveDays, "revision": next})
	if err != nil {
		return nil, err
	}
	if current.Revision == 0 {
		_, err = t.Tx.Exec(ctx, `INSERT INTO account_group_inactivity_policies(tenant_id,partner_id,group_id,inactive_days,enabled_at,revision,changed_by,changed_event_id)
			VALUES($1,$2,$3,$4::int,CASE WHEN $4::int IS NULL THEN NULL ELSE clock_timestamp() END,1,$5,$6)`, t.Scope.Tenant, t.Scope.Partner, group, c.InactiveDays, t.Actor, event)
	} else {
		// SET reads the old row: a rule that stays on keeps its start.
		_, err = t.Tx.Exec(ctx, `UPDATE account_group_inactivity_policies SET inactive_days=$3::int,
			enabled_at=CASE WHEN $3::int IS NULL THEN NULL WHEN inactive_days IS NOT NULL THEN enabled_at ELSE clock_timestamp() END,
			revision=$4,changed_by=$5,changed_event_id=$6 WHERE partner_id=$1 AND group_id=$2`, t.Scope.Partner, group, c.InactiveDays, next, t.Actor, event)
	}
	if err != nil {
		return nil, err
	}
	saved, _, err := t.groupInactivityRule(ctx, group, false)
	if err != nil {
		return nil, err
	}
	return &AccountGroupInactivityResult{Rule: *saved}, t.Tx.Commit(ctx)
}
