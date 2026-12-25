package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// Link grace (migration 206): how long what a person hands out keeps
// working after their latest sign-in through an identity provider.
//
// ELI5: a share link, a package, a secure form, a guest invitation and a
// guest all borrow their creator's authority. Such a person's credential is
// good for minutes, so without a rule what they hand out stops with it, like
// a cloakroom that closes whenever its attendant goes to lunch. With a rule
// of N days it stays open until N days after the attendant was last there.
// It closes at once when the account is revoked, rotated or changed.

// ErrLinkGraceInput refuses a malformed link rule change.
var ErrLinkGraceInput = errors.New("invalid link rule")

// MinLinkGraceDays and MaxLinkGraceDays bound the rule.
const (
	MinLinkGraceDays = 1
	MaxLinkGraceDays = 90
)

// LinkGrace is a partner's rule. GraceDays is nil while it is off; Revision
// is 0 until a manager first sets it.
type LinkGrace struct {
	GraceDays      *int      `json:"grace_days"`
	Revision       int64     `json:"revision"`
	ChangedBy      *string   `json:"changed_by"`
	ChangedEventID *string   `json:"changed_event_id"`
	ObservedAt     time.Time `json:"observed_at"`
}

// LinkGraceCommand sets or turns off the rule, naming the revision it
// replaces (0 for a partner that never had one).
type LinkGraceCommand struct {
	GraceDays        *int  `json:"grace_days"`
	ExpectedRevision int64 `json:"expected_revision"`
}

type LinkGraceResult struct {
	Rule     LinkGrace `json:"rule"`
	Replayed bool      `json:"replayed"`
}

// byLinkRule marks a transaction in which the rule also answers for the owner
// of a workflow (migration 206): one opened through a link, or by an intake
// operator in the owner's place. Everything else, a schedule for example,
// still needs an owner whose sign-in is good.
const byLinkRule = `SELECT set_config('freightctl.by_link_rule','on',true)`

func (t *Transaction) linkGrace(ctx context.Context, lock bool) (*LinkGrace, error) {
	r := &LinkGrace{}
	q := `SELECT grace_days,revision,changed_by::text,changed_event_id::text FROM link_grace_policies WHERE tenant_id=$1 AND partner_id=$2`
	if lock {
		q += ` FOR UPDATE`
	}
	err := t.Tx.QueryRow(ctx, q, t.Scope.Tenant, t.Scope.Partner).Scan(&r.GraceDays, &r.Revision, &r.ChangedBy, &r.ChangedEventID)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}
	now, err := t.DatabaseTime(ctx)
	r.ObservedAt = now.UTC()
	return r, err
}

// LinkGrace reads the partner's rule. Any of its accounts may: it says how
// long the links they make will work.
func (s *Store) LinkGrace(ctx context.Context, scope Scope) (*LinkGrace, error) {
	t, err := s.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	r, err := t.linkGrace(ctx, false)
	if err != nil {
		return nil, err
	}
	return r, t.Tx.Commit(ctx)
}

// SetLinkGrace turns the rule on, changes its days or turns it off, as the
// next revision, with a LinkGraceChanged event in the same transaction. It
// counts at once, also for links that exist already. Repeating the request
// that made the current revision answers it again as a replay. Account
// managers only.
func (s *Store) SetLinkGrace(ctx context.Context, scope Scope, c LinkGraceCommand) (*LinkGraceResult, error) {
	if c.ExpectedRevision < 0 || (c.GraceDays != nil && (*c.GraceDays < MinLinkGraceDays || *c.GraceDays > MaxLinkGraceDays)) {
		return nil, ErrLinkGraceInput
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
	// Two managers setting the first rule at once: there is no row to lock.
	if _, err = t.Tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, t.Scope.Tenant+":"+t.Scope.Partner+":link-grace"); err != nil {
		return nil, err
	}
	current, err := t.linkGrace(ctx, true)
	if err != nil {
		return nil, err
	}
	same := (current.GraceDays == nil) == (c.GraceDays == nil) && (c.GraceDays == nil || *current.GraceDays == *c.GraceDays)
	if current.Revision == c.ExpectedRevision+1 && same && current.ChangedBy != nil && *current.ChangedBy == t.Actor {
		return &LinkGraceResult{Rule: *current, Replayed: true}, t.Tx.Commit(ctx)
	}
	if current.Revision != c.ExpectedRevision {
		return nil, ErrRevision
	}
	next := current.Revision + 1
	event, err := t.Append(ctx, "LinkGraceChanged", t.Scope.Partner, map[string]any{"grace_days": c.GraceDays, "revision": next})
	if err != nil {
		return nil, err
	}
	change := `UPDATE link_grace_policies SET grace_days=$3,revision=$4,changed_by=$5,changed_event_id=$6 WHERE tenant_id=$1 AND partner_id=$2`
	if current.Revision == 0 {
		change = `INSERT INTO link_grace_policies(tenant_id,partner_id,grace_days,revision,changed_by,changed_event_id) VALUES($1,$2,$3,$4,$5,$6)`
	}
	if _, err = t.Tx.Exec(ctx, change, t.Scope.Tenant, t.Scope.Partner, c.GraceDays, next, t.Actor, event); err != nil {
		return nil, err
	}
	saved, err := t.linkGrace(ctx, false)
	if err != nil {
		return nil, err
	}
	return &LinkGraceResult{Rule: *saved}, t.Tx.Commit(ctx)
}
