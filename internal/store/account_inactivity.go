package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// Account inactivity (migration 155): a partner's account managers may stop
// accounts nobody has used for a number of days.
//
// ELI5: each account carries a "last used" stamp, like the date on a
// library card. Signing in renews it, at most once an hour. With a rule of
// N days on, sign-in refuses an account whose stamp (or the moment the rule
// was turned on, if later) is N days old, until a manager reactivates it.
// Account managers are never stopped, so someone can always reactivate the
// rest.

// ErrInactivityInput refuses a malformed inactivity rule change.
var ErrInactivityInput = errors.New("invalid account inactivity rule")

// MinInactiveDays and MaxInactiveDays bound a rule: a week at least, so a
// typo cannot stop a partner's people overnight, and ten years at most.
const (
	MinInactiveDays = 7
	MaxInactiveDays = 3650
)

// AccountInactivity is a partner's rule. InactiveDays is nil while the rule
// is off; EnabledAt is when it was last turned on. Revision is 0 until a
// manager first sets it. Stopped counts the accounts it stops right now.
type AccountInactivity struct {
	InactiveDays   *int       `json:"inactive_days"`
	EnabledAt      *time.Time `json:"enabled_at"`
	Revision       int64      `json:"revision"`
	ChangedBy      *string    `json:"changed_by"`
	ChangedEventID *string    `json:"changed_event_id"`
	Stopped        int        `json:"stopped_accounts"`
	// StoppingSoon counts live accounts the rule will stop within
	// SoonDays unless they are used first.
	StoppingSoon int       `json:"stopping_within_7_days"`
	ObservedAt   time.Time `json:"observed_at"`
}

// AccountInactivityCommand sets or turns off the rule, naming the revision
// it replaces (0 for a partner that never had one).
type AccountInactivityCommand struct {
	InactiveDays     *int  `json:"inactive_days"`
	ExpectedRevision int64 `json:"expected_revision"`
}

type AccountInactivityResult struct {
	Rule     AccountInactivity `json:"rule"`
	Replayed bool              `json:"replayed"`
}

// AccountInactivityPreview says how many accounts a rule of InactiveDays
// would stop at once if saved now.
type AccountInactivityPreview struct {
	InactiveDays int `json:"inactive_days"`
	WouldStop    int `json:"would_stop"`
}

// AccountReactivation is the result of reactivating one account.
// Reactivated is false when the account was not stopped by the rule, so a
// retry, or a second manager doing the same, changes nothing.
type AccountReactivation struct {
	Account     Account `json:"account"`
	Reactivated bool    `json:"reactivated"`
}

// stopsAtColumn is when the partner's rule stops the credentials row read
// (NULL while the rule is off or for an account manager): the same
// expression freightctl_account_in_use compares with the clock.
const stopsAtColumn = `(SELECT GREATEST(x.enabled_at,(SELECT y.last_used_at FROM account_activity y WHERE (y.tenant_id,y.partner_id,y.actor_id)=(credentials.tenant_id,credentials.partner_id,credentials.actor_id)))+make_interval(days=>x.inactive_days)
	FROM account_inactivity_policies x WHERE (x.tenant_id,x.partner_id)=(credentials.tenant_id,credentials.partner_id) AND x.inactive_days IS NOT NULL
	 AND NOT (credentials.namespace_root='/' AND credentials.permissions @> ARRAY['admin','accounts_manage']::text[]))`

// SoonDays is how far ahead the rule counts accounts about to stop.
const SoonDays = 7

// useDueColumn reads whether the authenticating credential's stamp is over
// an hour old (or missing), for the credentials row named by c ("c." or
// "credentials.").
func useDueColumn(c string) string {
	return `coalesce((SELECT y.last_used_at<now()-interval '1 hour' FROM account_activity y WHERE (y.tenant_id,y.partner_id,y.actor_id)=(` + c + `tenant_id,` + c + `partner_id,` + c + `actor_id)),true)`
}

// renewUse stamps the account as used, in its own short transaction: the
// request's own transaction may be read-only or rolled back. It runs at
// most once an hour per account, only when the pool has a free connection,
// and gives up after two seconds. A missed stamp is renewed by the next
// sign-in, which is enough for a rule counted in days, and a missed stamp
// can only make the rule stricter, never looser.
func (s *Store) renewUse(ctx context.Context, scope Scope, actor string) {
	if st := s.Pool.Stat(); st.IdleConns() == 0 && st.TotalConns() >= st.MaxConns() {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cancel()
	tx, err := s.scopedTransaction(ctx, Scope{Tenant: scope.Tenant, Partner: scope.Partner}, pgx.TxOptions{})
	if err != nil {
		return
	}
	defer tx.Rollback(ctx)
	if _, err = tx.Exec(ctx, `SELECT set_config('freightctl.actor_id',$1,true)`, actor); err != nil {
		return
	}
	if _, err = tx.Exec(ctx, `INSERT INTO account_activity(tenant_id,partner_id,actor_id,last_used_at) VALUES($1,$2,$3,now())
		ON CONFLICT(tenant_id,partner_id,actor_id) DO UPDATE SET last_used_at=now() WHERE account_activity.last_used_at<now()-interval '1 hour'`, scope.Tenant, scope.Partner, actor); err != nil {
		return
	}
	_ = tx.Commit(ctx)
}

func (t *Transaction) inactivityRule(ctx context.Context, lock bool) (*AccountInactivity, error) {
	r := &AccountInactivity{}
	q := `SELECT inactive_days,enabled_at,revision,changed_by::text,changed_event_id::text FROM account_inactivity_policies WHERE tenant_id=$1 AND partner_id=$2`
	if lock {
		q += ` FOR UPDATE`
	}
	err := t.Tx.QueryRow(ctx, q, t.Scope.Tenant, t.Scope.Partner).Scan(&r.InactiveDays, &r.EnabledAt, &r.Revision, &r.ChangedBy, &r.ChangedEventID)
	if errors.Is(err, pgx.ErrNoRows) {
		err = nil
	}
	if err != nil {
		return nil, err
	}
	if r.InactiveDays != nil {
		if r.Stopped, err = t.wouldStop(ctx, *r.InactiveDays, r.EnabledAt); err != nil {
			return nil, err
		}
		// Stopped within the coming week, less those stopped already.
		var within int
		if within, err = t.wouldStop(ctx, *r.InactiveDays-SoonDays, r.EnabledAt); err != nil {
			return nil, err
		}
		r.StoppingSoon = within - r.Stopped
	}
	if err = t.Tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&r.ObservedAt); err != nil {
		return nil, err
	}
	// Answers give instants in UTC, whatever zone the server runs in.
	r.ObservedAt = r.ObservedAt.UTC()
	if r.EnabledAt != nil {
		enabled := r.EnabledAt.UTC()
		r.EnabledAt = &enabled
	}
	return r, nil
}

// wouldStop counts the partner's live accounts, other than account
// managers, whose stamp and the rule's start (now, for a rule being turned
// on) are both at least days old.
func (t *Transaction) wouldStop(ctx context.Context, days int, enabled *time.Time) (int, error) {
	var n int
	err := t.Tx.QueryRow(ctx, `SELECT count(*) FROM credentials c LEFT JOIN account_activity y USING(tenant_id,partner_id,actor_id)
		WHERE c.revoked_at IS NULL AND (c.expires_at IS NULL OR c.expires_at>clock_timestamp())
		 AND NOT (c.namespace_root='/' AND c.permissions @> ARRAY['admin','accounts_manage']::text[])
		 AND GREATEST(coalesce($1::timestamptz,clock_timestamp()),y.last_used_at)<=clock_timestamp()-make_interval(days=>$2::int)`, enabled, days).Scan(&n)
	return n, err
}

// AccountInactivity reads the partner's rule. With preview between the
// bounds it also says how many accounts that many days would stop at once.
// Account managers only.
func (s *Store) AccountInactivity(ctx context.Context, scope Scope, preview int) (*AccountInactivity, *AccountInactivityPreview, error) {
	if preview != 0 && (preview < MinInactiveDays || preview > MaxInactiveDays) {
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
	r, err := t.inactivityRule(ctx, false)
	if err != nil {
		return nil, nil, err
	}
	var p *AccountInactivityPreview
	if preview != 0 {
		// A rule that stays on keeps its start; a rule being turned on
		// starts now, so it stops no account at once.
		enabled := r.EnabledAt
		p = &AccountInactivityPreview{InactiveDays: preview}
		if p.WouldStop, err = t.wouldStop(ctx, preview, enabled); err != nil {
			return nil, nil, err
		}
	}
	return r, p, t.Tx.Commit(ctx)
}

// SetAccountInactivity turns the rule on, changes its days or turns it off,
// as the next revision, with an AccountInactivityChanged event in the same
// transaction. Repeating the request that made the current revision
// answers it again as a replay. Account managers only.
func (s *Store) SetAccountInactivity(ctx context.Context, scope Scope, c AccountInactivityCommand) (*AccountInactivityResult, error) {
	if c.ExpectedRevision < 0 || (c.InactiveDays != nil && (*c.InactiveDays < MinInactiveDays || *c.InactiveDays > MaxInactiveDays)) {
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
	current, err := t.inactivityRule(ctx, true)
	if err != nil {
		return nil, err
	}
	same := (current.InactiveDays == nil) == (c.InactiveDays == nil) && (c.InactiveDays == nil || *current.InactiveDays == *c.InactiveDays)
	if current.Revision == c.ExpectedRevision+1 && same && current.ChangedBy != nil && *current.ChangedBy == t.Actor {
		return &AccountInactivityResult{Rule: *current, Replayed: true}, t.Tx.Commit(ctx)
	}
	if current.Revision != c.ExpectedRevision {
		return nil, ErrRevision
	}
	next := current.Revision + 1
	event, err := t.Append(ctx, "AccountInactivityChanged", t.Scope.Partner, map[string]any{"inactive_days": c.InactiveDays, "revision": next})
	if err != nil {
		return nil, err
	}
	if current.Revision == 0 {
		_, err = t.Tx.Exec(ctx, `INSERT INTO account_inactivity_policies(tenant_id,partner_id,inactive_days,enabled_at,revision,changed_by,changed_event_id)
			VALUES($1,$2,$3::int,CASE WHEN $3::int IS NULL THEN NULL ELSE clock_timestamp() END,1,$4,$5)`, t.Scope.Tenant, t.Scope.Partner, c.InactiveDays, t.Actor, event)
	} else {
		// SET reads the old row: a rule that stays on keeps its start.
		_, err = t.Tx.Exec(ctx, `UPDATE account_inactivity_policies SET inactive_days=$3::int,
			enabled_at=CASE WHEN $3::int IS NULL THEN NULL WHEN inactive_days IS NOT NULL THEN enabled_at ELSE clock_timestamp() END,
			revision=$4,changed_by=$5,changed_event_id=$6 WHERE tenant_id=$1 AND partner_id=$2`, t.Scope.Tenant, t.Scope.Partner, c.InactiveDays, next, t.Actor, event)
	}
	if err != nil {
		return nil, err
	}
	saved, err := t.inactivityRule(ctx, false)
	if err != nil {
		return nil, err
	}
	return &AccountInactivityResult{Rule: *saved}, t.Tx.Commit(ctx)
}

// ReactivateAccount lets an account the rule stopped be used again: its
// stamp becomes now, naming the manager and an AccountReactivated event.
// The account's definition and revision do not change. An account the rule
// has not stopped is answered as it is, with Reactivated false; a revoked
// account cannot be reactivated. Account managers only.
func (s *Store) ReactivateAccount(ctx context.Context, scope Scope, id string) (*AccountReactivation, error) {
	if !ValidID(id) {
		return nil, ErrAccountInput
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
	// One reactivation at a time per account: the stamp row is locked.
	if _, err = t.Tx.Exec(ctx, `SELECT 1 FROM account_activity WHERE actor_id=$1 FOR UPDATE`, id); err != nil {
		return nil, err
	}
	now, err := t.DatabaseTime(ctx)
	if err != nil {
		return nil, err
	}
	a, d, err := t.account(ctx, id, now)
	if err != nil {
		return nil, err
	}
	if d.Revoked {
		return nil, ErrState
	}
	if !a.inactive {
		return &AccountReactivation{Account: a}, t.Tx.Commit(ctx)
	}
	event, err := t.Append(ctx, "AccountReactivated", id, map[string]any{"account_id": id})
	if err != nil {
		return nil, err
	}
	if _, err = t.Tx.Exec(ctx, `INSERT INTO account_activity(tenant_id,partner_id,actor_id,last_used_at,reactivated_by,reactivated_event_id) VALUES($1,$2,$3,now(),$4,$5)
		ON CONFLICT(tenant_id,partner_id,actor_id) DO UPDATE SET last_used_at=now(),reactivated_by=$4,reactivated_event_id=$5`, t.Scope.Tenant, t.Scope.Partner, id, t.Actor, event); err != nil {
		return nil, err
	}
	if a, _, err = t.account(ctx, id, now); err != nil {
		return nil, err
	}
	return &AccountReactivation{Account: a, Reactivated: true}, t.Tx.Commit(ctx)
}
