package store

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

// DueDelivery is a delivery that something can be done for now: it may be sent, or its uncertain outcome may be looked at.
type DueDelivery struct {
	ID string
	// RunID and StepID name the workflow run it belongs to, if any.
	RunID, StepID string
	State         string
	// Server is where it goes, or "" if the partner fetches it.
	Server string
	// ChangedAt is when it came into this state.
	ChangedAt time.Time
	// Owner is the account that approved it, where an operator asks for all.
	Owner string
}

// DueQuestion is what a worker knows when it asks what comes next.
type DueQuestion struct {
	// Skip and Closed are deliveries and servers to leave out for now.
	Skip, Closed []string
	// Served are servers in the order in which they had their turn. The one
	// that had it last comes last; those that are not here come first.
	Served []string
	Limit  int
}

// uncertainFor is how long an uncertain outcome is looked at without being
// asked. After that somebody has to talk to the partner.
const uncertainFor = 24 * time.Hour

// Deliveries made under an earlier grant are left out, like everywhere else.
const ownDelivery = ` i.actor_id=$1 AND i.definition->>'authority_revision'=$2::bigint::text AND i.definition->>'namespace_root'=$3 `

// In a line, in the words of the index delivery_intents_due.
const inLine = ` i.state IN ('queued','retry','staging','publishing') `

// Approved deliveries whose time has come, and those whose worker disappeared.
const dueDelivery = inLine + `AND i.next_at<=statement_timestamp() AND (i.state IN ('queued','retry') OR i.lease_until<=statement_timestamp()) `

// Whether nobody else has to agree first, or somebody has agreed. The attempt
// itself asks more precisely, whether that consent still holds.
const agreedDelivery = ` (coalesce(i.definition->'dispatch_approval_policy'->>'mode','author')<>'independent' OR EXISTS(
	SELECT 1 FROM outbound_dispatch_reviews v WHERE (v.tenant_id,v.partner_id,v.delivery_id)=(i.tenant_id,i.partner_id,i.delivery_id) AND v.state='approved')) `

// Within a workflow run it is this step's turn.
const itsTurn = ` (s.run_id IS NULL OR EXISTS(SELECT 1 FROM workflow_runs r WHERE (r.tenant_id,r.partner_id,r.run_id)=(s.tenant_id,s.partner_id,s.run_id) AND r.state NOT IN ('succeeded','cancelled','kept_local'))
	AND NOT EXISTS(SELECT 1 FROM workflow_steps b JOIN delivery_intents j ON (j.tenant_id,j.partner_id,j.delivery_id)=(b.tenant_id,b.partner_id,b.delivery_id)
	 WHERE (b.tenant_id,b.partner_id,b.run_id)=(s.tenant_id,s.partner_id,s.run_id) AND b.ordinal<s.ordinal AND j.state<>'succeeded')) `

const itsStep = ` LEFT JOIN workflow_steps s ON (s.tenant_id,s.partner_id,s.delivery_id)=(i.tenant_id,i.partner_id,i.delivery_id) `

const workOn = `SELECT i.tenant_id,i.partner_id,i.delivery_id,s.run_id,s.step_id,i.state,i.server,i.next_at,i.changed_event_id FROM delivery_intents i`

// DueDeliveries lists what a delivery worker of this account can do next: send
// what is due, and look at uncertain outcomes of the last day where that is
// possible (AS2 has no question for it).
//
// Each server has its line, and the lines take turns: first the delivery that
// has waited longest for each server, then the second for each. So a partner
// with a thousand files does not hold up the others. Sending and looking take
// turns in the same way.
func (t *Transaction) DueDeliveries(ctx context.Context, ask DueQuestion) ([]DueDelivery, error) {
	// PostgreSQL cannot know how long a line is. It would rather fetch and
	// sort a whole one than walk along the index and stop after its head.
	if _, err := t.Tx.Exec(ctx, `SELECT set_config('enable_bitmapscan','off',true),set_config('enable_sort','off',true)`); err != nil {
		return nil, err
	}
	rows, err := t.Tx.Query(ctx, `WITH RECURSIVE servers(server) AS (
		 (SELECT i.server FROM delivery_intents i WHERE i.actor_id=$1 AND`+inLine+`ORDER BY i.server LIMIT 1)
		 UNION ALL SELECT (SELECT i.server FROM delivery_intents i WHERE i.actor_id=$1 AND`+inLine+`AND i.server>v.server ORDER BY i.server LIMIT 1) FROM servers v WHERE v.server IS NOT NULL
		), ready AS (
		 SELECT head.* FROM servers v CROSS JOIN LATERAL (`+workOn+itsStep+`
		  WHERE i.server=v.server AND`+dueDelivery+`AND`+ownDelivery+`AND i.delivery_id<>ALL($4::uuid[]) AND (i.state='publishing' OR`+agreedDelivery+`) AND`+itsTurn+`
		  ORDER BY i.next_at,i.delivery_id LIMIT $6) head
		 WHERE v.server<>ALL($5::text[])
		 UNION ALL `+workOn+` JOIN events e ON (e.tenant_id,e.partner_id,e.event_id)=(i.tenant_id,i.partner_id,i.changed_event_id)`+itsStep+`
		 WHERE i.state='ambiguous' AND NOT i.definition ? 'as2' AND e.happened_at>statement_timestamp()-make_interval(secs=>$7) AND`+ownDelivery+`AND i.delivery_id<>ALL($4::uuid[]) AND i.server<>ALL($5::text[]) AND`+itsTurn+`
		), turns AS (
		 SELECT *,row_number() OVER (PARTITION BY server,state='ambiguous' ORDER BY next_at,delivery_id) AS turn,coalesce(array_position($8::text[],server),0) AS served
		 FROM ready ORDER BY turn,served,next_at,delivery_id LIMIT $6)
		SELECT q.delivery_id::text,coalesce(q.run_id::text,''),coalesce(q.step_id,''),q.state,q.server,e.happened_at
		FROM turns q JOIN events e ON (e.tenant_id,e.partner_id,e.event_id)=(q.tenant_id,q.partner_id,q.changed_event_id) ORDER BY q.turn,q.served,q.next_at,q.delivery_id`,
		t.Actor, t.AuthorityRevision, t.Root, listed(ask.Skip), listed(ask.Closed), ask.Limit, uncertainFor.Seconds(), listed(ask.Served))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	due := []DueDelivery{}
	for rows.Next() {
		var d DueDelivery
		if err = rows.Scan(&d.ID, &d.RunID, &d.StepID, &d.State, &d.Server, &d.ChangedAt); err != nil {
			return nil, err
		}
		due = append(due, d)
	}
	return due, rows.Err()
}

// DeliveriesWithoutConsent counts the caller's own deliveries that are due and
// only wait for a second person's approval. Where nobody ever asked for a
// second person it need not count.
func (t *Transaction) DeliveriesWithoutConsent(ctx context.Context) (n int, err error) {
	err = t.Tx.QueryRow(ctx, `SELECT CASE WHEN EXISTS(SELECT 1 FROM outbound_dispatch_policies WHERE mode='independent')
		THEN (SELECT count(*) FROM delivery_intents i WHERE`+dueDelivery+`AND i.state<>'publishing' AND`+ownDelivery+`AND NOT`+agreedDelivery+`) ELSE 0 END`,
		t.Actor, t.AuthorityRevision, t.Root).Scan(&n)
	return n, err
}

// listed is never NULL, which would leave out every row.
func listed(names []string) []string {
	if names == nil {
		return []string{}
	}
	return names
}

// WaitingForSomebody counts deliveries that are due and that no worker carries
// for now: those that still need a second person, and those whose owner may no
// longer send, or has other rights than when it was approved.
type WaitingForSomebody struct{ Consent, Owner int }

// Owners are the accounts for which an operator may carry something out now, by
// the same rule as actForOwner, as three lists that PostgreSQL's functions of
// migrations 212 and 214 take: their IDs, their authority and whether each may run
// workflows.
type Owners struct {
	id        []string
	authority []int64
	mayRun    []bool
}

// OwnersWhoSend are those whose deliveries may be sent.
func (t *Transaction) OwnersWhoSend(ctx context.Context) (*Owners, error) {
	return t.owners(ctx, `c.namespace_root='/' AND c.permissions @> ARRAY['read','deliver']::text[]`)
}

// OwnersWhoPlan are those whose calendars may be followed.
func (t *Transaction) OwnersWhoPlan(ctx context.Context) (*Owners, error) {
	return t.owners(ctx, `c.permissions @> ARRAY['read','workflow_execute']::text[]`)
}

func (t *Transaction) owners(ctx context.Context, who string) (*Owners, error) {
	if !t.Operates() {
		return nil, ErrForbidden
	}
	o := &Owners{id: []string{}, authority: []int64{}, mayRun: []bool{}}
	rows, err := t.Tx.Query(ctx, `SELECT c.actor_id::text,c.authority_revision,'workflow_execute'=ANY(c.permissions) FROM credentials c
		WHERE `+who+` AND c.revoked_at IS NULL
		 AND (c.expires_at IS NULL OR c.expires_at>clock_timestamp() OR freightctl_links_until(c.tenant_id,c.partner_id,c.signed_in_at)>clock_timestamp())
		 AND freightctl_account_in_use(c.tenant_id,c.partner_id,c.actor_id)`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		var authority int64
		var mayRun bool
		if err = rows.Scan(&id, &authority, &mayRun); err != nil {
			return nil, err
		}
		o.id, o.authority, o.mayRun = append(o.id, id), append(o.authority, authority), append(o.mayRun, mayRun)
	}
	return o, rows.Err()
}

// DueForAll is DueDeliveries for the deliveries of all owners. The caller hears
// which delivery is next, whose it is and where it goes, and nothing else of it.
func (t *Transaction) DueForAll(ctx context.Context, owners *Owners, ask DueQuestion) ([]DueDelivery, error) {
	if err := t.drainReaderSafe(ctx); err != nil {
		return nil, err
	}
	rows, err := t.Tx.Query(ctx, `SELECT delivery_id::text,owner_id::text,coalesce(run_id::text,''),coalesce(step_id,''),state,server,changed_at FROM freightctl_deliveries_due($1::uuid[],$2,$3,$4::uuid[],$5,$6,$7,$8)`,
		owners.id, owners.authority, owners.mayRun, listed(ask.Skip), listed(ask.Closed), listed(ask.Served), ask.Limit, uncertainFor.Seconds())
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (d DueDelivery, err error) {
		err = row.Scan(&d.ID, &d.Owner, &d.RunID, &d.StepID, &d.State, &d.Server, &d.ChangedAt)
		return d, err
	})
}

// WaitingForAll counts what waits for somebody.
func (t *Transaction) WaitingForAll(ctx context.Context, owners *Owners) (w WaitingForSomebody, err error) {
	err = t.Tx.QueryRow(ctx, `SELECT consent,access FROM freightctl_deliveries_waiting($1::uuid[],$2)`, owners.id, owners.authority).Scan(&w.Consent, &w.Owner)
	return w, err
}

// drainReaderSafe asks whether the reader that may look at everybody's work is
// still the isolated role that owns only its own few functions.
func (t *Transaction) drainReaderSafe(ctx context.Context) error {
	var safe bool
	err := t.Tx.QueryRow(ctx, `SELECT freightctl_drain_reader_safe()`).Scan(&safe)
	if err == nil && !safe {
		err = ErrIsolation
	}
	return err
}

// DueCalendar is one thing that a schedule, a collection or a run asks for now.
type DueCalendar struct {
	// Kind is start (a schedule whose time has come), look or admit (an arrival),
	// fetch or route (a collection), or run (a run that goes on without a transfer).
	Kind, ID string
	// Version is that of the schedule, for start.
	Version int
	Owner   string
}

// CalendarsDue lists what the calendars of these owners ask for, at most so many
// of each kind.
func (t *Transaction) CalendarsDue(ctx context.Context, owners *Owners, skip []string, most int) ([]DueCalendar, error) {
	if err := t.drainReaderSafe(ctx); err != nil {
		return nil, err
	}
	rows, err := t.Tx.Query(ctx, `SELECT kind,id::text,version,owner_id::text FROM freightctl_calendars_due($1::uuid[],$2,$3::uuid[],$4)`, owners.id, owners.authority, listed(skip), most)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[DueCalendar])
}

// OpenRuns looks at the next open runs after beyond, in the order of their IDs, and
// says which of them go on without a transfer. last is where the next question goes
// on, or empty if there was none.
func (t *Transaction) OpenRuns(ctx context.Context, owners *Owners, beyond string, most int) (runs []DueCalendar, last string, err error) {
	if err = t.drainReaderSafe(ctx); err != nil {
		return nil, "", err
	}
	if beyond == "" {
		beyond = "00000000-0000-0000-0000-000000000000"
	}
	rows, err := t.Tx.Query(ctx, `SELECT id::text,owner_id::text,goes_on FROM freightctl_runs_open($1::uuid[],$2,$3::uuid,$4)`, owners.id, owners.authority, beyond, most)
	if err != nil {
		return nil, "", err
	}
	var id, owner string
	var goesOn bool
	_, err = pgx.ForEachRow(rows, []any{&id, &owner, &goesOn}, func() error {
		if last = id; goesOn {
			runs = append(runs, DueCalendar{Kind: "run", ID: id, Owner: owner})
		}
		return nil
	})
	return runs, last, err
}
