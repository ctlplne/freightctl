package workflow

import (
	"context"
	"errors"
	"maps"
	"math"
	"slices"
	"time"

	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/delivery"
	"github.com/ctlplne/freightctl/internal/store"
)

// DeliveryWorker sends what one account has approved, or with All what every
// account of the workspace has, as soon as it is due, and keeps trying while a
// partner's server is away.
//
// ELI5: the postmen of one office. They take what lies ready, one parcel for
// each partner in turn. One rings at a new door, and comes back later where
// nobody opened. However long one of them has to wait at a slow partner's door,
// at least one stays free for the others. The parts of one job are carried in
// their order. Where nobody is sure that a parcel was taken they look, and
// never leave a second one.
//
// Every attempt goes through the same doors as one started by hand
// (delivery.Service.Work, Service.Work): current rights, approvals, leases
// and fences decide, so several workers and people may work side by side.
type DeliveryWorker struct {
	Service *Service
	Scope   store.Scope
	// AtOnce is how many files it sends at the same time; zero means one. One
	// partner's server never gets all of them, so that a slow line leaves
	// room for the others.
	AtOnce int
	// Once gives each delivery that is due one turn and then ends Run.
	Once bool
	// All carries out what any account of the workspace has approved, each in the
	// place of its owner. Scope is then an account that may operate
	// (store/intake_operator.go).
	All bool

	// What one process remembers between rounds. Losing it costs nothing.
	under   map[string]string        // deliveries under way, and to which server
	done    chan outcome             // how they ended
	aside   map[string]pause         // deliveries that are left alone for now
	away    map[string]time.Time     // servers where nobody opened a moment ago, until then
	open    map[string]bool          // servers that took a file since the last time nobody opened
	served  []string                 // servers in the order of their last turn
	waiting store.WaitingForSomebody // how many deliveries waited last time
	counted time.Time                // when All counted them
}

// outcome is how one delivery ended that was under way.
type outcome struct {
	d      store.DueDelivery
	result *DeliveryWork
	err    error
}

// pause is how long a delivery is left alone, and how often in a row it could
// not be tried.
type pause struct {
	until   time.Time
	refused int
}

// DeliveryWork is what became of one delivery, or what the worker waits for.
type DeliveryWork struct {
	DeliveryID string     `json:"delivery_id,omitempty"`
	RunID      string     `json:"run_id,omitempty"`
	AccountID  string     `json:"account_id,omitempty"`
	State      string     `json:"state"`
	Code       string     `json:"code"`
	Attempts   int        `json:"attempts,omitempty"`
	NextAt     *time.Time `json:"next_at,omitempty"`
	Deliveries int        `json:"deliveries,omitempty"`
	Detail     string     `json:"detail,omitempty"`
}

const (
	// roundSize is how many deliveries one Round takes.
	roundSize = 20
	// awayFor keeps the worker from ringing at one closed door for every
	// delivery that goes there, while the other partners wait.
	awayFor = 10 * time.Second
	// countEvery is how often All counts what waits for somebody.
	countEvery = 30 * time.Second
	// never is longer than an uncertain outcome is looked at, and than any
	// call with Once lasts.
	never = 1000 * time.Hour
)

// Round does what is due now, at most roundSize deliveries, and says with how
// many it dealt. delivery.ErrBusy means that it stopped because every sending
// place is taken.
func (w *DeliveryWorker) Round(ctx context.Context, report func(DeliveryWork)) (int, error) {
	return w.deal(ctx, roundSize, 0, report)
}

// Run goes on until ctx ends, or with Once until each delivery that is due has
// had its turn. It pauses for poll when nothing is due, while every sending
// place is taken, and while PostgreSQL cannot be reached, which report hears as
// well.
func (w *DeliveryWorker) Run(ctx context.Context, poll time.Duration, report func(DeliveryWork)) error {
	_, err := w.deal(ctx, math.MaxInt, poll, report)
	if ctx.Err() != nil {
		return nil
	}
	return err
}

// deal gives up to most deliveries their turn, AtOnce at the same time. As soon
// as one ends it asks what comes next, so a new file waits for no other. If it
// may pause (poll is not zero) it goes on until ctx ends or, with Once, until
// nothing is due any more. It returns only when nothing is under way.
func (w *DeliveryWorker) deal(ctx context.Context, most int, poll time.Duration, report func(DeliveryWork)) (dealt int, err error) {
	if w.under == nil {
		w.under, w.done = map[string]string{}, make(chan outcome)
		w.aside, w.away, w.open = map[string]pause{}, map[string]time.Time{}, map[string]bool{}
	}
	lost := false
	var again <-chan time.Time // when to ask what is next; nil means now
	// rest says what an error means: pause, or end once nothing is under way.
	rest := func(e error) {
		switch {
		case ctx.Err() != nil:
		case errors.Is(e, delivery.ErrBusy) && poll > 0:
			again = time.After(poll)
		case store.IsDatabaseUnreachable(e) && poll > 0 && !w.Once:
			if !lost {
				report(DeliveryWork{State: "waiting", Code: "database_unavailable"})
			}
			lost, again = true, time.After(poll)
		case err == nil:
			err = e
		}
	}
	for {
		nothing := false
		if err == nil && ctx.Err() == nil && again == nil && dealt < most && len(w.under) < max(w.AtOnce, 1) {
			started, e := w.start(ctx, most-dealt, report)
			dealt += started
			switch {
			case e != nil:
				rest(e)
			case started > 0:
				lost = false
				continue // there may be room for more
			default:
				lost, nothing = false, true
			}
		}
		if len(w.under) == 0 {
			if err != nil || ctx.Err() != nil || dealt >= most || nothing && (poll == 0 || w.Once) {
				return dealt, err
			}
		}
		if nothing && poll > 0 {
			again = time.After(poll)
		}
		stopped := ctx.Done()
		if ctx.Err() != nil {
			stopped = nil // what is under way ends by itself now
		}
		if len(w.under) == 0 && again == nil {
			continue
		}
		select {
		case o := <-w.done:
			delete(w.under, o.d.ID)
			again = nil
			switch {
			case ctx.Err() != nil && o.err == nil:
				report(*o.result) // the last lines before the worker ends
			case ctx.Err() == nil && !w.settle(o, report):
				dealt--
				rest(o.err)
			}
		case <-again:
			again = nil
		case <-stopped:
		}
	}
}

// start sends the next deliveries on their way, as many as there is room for,
// and says how many.
func (w *DeliveryWorker) start(ctx context.Context, most int, report func(DeliveryWork)) (int, error) {
	due, waiting, err := w.due(ctx, min(most, max(w.AtOnce, 1)-len(w.under)))
	if err != nil {
		return 0, err
	}
	if waiting.Consent > w.waiting.Consent {
		report(DeliveryWork{State: "waiting", Code: "independent_dispatch_approval_required", Deliveries: waiting.Consent})
	}
	if waiting.Owner > w.waiting.Owner {
		report(DeliveryWork{State: "waiting", Code: "owner_access_changed", Deliveries: waiting.Owner})
	}
	w.waiting = waiting
	started := 0
	for _, d := range due {
		if !w.room(d.Server) {
			continue
		}
		w.under[d.ID] = d.Server
		w.served = append(slices.DeleteFunc(w.served, func(s string) bool { return s == d.Server }), d.Server)
		started++
		go func() {
			result, err := w.work(ctx, d)
			w.done <- outcome{d, result, err}
		}()
	}
	return started, nil
}

// room says whether one more delivery may go to a server now. Where nobody
// opened the last time, or nobody rang yet, one rings alone. After that a
// server may have all hands but one, which stays free for the others.
func (w *DeliveryWorker) room(server string) bool {
	most := max(w.AtOnce, 1)
	if server != "" {
		most = max(1, most-1)
		if !w.open[server] {
			most = 1
		}
	}
	for _, s := range w.under {
		if s == server {
			most--
		}
	}
	return most > 0
}

// settle remembers how a delivery ended, and says whether it had its turn at
// all. It had none if every sending place was taken, if PostgreSQL could not be
// reached, or if this account or its storage is no longer what it was. With All
// it may be the owner who is not: that is a matter of this delivery, and if it
// was the worker's own account, the next question says so.
func (w *DeliveryWorker) settle(o outcome, report func(DeliveryWork)) bool {
	if errors.Is(o.err, delivery.ErrBusy) || errors.Is(o.err, store.ErrUnauthorized) && !w.All || errors.Is(o.err, custody.ErrStorageIdentity) || store.IsDatabaseUnreachable(o.err) {
		return false
	}
	if o.err != nil {
		w.leave(o.d, o.err, report)
	} else {
		w.keep(o.d, o.result, report)
	}
	if w.Once {
		w.aside[o.d.ID] = pause{until: time.Now().Add(never)}
	}
	return true
}

// keep remembers what a try or a look says about the next one.
func (w *DeliveryWorker) keep(d store.DueDelivery, result *DeliveryWork, report func(DeliveryWork)) {
	now := time.Now()
	delete(w.aside, d.ID)
	if result.State == "ambiguous" && (d.State == "ambiguous" || d.State == "publishing") {
		// It looked and is no wiser. It looks again soon at first, then less
		// and less often, and says nothing until that changes.
		w.aside[d.ID] = pause{until: now.Add(min(max(now.Sub(d.ChangedAt)/4, 10*time.Second), 30*time.Minute))}
		if d.State == "ambiguous" {
			return
		}
	}
	switch {
	case result.State == "succeeded":
		w.open[d.Server] = true
	case result.State == "retry" && delivery.NotReached(result.Code):
		w.open[d.Server], w.away[d.Server] = false, now.Add(awayFor)
	}
	report(*result)
}

// leave puts a delivery aside that could not be tried, so that the others go
// on. If that is no passing thing somebody has to know, and hears it once: at
// once if an approval does not hold, and otherwise the second time in a row,
// because the first may only mean that another worker was quicker.
func (w *DeliveryWorker) leave(d store.DueDelivery, err error, report func(DeliveryWork)) {
	p := w.aside[d.ID]
	p.refused++
	said := DeliveryWork{DeliveryID: d.ID, RunID: d.RunID, AccountID: d.Owner, State: d.State}
	if errors.Is(err, store.ErrDispatchApproval) {
		if p.refused == 1 {
			said.Code = "independent_dispatch_approval_required"
			report(said)
		}
		p.refused++
	} else if p.refused == 2 {
		said.Code, said.Detail = "attempt_not_possible", err.Error()
		report(said)
	}
	wait := 5 * time.Second
	if p.refused > 1 {
		wait = time.Duration(min(p.refused-1, 5)) * time.Minute
	}
	p.until = time.Now().Add(wait)
	w.aside[d.ID] = p
}

// due asks what comes next, without what is left alone for now, and without the
// servers that have no room.
func (w *DeliveryWorker) due(ctx context.Context, most int) (due []store.DueDelivery, waiting store.WaitingForSomebody, err error) {
	w.forget()
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	t, err := w.Service.Custody.DB.Begin(ctx, w.Scope)
	if err != nil {
		return nil, waiting, err
	}
	defer t.Tx.Rollback(ctx)
	ask := store.DueQuestion{Skip: slices.Collect(maps.Keys(w.under)), Closed: slices.Collect(maps.Keys(w.away)), Served: w.served, Limit: most}
	now := time.Now()
	for id, p := range w.aside {
		if now.Before(p.until) {
			ask.Skip = append(ask.Skip, id)
		}
	}
	for _, server := range w.under {
		if !w.room(server) {
			ask.Closed = append(ask.Closed, server)
		}
	}
	if w.All {
		due, waiting, err = w.dueForAll(ctx, t, ask)
	} else {
		due, waiting.Consent, err = dueForOne(ctx, t, ask)
	}
	if err != nil {
		return nil, waiting, err
	}
	return due, waiting, t.Tx.Commit(ctx)
}

func dueForOne(ctx context.Context, t *store.Transaction, ask store.DueQuestion) ([]store.DueDelivery, int, error) {
	if t.Root != "/" {
		return nil, 0, store.ErrForbidden
	}
	for _, permission := range []string{"read", "deliver"} {
		if err := t.Require(permission); err != nil {
			return nil, 0, err
		}
	}
	waiting, err := t.DeliveriesWithoutConsent(ctx)
	if err != nil {
		return nil, 0, err
	}
	due, err := t.DueDeliveries(ctx, ask)
	return due, waiting, err
}

func (w *DeliveryWorker) dueForAll(ctx context.Context, t *store.Transaction, ask store.DueQuestion) ([]store.DueDelivery, store.WaitingForSomebody, error) {
	waiting := w.waiting
	owners, err := t.OwnersWhoSend(ctx)
	if err != nil {
		return nil, waiting, err
	}
	// Counting looks at every delivery that is due, so it is done now and then.
	if time.Since(w.counted) > countEvery {
		if waiting, err = t.WaitingForAll(ctx, owners); err != nil {
			return nil, waiting, err
		}
		w.counted = time.Now()
	}
	due, err := t.DueForAll(ctx, owners, ask)
	return due, waiting, err
}

// forget drops what no longer matters, so that the memory stays small.
func (w *DeliveryWorker) forget() {
	now := time.Now()
	maps.DeleteFunc(w.aside, func(_ string, p pause) bool { return now.Sub(p.until) > time.Hour })
	maps.DeleteFunc(w.away, func(_ string, until time.Time) bool { return !now.Before(until) })
	if few := 1000; len(w.served) > few {
		w.served = slices.Clone(w.served[len(w.served)-few:])
	}
}

func (w *DeliveryWorker) work(ctx context.Context, d store.DueDelivery) (*DeliveryWork, error) {
	sender := &delivery.Service{Custody: w.Service.Custody}
	scope := w.Scope
	scope.WorkOwner = d.Owner
	key := "delivery-worker:" + d.RunID + ":" + d.StepID
	var err error
	if d.State == "ambiguous" || d.State == "publishing" {
		err = w.look(ctx, scope, sender, d)
	} else if d.RunID != "" {
		_, err = w.Service.Work(ctx, scope, d.RunID, key)
	} else {
		_, err = sender.Work(ctx, scope, d.ID)
	}
	if err != nil && ctx.Err() == nil {
		return nil, err
	}
	// Even if the worker is stopped right now, somebody wants to know what
	// became of the delivery.
	after, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	now, unknown := sender.Status(after, scope, d.ID)
	if err != nil && (unknown != nil || delivery.Code(now) != "attempt_interrupted") {
		return nil, err
	}
	if unknown != nil {
		return nil, unknown
	}
	if now.State == "succeeded" && d.State == "ambiguous" && d.RunID != "" {
		if _, err = w.Service.RefreshRun(after, scope, d.RunID, key+":settled"); err != nil {
			return nil, err
		}
	}
	result := &DeliveryWork{DeliveryID: d.ID, RunID: d.RunID, AccountID: d.Owner, State: now.State, Code: delivery.Code(now), Attempts: now.Attempts}
	if now.State == "retry" {
		at := now.NextAt.UTC()
		result.NextAt = &at
	}
	return result, nil
}

// look settles an uncertain outcome if the receiver shows the exact file. It
// reads and never sends. That needs the right to manage connections; without
// it the worker can still record that a publication lost its worker.
func (w *DeliveryWorker) look(ctx context.Context, scope store.Scope, sender *delivery.Service, d store.DueDelivery) error {
	_, err := sender.Reconcile(ctx, scope, d.ID)
	if errors.Is(err, store.ErrForbidden) && d.State == "publishing" {
		_, err = sender.Work(ctx, scope, d.ID)
	}
	return err
}
