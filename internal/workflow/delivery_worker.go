package workflow

import (
	"context"
	"errors"
	"maps"
	"slices"
	"time"

	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/delivery"
	"github.com/ctlplne/freightctl/internal/store"
)

// DeliveryWorker sends what one account has approved as soon as it is due,
// and keeps trying while a partner's server is away.
//
// ELI5: the postman of one office. He goes round again and again and takes
// what lies ready, one parcel for each partner in turn. He rings once at each
// door and comes back later where nobody opened. The parts of one job he
// carries in their order. Where he is not sure that a parcel was taken he
// looks, and never leaves a second one.
//
// Every attempt goes through the same doors as one started by hand
// (delivery.Service.Work, Service.Work): current rights, approvals, leases
// and fences decide, so several workers and people may work side by side.
type DeliveryWorker struct {
	Service *Service
	Scope   store.Scope
	// Once gives each delivery that is due one turn and then ends Run.
	Once bool

	// What one process remembers between rounds. Losing it costs nothing.
	aside   map[string]pause     // deliveries that are left alone for now
	away    map[string]time.Time // servers where nobody opened a moment ago, until then
	waiting int                  // how many deliveries waited for a second person last time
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
	State      string     `json:"state"`
	Code       string     `json:"code"`
	Attempts   int        `json:"attempts,omitempty"`
	NextAt     *time.Time `json:"next_at,omitempty"`
	Deliveries int        `json:"deliveries,omitempty"`
	Detail     string     `json:"detail,omitempty"`
}

const (
	// roundSize is how many deliveries one round takes. A new file for another
	// partner waits for the next round, so it is small.
	roundSize = 20
	// awayFor keeps the worker from ringing at one closed door for every
	// delivery that goes there, while the other partners wait.
	awayFor = 10 * time.Second
	// never is longer than an uncertain outcome is looked at, and than any
	// call with Once lasts.
	never = 1000 * time.Hour
)

// Round does what is due now, at most roundSize deliveries, and says with how
// many it dealt. delivery.ErrBusy means that it stopped because every sending
// place is taken.
func (w *DeliveryWorker) Round(ctx context.Context, report func(DeliveryWork)) (int, error) {
	w.forget()
	due, waiting, err := w.due(ctx)
	if err != nil {
		return 0, err
	}
	if waiting > w.waiting {
		report(DeliveryWork{State: "waiting", Code: "independent_dispatch_approval_required", Deliveries: waiting})
	}
	w.waiting = waiting
	dealt := 0
	for _, d := range due {
		if ctx.Err() != nil {
			return dealt, nil
		}
		if time.Now().Before(w.away[d.Server]) {
			continue
		}
		result, err := w.work(ctx, d)
		if ctx.Err() != nil {
			return dealt, nil
		}
		if errors.Is(err, delivery.ErrBusy) || errors.Is(err, store.ErrUnauthorized) || errors.Is(err, custody.ErrStorageIdentity) || store.IsDatabaseUnreachable(err) {
			return dealt, err
		}
		dealt++
		if err != nil {
			w.leave(d, err, report)
		} else {
			w.keep(d, result, report)
		}
		if w.Once {
			w.aside[d.ID] = pause{until: time.Now().Add(never)}
		}
	}
	return dealt, nil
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
	if result.State == "retry" && delivery.NotReached(result.Code) {
		w.away[d.Server] = now.Add(awayFor)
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
	said := DeliveryWork{DeliveryID: d.ID, RunID: d.RunID, State: d.State}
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

// Run goes round until ctx ends, or with Once until each delivery that is due
// has had its turn. It pauses for poll when nothing was due, while every
// sending place is taken, and while PostgreSQL cannot be reached, which report
// hears as well.
func (w *DeliveryWorker) Run(ctx context.Context, poll time.Duration, report func(DeliveryWork)) error {
	lost := false
	for {
		dealt, err := w.Round(ctx, report)
		switch {
		case ctx.Err() != nil:
			return nil
		case store.IsDatabaseUnreachable(err) && !w.Once:
			if !lost {
				report(DeliveryWork{State: "waiting", Code: "database_unavailable"})
			}
			lost = true
		case errors.Is(err, delivery.ErrBusy):
			lost = false
		case err != nil:
			return err
		default:
			lost = false
			if dealt > 0 {
				continue
			}
			if w.Once {
				return nil
			}
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(poll):
		}
	}
}

// due asks what comes next, without what is left alone for now.
func (w *DeliveryWorker) due(ctx context.Context) ([]store.DueDelivery, int, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	t, err := w.Service.Custody.DB.Begin(ctx, w.Scope)
	if err != nil {
		return nil, 0, err
	}
	defer t.Tx.Rollback(ctx)
	if t.Root != "/" {
		return nil, 0, store.ErrForbidden
	}
	for _, permission := range []string{"read", "deliver"} {
		if err = t.Require(permission); err != nil {
			return nil, 0, err
		}
	}
	waiting, err := t.DeliveriesWithoutConsent(ctx)
	if err != nil {
		return nil, 0, err
	}
	skip, now := []string{}, time.Now()
	for id, p := range w.aside {
		if now.Before(p.until) {
			skip = append(skip, id)
		}
	}
	due, err := t.DueDeliveries(ctx, skip, slices.Collect(maps.Keys(w.away)), roundSize)
	if err != nil {
		return nil, 0, err
	}
	return due, waiting, t.Tx.Commit(ctx)
}

// forget drops what no longer matters, so that the memory stays small.
func (w *DeliveryWorker) forget() {
	now := time.Now()
	if w.aside == nil {
		w.aside, w.away = map[string]pause{}, map[string]time.Time{}
	}
	maps.DeleteFunc(w.aside, func(_ string, p pause) bool { return now.Sub(p.until) > time.Hour })
	maps.DeleteFunc(w.away, func(_ string, until time.Time) bool { return !now.Before(until) })
}

func (w *DeliveryWorker) work(ctx context.Context, d store.DueDelivery) (*DeliveryWork, error) {
	sender := &delivery.Service{Custody: w.Service.Custody}
	key := "delivery-worker:" + d.RunID + ":" + d.StepID
	var err error
	if d.State == "ambiguous" || d.State == "publishing" {
		err = w.look(ctx, sender, d)
	} else if d.RunID != "" {
		_, err = w.Service.Work(ctx, w.Scope, d.RunID, key)
	} else {
		_, err = sender.Work(ctx, w.Scope, d.ID)
	}
	if err != nil {
		return nil, err
	}
	now, err := sender.Status(ctx, w.Scope, d.ID)
	if err != nil {
		return nil, err
	}
	if now.State == "succeeded" && d.State == "ambiguous" && d.RunID != "" {
		if _, err = w.Service.RefreshRun(ctx, w.Scope, d.RunID, key+":settled"); err != nil {
			return nil, err
		}
	}
	result := &DeliveryWork{DeliveryID: d.ID, RunID: d.RunID, State: now.State, Code: delivery.Code(now), Attempts: now.Attempts}
	if now.State == "retry" {
		at := now.NextAt.UTC()
		result.NextAt = &at
	}
	return result, nil
}

// look settles an uncertain outcome if the receiver shows the exact file. It
// reads and never sends. That needs the right to manage connections; without
// it the worker can still record that a publication lost its worker.
func (w *DeliveryWorker) look(ctx context.Context, sender *delivery.Service, d store.DueDelivery) error {
	_, err := sender.Reconcile(ctx, w.Scope, d.ID)
	if errors.Is(err, store.ErrForbidden) && d.State == "publishing" {
		_, err = sender.Work(ctx, w.Scope, d.ID)
	}
	return err
}
