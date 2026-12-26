package workflow

import (
	"context"
	"encoding/json"
	"maps"
	"slices"
	"strconv"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
)

// CalendarWorker does, for every account of a workspace, what schedules and
// collections ask for: it starts what is due, looks for what partners announce,
// fetches it into the workspace and starts the runs that send it on. The
// DeliveryWorker does the sending.
//
// ELI5: the postman's colleague with everybody's diary. She sees whose appointment
// is next, looks whether the partner has put something out, and fetches it. While
// she waits at a slow partner's door, a colleague goes on with the diary.
//
// Everything goes through the same doors as when its owner does it by hand, in
// the owner's place (store/intake_operator.go): current rights, approvals, leases
// and fences decide, so several workers and people may work side by side.
type CalendarWorker struct {
	Service *Service
	// Scope is an account that may operate.
	Scope store.Scope
	// Fetches is how many collections run at the same time; zero means one.
	Fetches int
	// Once does what is due, and what follows from it, and then ends Run.
	Once bool

	// What one process remembers. Losing it costs nothing.
	under map[string]string // what is under way, and its kind
	done  chan fetched
	aside map[string]pause // what is left alone for now
	// Open runs are looked at page by page: those of the present page that go on,
	// and where the next page begins.
	runs   []store.DueCalendar
	beyond string
}

// fetched is how one thing ended that was under way.
type fetched struct {
	d      store.DueCalendar
	said   CalendarWork
	moved  bool
	failed error
}

// CalendarWork is what became of one thing, or what the worker waits for.
type CalendarWork struct {
	AccountID    string   `json:"account_id,omitempty"`
	ScheduleID   string   `json:"schedule_id,omitempty"`
	OccurrenceID string   `json:"occurrence_id,omitempty"`
	CollectionID string   `json:"collection_id,omitempty"`
	RunID        string   `json:"run_id,omitempty"`
	RunIDs       []string `json:"run_ids,omitempty"`
	State        string   `json:"state"`
	Code         string   `json:"code"`
	Detail       string   `json:"detail,omitempty"`
}

// LooksAtOnce is how many sources a CalendarWorker looks at at the same time.
const LooksAtOnce = 2

// hands are how many of a kind may be under way: looking at sources and fetching
// from them take time, and everything else only asks PostgreSQL.
func (w *CalendarWorker) hands(kind string) (group string, most int) {
	switch kind {
	case "fetch":
		return kind, max(w.Fetches, 1)
	case "look":
		return kind, LooksAtOnce
	}
	return "diary", 1
}

func (w *CalendarWorker) room(kind string) bool {
	group, most := w.hands(kind)
	for _, k := range w.under {
		if other, _ := w.hands(k); other == group {
			most--
		}
	}
	return most > 0
}

// Run goes on until ctx ends, or with Once until nothing is due any more. It asks
// again after poll, or as soon as something ends.
func (w *CalendarWorker) Run(ctx context.Context, poll time.Duration, report func(CalendarWork)) error {
	if w.under == nil {
		w.under, w.done, w.aside = map[string]string{}, make(chan fetched), map[string]pause{}
	}
	var end error
	lost := false
	for {
		started := 0
		if ctx.Err() == nil && end == nil {
			var err error
			started, err = w.start(ctx)
			switch {
			case err == nil:
				lost = false
			case ctx.Err() != nil:
			case store.IsDatabaseUnreachable(err) && !w.Once:
				if !lost {
					report(CalendarWork{State: "waiting", Code: "database_unavailable"})
				}
				lost = true
			default:
				end = err
			}
		}
		if len(w.under) == 0 {
			if ctx.Err() != nil {
				return nil
			}
			if end != nil || w.Once && started == 0 {
				return end
			}
		}
		again, stopped := time.NewTimer(poll), ctx.Done()
		if ctx.Err() != nil {
			stopped = nil // what is under way ends by itself now
		}
		select {
		case o := <-w.done:
			delete(w.under, o.d.ID)
			w.settle(ctx, o, report)
		case <-again.C:
		case <-stopped:
		}
		again.Stop()
	}
}

// start sets out for what is due, as far as there are hands for it.
func (w *CalendarWorker) start(ctx context.Context) (int, error) {
	due, err := w.due(ctx)
	if err != nil {
		return 0, err
	}
	started := 0
	for _, d := range due {
		if !w.room(d.Kind) {
			continue
		}
		w.under[d.ID] = d.Kind
		w.runs = slices.DeleteFunc(w.runs, func(r store.DueCalendar) bool { return r.ID == d.ID })
		started++
		go func() {
			said, moved, err := w.work(ctx, d)
			said.AccountID = d.Owner
			w.done <- fetched{d, said, moved, err}
		}()
	}
	return started, nil
}

func (w *CalendarWorker) due(ctx context.Context) ([]store.DueCalendar, error) {
	now := time.Now()
	maps.DeleteFunc(w.aside, func(_ string, p pause) bool { return now.Sub(p.until) > time.Hour })
	skip := slices.Collect(maps.Keys(w.under))
	for id, p := range w.aside {
		if now.Before(p.until) {
			skip = append(skip, id)
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	t, err := w.Service.Custody.DB.Begin(ctx, w.Scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	owners, err := t.OwnersWhoPlan(ctx)
	if err != nil {
		return nil, err
	}
	due, err := t.CalendarsDue(ctx, owners, skip, roundSize)
	if err == nil {
		err = w.openRuns(ctx, t, owners, skip)
	}
	if err != nil {
		return nil, err
	}
	// Runs have time, and what a calendar asks for has not.
	return append(due, w.runs...), t.Tx.Commit(ctx)
}

// runPage is how many open runs one question looks at.
const runPage = 200

// openRuns finds the next runs that go on without a transfer. Each question looks at
// one page of the open runs, and the next one at the page after it. So thousands
// that wait for a partner cost no more than a few. With Once it looks at all.
func (w *CalendarWorker) openRuns(ctx context.Context, t *store.Transaction, owners *store.Owners, skip []string) error {
	for len(w.runs) == 0 {
		first := w.beyond == ""
		runs, last, err := t.OpenRuns(ctx, owners, w.beyond, runPage)
		if err != nil {
			return err
		}
		w.beyond, w.runs = last, slices.DeleteFunc(runs, func(r store.DueCalendar) bool { return slices.Contains(skip, r.ID) })
		if last == "" && (first || w.Once) || last != "" && !w.Once {
			return nil
		}
	}
	return nil
}

// settle says what happened, and leaves alone for a while what did not move or
// could not be done, so that the others go on. If that is no passing thing somebody
// has to know, and hears it the second time in a row, or at once if there is no
// second time.
func (w *CalendarWorker) settle(ctx context.Context, o fetched, report func(CalendarWork)) {
	if ctx.Err() != nil && o.failed != nil || store.IsDatabaseUnreachable(o.failed) {
		return // the next question says the same
	}
	if o.moved && o.failed == nil {
		delete(w.aside, o.d.ID)
		if o.said.State != "" {
			report(o.said)
		}
		return
	}
	p := w.aside[o.d.ID]
	p.refused++
	if p.refused == 2 || w.Once {
		if o.failed != nil {
			o.said.State, o.said.Code, o.said.Detail = "waiting", "not_possible_now", o.failed.Error()
		}
		report(o.said)
	}
	p.until = time.Now().Add(min(5*time.Second<<min(p.refused-1, 6), 5*time.Minute))
	if w.Once {
		p.until = time.Now().Add(never)
	}
	w.aside[o.d.ID] = p
}

// work does one thing in the place of its owner, and says whether it moved. An
// answer that PostgreSQL has given before moves nothing.
func (w *CalendarWorker) work(ctx context.Context, d store.DueCalendar) (said CalendarWork, moved bool, err error) {
	s, scope := w.Service, w.Scope
	scope.WorkOwner, scope.WorkFetches = d.Owner, true
	said.State = "waiting"
	switch d.Kind {
	case "start":
		said.ScheduleID, said.Code = d.ID, "schedule_policy_or_capacity"
		ready, err := s.ScheduleReady(ctx, scope, d.ID, d.Version)
		if err != nil || !ready {
			return said, false, err
		}
		r, err := s.TickSchedule(ctx, scope, d.ID, d.Version, "schedule-tick:"+secure.NewID(), ScheduleTickRequest{Limit: 1})
		var tick ScheduleTickResult
		if err == nil {
			err = json.Unmarshal(r.Resource, &tick)
		}
		if err != nil {
			return said, false, err
		}
		said.State, said.Code, said.RunIDs = "started", tick.Reason, tick.RunIDs
		if len(tick.Occurrences) == 1 {
			said.OccurrenceID = tick.Occurrences[0].ID
		}
		return said, len(tick.Occurrences) > 0, nil
	case "look", "admit":
		said.OccurrenceID = d.ID
		return s.carryArrival(ctx, scope, d.ID, said)
	case "fetch", "route":
		said.CollectionID = d.ID
		return s.carryCollection(ctx, scope, d.ID, said)
	case "run":
		said.RunID = d.ID
		return s.carryRun(ctx, scope, d.ID, said)
	}
	return said, false, store.ErrState
}

func (s *Service) carryArrival(ctx context.Context, scope store.Scope, id string, said CalendarWork) (CalendarWork, bool, error) {
	v, err := s.ScheduleArrivalStatus(ctx, scope, id)
	if err != nil {
		return said, false, err
	}
	a := v.Arrival
	said.ScheduleID, said.Code = a.ScheduleID, v.Observed
	switch {
	case a.State == "ready" && (v.Current || v.Observed == "execution_window_elapsed"):
		_, err = s.AdmitScheduleArrival(ctx, scope, id, "arrival-admit:"+id+":"+strconv.FormatInt(a.Revision, 10), Decision{Hash: a.Hash, Revision: a.Revision})
	case a.State != "ready" && v.CanProbe:
		next := a.Probes + 1
		if a.State == "probing" {
			next = a.Probes
		}
		_, err = s.ProbeScheduleArrival(ctx, scope, id, "arrival-probe:"+id+":"+strconv.Itoa(next), CollectionWorkRequest{Hash: a.Hash})
	default:
		return said, false, nil
	}
	if err != nil {
		return said, false, err
	}
	before, revision := a.State+a.Reason, a.Revision
	if v, err = s.ScheduleArrivalStatus(context.WithoutCancel(ctx), scope, id); err != nil {
		return said, false, err
	}
	said.State, said.Code = v.Arrival.State, v.Arrival.Reason
	if v.Arrival.JobID != nil {
		said.CollectionID = *v.Arrival.JobID
	}
	// A note that is still not there is no news, and the next look has its time.
	if v.Arrival.State+v.Arrival.Reason == before && v.Arrival.State == "waiting" {
		said.State = ""
	}
	return said, v.Arrival.Revision != revision, nil
}

func (s *Service) carryCollection(ctx context.Context, scope store.Scope, id string, said CalendarWork) (CalendarWork, bool, error) {
	ready, err := s.CollectionReady(ctx, scope, id)
	if err != nil {
		return said, false, err
	}
	said.Code = ready.Reason
	v, err := s.CollectionStatus(ctx, scope, id)
	if err != nil {
		return said, false, err
	}
	j := v.Job
	switch {
	case ready.WorkDue:
		next := j.Attempts + 1
		if j.State == "reading" {
			next = j.Attempts
		}
		_, err = s.WorkCollection(ctx, scope, id, "arrival-collect:"+id+":"+strconv.Itoa(next), CollectionWorkRequest{Hash: j.Hash})
	case ready.RouteReady:
		// Whether it is ready can change until then. With a key of its own a
		// refresh that came too early does not stand for all that follow.
		_, err = s.RefreshCollection(ctx, scope, id, "arrival-route:"+secure.NewID(), Decision{Hash: j.Hash, Revision: j.Revision})
	default:
		return said, false, nil
	}
	if err != nil {
		return said, false, err
	}
	if v, err = s.CollectionStatus(context.WithoutCancel(ctx), scope, id); err != nil {
		return said, false, err
	}
	said.State, said.Code = v.Job.State, v.Job.Reason
	for _, i := range v.Inputs {
		if i.JobID == id && i.RunID != nil {
			said.RunIDs = append(said.RunIDs, *i.RunID)
		}
	}
	return said, v.Job.Revision != j.Revision || ready.RouteReady && len(said.RunIDs) > 0, nil
}

// carryRun goes on with a run whose files are processed, or notes that the last
// file of a run has arrived.
func (s *Service) carryRun(ctx context.Context, scope store.Scope, id string, said CalendarWork) (CalendarWork, bool, error) {
	v, err := s.Status(ctx, scope, id)
	if err != nil {
		return said, false, err
	}
	if v.Run.State != "queued" && v.Run.State != "running" {
		said.State = "" // somebody was faster
		return said, true, nil
	}
	revision := v.Run.Revision
	if v.Processing == nil || v.ObservedState == "succeeded" || v.ObservedState == "kept_local" {
		if _, err = s.RefreshRun(ctx, scope, id, "schedule-project:"+id+":"+strconv.FormatInt(revision, 10)); err != nil {
			return said, false, err
		}
	} else {
		step, wait, err := ProcessingWork(v.Processing)
		if err != nil || wait != "" {
			said.Code = wait
			return said, false, err
		}
		if _, err = s.Work(ctx, scope, id, "schedule-worker:"+id+":"+step); err != nil {
			return said, false, err
		}
	}
	if v, err = s.Status(context.WithoutCancel(ctx), scope, id); err != nil {
		return said, false, err
	}
	said.State, said.Code = v.Run.State, v.ObservedReason
	return said, v.Run.Revision != revision, nil
}
