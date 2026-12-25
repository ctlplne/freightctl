//go:build integration && sshpeer && (linux || darwin)

package workflow

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/delivery"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/jackc/pgx/v5/pgconn"
)

// door stands in front of a partner's stock OpenSSH. While it is shut every
// knock is counted and ends at once, as at a machine whose service is down.
type door struct {
	address string
	open    atomic.Bool
	knocks  atomic.Int64
}

func newDoor(t *testing.T, target string) *door {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	d := &door{address: l.Addr().String()}
	var wg sync.WaitGroup
	t.Cleanup(func() { l.Close(); wg.Wait() })
	wg.Go(func() {
		for {
			client, err := l.Accept()
			if err != nil {
				return
			}
			d.knocks.Add(1)
			if !d.open.Load() {
				client.Close()
				continue
			}
			server, err := net.Dial("tcp", target)
			if err != nil {
				client.Close()
				continue
			}
			wg.Go(func() { io.Copy(server, client); server.Close() })
			wg.Go(func() { io.Copy(client, server); client.Close() })
		}
	})
	return d
}

type workerFixture struct {
	*fixture
	r *mixedStockReceiver
	s *delivery.Service
	// Tests here outlast the minute of the ordinary fixture.
	ctx context.Context
	// connection is what the last step of the last run uses.
	connection ConnectionView
}

func newWorkerFixture(t *testing.T) *workerFixture {
	t.Helper()
	f := setup(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	t.Cleanup(cancel)
	return &workerFixture{fixture: f, r: newStockSFTPPeer(t, f, false), s: &delivery.Service{Custody: f.s.Custody}, ctx: ctx}
}

func (w *workerFixture) host() string { return filepath.Join(filepath.Dir(w.r.directory), "host.pub") }

func (w *workerFixture) queue(t *testing.T, address, name string) *store.Delivery {
	t.Helper()
	made, err := w.s.Create(w.ctx, w.scope, "create-"+name, delivery.Request{FileID: w.file.ID, Address: address, User: w.r.user, Directory: w.r.directory, Filename: name + ".csv",
		HostPublicFile: w.host(), KeyFile: w.r.client, KeyPublicFile: w.r.client + ".pub"})
	if err != nil {
		t.Fatal(name, err)
	}
	queued, err := w.s.Command(w.ctx, w.scope, made.Delivery.ID, "approve-"+name, "approve", made.Delivery.DefinitionHash, made.Delivery.Revision)
	if err != nil {
		t.Fatal(name, err)
	}
	return queued.Delivery
}

func (w *workerFixture) status(t *testing.T, id string) *store.Delivery {
	t.Helper()
	d, err := w.s.Status(w.ctx, w.scope, id)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// run starts a workflow run that sends the file to these servers in order.
func (w *workerFixture) run(t *testing.T, name string, addresses ...string) *RunView {
	t.Helper()
	d := Definition{Schema: 1, Name: name}
	for i, address := range addresses {
		registered, err := w.fixture.s.RegisterConnection(w.ctx, w.scope, "connection-"+name+string(rune('a'+i)), ConnectionRequest{Address: address, User: w.r.user, Directory: w.r.directory,
			HostPublicFile: w.host(), KeyFile: w.r.client, KeyPublicFile: w.r.client + ".pub"})
		var c ConnectionView
		if err != nil || json.Unmarshal(registered.Resource, &c) != nil {
			t.Fatal("connection", err)
		}
		w.connection = c
		step := name + string(rune('a'+i))
		d.Steps = append(d.Steps, Step{ID: step, Kind: "sftp.deliver", Connection: Reference{ID: c.ID, Version: c.Version, Hash: c.Hash}, Filename: step + ".csv"})
	}
	drafted, err := w.fixture.s.Draft(w.ctx, w.scope, "draft-"+name, DraftRequest{Definition: d})
	var cfg store.Configuration
	if err != nil || json.Unmarshal(drafted.Resource, &cfg) != nil {
		t.Fatal("draft", err)
	}
	if _, err = w.fixture.s.Decide(w.ctx, w.scope, cfg.ID, 1, "approve-"+name, "approve", Decision{Hash: cfg.Hash, Revision: 1}); err != nil {
		t.Fatal(err)
	}
	started, err := w.fixture.s.Run(w.ctx, w.scope, "run-"+name, RunRequest{Workflow: Reference{ID: cfg.ID, Version: 1, Hash: cfg.Hash}, FileID: w.file.ID})
	var r store.WorkflowRun
	if err != nil || json.Unmarshal(started.Resource, &r) != nil {
		t.Fatal("run", err)
	}
	return w.runStatus(t, r.ID)
}

func (w *workerFixture) runStatus(t *testing.T, id string) *RunView {
	t.Helper()
	v, err := w.fixture.s.Status(w.ctx, w.scope, id)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// holds are the finished files on the partner's server, by name.
func (w *workerFixture) holds(t *testing.T) map[string]bool {
	t.Helper()
	entries, err := os.ReadDir(w.r.directory)
	if err != nil {
		t.Fatal(err)
	}
	held := map[string]bool{}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".freightctl-") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(w.r.directory, e.Name()))
		if err != nil || !bytes.Equal(data, []byte("abc")) {
			t.Fatal("other bytes on the partner's server", e.Name(), err)
		}
		held[e.Name()] = true
	}
	return held
}

func until(t *testing.T, ctx context.Context, what string, done func() bool) {
	t.Helper()
	for !done() {
		if ctx.Err() != nil {
			t.Fatal("never happened: ", what)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// Two workers go round for one account. While one partner's server is down
// the other partner gets its files, the steps of a run keep their order, and
// the files for the first arrive by themselves once its server is back, each
// exactly once.
func TestDeliveryWorkersOutlastAPartnersOutage(t *testing.T) {
	w := newWorkerFixture(t)
	away, here := newDoor(t, "127.0.0.1:"+w.r.port), newDoor(t, "127.0.0.1:"+w.r.port)
	here.open.Store(true)
	waiting := w.queue(t, away.address, "waiting")
	healthy := w.queue(t, here.address, "healthy")
	run := w.run(t, "ordered", here.address, away.address)
	if ids := w.next(t, nil, nil, nil, 10); len(ids) != 3 || slices.Contains(ids, run.Steps[1].DeliveryID) {
		t.Fatal("the run's second step comes before its first", ids)
	}

	var mu sync.Mutex
	attempts := map[string]int{}
	ctx, stop := context.WithCancel(w.ctx)
	var wg sync.WaitGroup
	ended := make(chan error, 2)
	for range 2 {
		wg.Go(func() {
			ended <- (&DeliveryWorker{Service: w.fixture.s, Scope: w.scope}).Run(ctx, 100*time.Millisecond, func(r DeliveryWork) {
				mu.Lock()
				defer mu.Unlock()
				if r.State == "succeeded" || r.State == "retry" {
					attempts[r.DeliveryID]++
				} else if r.Code != "attempt_not_possible" {
					t.Errorf("a worker reports %+v", r)
				}
			})
		})
	}
	first, second := run.Steps[0].DeliveryID, run.Steps[1].DeliveryID
	until(t, w.ctx, "the open partner has its files and the shut one was tried", func() bool {
		return w.status(t, healthy.ID).State == "succeeded" && w.status(t, first).State == "succeeded" && w.status(t, waiting.ID).Attempts >= 2 && w.status(t, second).Attempts >= 1
	})
	for _, id := range []string{waiting.ID, second} {
		if d := w.status(t, id); d.State != "succeeded" && d.State != "staging" && (d.State != "retry" || delivery.Code(d) != "receiver_connection_failed") || d.State == "succeeded" {
			t.Fatalf("a delivery to the shut server is %s: %s", d.State, d.Observation)
		}
	}
	if v := w.runStatus(t, run.Run.ID); v.ObservedState != "running" || v.Steps[0].State != "succeeded" {
		t.Fatalf("the run is %s: %+v", v.ObservedState, v.Steps)
	}
	away.open.Store(true)
	until(t, w.ctx, "the waiting files arrive", func() bool {
		return w.status(t, waiting.ID).State == "succeeded" && w.runStatus(t, run.Run.ID).Run.State == "succeeded"
	})
	stop()
	wg.Wait()
	for range 2 {
		if err := <-ended; err != nil {
			t.Fatal("a worker ended with", err)
		}
	}
	held := w.holds(t)
	want := []string{waiting.ID + "-waiting.csv", healthy.ID + "-healthy.csv", first + "-ordereda.csv", second + "-orderedb.csv"}
	for _, name := range want {
		if !held[name] {
			t.Error("missing on the partner's server:", name)
		}
	}
	if len(held) != len(want) {
		t.Error("the partner holds", held)
	}
	mu.Lock()
	defer mu.Unlock()
	for _, id := range []string{waiting.ID, healthy.ID, first, second} {
		if d := w.status(t, id); d.Attempts != attempts[id] {
			t.Errorf("%s was tried %d times, the workers report %d", id, d.Attempts, attempts[id])
		}
	}
}

// One round rings once at a closed door, however many files wait for it, and
// serves everybody else meanwhile.
func TestARoundRingsOnceAtAClosedDoor(t *testing.T) {
	w := newWorkerFixture(t)
	away, here := newDoor(t, "127.0.0.1:"+w.r.port), newDoor(t, "127.0.0.1:"+w.r.port)
	here.open.Store(true)
	for _, name := range []string{"one", "two", "three"} {
		w.queue(t, away.address, name)
	}
	served := w.queue(t, here.address, "served")
	worker := &DeliveryWorker{Service: w.fixture.s, Scope: w.scope}
	worked, err := worker.Round(w.ctx, func(DeliveryWork) {})
	if err != nil || worked != 2 || away.knocks.Load() != 1 || w.status(t, served.ID).State != "succeeded" {
		t.Fatal("the first round", worked, away.knocks.Load(), err)
	}

	// With Once it tries nothing twice, however long that takes.
	alone := newDoor(t, "127.0.0.1:"+w.r.port)
	only := w.queue(t, alone.address, "only")
	single := &DeliveryWorker{Service: w.fixture.s, Scope: w.scope, Once: true}
	for range 3 {
		if _, err := single.Round(w.ctx, func(DeliveryWork) {}); err != nil {
			t.Fatal(err)
		}
		clear(single.away) // ten seconds later
		time.Sleep(time.Until(w.status(t, only.ID).NextAt.Add(100 * time.Millisecond)))
	}
	if d := w.status(t, only.ID); d.Attempts != 1 || alone.knocks.Load() != 1 {
		t.Fatal("one call tried a delivery", d.Attempts, "times")
	}
}

// next asks PostgreSQL what a worker of this account would do next.
func (w *workerFixture) next(t *testing.T, skip, closed, served []string, limit int) []string {
	t.Helper()
	tx, err := w.fixture.s.Custody.DB.Begin(w.ctx, w.scope)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Tx.Rollback(w.ctx)
	due, err := tx.DueDeliveries(w.ctx, store.DueQuestion{Skip: skip, Closed: closed, Served: served, Limit: limit})
	if err != nil {
		t.Fatal(err)
	}
	ids := []string{}
	for _, d := range due {
		ids = append(ids, d.ID)
	}
	return ids
}

// forced changes a delivery past every guard, as the database's owner.
func (w *workerFixture) forced(t *testing.T, id, set string) {
	t.Helper()
	tx, err := w.admin.Begin(w.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(w.ctx)
	for _, sql := range []string{`SET LOCAL session_replication_role=replica`, `UPDATE delivery_intents SET ` + set + ` WHERE delivery_id='` + id + `'`} {
		if _, err = tx.Exec(w.ctx, sql); err != nil {
			t.Fatal(err)
		}
	}
	if err = tx.Commit(w.ctx); err != nil {
		t.Fatal(err)
	}
}

// A partner with more files than one round takes holds nobody up, whether his
// server is down or not: the partners take turns, and so do sending and
// looking.
func TestEveryPartnerHasItsTurn(t *testing.T) {
	w := newWorkerFixture(t)
	away, busy, small := newDoor(t, "127.0.0.1:"+w.r.port), newDoor(t, "127.0.0.1:"+w.r.port), newDoor(t, "127.0.0.1:"+w.r.port)
	busy.open.Store(true)
	small.open.Store(true)
	name := map[string]string{}
	queue := func(d *door, n int, called string) (ids []string) {
		for i := range n {
			ids = append(ids, w.queue(t, d.address, called+string(rune('a'+i))).ID)
			name[ids[i]] = called + string(rune('a'+i))
		}
		return ids
	}
	shut := queue(away, roundSize+3, "shut-")
	many := queue(busy, 4, "many-")
	one := queue(small, 1, "one-")
	named := func(ids []string) (names []string) {
		for _, id := range ids {
			names = append(names, name[id])
		}
		return names
	}
	for _, c := range []struct {
		what                 string
		skip, closed, served []string
		want                 []string
	}{
		{"every partner's first, then every partner's second", nil, nil, nil, []string{"shut-a", "many-a", "one-a", "shut-b", "many-b"}},
		{"nothing for a closed door", nil, []string{away.address}, nil, []string{"many-a", "one-a", "many-b", "many-c", "many-d"}},
		{"nothing that is left alone", []string{many[0], one[0]}, []string{away.address}, nil, []string{"many-b", "many-c", "many-d"}},
		{"whoever was served last comes last", nil, nil, []string{small.address, away.address}, []string{"many-a", "one-a", "shut-a", "many-b", "shut-b"}},
	} {
		if got := named(w.next(t, c.skip, c.closed, c.served, 5)); !slices.Equal(got, c.want) {
			t.Errorf("%s: %v", c.what, got)
		}
	}
	// Two of them may have arrived. Looking has its turn beside sending.
	for _, id := range many[:2] {
		w.forced(t, id, `state='ambiguous',attempts=1,fence=1`)
	}
	if got := named(w.next(t, nil, []string{away.address}, nil, 5)); !slices.Equal(got, []string{"many-a", "many-c", "one-a", "many-b", "many-d"}) {
		t.Errorf("sending and looking in turn: %v", got)
	}
	for _, id := range many[:2] {
		w.forced(t, id, `state='queued',attempts=0,fence=0`)
	}

	said := []string{}
	worker := &DeliveryWorker{Service: w.fixture.s, Scope: w.scope}
	report := func(r DeliveryWork) { said = append(said, name[r.DeliveryID]+" "+r.State) }
	if dealt, err := worker.Round(w.ctx, report); err != nil || dealt != 6 {
		t.Fatal("the first round", dealt, err)
	}
	if want := []string{"shut-a retry", "many-a succeeded", "one-a succeeded", "many-b succeeded", "many-c succeeded", "many-d succeeded"}; !slices.Equal(said, want) || away.knocks.Load() != 1 {
		t.Fatalf("the first round: %v, and %d knocks at the closed door", said, away.knocks.Load())
	}
	if dealt, err := worker.Round(w.ctx, report); err != nil || dealt != 0 || away.knocks.Load() != 1 {
		t.Fatal("the second round", dealt, away.knocks.Load(), err)
	}
	if held := w.holds(t); len(held) != len(many)+len(one) || w.status(t, shut[1]).Attempts != 0 {
		t.Fatal("the partners hold", held)
	}
}

// An outage leaves a long line behind one closed door. Asking what comes next
// reads the heads of the lines, not the lines.
func TestALongLineCostsNoMoreThanItsHead(t *testing.T) {
	w := newWorkerFixture(t)
	one := w.queue(t, "127.0.0.1:9", "one")
	w.copies(t, one.ID, 6000, `CASE WHEN n%3=0 THEN 'retry' ELSE 'queued' END`, `CASE WHEN n%3=0 THEN next_at+interval '1 day' ELSE next_at END`, `'127.0.0.'||(n%3+2)||':22'`)
	for _, statistics := range []string{"without", "with"} {
		if statistics == "with" {
			if _, err := w.admin.Exec(w.ctx, `ANALYZE delivery_intents`); err != nil {
				t.Fatal(err)
			}
		}
		asked, err := w.fixture.s.Custody.DB.Begin(w.ctx, w.scope)
		if err != nil {
			t.Fatal(err)
		}
		defer asked.Tx.Rollback(w.ctx)
		before := deliveriesRead(t, w.fixture, asked)
		due, err := asked.DueDeliveries(w.ctx, store.DueQuestion{Limit: roundSize})
		if err != nil || len(due) != roundSize || !slices.ContainsFunc(due, func(d store.DueDelivery) bool { return d.ID == one.ID }) {
			t.Fatalf("%s statistics: %d deliveries, %v", statistics, len(due), err)
		}
		if _, err = asked.DeliveriesWithoutConsent(w.ctx); err != nil {
			t.Fatal(err)
		}
		if read := deliveriesRead(t, w.fixture, asked) - before; read < roundSize || read > 10*roundSize {
			t.Errorf("%s statistics PostgreSQL read %d of 6001 deliveries for the next %d", statistics, read, roundSize)
		}
	}
}

// While others use every sending place the worker waits for one. No delivery
// loses an attempt by that, and with Once each still has its turn.
func TestADeliveryWorkerWaitsForASendingPlace(t *testing.T) {
	w := newWorkerFixture(t)
	here := newDoor(t, "127.0.0.1:"+w.r.port)
	here.open.Store(true)
	first, second := w.queue(t, here.address, "first"), w.queue(t, here.address, "second")
	free, taken := fillPlaces(t, w.ctx, w.fixture.runtimePath, w.scope)
	if taken != 8 {
		t.Fatal("a workspace has room for", taken)
	}
	worker := &DeliveryWorker{Service: w.fixture.s, Scope: w.scope, Once: true}
	silent := func(r DeliveryWork) { t.Errorf("the worker says %+v", r) }
	if dealt, err := worker.Round(w.ctx, silent); !errors.Is(err, delivery.ErrBusy) || !errors.Is(err, store.ErrLimit) || dealt != 0 {
		t.Fatal("a round without a sending place", dealt, err)
	}
	ended := make(chan error, 1)
	said := []DeliveryWork{}
	go func() {
		ended <- worker.Run(w.ctx, 50*time.Millisecond, func(r DeliveryWork) { said = append(said, r) })
	}()
	select {
	case err := <-ended:
		t.Fatal("it did not wait", err)
	case <-time.After(time.Second):
	}
	if d := w.status(t, first.ID); d.State != "queued" || d.Attempts != 0 {
		t.Fatal("waiting cost an attempt", d.State, d.Attempts)
	}
	free()
	if err := <-ended; err != nil || len(said) != 2 || said[0].DeliveryID != first.ID || said[1].DeliveryID != second.ID || said[1].State != "succeeded" {
		t.Fatalf("after a place was free: %+v %v", said, err)
	}
}

// What cannot even be tried is left alone, longer each time. The worker says
// so once, the second time in a row, and sends the rest.
func TestADeliveryWorkerSaysOnceWhatItCannotTry(t *testing.T) {
	w := newWorkerFixture(t)
	here := newDoor(t, "127.0.0.1:"+w.r.port)
	here.open.Store(true)
	run := w.run(t, "revoked", here.address)
	c := w.connection
	if _, err := w.fixture.s.RevokeConnection(w.ctx, w.scope, c.ID, c.Version, "revoke", Decision{Hash: c.Hash, Revision: c.Revision}); err != nil {
		t.Fatal(err)
	}
	stuck := run.Steps[0].DeliveryID
	fine := w.queue(t, here.address, "fine")
	said := []DeliveryWork{}
	worker := &DeliveryWorker{Service: w.fixture.s, Scope: w.scope}
	for n, want := range []time.Duration{5 * time.Second, time.Minute, 2 * time.Minute, 3 * time.Minute, 4 * time.Minute, 5 * time.Minute, 5 * time.Minute} {
		if _, err := worker.Round(w.ctx, func(r DeliveryWork) { said = append(said, r) }); err != nil {
			t.Fatal(err)
		}
		if left := time.Until(worker.aside[stuck].until); left > want || left < want-5*time.Second {
			t.Fatalf("after refusal %d it is left alone for %s", n+1, left)
		}
		if dealt, err := worker.Round(w.ctx, func(r DeliveryWork) { t.Errorf("it says %+v", r) }); err != nil || dealt != 0 {
			t.Fatal("it was not left alone", dealt, err)
		}
		worker.aside[stuck] = pause{until: time.Now(), refused: worker.aside[stuck].refused} // so much later
	}
	if len(said) != 2 || said[0].DeliveryID != fine.ID || said[0].State != "succeeded" || said[1].DeliveryID != stuck || said[1].RunID != run.Run.ID || said[1].Code != "attempt_not_possible" || said[1].Detail == "" {
		t.Fatalf("the worker said %+v", said)
	}
	if w.status(t, stuck).Attempts != 0 || len(w.holds(t)) != 1 {
		t.Fatal("a revoked connection was used")
	}
}

// A delivery is tried sixty times and then gives up. Until then its owner can
// make it due at once, and afterwards start a new round. It has published
// nothing, so nothing arrives twice.
func TestADeliveryGivesUpAfterSixtyAttemptsAndStartsAnewWhenAsked(t *testing.T) {
	w := newWorkerFixture(t)
	away := newDoor(t, "127.0.0.1:"+w.r.port)
	d := w.queue(t, away.address, "patient")
	again := func(key string) (*delivery.Result, error) {
		now := w.status(t, d.ID)
		return w.s.Command(w.ctx, w.scope, d.ID, key, "retry", now.DefinitionHash, now.Revision)
	}
	if _, err := again("too-early"); !errors.Is(err, store.ErrState) {
		t.Fatal("a delivery that nobody tried yet", err)
	}
	for n := 1; n <= delivery.MaxAttempts; n++ {
		out, err := w.s.Work(w.ctx, w.scope, d.ID)
		if err != nil || out.State != "retry" || out.Attempts != n || delivery.Code(out) != "receiver_connection_failed" {
			t.Fatalf("attempt %d: %+v %v", n, out, err)
		}
		key := "again-" + strings.Repeat("i", n)
		due, err := again(key)
		if err != nil || due.Delivery.State != "retry" || due.Delivery.NextAt.After(time.Now().Add(time.Second)) || delivery.Code(due.Delivery) != "receiver_connection_failed" {
			t.Fatalf("due again after attempt %d: %+v %v", n, due, err)
		}
	}
	gone, err := w.s.Work(w.ctx, w.scope, d.ID)
	if err != nil || gone.State != "blocked" || delivery.Code(gone) != "attempt_budget_exhausted" || gone.Attempts != delivery.MaxAttempts {
		t.Fatalf("after the last attempt: %+v %v", gone, err)
	}
	if _, err = w.s.Work(w.ctx, w.scope, d.ID); !errors.Is(err, store.ErrState) {
		t.Fatal("a delivery that gave up was tried", err)
	}
	fresh, err := again("new-round")
	if err != nil || fresh.Delivery.State != "queued" || fresh.Delivery.Attempts != 0 || fresh.Delivery.Fence != delivery.MaxAttempts {
		t.Fatalf("a new round: %+v %v", fresh, err)
	}
	same, err := w.s.Command(w.ctx, w.scope, d.ID, "new-round", "retry", gone.DefinitionHash, gone.Revision)
	if err != nil || !same.Replayed || same.Delivery.Revision != fresh.Delivery.Revision {
		t.Fatal("the same request twice", same, err)
	}
	away.open.Store(true)
	done, err := w.s.Work(w.ctx, w.scope, d.ID)
	if err != nil || done.State != "succeeded" || done.Attempts != 1 || done.Fence != delivery.MaxAttempts+1 {
		t.Fatalf("the new round: %+v %v", done, err)
	}
	if held := w.holds(t); len(held) != 1 || !held[d.ID+"-patient.csv"] {
		t.Fatal("the partner holds", held)
	}
	if _, err = again("after-success"); !errors.Is(err, store.ErrState) {
		t.Fatal("a delivered file was sent again", err)
	}
}

// Whoever may run workflows can say "try again" for a run, whether its step
// waits or gave up. Then the run goes on where it stood.
func TestARunIsTriedAgainWhereItStood(t *testing.T) {
	w := newWorkerFixture(t)
	away := newDoor(t, "127.0.0.1:"+w.r.port)
	run := w.run(t, "again", away.address, away.address)
	id := run.Run.ID
	work := func(key string) *RunView {
		t.Helper()
		if _, err := w.fixture.s.Work(w.ctx, w.scope, id, key); err != nil {
			t.Fatal(key, err)
		}
		return w.runStatus(t, id)
	}
	retry := func(key string) (*Result, error) {
		v := w.runStatus(t, id)
		return w.fixture.s.Retry(w.ctx, w.scope, id, key, Decision{Hash: v.Run.WorkflowHash, Revision: v.Run.Revision})
	}
	if v := work("one"); v.Steps[0].State != "retry" || v.Steps[1].Attempts != 0 {
		t.Fatalf("the first attempt: %+v", v.Steps)
	}
	if _, err := w.fixture.s.Work(w.ctx, w.scope, id, "one"); !errors.Is(err, store.ErrState) {
		t.Fatal("the pause was not kept", err)
	}
	if _, err := retry("now"); err != nil {
		t.Fatal(err)
	}
	if v := work("one"); v.Steps[0].Attempts != 2 || v.ObservedState != "running" {
		t.Fatalf("tried at once: %+v", v.Steps)
	}
	// Fifty-eight more attempts, in the words of the database's owner.
	w.forced(t, run.Steps[0].DeliveryID, `attempts=60,fence=60,next_at=clock_timestamp()-interval '1 second'`)
	if v := work("one"); v.Steps[0].State != "blocked" || v.ObservedState != "attention" || v.Run.State != "attention" {
		t.Fatalf("the step gave up: %s %+v", v.ObservedState, v.Steps)
	}
	made, err := retry("new-round")
	if err != nil {
		t.Fatal(err)
	}
	if replayed, err := w.fixture.s.Retry(w.ctx, w.scope, id, "new-round", Decision{Hash: run.Run.WorkflowHash, Revision: 1}); !errors.Is(err, store.ErrConflict) || replayed != nil {
		t.Fatal("one key for two requests", err)
	}
	var view RunView
	if json.Unmarshal(made.Resource, &view) != nil || view.ObservedState != "running" || view.Steps[0].State != "queued" || view.Steps[0].Attempts != 0 {
		t.Fatalf("a new round: %+v", view)
	}
	if _, err = w.fixture.s.RefreshRun(w.ctx, w.scope, id, "refresh"); err != nil {
		t.Fatal("the run after a new round", err)
	}
	// It gives up again, and this time its owner asks for the step alone.
	w.forced(t, run.Steps[0].DeliveryID, `attempts=60,next_at=clock_timestamp()-interval '1 second'`)
	if v := work("one"); v.Run.State != "attention" {
		t.Fatalf("the step gave up again: %+v", v.Run)
	}
	step := w.status(t, run.Steps[0].DeliveryID)
	if _, err = w.s.Command(w.ctx, w.scope, step.ID, "step-alone", "retry", step.DefinitionHash, step.Revision); err != nil {
		t.Fatal(err)
	}
	if v := w.runStatus(t, id); v.ObservedState != "running" || v.Steps[0].State != "queued" {
		t.Fatalf("a run that has begun is %s again", v.ObservedState)
	}
	if _, err = w.fixture.s.RefreshRun(w.ctx, w.scope, id, "refresh-again"); err != nil {
		t.Fatal("the run after its step was asked for", err)
	}
	away.open.Store(true)
	work("one")
	if v := work("two"); v.Run.State != "succeeded" {
		t.Fatalf("the run is %s: %+v", v.Run.State, v.Steps)
	}
	if _, err = retry("finished"); !errors.Is(err, store.ErrState) {
		t.Fatal("a finished run was tried again", err)
	}
	if held := w.holds(t); len(held) != 2 {
		t.Fatal("the partner holds", held)
	}
}

// The partner took the file and the answer was lost. The worker looks, finds
// the exact file and settles it. It never sends it again, alone or in a run.
func TestADeliveryWorkerSettlesALostAnswerByLooking(t *testing.T) {
	w := newWorkerFixture(t)
	for _, part := range []string{"alone", "in-a-run"} {
		t.Run(part, func(t *testing.T) {
			proxy := newReplyCutProxy(t, "127.0.0.1:"+w.r.port)
			var id, run string
			if part == "alone" {
				id = w.queue(t, proxy.Addr().String(), "lost").ID
			} else {
				v := w.run(t, "lostrun", proxy.Addr().String())
				id, run = v.Steps[0].DeliveryID, v.Run.ID
			}
			landed := func() bool {
				for name := range w.holds(t) {
					if strings.HasPrefix(name, id) {
						return true
					}
				}
				return false
			}
			proxy.after(landed)
			said := []DeliveryWork{}
			worker := &DeliveryWorker{Service: w.fixture.s, Scope: w.scope}
			until(t, w.ctx, "the worker settles it", func() bool {
				if _, err := worker.Round(w.ctx, func(r DeliveryWork) { said = append(said, r) }); err != nil {
					t.Fatal(err)
				}
				return w.status(t, id).State == "succeeded"
			})
			if d := w.status(t, id); !proxy.fired.Load() || d.Attempts != 1 || d.Fence != 1 || len(said) != 2 || said[0].State != "ambiguous" || said[1].State != "succeeded" || !bytes.Contains(d.Observation, []byte(`"reconciled": true`)) {
				t.Fatalf("the worker said %+v; the delivery is %+v", said, d)
			}
			if run != "" && w.runStatus(t, run).Run.State != "succeeded" {
				t.Fatal("the run did not hear of it")
			}
		})
	}
	if held := w.holds(t); len(held) != 2 {
		t.Fatal("the partner holds", held)
	}
}

// A delivery that waits for a second person's consent holds nobody up, and
// the worker says so once.
func TestADeliveryWorkerWaitsForConsentWithoutHoldingOthersUp(t *testing.T) {
	f, s, reviewer, account := outboundFixture(t)
	r := newStockSFTPPeer(t, f, false)
	w := &workerFixture{fixture: f, r: r, s: s, ctx: f.ctx}
	waits := w.queue(t, "127.0.0.1:"+r.port, "waits")
	agreed := w.queue(t, "127.0.0.1:"+r.port, "agreed")
	approveRemoteSFTP(t, f, s, agreed, reviewer, account)
	said := []DeliveryWork{}
	worker := &DeliveryWorker{Service: f.s, Scope: f.scope}
	for range 3 {
		if _, err := worker.Round(w.ctx, func(r DeliveryWork) { said = append(said, r) }); err != nil {
			t.Fatal(err)
		}
	}
	if w.status(t, agreed.ID).State != "succeeded" || w.status(t, waits.ID).Attempts != 0 || len(said) != 2 || said[0].Deliveries != 1 || said[0].Code != "independent_dispatch_approval_required" || said[1].DeliveryID != agreed.ID {
		t.Fatalf("the worker said %+v", said)
	}
	// It hears of a new one, and sends the first as soon as somebody agrees.
	w.queue(t, "127.0.0.1:"+r.port, "waits-too")
	round := func() {
		t.Helper()
		if _, err := worker.Round(w.ctx, func(r DeliveryWork) { said = append(said, r) }); err != nil {
			t.Fatal(err)
		}
	}
	round()
	_, review, _ := proposeDispatch(t, f, s, waits, account.ID, "later-review")
	if _, _, err := decideDispatch(t, f, s, reviewer, review, "approve", "later-consent"); err != nil {
		t.Fatal(err)
	}
	round()
	if len(said) != 4 || said[2].Deliveries != 2 || said[3].DeliveryID != waits.ID || said[3].State != "succeeded" {
		t.Fatalf("the worker said %+v", said)
	}
	if held := w.holds(t); len(held) != 2 || !held[agreed.ID+"-agreed.csv"] || !held[waits.ID+"-waits.csv"] {
		t.Fatal("the partner holds", held)
	}
}

// A second person agrees to a number of attempts. One who agreed to eight, as
// approvals did before migration 208, gets eight, counted over the delivery's
// whole life. Neither its owner nor a forged claim can stretch that.
func TestAConsentCoversItsNumberOfAttempts(t *testing.T) {
	f, s, reviewer, account := outboundFixture(t)
	r := newStockSFTPPeer(t, f, false)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	w := &workerFixture{fixture: f, r: r, s: s, ctx: ctx}
	away := newDoor(t, "127.0.0.1:"+r.port)
	d := w.queue(t, away.address, "agreed")
	preview, review, _ := proposeDispatch(t, f, s, d, account.ID, "consent")
	if preview.Definition.AttemptLimit != delivery.MaxAttempts {
		t.Fatal("the reviewer reads another number of attempts", preview.Definition.AttemptLimit)
	}
	if _, _, err := decideDispatch(t, f, s, reviewer, review, "approve", "agree"); err != nil {
		t.Fatal(err)
	}
	tx, err := f.admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	for _, sql := range []string{`SET LOCAL session_replication_role=replica`, `UPDATE outbound_dispatch_reviews SET definition=jsonb_set(definition,'{attempt_limit}','8') WHERE review_id='` + review.ID + `'`} {
		if _, err = tx.Exec(ctx, sql); err != nil {
			t.Fatal(err)
		}
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	again := func(key string) error {
		now := w.status(t, d.ID)
		_, err := s.Command(ctx, w.scope, d.ID, key, "retry", now.DefinitionHash, now.Revision)
		return err
	}
	for n := 1; n <= 8; n++ {
		if out, err := s.Work(ctx, w.scope, d.ID); err != nil || out.State != "retry" || out.Attempts != n {
			t.Fatalf("attempt %d: %+v %v", n, out, err)
		}
		if err := again("again-" + strings.Repeat("i", n)); err != nil {
			t.Fatal(err)
		}
	}
	// Past the code, the database refuses the ninth.
	forged, err := f.s.Custody.DB.Begin(ctx, w.scope)
	if err != nil {
		t.Fatal(err)
	}
	defer forged.Tx.Rollback(ctx)
	claim, err := forged.Delivery(ctx, d.ID, true)
	if err != nil {
		t.Fatal(err)
	}
	previous, lease := claim.Revision, time.Now().Add(20*time.Second).UTC().Truncate(time.Microsecond)
	claim.Revision, claim.State, claim.Attempts, claim.Fence, claim.LeaseOwner, claim.LeaseUntil, claim.Observation = previous+1, "staging", 9, 9, "11111111-1111-4111-8111-111111111111", &lease, json.RawMessage(`{"code":"claimed"}`)
	var refused *pgconn.PgError
	if err = forged.SaveDelivery(ctx, claim, previous); !errors.As(err, &refused) || !strings.Contains(refused.Message, "covers no further attempt") {
		t.Fatal("a ninth attempt under a consent to eight", err)
	}
	forged.Tx.Rollback(ctx)

	if out, err := s.Work(ctx, w.scope, d.ID); err != nil || out.State != "blocked" || delivery.Code(out) != "attempt_budget_exhausted" || out.Attempts != 8 {
		t.Fatalf("after eight attempts: %+v %v", out, err)
	}
	if err := again("stretch"); !errors.Is(err, store.ErrDispatchApproval) {
		t.Fatal("a new round stretched the consent", err)
	}
	if away.knocks.Load() != 8 || len(w.holds(t)) != 0 {
		t.Fatal("the partner's door was knocked at", away.knocks.Load())
	}
}

// What was approved under an earlier grant is not sent under a new one, as
// everywhere else, and it does not keep the worker from the rest.
func TestADeliveryWorkerLeavesAnEarlierGrantAlone(t *testing.T) {
	w := newWorkerFixture(t)
	here := newDoor(t, "127.0.0.1:"+w.r.port)
	here.open.Store(true)
	earlier := w.queue(t, here.address, "earlier")
	tx, err := w.fixture.s.Custody.DB.Begin(w.ctx, w.scope)
	if err != nil {
		t.Fatal(err)
	}
	actor := tx.Actor
	tx.Tx.Rollback(w.ctx)
	owner, err := w.admin.Begin(w.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Rollback(w.ctx)
	for _, sql := range []string{`SET LOCAL session_replication_role=replica`, `UPDATE credentials SET authority_revision=authority_revision+1 WHERE actor_id='` + actor + `'`} {
		if _, err = owner.Exec(w.ctx, sql); err != nil {
			t.Fatal(err)
		}
	}
	if err = owner.Commit(w.ctx); err != nil {
		t.Fatal(err)
	}
	later := w.queue(t, here.address, "later")
	said := []DeliveryWork{}
	worker := &DeliveryWorker{Service: w.fixture.s, Scope: w.scope}
	if worked, err := worker.Round(w.ctx, func(r DeliveryWork) { said = append(said, r) }); err != nil || worked != 1 || len(said) != 1 || said[0].DeliveryID != later.ID || said[0].State != "succeeded" {
		t.Fatalf("the round after a changed grant: %d %+v %v", worked, said, err)
	}
	if held := w.holds(t); len(held) != 1 || held[earlier.ID+"-earlier.csv"] {
		t.Fatal("the partner holds", held)
	}
}

// PostgreSQL holds the line by itself: a new round only after the last
// attempt, no attempt beyond the sixtieth, and no way back from an outcome
// that is uncertain.
func TestTheDatabaseGuardsNewRounds(t *testing.T) {
	w := newWorkerFixture(t)
	away := newDoor(t, "127.0.0.1:"+w.r.port)
	d := w.queue(t, away.address, "guarded")
	if _, err := w.s.Work(w.ctx, w.scope, d.ID); err != nil {
		t.Fatal(err)
	}
	set := func(sql string) { t.Helper(); w.forced(t, d.ID, sql) }
	forge := func(name string, change func(d *store.Delivery)) {
		t.Helper()
		tx, err := w.fixture.s.Custody.DB.Begin(w.ctx, w.scope)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Tx.Rollback(w.ctx)
		now, err := tx.Delivery(w.ctx, d.ID, true)
		if err != nil {
			t.Fatal(err)
		}
		previous := now.Revision
		now.Revision++
		change(now)
		var refused *pgconn.PgError
		if err = tx.SaveDelivery(w.ctx, now, previous); !errors.As(err, &refused) || refused.Code != "23514" {
			t.Errorf("%s: %v", name, err)
		}
	}
	past := time.Now().Add(-time.Minute).UTC().Truncate(time.Microsecond)
	round := func(d *store.Delivery) {
		d.State, d.Attempts, d.NextAt, d.Observation = "queued", 0, past, json.RawMessage(`{"code":"retry_requested"}`)
	}
	forge("a new round before the last attempt", round)
	forge("fewer attempts than were made", func(d *store.Delivery) { d.Attempts, d.NextAt = 0, past })
	forge("due now for another reason", func(d *store.Delivery) { d.NextAt, d.Observation = past, json.RawMessage(`{"code":"other"}`) })
	forge("due later", func(d *store.Delivery) { d.NextAt = time.Now().Add(time.Hour).UTC().Truncate(time.Microsecond) })
	set(`attempts=60,fence=60,next_at=clock_timestamp()-interval '1 second'`)
	forge("a sixty-first attempt", func(d *store.Delivery) {
		lease := time.Now().Add(20 * time.Second).UTC().Truncate(time.Microsecond)
		d.State, d.Attempts, d.Fence, d.LeaseOwner, d.LeaseUntil, d.Observation = "staging", 61, 61, "11111111-1111-4111-8111-111111111111", &lease, json.RawMessage(`{"code":"claimed"}`)
	})
	set(`state='blocked',observation='{"code":"reserved_destination_exists_or_unreadable"}'`)
	forge("a new round after another block", round)
	refuse := func(name string) {
		t.Helper()
		now := w.status(t, d.ID)
		if _, err := w.s.Command(w.ctx, w.scope, d.ID, strings.ReplaceAll(name, " ", "-"), "retry", now.DefinitionHash, now.Revision); !errors.Is(err, store.ErrState) {
			t.Errorf("%s: %v", name, err)
		}
	}
	refuse("asked again after another block")
	set(`state='ambiguous',observation='{"code":"publication_outcome_uncertain"}'`)
	forge("a new round of an uncertain outcome", round)
	refuse("asked again after an uncertain outcome")
	forge("another attempt after an uncertain outcome", func(d *store.Delivery) { d.State, d.NextAt = "retry", past })
	set(`state='blocked',observation='{"code":"attempt_budget_exhausted"}'`)
	forge("a new round that counts on", func(d *store.Delivery) { round(d); d.Attempts = 60 })
	forge("a new round with another worker's number", func(d *store.Delivery) { round(d); d.Fence = 1 })
	forge("a new round without its reason", func(d *store.Delivery) { round(d); d.Observation = json.RawMessage(`{"code":"claimed"}`) })

	// A worker may hold a delivery for half a minute at first, and for two
	// minutes at a time once it renews.
	in := func(wait time.Duration) *time.Time {
		at := time.Now().Add(wait).UTC().Truncate(time.Microsecond)
		return &at
	}
	const owner = "11111111-1111-4111-8111-111111111111"
	set(`state='queued',attempts=0,fence=1,observation='{"code":"retry_requested"}',next_at=clock_timestamp()-interval '1 second'`)
	forge("a first lease of two minutes", func(d *store.Delivery) {
		d.State, d.Attempts, d.Fence, d.LeaseOwner, d.LeaseUntil = "staging", 1, 2, owner, in(110*time.Second)
	})
	set(`state='staging',attempts=1,lease_owner='` + owner + `',lease_until=clock_timestamp()+interval '20 seconds'`)
	forge("a lease of ten minutes", func(d *store.Delivery) { d.LeaseUntil = in(10 * time.Minute) })
	tx, err := w.fixture.s.Custody.DB.Begin(w.ctx, w.scope)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Tx.Rollback(w.ctx)
	held, err := tx.Delivery(w.ctx, d.ID, true)
	if err != nil {
		t.Fatal(err)
	}
	held.Revision, held.LeaseUntil = held.Revision+1, in(110*time.Second)
	if err = tx.SaveDelivery(w.ctx, held, held.Revision-1); err != nil {
		t.Error("a renewal for two minutes was refused:", err)
	}
}
