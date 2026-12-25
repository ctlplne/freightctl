//go:build integration && sshpeer && (linux || darwin)

package workflow

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/store"
)

// hands is a worker as the command starts it: with connections enough for the
// files that it sends at once.
func (w *workerFixture) hands(t *testing.T, atOnce int) *DeliveryWorker {
	t.Helper()
	db, err := store.OpenToSend(w.ctx, w.fixture.runtimePath, atOnce)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Pool.Close)
	c := *w.fixture.s.Custody
	return &DeliveryWorker{Service: &Service{Custody: &custody.Service{DB: db, Disk: c.Disk, MaxFile: c.MaxFile, MaxStored: c.MaxStored}}, Scope: w.scope, AtOnce: atOnce}
}

// under is how many of these deliveries are being sent right now.
func (w *workerFixture) under(t *testing.T, ds []*store.Delivery) (n int) {
	t.Helper()
	for _, d := range ds {
		if s := w.status(t, d.ID).State; s == "staging" || s == "publishing" {
			n++
		}
	}
	return n
}

// A partner on a slow line gets several files at once, but never all hands: a
// small file for another partner, queued much later, does not wait for them.
func TestASlowPartnerLeavesAHandForTheOthers(t *testing.T) {
	w := newWorkerFixture(t)
	slow, quick := newFarLine(t, "127.0.0.1:"+w.r.port, 0, 0), newDoor(t, "127.0.0.1:"+w.r.port)
	quick.open.Store(true)
	first := w.queue(t, slow.address, "first")
	large := []*store.Delivery{}
	for _, name := range []string{"a.dat", "b.dat", "c.dat"} {
		d, _ := w.large(t, slow.address, name, 1<<20)
		large = append(large, d)
	}
	var mu sync.Mutex
	said := map[string]string{}
	ctx, stop := context.WithCancel(w.ctx)
	ended := make(chan error, 1)
	worker := w.hands(t, 3)
	go func() {
		ended <- worker.Run(ctx, 100*time.Millisecond, func(r DeliveryWork) {
			mu.Lock()
			defer mu.Unlock()
			said[r.DeliveryID] = r.State
			if r.DeliveryID == first.ID {
				slow.speed.Store(128 << 10) // from now on a file takes half a minute
			}
		})
	}()
	until(t, w.ctx, "the slow partner gets two files at once", func() bool { return w.under(t, large) == 2 })
	late := w.queue(t, quick.address, "late")
	began := time.Now()
	until(t, w.ctx, "the other partner has its file", func() bool { return w.status(t, late.ID).State == "succeeded" })
	if took := time.Since(began); took > 10*time.Second || w.under(t, large) != 2 {
		t.Fatalf("it took %s, and the slow partner gets %d files", took, w.under(t, large))
	}
	slow.speed.Store(0)
	until(t, w.ctx, "everybody has everything", func() bool {
		mu.Lock()
		defer mu.Unlock()
		for _, d := range append(large, first, late) {
			if said[d.ID] != "succeeded" {
				return false
			}
		}
		return true
	})
	stop()
	if err := <-ended; err != nil {
		t.Fatal(err)
	}
	for _, d := range large {
		if now := w.status(t, d.ID); now.Attempts != 1 {
			t.Error("a file was sent", now.Attempts, "times")
		}
	}
}

// At a new or closed door one hand rings, not all of them.
func TestOneHandRingsAtANewDoor(t *testing.T) {
	w := newWorkerFixture(t)
	door := newDoor(t, "127.0.0.1:"+w.r.port)
	ds := []*store.Delivery{}
	for _, name := range []string{"one", "two", "three", "four"} {
		ds = append(ds, w.queue(t, door.address, name))
	}
	worker := w.hands(t, 4)
	if dealt, err := worker.Round(w.ctx, func(DeliveryWork) {}); err != nil || dealt != 1 || door.knocks.Load() != 1 {
		t.Fatal("at a closed door", dealt, door.knocks.Load(), err)
	}
	door.open.Store(true)
	clear(worker.away) // ten seconds later
	if dealt, err := worker.Round(w.ctx, func(r DeliveryWork) {
		if r.State != "succeeded" {
			t.Errorf("it says %+v", r)
		}
	}); err != nil || dealt < 3 {
		t.Fatal("at the open door", dealt, err)
	}
	if held := w.holds(t); len(held) < 3 {
		t.Fatal("the partner holds", held)
	}
	// It closes again. Several hands find that out together, and after that one
	// rings alone once more.
	door.open.Store(false)
	for _, name := range []string{"five", "six", "seven", "eight", "nine"} {
		w.queue(t, door.address, name)
	}
	for _, most := range []int64{3, 1} {
		clear(worker.away)
		before := door.knocks.Load()
		if _, err := worker.Round(w.ctx, func(DeliveryWork) {}); err != nil {
			t.Fatal(err)
		}
		if knocks := door.knocks.Load() - before; knocks != most {
			t.Fatal("they rang", knocks, "times, not", most)
		}
	}
}

// Told to stop, it ends all files that are under way and hands them back.
func TestAllHandsStopTogether(t *testing.T) {
	w := newWorkerFixture(t)
	a, b := newFarLine(t, "127.0.0.1:"+w.r.port, 0, 64<<10), newFarLine(t, "127.0.0.1:"+w.r.port, 0, 64<<10)
	one, _ := w.large(t, a.address, "one.dat", 1<<20)
	two, _ := w.large(t, b.address, "two.dat", 1<<20)
	ctx, stop := context.WithCancel(w.ctx)
	ended := make(chan error, 1)
	worker := w.hands(t, 2)
	said := map[string]DeliveryWork{}
	go func() { ended <- worker.Run(ctx, time.Second, func(r DeliveryWork) { said[r.DeliveryID] = r }) }()
	until(t, w.ctx, "both are under way", func() bool { return w.under(t, []*store.Delivery{one, two}) == 2 })
	stop()
	if err := <-ended; err != nil {
		t.Fatal(err)
	}
	for _, d := range []*store.Delivery{one, two} {
		if now := w.status(t, d.ID); now.State != "retry" || now.LeaseUntil != nil {
			t.Error(brief(now))
		}
		if last := said[d.ID]; len(said) != 2 || last.State != "retry" || last.Code != "attempt_interrupted" || last.Attempts != 1 || last.NextAt == nil {
			t.Errorf("its last lines are %+v", said)
		}
	}
}
