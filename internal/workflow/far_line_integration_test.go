//go:build integration && sshpeer && (linux || darwin)

package workflow

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/delivery"
	"github.com/ctlplne/freightctl/internal/store"
)

// large accepts a file of this size and queues it for the partner behind a
// line.
func (w *workerFixture) large(t *testing.T, address, name string, size int) (*store.Delivery, []byte) {
	t.Helper()
	data := make([]byte, size)
	for i := range data {
		data[i] = byte(i*31 + i>>13)
	}
	file, _, err := w.fixture.s.Custody.Accept(w.ctx, w.scope, "large-"+name, int64(size), secure.Digest(data), bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	made, err := w.s.Create(w.ctx, w.scope, "create-"+name, delivery.Request{FileID: file.ID, Address: address, User: w.r.user, Directory: w.r.directory, Filename: name,
		HostPublicFile: w.host(), KeyFile: w.r.client, KeyPublicFile: w.r.client + ".pub"})
	if err != nil {
		t.Fatal(name, err)
	}
	queued, err := w.s.Command(w.ctx, w.scope, made.Delivery.ID, "approve-"+name, "approve", made.Delivery.DefinitionHash, made.Delivery.Revision)
	if err != nil {
		t.Fatal(name, err)
	}
	return queued.Delivery, data
}

func (w *workerFixture) received(t *testing.T, d *store.Delivery, name string, want []byte) {
	t.Helper()
	f, err := os.Open(filepath.Join(w.r.directory, d.ID+"-"+name))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	got, err := io.ReadAll(f)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatal("the partner holds other bytes", err)
	}
}

// A partner on another continent is a tenth of a second away and back. That
// must not decide how large a file may be: thirty-two megabytes cross, are read
// back twice, and still finish within the minute and a half of a small file.
// One piece at a time they would need six minutes.
func TestALargeFileReachesAPartnerFarAway(t *testing.T) {
	w := newWorkerFixture(t)
	w.fixture.s.Custody.MaxFile, w.fixture.s.Custody.MaxStored = 64<<20, 256<<20
	line := newFarLine(t, "127.0.0.1:"+w.r.port, 50*time.Millisecond, 0)
	const size = 32 << 20
	d, data := w.large(t, line.address, "far.dat", size)
	w.s.Limit = func(int64) time.Duration { return 90 * time.Second }
	began := time.Now()
	done, err := w.s.Work(w.ctx, w.scope, d.ID)
	took := time.Since(began)
	if err != nil || done.State != "succeeded" || done.Attempts != 1 {
		t.Fatalf("after %s: %s %v", took.Round(time.Millisecond), brief(done), err)
	}
	w.received(t, d, "far.dat", data)
	t.Logf("%d MiB there and back twice in %s, %.1f MiB a second", size>>20, took.Round(time.Millisecond), 3*size/took.Seconds()/(1<<20))
}

// A line of half a megabit needs two minutes for a file of two and a half
// megabytes that crosses it three times. The attempt has the time, and holds
// its delivery without an event every few seconds.
func TestASlowLineHasTheTimeItNeeds(t *testing.T) {
	w := newWorkerFixture(t)
	line := newFarLine(t, "127.0.0.1:"+w.r.port, 10*time.Millisecond, 64<<10)
	d, data := w.large(t, line.address, "slow.dat", 5<<19)
	began, ended := time.Now(), make(chan error, 1)
	go func() {
		done, err := w.s.Work(w.ctx, w.scope, d.ID)
		if err == nil && (done.State != "succeeded" || done.Attempts != 1) {
			err = errors.New(done.State + " " + delivery.Code(done))
		}
		ended <- err
	}()
	longest := time.Duration(0)
	for running := true; running; {
		select {
		case err := <-ended:
			if err != nil {
				t.Fatal(time.Since(began), err)
			}
			running = false
		case <-time.After(time.Second):
			var left *float64
			if err := w.admin.QueryRow(w.ctx, `SELECT extract(epoch FROM lease_until-clock_timestamp())::float8 FROM delivery_intents WHERE delivery_id=$1`, d.ID).Scan(&left); err != nil {
				t.Fatal(err)
			}
			if left != nil {
				longest = max(longest, time.Duration(*left*float64(time.Second)))
			}
		}
	}
	took := time.Since(began)
	w.received(t, d, "slow.dat", data)
	var events int
	if err := w.admin.QueryRow(w.ctx, `SELECT count(*) FROM events WHERE resource_id=$1 AND kind='DeliveryTransitioned'`, d.ID).Scan(&events); err != nil {
		t.Fatal(err)
	}
	if took < 95*time.Second || longest < time.Minute || longest > 2*time.Minute || events > 20 {
		t.Fatalf("it took %s with leases of up to %s and left %d events", took, longest, events)
	}
	t.Logf("%s on a line of 64 KiB a second, leases of up to %s, %d events", took.Round(time.Second), longest.Round(time.Second), events)
}

// When its time is up an attempt says so at once. Before the publication
// nothing is lost and the delivery is tried again. If the partner may have the
// file already, the outcome is uncertain, and is looked up.
func TestAnAttemptWhoseTimeIsUpSaysSo(t *testing.T) {
	w := newWorkerFixture(t)
	line := newFarLine(t, "127.0.0.1:"+w.r.port, 0, 64<<10)
	w.s.Limit = func(int64) time.Duration { return 4 * time.Second }
	slow, data := w.large(t, line.address, "late.dat", 1<<20)
	began := time.Now()
	out, err := w.s.Work(w.ctx, w.scope, slow.ID)
	if err != nil || out.State != "retry" || delivery.Code(out) != "attempt_time_exceeded" || out.LeaseUntil != nil || out.LeaseOwner != "" {
		t.Fatalf("a line that is too slow: %s %v", brief(out), err)
	}
	if took := time.Since(began); took < 4*time.Second || took > 12*time.Second {
		t.Fatal("it took", took)
	}
	if held := entries(t, w.r.directory, slow.ID); held != 0 {
		t.Fatal("the partner holds a file that was not finished")
	}
	// The same for a step of a run, where the HTTPS server sets the limit.
	run := w.run(t, "late", line.address)
	w.fixture.s.Limit = func(int64) time.Duration { return 3 * time.Second }
	line.mute.Store(true)
	worked, err := w.fixture.s.Work(w.ctx, w.scope, run.Run.ID, "late-work")
	if err != nil || worked.Status.Steps[0].State != "retry" || delivery.Code(w.status(t, run.Steps[0].DeliveryID)) != "attempt_time_exceeded" {
		t.Fatalf("a run whose step is too slow: %+v %v", worked, err)
	}
	line.mute.Store(false)
	line.speed.Store(0)
	w.s.Limit = nil
	time.Sleep(time.Until(out.NextAt.Add(100 * time.Millisecond)))
	if out, err = w.s.Work(w.ctx, w.scope, slow.ID); err != nil || out.State != "succeeded" || out.Attempts != 2 {
		t.Fatalf("on a faster line: %s %v", brief(out), err)
	}
	w.received(t, slow, "late.dat", data)

	// The partner has the file, and then its line falls silent. It is a long
	// line, so that this happens before the file has been read back.
	line = newFarLine(t, "127.0.0.1:"+w.r.port, 50*time.Millisecond, 0)
	silent, data := w.large(t, line.address, "silent.dat", 1<<16)
	w.s.Limit = func(int64) time.Duration { return 12 * time.Second }
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		for {
			select {
			case <-stop:
				return
			default:
			}
			if entries(t, w.r.directory, silent.ID) == 1 {
				line.mute.Store(true)
				return
			}
			time.Sleep(time.Millisecond)
		}
	}()
	if out, err = w.s.Work(w.ctx, w.scope, silent.ID); err != nil || out.State != "ambiguous" || delivery.Code(out) != "worker_lost_during_publication" || out.LeaseUntil != nil {
		t.Fatalf("a line that falls silent during the publication: %s %v", brief(out), err)
	}
	line.mute.Store(false)
	settled, err := w.s.Reconcile(w.ctx, w.scope, silent.ID)
	if err != nil || settled.State != "succeeded" || settled.Attempts != 1 {
		t.Fatalf("after a look: %s %v", brief(settled), err)
	}
	w.received(t, silent, "silent.dat", data)
}

// A worker that is told to stop in the middle of a file hands the delivery back
// at once, so that the next one need not wait for its lease to run out.
func TestAStoppedWorkerGivesItsDeliveryBack(t *testing.T) {
	w := newWorkerFixture(t)
	line := newFarLine(t, "127.0.0.1:"+w.r.port, 0, 64<<10)
	d, data := w.large(t, line.address, "stopped.dat", 1<<20)
	ctx, stop := context.WithCancel(w.ctx)
	ended := make(chan error, 1)
	go func() {
		ended <- (&DeliveryWorker{Service: w.fixture.s, Scope: w.scope}).Run(ctx, time.Second, func(r DeliveryWork) { t.Errorf("it says %+v", r) })
	}()
	until(t, w.ctx, "the worker sends", func() bool { return w.status(t, d.ID).State == "staging" })
	time.Sleep(500 * time.Millisecond)
	stop()
	if err := <-ended; err != nil {
		t.Fatal(err)
	}
	back := w.status(t, d.ID)
	if back.State != "retry" || delivery.Code(back) != "attempt_interrupted" || back.LeaseUntil != nil || back.NextAt.After(time.Now().Add(5*time.Second)) {
		t.Fatal(brief(back))
	}
	line.speed.Store(0)
	time.Sleep(time.Until(back.NextAt.Add(100 * time.Millisecond)))
	if done, err := w.s.Work(w.ctx, w.scope, d.ID); err != nil || done.State != "succeeded" {
		t.Fatal(brief(done), err)
	}
	w.received(t, d, "stopped.dat", data)
}

// The answer to a large file was lost. Looking it up on a slow line takes much
// longer than twenty seconds, and holds nobody up meanwhile.
func TestALargeFileIsLookedUpOnASlowLine(t *testing.T) {
	w := newWorkerFixture(t)
	line := newFarLine(t, "127.0.0.1:"+w.r.port, 0, 0)
	arrived, _ := w.large(t, line.address, "arrived.dat", 5<<19)
	gone, _ := w.large(t, line.address, "gone.dat", 5<<19)
	for _, d := range []*store.Delivery{arrived, gone} {
		if done, err := w.s.Work(w.ctx, w.scope, d.ID); err != nil || done.State != "succeeded" {
			t.Fatal(brief(done), err)
		}
		w.forced(t, d.ID, `state='ambiguous',observation='{"code":"publication_receipt_uncertain"}'`)
	}
	line.speed.Store(64 << 10) // forty seconds for one crossing
	type sight struct {
		d    *store.Delivery
		err  error
		took time.Duration
	}
	look := func(id string) <-chan sight {
		seen := make(chan sight, 1)
		go func() {
			began := time.Now()
			d, err := w.s.Reconcile(w.ctx, w.scope, id)
			seen <- sight{d, err, time.Since(began)}
		}()
		return seen
	}
	first, second := look(arrived.ID), look(gone.ID)
	time.Sleep(5 * time.Second)
	// While it looks, its owner cancels the other one. That neither waits for
	// the look nor is undone by it.
	began, now := time.Now(), w.status(t, gone.ID)
	if out, err := w.s.Command(w.ctx, w.scope, gone.ID, "cancel-gone", "cancel", now.DefinitionHash, now.Revision); err != nil || out.Delivery.State != "cancelled" {
		t.Fatal("cancelling during a look", err)
	}
	if took := time.Since(began); took > 10*time.Second {
		t.Fatal("cancelling waited for the look:", took)
	}
	if s := <-second; !errors.Is(s.err, store.ErrRevision) || w.status(t, gone.ID).State != "cancelled" {
		t.Fatal("a look at a cancelled delivery", brief(s.d), s.err)
	}
	s := <-first
	if s.err != nil || s.d.State != "succeeded" || s.d.Attempts != 1 || s.took < 25*time.Second || !bytes.Contains(w.status(t, arrived.ID).Observation, []byte(`"reconciled": true`)) {
		t.Fatalf("after %s: %s %v", s.took, brief(s.d), s.err)
	}
	t.Logf("settled after %s on a line of 64 KiB a second", s.took.Round(time.Second))
}

func brief(d *store.Delivery) string {
	if d == nil {
		return "nothing"
	}
	return fmt.Sprintf("%s %s after %d attempts, lease %v", d.State, delivery.Code(d), d.Attempts, d.LeaseUntil)
}

// entries counts the finished files of one delivery at the partner.
func entries(t *testing.T, directory, id string) (n int) {
	t.Helper()
	found, err := os.ReadDir(directory)
	if err != nil {
		t.Error(err)
	}
	for _, e := range found {
		if strings.HasPrefix(e.Name(), id+"-") {
			n++
		}
	}
	return n
}
