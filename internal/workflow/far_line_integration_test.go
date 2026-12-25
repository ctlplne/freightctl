//go:build integration && sshpeer && (linux || darwin)

package workflow

import (
	"bytes"
	"context"
	"encoding/json"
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

// partials lists the temporary files of a delivery at the partner.
func (w *workerFixture) partials(t *testing.T, id string) (names []string) {
	t.Helper()
	found, err := os.ReadDir(w.r.directory)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range found {
		if strings.HasPrefix(e.Name(), ".freightctl-"+id) {
			names = append(names, e.Name())
		}
	}
	return names
}

// The line breaks again and again, long before the file is through. Each
// attempt goes on where the partner has the file without a gap, so it arrives
// at last, and nothing is left behind. Starting from the beginning each time it
// would never arrive.
func TestAnInterruptedFileGoesOnWhereItStopped(t *testing.T) {
	w := newWorkerFixture(t)
	w.fixture.s.Custody.MaxFile, w.fixture.s.Custody.MaxStored = 64<<20, 256<<20
	line := newFarLine(t, "127.0.0.1:"+w.r.port, 5*time.Millisecond, 0)
	line.breaksAfter.Store(3 << 20)
	const size = 10 << 20
	d, data := w.large(t, line.address, "broken.dat", size)
	attempts := 0
	for state := ""; state != "succeeded"; {
		out, err := w.s.Work(w.ctx, w.scope, d.ID)
		if attempts++; err != nil || attempts > 12 {
			t.Fatal(attempts, brief(out), err)
		}
		if state = out.State; state == "succeeded" {
			break
		}
		var note struct {
			Stages []struct{ Bytes int64 }
		}
		if left := w.partials(t, d.ID); state != "retry" || delivery.Code(out) != "receiver_stage_write_failed" || json.Unmarshal(out.Observation, &note) != nil || len(note.Stages) != 1 || len(left) != 1 {
			t.Fatalf("after attempt %d: %s, and the partner has %v", attempts, brief(out), left)
		}
		if size-note.Stages[0].Bytes < 3<<20+128<<10 {
			line.breaksAfter.Store(0) // or it might break right after the file got its name
		}
		if _, err = w.s.Command(w.ctx, w.scope, d.ID, fmt.Sprint("again-", attempts), "retry", out.DefinitionHash, out.Revision); err != nil {
			t.Fatal(err)
		}
	}
	w.received(t, d, "broken.dat", data)
	if left := w.partials(t, d.ID); len(left) != 0 {
		t.Error("left behind:", left)
	}
	// Of three megabytes at most two were unconfirmed when the line broke.
	if attempts < 4 || attempts > 10 {
		t.Errorf("%d attempts sent %d bytes for a file of %d", attempts, line.sent.Load(), size)
	}
	t.Logf("%d attempts, %.1f of %d MiB sent in all", attempts, float64(line.sent.Load())/(1<<20), size>>20)
}

// The line breaks twice in the middle, and then the partner's server is away
// until the delivery gives up. When its owner starts a new round, that goes on
// where the second attempt stopped, although a day may lie between them.
func TestANewRoundGoesOnWhereTheLastStopped(t *testing.T) {
	w := newWorkerFixture(t)
	w.fixture.s.Custody.MaxFile, w.fixture.s.Custody.MaxStored = 64<<20, 256<<20
	line := newFarLine(t, "127.0.0.1:"+w.r.port, 5*time.Millisecond, 0)
	door := newDoor(t, line.address)
	door.open.Store(true)
	line.breaksAfter.Store(3 << 20)
	const size = 8 << 20
	d, data := w.large(t, door.address, "patient.dat", size)
	again := func(out *store.Delivery, n int) {
		t.Helper()
		if _, err := w.s.Command(w.ctx, w.scope, d.ID, fmt.Sprintf("again-%d", n), "retry", out.DefinitionHash, out.Revision); err != nil {
			t.Fatal(n, err)
		}
	}
	for n := 1; n <= delivery.MaxAttempts; n++ {
		out, err := w.s.Work(w.ctx, w.scope, d.ID)
		if want := map[bool]string{true: "receiver_stage_write_failed", false: "receiver_connection_failed"}[n <= 2]; err != nil || out.State != "retry" || delivery.Code(out) != want {
			t.Fatal(n, brief(out), err)
		}
		door.open.Store(n < 2)
		again(out, n)
	}
	gone, err := w.s.Work(w.ctx, w.scope, d.ID)
	if err != nil || gone.State != "blocked" || delivery.Code(gone) != "attempt_budget_exhausted" {
		t.Fatal(brief(gone), err)
	}
	if left := w.partials(t, d.ID); len(left) != 1 {
		t.Fatal("the partner has", left)
	}
	again(gone, 0)
	door.open.Store(true)
	line.breaksAfter.Store(0)
	before := line.sent.Load()
	if done, err := w.s.Work(w.ctx, w.scope, d.ID); err != nil || done.State != "succeeded" {
		t.Fatal(brief(done), err)
	}
	w.received(t, d, "patient.dat", data)
	if sent := line.sent.Load() - before; sent >= size || len(w.partials(t, d.ID)) != 0 {
		t.Errorf("the new round sent %d of %d bytes, and left %v", sent, size, w.partials(t, d.ID))
	}
}

// The whole file is with the partner, and the line breaks while it is read back.
// Then nothing is sent again. The next attempt only reads.
func TestALineThatBreaksWhileReadingLosesNothing(t *testing.T) {
	w := newWorkerFixture(t)
	line := newFarLine(t, "127.0.0.1:"+w.r.port, 5*time.Millisecond, 0)
	line.breaksAfterBack.Store(1 << 20)
	const size = 4 << 20
	d, data := w.large(t, line.address, "read-back.dat", size)
	out, err := w.s.Work(w.ctx, w.scope, d.ID)
	if err != nil || out.State != "retry" || delivery.Code(out) != "receiver_stage_read_failed" {
		t.Fatal(brief(out), err)
	}
	line.breaksAfterBack.Store(0)
	if _, err = w.s.Command(w.ctx, w.scope, d.ID, "again", "retry", out.DefinitionHash, out.Revision); err != nil {
		t.Fatal(err)
	}
	before := line.sent.Load()
	if out, err = w.s.Work(w.ctx, w.scope, d.ID); err != nil || out.State != "succeeded" {
		t.Fatal(brief(out), err)
	}
	w.received(t, d, "read-back.dat", data)
	if sent := line.sent.Load() - before; sent > size/4 || len(w.partials(t, d.ID)) != 0 {
		t.Errorf("the second attempt sent %d of %d bytes, and left %v", sent, size, w.partials(t, d.ID))
	}
}

// A worker disappears in the middle of a file. Perhaps it is only frozen, and
// the partner's server still has the file open for it. So the next worker does
// not go on with that file, and what the first still writes reaches nothing
// that the partner can see.
func TestAFrozenWorkerCannotReachThePublishedFile(t *testing.T) {
	w := newWorkerFixture(t)
	d, data := w.large(t, "127.0.0.1:"+w.r.port, "frozen.dat", 1<<20)
	if _, _, err := w.s.Claim(w.ctx, w.scope, d.ID, secure.NewID()); err != nil {
		t.Fatal(err)
	}
	frozen, err := os.Create(filepath.Join(w.r.directory, ".freightctl-"+d.ID+"-1.partial"))
	if err != nil {
		t.Fatal(err)
	}
	defer frozen.Close()
	if _, err = frozen.Write(data[:100<<10]); err != nil {
		t.Fatal(err)
	}
	waitCollectionSQL(t, w.fixture, 40*time.Second, `SELECT clock_timestamp()>=lease_until FROM delivery_intents WHERE delivery_id=$1`, d.ID)
	done, err := w.s.Work(w.ctx, w.scope, d.ID)
	if err != nil || done.State != "succeeded" || done.Fence != 2 {
		t.Fatal(brief(done), err)
	}
	if _, err = frozen.WriteAt([]byte("too late"), 1000); err != nil {
		t.Fatal(err)
	}
	w.received(t, d, "frozen.dat", data)
	if left := w.partials(t, d.ID); len(left) != 0 {
		t.Error("left behind:", left)
	}
}

// Between two attempts somebody puts another file where this one should go. It
// is not touched, and the half-finished file goes away with the delivery.
func TestATakenNameLeavesNoHalfFinishedFile(t *testing.T) {
	w := newWorkerFixture(t)
	line := newFarLine(t, "127.0.0.1:"+w.r.port, 5*time.Millisecond, 0)
	line.breaksAfter.Store(3 << 20)
	d, _ := w.large(t, line.address, "taken.dat", 4<<20)
	out, err := w.s.Work(w.ctx, w.scope, d.ID)
	if err != nil || out.State != "retry" || len(w.partials(t, d.ID)) != 1 {
		t.Fatal(brief(out), err)
	}
	name := filepath.Join(w.r.directory, d.ID+"-taken.dat")
	if err = os.WriteFile(name, []byte("somebody else's"), 0o600); err != nil {
		t.Fatal(err)
	}
	line.breaksAfter.Store(0)
	if _, err = w.s.Command(w.ctx, w.scope, d.ID, "again", "retry", out.DefinitionHash, out.Revision); err != nil {
		t.Fatal(err)
	}
	if out, err = w.s.Work(w.ctx, w.scope, d.ID); err != nil || out.State != "blocked" || delivery.Code(out) != "reserved_destination_exists_or_unreadable" {
		t.Fatal(brief(out), err)
	}
	if there, err := os.ReadFile(name); err != nil || string(there) != "somebody else's" || len(w.partials(t, d.ID)) != 0 {
		t.Fatal("the partner has", w.partials(t, d.ID), string(there), err)
	}
}

// Somebody changes the half-finished file between two attempts. That shows when
// the whole file is read back. Then nothing is published, the file is thrown
// away, and the next attempt starts from the beginning.
func TestAChangedHalfFinishedFileIsThrownAway(t *testing.T) {
	w := newWorkerFixture(t)
	line := newFarLine(t, "127.0.0.1:"+w.r.port, 5*time.Millisecond, 0)
	line.breaksAfter.Store(3 << 20)
	d, data := w.large(t, line.address, "changed.dat", 4<<20)
	again := func(key string, state, code string) *store.Delivery {
		t.Helper()
		out, err := w.s.Work(w.ctx, w.scope, d.ID)
		if err != nil || out.State != state || delivery.Code(out) != code {
			t.Fatal(key, brief(out), err)
		}
		if state == "retry" {
			if _, err = w.s.Command(w.ctx, w.scope, d.ID, strings.ReplaceAll(key, " ", "-"), "retry", out.DefinitionHash, out.Revision); err != nil {
				t.Fatal(err)
			}
		}
		return out
	}
	again("the line breaks", "retry", "receiver_stage_write_failed")
	left := w.partials(t, d.ID)
	if len(left) != 1 {
		t.Fatal("the partner has", left)
	}
	f, err := os.OpenFile(filepath.Join(w.r.directory, left[0]), os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.WriteAt([]byte("not ours"), 1000); err != nil || f.Close() != nil {
		t.Fatal(err)
	}
	line.breaksAfter.Store(0)
	again("somebody changed it", "retry", "receiver_stage_integrity_failed")
	if left = w.partials(t, d.ID); len(left) != 0 || entries(t, w.r.directory, d.ID) != 0 {
		t.Fatal("the partner still has", left)
	}
	again("from the beginning", "succeeded", "remote_file_integrity_observed")
	w.received(t, d, "changed.dat", data)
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
