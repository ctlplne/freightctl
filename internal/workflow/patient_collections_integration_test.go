//go:build integration && sshpeer && (linux || darwin)

package workflow

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/jackc/pgx/v5/pgconn"
)

// away is a partner's stock OpenSSH that files are fetched from, behind a door
// that is shut.
func (w *workerFixture) away(t *testing.T) (*door, ConnectionView) {
	t.Helper()
	d := newDoor(t, "127.0.0.1:"+w.r.port)
	registered, err := w.fixture.s.RegisterConnection(w.ctx, w.scope, "source-"+d.address, ConnectionRequest{Address: d.address, User: w.r.user, Directory: w.r.directory, HostPublicFile: w.host(), KeyFile: w.r.client, KeyPublicFile: w.r.client + ".pub"})
	var c ConnectionView
	if err != nil || json.Unmarshal(registered.Resource, &c) != nil {
		t.Fatal(err)
	}
	return d, c
}

func (w *workerFixture) attention(t *testing.T, kind string) []store.AttentionItem {
	t.Helper()
	a, err := w.fixture.s.Custody.DB.Attention(w.ctx, w.scope, 2*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range a.Sections {
		if s.Kind == kind {
			return s.Items
		}
	}
	t.Fatal("no section", kind)
	return nil
}

// A partner's server is away when their file is due, and somebody is still
// writing the note about it when it comes back. Nobody has to do anything: the
// arrival looks again at each poll, and Attention says at once what is wrong.
func TestAnArrivalWaitsForAPartnerWhoIsAway(t *testing.T) {
	w := newWorkerFixture(t)
	gate, source := w.away(t)
	x, due := scheduledCollectionFor(t, w.fixture, source)
	x.Deadline, x.Arrival = 200, &ScheduleArrivalSelection{LateAfter: 100, Deadline: 150, Poll: 1}
	schedule := saveSchedule(t, w.fixture, x, "", 0, "patient")
	waitSchedule(t, w.fixture, due)
	_, tick := tickSchedule(t, w.fixture, schedule, "patient-due")
	id := tick.Occurrences[0].ID
	note := filepath.Join(w.r.directory, "settlement-"+due.UTC().Format("20060102T150405Z")+".ready.json")
	look := func(n int) *ScheduleArrivalView {
		t.Helper()
		var v *ScheduleArrivalView
		until(t, w.ctx, "it may look again", func() bool {
			var err error
			if v, err = w.fixture.s.ScheduleArrivalStatus(w.ctx, w.scope, id); err != nil {
				t.Fatal(err)
			}
			return v.CanProbe
		})
		if _, err := w.fixture.s.ProbeScheduleArrival(w.ctx, w.scope, id, fmt.Sprint("look-", n), CollectionWorkRequest{Hash: v.Arrival.Hash}); err != nil {
			t.Fatal(err)
		}
		v, err := w.fixture.s.ScheduleArrivalStatus(w.ctx, w.scope, id)
		if err != nil || v.Arrival.Probes != n {
			t.Fatal(v, err)
		}
		return v
	}
	for n := 1; n <= 2; n++ {
		if v := look(n); v.Arrival.State != "waiting" || v.Arrival.Reason != "source_connection_unavailable" {
			t.Fatalf("while the server is away: %+v", v.Arrival)
		}
		if said := w.attention(t, "arrival_missing"); len(said) != 1 || said[0].Detail != fmt.Sprintf("trying after %d probe(s): source_connection_unavailable", n) {
			t.Fatalf("Attention says %+v", said)
		}
	}
	gate.open.Store(true)
	if err := os.WriteFile(note, []byte(`{"schema_version":1,"batch_id":"`), 0o600); err != nil {
		t.Fatal(err)
	}
	if v := look(3); v.Arrival.State != "waiting" || v.Arrival.Reason != "producer_manifest_invalid" {
		t.Fatalf("half a note: %+v", v.Arrival)
	}
	if err := os.Remove(note); err != nil {
		t.Fatal(err)
	}
	if v := look(4); v.Arrival.State != "waiting" || v.Arrival.Reason != manifestNotYet {
		t.Fatalf("no note yet: %+v", v.Arrival)
	}
	if said := w.attention(t, "arrival_missing"); len(said) != 0 {
		t.Fatalf("nothing is wrong any more, and Attention says %+v", said)
	}
	publishStockSFTPCollection(t, w.r.directory, filepath.Base(note), []byte("abc"))
	if v := look(5); v.Arrival.State != "ready" || v.Arrival.Manifest == nil {
		t.Fatalf("the whole note: %+v", v.Arrival)
	}
}

// If the server never comes back, the end says why nothing arrived.
func TestAnArrivalSaysWhyNothingCame(t *testing.T) {
	w := newWorkerFixture(t)
	_, source := w.away(t)
	x, due := scheduledCollectionFor(t, w.fixture, source)
	x.Arrival.LateAfter, x.Arrival.Deadline, x.Arrival.Poll = 1, 6, 2
	schedule := saveSchedule(t, w.fixture, x, "", 0, "never")
	waitSchedule(t, w.fixture, due)
	_, tick := tickSchedule(t, w.fixture, schedule, "never-due")
	id := tick.Occurrences[0].ID
	looks := 0
	until(t, w.ctx, "the window closes", func() bool {
		v, err := w.fixture.s.ScheduleArrivalStatus(w.ctx, w.scope, id)
		if err != nil {
			t.Fatal(err)
		}
		if v.CanProbe {
			looks++
			if _, err = w.fixture.s.ProbeScheduleArrival(w.ctx, w.scope, id, fmt.Sprint("look-", looks), CollectionWorkRequest{Hash: v.Arrival.Hash}); err != nil && !errors.Is(err, store.ErrArrival) {
				t.Fatal(err)
			}
		}
		if v, err = w.fixture.s.ScheduleArrivalStatus(w.ctx, w.scope, id); err != nil {
			t.Fatal(err)
		}
		if v.Arrival.State == "missing" && (v.Arrival.Reason != "source_connection_unavailable" || v.Arrival.Probes < 2) {
			t.Fatalf("the end says %+v", v.Arrival)
		}
		return v.Arrival.State == "missing"
	})
	if said := w.attention(t, "arrival_missing"); len(said) != 1 || said[0].Detail[:14] != "missing after " || said[0].Detail[len(said[0].Detail)-31:] != ": source_connection_unavailable" {
		t.Fatalf("Attention says %+v", said)
	}
}

// A collection rings as often and as patiently as a delivery: sixty times, two
// seconds after the first and at most half an hour apart, for up to seven days.
func TestACollectionOutlastsAPartnersOutage(t *testing.T) {
	w := newWorkerFixture(t)
	gate, connection := w.away(t)
	source, selection := prepareCollectionTest(t, w.fixture, connection, false, false)
	selection.Timeout = 604801
	if _, err := w.fixture.s.PreviewCollection(w.ctx, w.scope, selection); !errors.Is(err, ErrInput) {
		t.Fatal("a cutoff after more than seven days:", err)
	}
	selection.Timeout = 604800
	publishStockSFTPCollection(t, w.r.directory, source.Manifest, []byte("abc"))
	job, _ := startCollection(t, w.fixture, selection, "outage")
	work := func(attempts int) *store.CollectionJob {
		t.Helper()
		if attempts > 1 { // so many of them have failed before, and the pause is over
			tx, err := w.admin.Begin(w.ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback(w.ctx)
			for _, sql := range []string{`SET LOCAL session_replication_role=replica`, fmt.Sprintf(`UPDATE workflow_collection_jobs SET attempts=%d,fence=%d,next_at=clock_timestamp() WHERE id='%s'`, attempts-1, attempts-1, job.ID)} {
				if _, err = tx.Exec(w.ctx, sql); err != nil {
					t.Fatal(err)
				}
			}
			if err = tx.Commit(w.ctx); err != nil {
				t.Fatal(err)
			}
		}
		ready, err := w.fixture.s.CollectionReady(w.ctx, w.scope, job.ID)
		if err != nil || !ready.WorkDue {
			t.Fatal("before attempt", attempts, ready, err)
		}
		if _, err = w.fixture.s.WorkCollection(w.ctx, w.scope, job.ID, fmt.Sprint(job.ID, "-attempt-", attempts), CollectionWorkRequest{Hash: job.Hash}); err != nil {
			t.Fatal("attempt", attempts, err)
		}
		v, err := w.fixture.s.CollectionStatus(w.ctx, w.scope, job.ID)
		if err != nil || v.Job.Attempts != attempts {
			t.Fatal(v, err)
		}
		return v.Job
	}
	if j := work(1); j.State != "retry" || j.Reason != "source_connection_unavailable" || time.Until(j.Next) > 2*time.Second {
		t.Fatalf("after the first attempt: %+v", j)
	}
	for _, c := range []struct {
		attempts int
		pause    time.Duration
	}{{9, 512 * time.Second}, {12, 30 * time.Minute}, {59, 30 * time.Minute}} {
		if j := work(c.attempts); j.State != "retry" || time.Until(j.Next) > c.pause || time.Until(j.Next) < c.pause-30*time.Second {
			t.Fatalf("after attempt %d: %+v", c.attempts, j)
		}
	}
	gate.open.Store(true)
	if j := work(60); j.State != "captured" || !j.Captured {
		t.Fatalf("the sixtieth attempt, now that the server is back: %+v", j)
	}
	// Another one never succeeds, and ends with the sixtieth.
	gate.open.Store(false)
	last := collectionTestSourceNamed(t, w, connection)
	job, _ = startCollection(t, w.fixture, last, "never")
	if j := work(60); j.State != "attention" {
		t.Fatalf("after sixty failures: %+v", j)
	}
	if ready, err := w.fixture.s.CollectionReady(w.ctx, w.scope, job.ID); err != nil || ready.WorkDue {
		t.Fatal("a sixty-first attempt is due", ready, err)
	}
	past, err := w.admin.Begin(w.ctx) // past the program, and past the triggers
	if err != nil {
		t.Fatal(err)
	}
	defer past.Rollback(w.ctx)
	if _, err = past.Exec(w.ctx, `SET LOCAL session_replication_role=replica`); err != nil {
		t.Fatal(err)
	}
	if _, err = past.Exec(w.ctx, `UPDATE workflow_collection_jobs SET attempts=61 WHERE id=$1`, job.ID); err == nil || !strings.Contains(err.Error(), "attempts_check") {
		t.Fatal("PostgreSQL takes a sixty-first attempt:", err)
	}
}

// Whoever asked for the work has a deadline, and it passes before their timer says so.
func TestAPassedDeadlineIsAnEndOfTheWork(t *testing.T) {
	late, cancel := context.WithDeadline(context.Background(), time.Now().Add(time.Hour))
	defer cancel()
	if stopped(late) || stopped(context.Background()) {
		t.Fatal("the work is said to be over before its time")
	}
	if !stopped(passed{late}) {
		t.Fatal("a deadline that has passed ends nothing")
	}
	cancel()
	if !stopped(late) {
		t.Fatal("whoever asked has cancelled")
	}
}

// passed is a context whose deadline is behind it and whose timer has not fired.
type passed struct{ context.Context }

func (passed) Deadline() (time.Time, bool) { return time.Now().Add(-time.Millisecond), true }

// What needs a person is a refusal. That PostgreSQL could not be asked is none.
func TestABrokenLineToPostgreSQLNeedsNoPerson(t *testing.T) {
	if reason, person := refusal(fmt.Errorf("asking: %w", pgconn.ErrConnClosed), "changed"); person || reason != "collection_metadata_unavailable" {
		t.Error("a broken line:", reason, person)
	}
	if reason, person := refusal(store.ErrCollection, "changed"); !person || reason != "changed" {
		t.Error("a refusal:", reason, person)
	}
}

// The line to PostgreSQL breaks while an attempt writes down how it ended.
func TestTheEndOfAnAttemptIsWrittenAgain(t *testing.T) {
	asked := 0
	r, err := written(func() (*Result, error) {
		if asked++; asked < 3 {
			return nil, fmt.Errorf("commit: %w", pgconn.ErrConnClosed)
		}
		return &Result{}, nil
	})
	if err != nil || r == nil || asked != 3 {
		t.Fatal("after two broken lines", r, err, asked)
	}
	asked = 0
	if _, err = written(func() (*Result, error) { asked++; return nil, store.ErrCollection }); !errors.Is(err, store.ErrCollection) || asked != 1 {
		t.Fatal("an answer of PostgreSQL was asked for again", err, asked)
	}
}

// Two workflows fetch the same file into the same folder. A file that is there is
// never replaced. So the second says that the name is taken, and goes on by itself
// once the other file has moved away.
func TestACollectionWaitsForATakenName(t *testing.T) {
	w := newWorkerFixture(t)
	gate, connection := w.away(t)
	gate.open.Store(true)
	source, selection := prepareCollectionTest(t, w.fixture, connection, false, false)
	publishStockSFTPCollection(t, w.r.directory, source.Manifest, []byte("abc"))
	publishStockSFTPCollection(t, w.r.directory, "other.ready.json", []byte("abc"))
	work := func(job *store.CollectionJob, key string) *store.CollectionJob {
		t.Helper()
		time.Sleep(time.Until(job.Next))
		if _, err := w.fixture.s.WorkCollection(w.ctx, w.scope, job.ID, key, CollectionWorkRequest{Hash: job.Hash}); err != nil {
			t.Fatal(key, err)
		}
		v, err := w.fixture.s.CollectionStatus(w.ctx, w.scope, job.ID)
		if err != nil {
			t.Fatal(key, err)
		}
		return v.Job
	}
	first, _ := startCollection(t, w.fixture, selection, "first")
	if j := work(first, "first-work"); j.State != "captured" {
		t.Fatalf("the first: %+v", j)
	}
	second, _ := startCollection(t, w.fixture, collectionTestSourceNamed(t, w, connection), "second")
	waiting := work(second, "second-work")
	if waiting.State != "retry" || waiting.Reason != "local_name_taken" {
		t.Fatalf("the second: %+v", waiting)
	}
	name, revision := "/"+secure.Digest([]byte("abc"))+"-one.csv", int64(1)
	if _, err := w.fixture.s.Custody.PathCommand(w.ctx, w.scope, "make-room", store.PathCommand{Operation: "rename", Path: name, Target: "/kept.csv", ExpectedRevision: &revision}); err != nil {
		t.Fatal(err)
	}
	if j := work(waiting, "second-again"); j.State != "captured" {
		t.Fatalf("the second, now that there is room: %+v", j)
	}
}

// A collection is under way when its worker is stopped, for example for an update,
// or when PostgreSQL blinks. Neither is a matter for a person: the next worker goes
// on, and what has arrived is kept.
func TestACollectionOutlastsItsWorkerAndABlinkOfPostgreSQL(t *testing.T) {
	w := newWorkerFixture(t)
	line := newFarLine(t, "127.0.0.1:"+w.r.port, 0, 64<<10)
	registered, err := w.fixture.s.RegisterConnection(w.ctx, w.scope, "slow-source", ConnectionRequest{Address: line.address, User: w.r.user, Directory: w.r.directory, HostPublicFile: w.host(), KeyFile: w.r.client, KeyPublicFile: w.r.client + ".pub"})
	var connection ConnectionView
	if err != nil || json.Unmarshal(registered.Resource, &connection) != nil {
		t.Fatal(err)
	}
	// The worker asks PostgreSQL through a relay that can close every connection.
	secret, err := secure.ReadSecret(w.runtimePath, 4096)
	if err != nil {
		t.Fatal(err)
	}
	direct, err := url.Parse(string(secret.Bytes))
	secret.Close()
	if err != nil {
		t.Fatal(err)
	}
	relay := newPartition(t, direct.Host)
	direct.Host = relay.listener.Addr().String()
	relayed := filepath.Join(t.TempDir(), "relayed.dsn")
	if err = os.WriteFile(relayed, []byte(direct.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	db, err := store.Open(w.ctx, relayed)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Pool.Close()
	worker := &Service{Custody: &custody.Service{DB: db, Disk: w.fixture.s.Custody.Disk, MaxFile: 4 << 20, MaxStored: 64 << 20}}
	w.fixture.s.Custody.MaxFile = 4 << 20
	source := collectionTestSource()
	source.Directory, source.MaxFile, source.MaxTotal = "/", 4<<20, 4<<20
	source.Connection = Reference{ID: connection.ID, Version: connection.Version, Hash: connection.Hash}
	wf := w.approved(t, Definition{Schema: 1, Name: "Slow settlement", Steps: []Step{}, Source: &source})
	publishStockSFTPCollection(t, w.r.directory, source.Manifest, bytes.Repeat([]byte("0123456789abcdef"), 1<<16)) // sixteen seconds
	job, _ := startCollection(t, w.fixture, CollectionSelection{Workflow: Reference{ID: wf.ID, Version: wf.Version, Hash: wf.Hash}, Timeout: 600, Authority: 1}, "interrupted")
	after := func(attempt int, stop func(cancel context.CancelFunc)) *store.CollectionJob {
		t.Helper()
		until(t, w.ctx, "it is due", func() bool {
			ready, err := w.fixture.s.CollectionReady(w.ctx, w.scope, job.ID)
			if err != nil {
				t.Fatal(err)
			}
			return ready.WorkDue
		})
		ctx, cancel := context.WithCancel(w.ctx)
		defer cancel()
		began := line.back.Load()
		go func() {
			until(t, w.ctx, "the file is on its way", func() bool { return line.back.Load() > began+128<<10 })
			stop(cancel)
		}()
		if _, err := worker.WorkCollection(ctx, w.scope, job.ID, fmt.Sprint("attempt-", attempt), CollectionWorkRequest{Hash: job.Hash}); err != nil {
			t.Fatal("attempt", attempt, err)
		}
		v, err := w.fixture.s.CollectionStatus(w.ctx, w.scope, job.ID)
		if err != nil || v.Job.Attempts != attempt {
			t.Fatal(v, err)
		}
		return v.Job
	}
	if j := after(1, func(cancel context.CancelFunc) { cancel() }); j.State != "retry" || j.Reason != "attempt_interrupted" {
		t.Fatalf("after its worker was stopped: %+v", j)
	}
	if j := after(2, func(context.CancelFunc) { relay.blink() }); j.State != "retry" {
		t.Fatalf("after PostgreSQL blinked: %+v", j)
	}
	// PostgreSQL is away for longer than the lease of an attempt. Nobody writes
	// anything down, and the next worker takes the job over as it is.
	until(t, w.ctx, "the third attempt is due", func() bool {
		ready, err := w.fixture.s.CollectionReady(w.ctx, w.scope, job.ID)
		if err != nil {
			t.Fatal(err)
		}
		return ready.WorkDue
	})
	began := line.back.Load()
	go func() {
		until(t, w.ctx, "the file is on its way again", func() bool { return line.back.Load() > began+64<<10 })
		tx, err := w.admin.Begin(w.ctx)
		if err != nil {
			t.Error(err)
			return
		}
		defer tx.Rollback(w.ctx)
		for _, sql := range []string{`SET LOCAL session_replication_role=replica`, `UPDATE workflow_collection_jobs SET lease_until=clock_timestamp()`} {
			if _, err = tx.Exec(w.ctx, sql); err != nil {
				t.Error(err)
			}
		}
		if err = tx.Commit(w.ctx); err != nil {
			t.Error(err)
		}
	}()
	if _, err = worker.WorkCollection(w.ctx, w.scope, job.ID, "attempt-3", CollectionWorkRequest{Hash: job.Hash}); err == nil {
		t.Fatal("an attempt whose lease ran out wrote something down")
	}
	if ready, err := w.fixture.s.CollectionReady(w.ctx, w.scope, job.ID); err != nil || !ready.WorkDue {
		t.Fatalf("after its lease ran out: %+v %v", ready, err)
	}
	line.speed.Store(0)
	if j := after(4, func(context.CancelFunc) {}); j.State != "captured" {
		t.Fatalf("the fourth attempt: %+v", j)
	}
	// The same for a look at a source.
	line.mute.Store(true)
	x, due := scheduledCollectionFor(t, w.fixture, connection)
	x.Deadline, x.Arrival = 200, &ScheduleArrivalSelection{LateAfter: 100, Deadline: 150, Poll: 1}
	schedule := saveSchedule(t, w.fixture, x, "", 0, "stopped-look")
	waitSchedule(t, w.fixture, due)
	_, tick := tickSchedule(t, w.fixture, schedule, "stopped-look-due")
	v, err := w.fixture.s.ScheduleArrivalStatus(w.ctx, w.scope, tick.Occurrences[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(w.ctx, 2*time.Second)
	defer cancel()
	if _, err = w.fixture.s.ProbeScheduleArrival(ctx, w.scope, v.Arrival.ID, "stopped-look-probe", CollectionWorkRequest{Hash: v.Arrival.Hash}); err != nil {
		t.Fatal(err)
	}
	if v, err = w.fixture.s.ScheduleArrivalStatus(w.ctx, w.scope, v.Arrival.ID); err != nil || v.Arrival.State != "waiting" || v.Arrival.Reason != "attempt_interrupted" {
		t.Fatalf("after a look was stopped: %+v %v", v.Arrival, err)
	}
	if said := w.attention(t, "arrival_missing"); len(said) != 0 {
		t.Fatalf("Attention says %+v", said)
	}
}

// blink closes every connection to PostgreSQL once. New ones are welcome.
func (p *partition) blink() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, c := range p.conns {
		c.Close()
	}
	p.conns = nil
}

// collectionTestSourceNamed is another collection from the same partner.
func collectionTestSourceNamed(t *testing.T, w *workerFixture, connection ConnectionView) CollectionSelection {
	t.Helper()
	source := collectionTestSource()
	source.Directory, source.Manifest = "/", "other.ready.json"
	source.Connection = Reference{ID: connection.ID, Version: connection.Version, Hash: connection.Hash}
	wf := w.approved(t, Definition{Schema: 1, Name: "Another collection", Steps: []Step{}, Source: &source})
	return CollectionSelection{Workflow: Reference{ID: wf.ID, Version: wf.Version, Hash: wf.Hash}, Timeout: 604800, Authority: 1}
}
