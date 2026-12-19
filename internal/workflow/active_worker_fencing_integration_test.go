//go:build integration && (linux || darwin)

package workflow

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/delivery"
	"github.com/ctlplne/freightctl/internal/store"
)

// A worker that stops mid-transfer is like a courier who falls asleep holding a
// parcel: after the lease runs out, a second courier gets a new, higher fence
// number and delivers it. When the first wakes up, every step it tries carries
// the old number and is refused, so the receiver sees exactly one delivery.
//
// Actual delivery-work processes, PostgreSQL, custody and a stock OpenSSH
// receiver. The first worker is frozen with SIGSTOP while it streams a 4 MiB
// file and resumed with SIGCONT after another worker has finished it.
func TestFrozenDeliveryWorkerLosesItsFenceAndCannotPublish(t *testing.T) {
	binary := routingKeyCLI(t)
	f := setup(t)
	// Two 30-second leases and three real worker processes exceed the shared
	// fixture's one-minute budget.
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	t.Cleanup(cancel)
	f.ctx = ctx
	began := time.Now()
	receiver := newMixedStockReceiver(t, f)
	sender := &delivery.Service{Custody: f.s.Custody}
	payload := make([]byte, 4<<20)
	for i := range payload {
		payload[i] = byte(i*31 + i>>13)
	}
	large, _, err := f.s.Custody.Accept(f.ctx, f.scope, "active-large", int64(len(payload)), secure.Digest(payload), bytes.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	queue := func(key string, file *store.File, name string) *store.Delivery {
		t.Helper()
		created, err := sender.Create(f.ctx, f.scope, key, delivery.Request{FileID: file.ID, Address: "127.0.0.1:" + receiver.port, User: receiver.user,
			Directory: receiver.directory, Filename: name, HostPublicFile: filepath.Join(filepath.Dir(receiver.directory), "host.pub"),
			KeyFile: receiver.client, KeyPublicFile: receiver.client + ".pub"})
		if err != nil {
			t.Fatal(err)
		}
		queued, err := sender.Command(f.ctx, f.scope, created.Delivery.ID, key+"-queue", "approve", created.Delivery.DefinitionHash, created.Delivery.Revision)
		if err != nil {
			t.Fatal(err)
		}
		return queued.Delivery
	}
	big := queue("active-big", large, "large.dat")
	small := queue("active-small", f.file, "small.csv")
	type worker struct {
		cmd            *exec.Cmd
		stdout, stderr bytes.Buffer
		done           chan error
	}
	start := func(id string) *worker {
		t.Helper()
		w := &worker{done: make(chan error, 1)}
		w.cmd = exec.Command(binary, "delivery-work", "--dsn-file", f.runtimePath, "--storage", f.storagePath, "--token-file", f.tokenPath,
			"--tenant", f.scope.Tenant, "--partner", f.scope.Partner, "--delivery-id", id)
		w.cmd.Env = append(os.Environ(), "GOMAXPROCS=1", "GOMEMLIMIT=192MiB")
		w.cmd.Stdout, w.cmd.Stderr = &w.stdout, &w.stderr
		if err := w.cmd.Start(); err != nil {
			t.Fatal(err)
		}
		go func() { w.done <- w.cmd.Wait() }()
		t.Cleanup(func() {
			if w.cmd.ProcessState == nil {
				_ = w.cmd.Process.Signal(syscall.SIGCONT)
				_ = w.cmd.Process.Kill()
				<-w.done
			}
		})
		return w
	}
	finish := func(w *worker, limit time.Duration) error {
		t.Helper()
		select {
		case err := <-w.done:
			return err
		case <-time.After(limit):
			t.Fatal("delivery worker did not finish")
			return nil
		}
	}
	status := func(id string) *store.Delivery {
		t.Helper()
		d, err := sender.Status(f.ctx, f.scope, id)
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	events := func(id string) int {
		t.Helper()
		var n int
		if err := f.admin.QueryRow(f.ctx, `SELECT count(*) FROM events WHERE resource_id=$1`, id).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	stage := func(fence string) string {
		return filepath.Join(receiver.directory, ".freightctl-"+big.ID+"-"+fence+".partial")
	}
	final := filepath.Join(receiver.directory, big.ID+"-large.dat")

	// 1. The first worker claims fence 1 and starts streaming. Freeze it while
	// its staging file is partly written.
	first := start(big.ID)
	deadline := time.Now().Add(20 * time.Second)
	for {
		if info, err := os.Stat(stage("1")); err == nil && info.Size() >= 64<<10 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("first worker never began staging")
		}
		time.Sleep(2 * time.Millisecond)
	}
	if err = first.cmd.Process.Signal(syscall.SIGSTOP); err != nil {
		t.Fatal(err)
	}
	time.Sleep(300 * time.Millisecond)
	frozen, err := os.Stat(stage("1"))
	if err != nil || frozen.Size() >= int64(len(payload)) {
		t.Fatal("the first worker was not frozen mid-transfer", err)
	}
	claimed := status(big.ID)
	if claimed.State != "staging" || claimed.Fence != 1 || claimed.Attempts != 1 || claimed.LeaseUntil == nil {
		t.Fatalf("frozen claim: %+v", claimed)
	}
	sessions := receiver.sessions(t)

	t.Logf("step at %s", time.Since(began).Round(time.Millisecond))
	// 2. While the frozen worker's lease is live, a second worker is refused
	// before it contacts the receiver, and the intent is unchanged.
	early := start(big.ID)
	if err = finish(early, 30*time.Second); err == nil || early.stderr.String() != "freightctl: "+store.ErrState.Error()+"\n" {
		t.Fatalf("a second worker was not refused for the live lease: %v %q", err, early.stderr.String())
	}
	if again := status(big.ID); again.Revision != claimed.Revision || again.Fence != 1 || receiver.sessions(t) != sessions {
		t.Fatal("a refused takeover changed the intent or contacted the receiver")
	}

	t.Logf("step at %s", time.Since(began).Round(time.Millisecond))
	// 3. Under load: the frozen worker still holds one of the two database-wide
	// stream slots and this test holds the other. Another delivery is refused
	// for capacity without being claimed, then completes once a slot is free.
	check, release, err := f.s.Custody.DB.DeliveryWorkerSlot(f.ctx)
	if err != nil || check() != nil {
		t.Fatal("the second stream slot was not free", err)
	}
	t.Cleanup(release) // Idempotent; a held connection would stall pool shutdown.
	over := start(small.ID)
	if err = finish(over, 30*time.Second); err == nil || over.stderr.String() != "freightctl: "+store.ErrLimit.Error()+"\n" {
		t.Fatalf("a delivery was not refused for stream capacity: %v %q", err, over.stderr.String())
	}
	if waiting := status(small.ID); waiting.State != "queued" || waiting.Attempts != 0 || waiting.Fence != 0 || receiver.sessions(t) != sessions {
		t.Fatalf("a capacity refusal claimed the delivery: %+v", waiting)
	}
	release()
	if err = finish(start(small.ID), 30*time.Second); err != nil || status(small.ID).State != "succeeded" {
		t.Fatal("the queued delivery did not complete when capacity returned", err)
	}
	receiver.requireBytes(t, f, small.ID+"-small.csv")

	t.Logf("step at %s", time.Since(began).Round(time.Millisecond))
	// 4. The lease runs out on the database clock. A new worker takes over
	// with fence 2, stages its own copy and publishes exactly once.
	waitCollectionSQL(t, f, 40*time.Second, `SELECT clock_timestamp()>=lease_until FROM delivery_intents WHERE delivery_id=$1`, big.ID)
	second := start(big.ID)
	if err = finish(second, 40*time.Second); err != nil {
		t.Fatal("takeover failed", err, secure.Digest(second.stderr.Bytes()))
	}
	done := status(big.ID)
	if done.State != "succeeded" || done.Fence != 2 || done.Attempts != 2 {
		t.Fatalf("takeover result: %+v", done)
	}
	if got, err := os.ReadFile(final); err != nil || !bytes.Equal(got, payload) {
		t.Fatal("published bytes differ", err)
	}
	if _, err = os.Stat(stage("2")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("the successful worker kept its staging name", err)
	}
	settled := events(big.ID)

	t.Logf("step at %s", time.Since(began).Round(time.Millisecond))
	// 5. The first worker wakes up holding fence 1. Its next lease check or
	// renewal is refused; it exits with an error and no receipt, and nothing
	// about the intent or the receiver changes.
	if err = first.cmd.Process.Signal(syscall.SIGCONT); err != nil {
		t.Fatal(err)
	}
	err = finish(first, 40*time.Second)
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() <= 0 || first.stdout.Len() != 0 {
		t.Fatalf("the stale worker did not stop cleanly without a receipt: %v %q", err, first.stdout.String())
	}
	// The resumed loop's lease check and its renewal race. Either way the
	// worker reports the fence: a refused renewal cancels the attempt with
	// the refusal as its cause, so whatever the attempt was doing when it
	// stopped (even its next transaction's isolation check), the report is
	// the refusal, not "context canceled".
	if got := first.stderr.String(); got != "freightctl: "+store.ErrRevision.Error()+"\n" {
		t.Fatalf("the stale worker stopped for another reason: %q", got)
	}
	after := status(big.ID)
	if after.State != "succeeded" || after.Revision != done.Revision || after.Fence != 2 || events(big.ID) != settled {
		t.Fatalf("the stale worker changed the settled intent: %+v", after)
	}
	if got, err := os.ReadFile(final); err != nil || !bytes.Equal(got, payload) {
		t.Fatal("the stale worker changed the published file", err)
	}
	entries, err := os.ReadDir(receiver.directory)
	if err != nil {
		t.Fatal(err)
	}
	published := 0
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), big.ID+"-") {
			published++
		}
	}
	if published != 1 {
		t.Fatalf("expected exactly one published copy, found %d", published)
	}
	// The stale staging file is retained, never guessed away and never published.
	if info, err := os.Stat(stage("1")); err != nil || info.Size() > int64(len(payload)) {
		t.Fatal("the stale staging file was not retained as evidence", err)
	}
	receiver.requireBytesOf(t, f, big.ID+"-large.dat", payload)
}
