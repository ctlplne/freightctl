//go:build integration

package workflow

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/delivery"
	"github.com/ctlplne/freightctl/internal/store"
)

// TestCancelledWhileStagingNeverReachesTheStockReceiver cancels a real
// delivery-work process's attempt while it streams a 4 MiB file to a stock
// OpenSSH receiver, with the operator's own command. The worker is frozen
// with SIGSTOP once its stage file holds 64 KiB, so the cancel lands while it
// still holds a live lease; `freightctl delivery-cancel` with the revision the
// operator read is accepted, and the delivery is cancelled with the same
// fence and attempt. Resumed with SIGCONT, the worker's next lease check or
// renewal is refused: it exits non-zero with the fence refusal and no
// receipt. The receiver never gets the final name; the partial stage file
// stays where the worker left it (named by the delivery and fence) for the
// receiver's cleanup, and a later worker is refused without staging again.
func TestCancelledWhileStagingNeverReachesTheStockReceiver(t *testing.T) {
	binary := routingKeyCLI(t)
	f := setup(t)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	t.Cleanup(cancel)
	f.ctx = ctx
	receiver := newMixedStockReceiver(t, f)
	sender := &delivery.Service{Custody: f.s.Custody}
	payload := make([]byte, 4<<20)
	for i := range payload {
		payload[i] = byte(i*37 + i>>11)
	}
	large, _, err := f.s.Custody.Accept(f.ctx, f.scope, "cancel-staging-large", int64(len(payload)), secure.Digest(payload), bytes.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	created, err := sender.Create(f.ctx, f.scope, "cancel-staging-stock", delivery.Request{FileID: large.ID, Address: "127.0.0.1:" + receiver.port, User: receiver.user,
		Directory: receiver.directory, Filename: "large.dat", HostPublicFile: filepath.Join(filepath.Dir(receiver.directory), "host.pub"),
		KeyFile: receiver.client, KeyPublicFile: receiver.client + ".pub"})
	if err != nil {
		t.Fatal(err)
	}
	queued, err := sender.Command(f.ctx, f.scope, created.Delivery.ID, "cancel-staging-stock-queue", "approve", created.Delivery.DefinitionHash, created.Delivery.Revision)
	if err != nil {
		t.Fatal(err)
	}
	id := queued.Delivery.ID
	selectors := []string{"--dsn-file", f.runtimePath, "--storage", f.storagePath, "--token-file", f.tokenPath, "--tenant", f.scope.Tenant, "--partner", f.scope.Partner, "--delivery-id", id}
	command := func(args ...string) *exec.Cmd {
		c := exec.CommandContext(f.ctx, binary, append(args, selectors...)...)
		c.Env = append(os.Environ(), "GOMAXPROCS=1", "GOMEMLIMIT=192MiB")
		return c
	}
	stage := filepath.Join(receiver.directory, ".freightctl-"+id+"-1.partial")
	final := filepath.Join(receiver.directory, id+"-large.dat")
	events := func() int {
		t.Helper()
		var n int
		if err := f.admin.QueryRow(f.ctx, `SELECT count(*) FROM events WHERE resource_id=$1`, id).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	// 1. A real worker claims fence 1 and streams; freeze it mid-stage.
	worker := command("delivery-work")
	var workerOut, workerErr bytes.Buffer
	worker.Stdout, worker.Stderr = &workerOut, &workerErr
	if err = worker.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan error, 1)
	go func() { exited <- worker.Wait() }()
	t.Cleanup(func() {
		if worker.ProcessState == nil {
			_ = worker.Process.Signal(syscall.SIGCONT)
			_ = worker.Process.Kill()
			<-exited
		}
	})
	for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(2 * time.Millisecond) {
		if info, err := os.Stat(stage); err == nil && info.Size() >= 64<<10 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the worker never began staging")
		}
	}
	if err = worker.Process.Signal(syscall.SIGSTOP); err != nil {
		t.Fatal(err)
	}
	time.Sleep(300 * time.Millisecond)
	frozen, err := os.Stat(stage)
	if err != nil || frozen.Size() >= int64(len(payload)) {
		t.Fatal("the worker was not frozen mid-stage", err)
	}
	seen, err := sender.Status(f.ctx, f.scope, id)
	if err != nil || seen.State != "staging" || seen.Fence != 1 || seen.LeaseOwner == "" {
		t.Fatalf("the frozen attempt is not staging: %+v %v", seen, err)
	}

	// 2. The operator cancels it with the revision they read.
	out, err := command("delivery-cancel", "--definition-hash", seen.DefinitionHash, "--expected-revision", strconv.FormatInt(seen.Revision, 10),
		"--idempotency-key", "cancel-staging-stock-operator").CombinedOutput()
	if err != nil {
		t.Fatalf("delivery-cancel: %v %s", err, out)
	}
	var receipt struct {
		Delivery store.Delivery `json:"delivery"`
	}
	if err = json.Unmarshal(out, &receipt); err != nil || receipt.Delivery.State != "cancelled" || receipt.Delivery.Fence != 1 || receipt.Delivery.Attempts != 1 ||
		receipt.Delivery.LeaseOwner != "" || observed(receipt.Delivery.Observation) != "cancelled_while_staging" {
		t.Fatalf("delivery-cancel receipt: %v %s", err, out)
	}
	settled := events()

	// 3. Resumed, the worker is refused at its next check and stops.
	if err = worker.Process.Signal(syscall.SIGCONT); err != nil {
		t.Fatal(err)
	}
	select {
	case err = <-exited:
	case <-time.After(60 * time.Second):
		t.Fatal("the resumed worker kept going after the cancel")
	}
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() <= 0 || workerOut.Len() != 0 {
		t.Fatalf("the cancelled worker did not stop without a receipt: %v %q", err, workerOut.String())
	}
	if got := workerErr.String(); got != "freightctl: "+store.ErrRevision.Error()+"\n" {
		t.Fatalf("the cancelled worker stopped for another reason: %q", got)
	}
	if _, err = os.Stat(final); !os.IsNotExist(err) {
		t.Fatal("the receiver got the final name after the cancel", err)
	}
	left, err := os.Stat(stage)
	if err != nil || left.Size() >= int64(len(payload)) {
		t.Fatal("the partial stage file is not where the worker left it", err)
	}
	if after, err := sender.Status(f.ctx, f.scope, id); err != nil || after.State != "cancelled" || after.Revision != receipt.Delivery.Revision || events() != settled {
		t.Fatalf("the stopped worker changed the cancelled delivery: %+v %v", after, err)
	}

	// 4. A later worker is refused before it stages anything.
	if out, err = command("delivery-work").CombinedOutput(); err == nil {
		t.Fatalf("a worker ran a cancelled delivery: %s", out)
	}
	if _, err = os.Stat(filepath.Join(receiver.directory, ".freightctl-"+id+"-2.partial")); !os.IsNotExist(err) {
		t.Fatal("a later worker staged the cancelled delivery again", err)
	}
	entries, err := os.ReadDir(receiver.directory)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.Contains(e.Name(), id) && e.Name() != filepath.Base(stage) {
			t.Fatalf("the receiver holds %s after the cancel", e.Name())
		}
	}
	t.Logf("cancelled while staging %d of %d bytes; the worker stopped with %q; the receiver holds only the partial stage", frozen.Size(), len(payload), workerErr.String())
}
