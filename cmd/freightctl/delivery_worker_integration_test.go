//go:build integration && (linux || darwin)

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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
	"github.com/ctlplne/freightctl/internal/workflow"
)

// An operator starts one worker and forgets about it: what is approved
// afterwards is sent, a file for a partner whose server is down waits and
// says why, and both commands for "try again" make it due. The worker stops
// cleanly when asked.
func TestTheDeliveryWorkerCommandSendsWhatIsApproved(t *testing.T) {
	adminRef, runtimeRef := os.Getenv("FREIGHTCTL_TEST_ADMIN_FILE"), os.Getenv("FREIGHTCTL_TEST_RUNTIME_FILE")
	if adminRef == "" || runtimeRef == "" {
		t.Fatal("real PostgreSQL references are required")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Minute)
	defer cancel()
	dir := privateCLIDirectory(t)
	in := cleanExitInstallation(t, ctx, adminRef, runtimeRef, dir, "worker")
	key := filepath.Join(dir, "client")
	stockReceiverCommand(t, ctx, "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key)
	receiver := startStockSFTPReceiver(t, ctx, key+".pub")
	content := []byte("account;amount\n0001;10.00\n")
	file, _, err := in.custody.Accept(ctx, in.scope, "worker-source", int64(len(content)), secure.Digest(content), bytes.NewReader(content))
	if err != nil {
		t.Fatal(err)
	}
	engine := &delivery.Service{Custody: in.custody}
	approve := func(address, name string) *store.Delivery {
		t.Helper()
		made, err := engine.Create(ctx, in.scope, "create-"+name, delivery.Request{FileID: file.ID, Address: address, User: receiver.user, Directory: receiver.inbox, Filename: name,
			HostPublicFile: receiver.hostPublic, KeyFile: key, KeyPublicFile: key + ".pub"})
		if err != nil {
			t.Fatal(name, err)
		}
		queued, err := engine.Command(ctx, in.scope, made.Delivery.ID, "approve-"+name, "approve", made.Delivery.DefinitionHash, made.Delivery.Revision)
		if err != nil {
			t.Fatal(name, err)
		}
		return queued.Delivery
	}
	flags := []string{"--dsn-file", in.runtimeDSN, "--storage", in.storage, "--token-file", in.token, "--tenant", in.scope.Tenant, "--partner", in.scope.Partner}
	once := func() []workflow.DeliveryWork {
		t.Helper()
		var out bytes.Buffer
		if err := runDeliveryWorker(append(flags, "--once"), &out, io.Discard); err != nil {
			t.Fatal(err)
		}
		lines := []workflow.DeliveryWork{}
		for d := json.NewDecoder(&out); d.More(); {
			var line workflow.DeliveryWork
			if err := d.Decode(&line); err != nil {
				t.Fatal(err)
			}
			lines = append(lines, line)
		}
		return lines
	}
	if lines := once(); len(lines) != 0 {
		t.Fatalf("nothing is approved, yet the worker says %+v", lines)
	}
	const nobody = "127.0.0.1:9" // the discard port, where nobody listens
	sent, waits := approve(receiver.address, "sent.csv"), approve(nobody, "waits.csv")
	lines := map[string]workflow.DeliveryWork{}
	for _, line := range once() {
		lines[line.DeliveryID] = line
	}
	if len(lines) != 2 || lines[sent.ID].State != "succeeded" || lines[sent.ID].NextAt != nil || lines[waits.ID].State != "retry" || lines[waits.ID].Code != "receiver_connection_failed" || lines[waits.ID].Attempts != 1 || lines[waits.ID].NextAt == nil {
		t.Fatalf("the worker says %+v", lines)
	}
	if data, err := os.ReadFile(filepath.Join(receiver.inbox, sent.ID+"-sent.csv")); err != nil || !bytes.Equal(data, content) {
		t.Fatal("the partner holds something else", err)
	}

	// The two commands that say "try again".
	now, err := engine.Status(ctx, in.scope, waits.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err = run(append([]string{"delivery-retry"}, append(flags, "--delivery-id", waits.ID, "--definition-hash", now.DefinitionHash, "--expected-revision", fmt.Sprint(now.Revision), "--idempotency-key", "again")...)); err != nil {
		t.Fatal("delivery-retry", err)
	}
	if lines := once(); len(lines) != 1 || lines[0].DeliveryID != waits.ID || lines[0].Attempts != 2 {
		t.Fatalf("after delivery-retry the worker says %+v", lines)
	}
	// Soon it is due again, and would take the one knock at the closed door from
	// the run below.
	if now, err = engine.Status(ctx, in.scope, waits.ID); err != nil {
		t.Fatal(err)
	}
	if err = run(append([]string{"delivery-cancel"}, append(flags, "--delivery-id", waits.ID, "--definition-hash", now.DefinitionHash, "--expected-revision", fmt.Sprint(now.Revision), "--idempotency-key", "enough")...)); err != nil {
		t.Fatal("delivery-cancel", err)
	}
	service := &workflow.Service{Custody: in.custody}
	registered, err := service.RegisterConnection(ctx, in.scope, "connection", workflow.ConnectionRequest{Address: nobody, User: receiver.user, Directory: receiver.inbox, HostPublicFile: receiver.hostPublic, KeyFile: key, KeyPublicFile: key + ".pub"})
	var connection workflow.ConnectionView
	if err != nil || json.Unmarshal(registered.Resource, &connection) != nil {
		t.Fatal(err)
	}
	drafted, err := service.Draft(ctx, in.scope, "draft", workflow.DraftRequest{Definition: workflow.Definition{Schema: 1, Name: "nightly", Steps: []workflow.Step{{ID: "send", Kind: "sftp.deliver",
		Connection: workflow.Reference{ID: connection.ID, Version: 1, Hash: connection.Hash}, Filename: "nightly.csv"}}}})
	var cfg store.Configuration
	if err != nil || json.Unmarshal(drafted.Resource, &cfg) != nil {
		t.Fatal(err)
	}
	if _, err = service.Decide(ctx, in.scope, cfg.ID, 1, "approve", "approve", workflow.Decision{Hash: cfg.Hash, Revision: 1}); err != nil {
		t.Fatal(err)
	}
	started, err := service.Run(ctx, in.scope, "run", workflow.RunRequest{Workflow: workflow.Reference{ID: cfg.ID, Version: 1, Hash: cfg.Hash}, FileID: file.ID})
	var r store.WorkflowRun
	if err != nil || json.Unmarshal(started.Resource, &r) != nil {
		t.Fatal(err)
	}
	tried := func() *workflow.RunView {
		t.Helper()
		once()
		v, err := service.Status(ctx, in.scope, r.ID)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	first := tried()
	if first.Steps[0].State != "retry" || first.Steps[0].Attempts != 1 {
		t.Fatalf("the run's step: %+v", first.Steps)
	}
	if err = run(append([]string{"workflow-retry"}, append(flags, "--run-id", r.ID, "--definition-hash", cfg.Hash, "--expected-revision", fmt.Sprint(first.Run.Revision), "--idempotency-key", "again")...)); err != nil {
		t.Fatal("workflow-retry", err)
	}
	if v := tried(); v.Steps[0].Attempts != 2 {
		t.Fatalf("after workflow-retry the run's step: %+v", v.Steps)
	}

	// As a process of its own, for everybody: with an account that may do nothing
	// else, made with the commands of docs/delivery-worker.md, started once and
	// stopped by a signal.
	workers := filepath.Join(dir, "worker.token")
	if err = run([]string{"token", "--token-file", workers}); err != nil {
		t.Fatal(err)
	}
	request := filepath.Join(dir, "worker.json")
	if err = os.WriteFile(request, []byte(`{"operation":"create","account_id":"`+secure.NewID()+`","expected_revision":0,"policy":{"label":"Delivery worker","namespace_root":"/","permissions":["operate"]}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err = run(append([]string{"account-create"}, append(flags, "--new-token-file", workers, "--request-file", request, "--idempotency-key", "delivery-worker")...)); err != nil {
		t.Fatal("account-create", err)
	}
	everybody := append([]string{"--all-accounts", "--token-file", workers}, flags[:4]...)
	everybody = append(everybody, flags[6:]...)
	if err = runDeliveryWorker(append(everybody[1:], "--once"), io.Discard, io.Discard); !errors.Is(err, store.ErrForbidden) {
		t.Fatal("the worker's account sends something of its own:", err)
	}
	binary := filepath.Join(dir, "freightctl")
	build := exec.CommandContext(ctx, "sh", "scripts/go.sh", "build", "-o", binary, "./cmd/freightctl")
	build.Dir = filepath.Join("..", "..")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	var out bytes.Buffer
	process := exec.CommandContext(ctx, binary, append([]string{"delivery-worker", "--poll", "1s"}, everybody...)...)
	process.Stdout, process.Stderr = &out, io.Discard
	if err = process.Start(); err != nil {
		t.Fatal(err)
	}
	late := approve(receiver.address, "late.csv")
	for deadline := time.Now().Add(time.Minute); ; time.Sleep(100 * time.Millisecond) {
		if d, err := engine.Status(ctx, in.scope, late.ID); err != nil {
			t.Fatal(err)
		} else if d.State == "succeeded" {
			break
		} else if time.Now().After(deadline) {
			t.Fatal("the running worker did not send", d.State)
		}
	}
	if err = process.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	if err = process.Wait(); err != nil || !strings.Contains(out.String(), late.ID) || !strings.Contains(out.String(), `"account_id"`) || strings.Contains(out.String(), key) || strings.Contains(out.String(), receiver.inbox) {
		t.Fatal("the worker's end and its lines", err)
	}
	for name, args := range map[string][]string{"no account": {"--tenant", in.scope.Tenant}, "a pause of nothing": append(flags, "--poll", "0s"), "a word": append(flags, "now")} {
		if err = runDeliveryWorker(args, io.Discard, io.Discard); err == nil {
			t.Error("accepted:", name)
		}
	}
}
