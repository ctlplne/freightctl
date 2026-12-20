//go:build integration && (linux || darwin)

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/delivery"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/ctlplne/freightctl/internal/workflow"
)

// TestRestoreHoldStopsInFlightDeliveriesUntilTheirOwnerDecides plays the
// moment after a restore from backup on a clean installation with a
// task-owned stock OpenSSH receiver. Three deliveries the backup lists as
// queued and one draft are restored; restore-hold (deployment maintenance,
// admin reference) moves the three queued ones to blocked with
// held_after_restore, each through its own journaled transition, and
// leaves the draft alone. A worker refuses a held delivery and the
// receiver gets nothing. Its owner releases one (it goes back to the queue
// and is then delivered), cancels another (cancelled_after_restore), and
// cannot release a delivery twice. A delivery blocked for another reason
// (a foreign file at its reserved name) can be neither released nor
// cancelled this way. Running restore-hold again holds nothing new. A
// workflow run's queued step is held too: the run needs attention and
// sends nothing until its owner releases that delivery, after which the
// run's next work delivers it.
func TestRestoreHoldStopsInFlightDeliveriesUntilTheirOwnerDecides(t *testing.T) {
	ctx := context.Background()
	adminRef, runtimeRef := os.Getenv("FREIGHTCTL_TEST_ADMIN_FILE"), os.Getenv("FREIGHTCTL_TEST_RUNTIME_FILE")
	if adminRef == "" || runtimeRef == "" {
		t.Fatal("real PostgreSQL references are required")
	}
	dir := privateCLIDirectory(t)
	in := cleanExitInstallation(t, ctx, adminRef, runtimeRef, dir, "restored")
	key, keyPub := filepath.Join(dir, "client"), filepath.Join(dir, "client.pub")
	if err := secure.GenerateSSHHostIdentity(key, keyPub); err != nil {
		t.Fatal(err)
	}
	receiver := startStockSFTPReceiver(t, ctx, keyPub)
	data := []byte("account;amount\n0001;10.00\n")
	file, _, err := in.custody.Accept(ctx, in.scope, "restore-hold-source", int64(len(data)), secure.Digest(data), bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	engine := &delivery.Service{Custody: in.custody}
	create := func(name string, queue bool) *store.Delivery {
		t.Helper()
		r, err := engine.Create(ctx, in.scope, "restore-hold-"+name, delivery.Request{FileID: file.ID, Address: receiver.address, User: receiver.user,
			Directory: receiver.inbox, Filename: name, HostPublicFile: receiver.hostPublic, KeyFile: key, KeyPublicFile: keyPub})
		if err != nil {
			t.Fatal(name, err)
		}
		if !queue {
			return r.Delivery
		}
		approved, err := engine.Command(ctx, in.scope, r.Delivery.ID, "restore-hold-approve-"+name, "approve", r.Delivery.DefinitionHash, r.Delivery.Revision)
		if err != nil {
			t.Fatal(name, err)
		}
		return approved.Delivery
	}
	released, cancelled, twice := create("released.csv", true), create("cancelled.csv", true), create("twice.csv", true)
	draft := create("draft.csv", false)
	// A delivery blocked for its own reason: a foreign file already sits at
	// its reserved name, so its worker blocks without overwriting it.
	foreign := create("foreign.csv", true)
	if err = os.WriteFile(filepath.Join(receiver.inbox, foreign.ID+"-foreign.csv"), []byte("someone else's file\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if done, err := engine.Work(ctx, in.scope, foreign.ID); err != nil || done.State != "blocked" {
		t.Fatalf("the foreign-name delivery: %v %+v", err, done)
	}
	// A workflow run whose step was queued when the backup was taken.
	registered, err := in.flows.RegisterConnection(ctx, in.scope, "restore-hold-connection", workflow.ConnectionRequest{Address: receiver.address, User: receiver.user,
		Directory: receiver.inbox, HostPublicFile: receiver.hostPublic, KeyFile: key, KeyPublicFile: keyPub})
	if err != nil {
		t.Fatal(err)
	}
	var connection workflow.ConnectionView
	if err = json.Unmarshal(registered.Resource, &connection); err != nil {
		t.Fatal(err)
	}
	drafted, err := in.flows.Draft(ctx, in.scope, "restore-hold-draft", workflow.DraftRequest{Definition: workflow.Definition{Schema: 1, Name: "Nightly settlement", Steps: []workflow.Step{{ID: "send",
		Kind: "sftp.deliver", Connection: workflow.Reference{ID: connection.ID, Version: connection.Version, Hash: connection.Hash}, Filename: "run.csv"}}}})
	if err != nil {
		t.Fatal(err)
	}
	var wf store.Configuration
	if err = json.Unmarshal(drafted.Resource, &wf); err != nil {
		t.Fatal(err)
	}
	approved, err := in.flows.Decide(ctx, in.scope, wf.ID, wf.Version, "restore-hold-approve-workflow", "approve", workflow.Decision{Hash: wf.Hash, Revision: wf.Revision})
	if err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(approved.Resource, &wf); err != nil {
		t.Fatal(err)
	}
	started, err := in.flows.Run(ctx, in.scope, "restore-hold-run", workflow.RunRequest{Workflow: workflow.Reference{ID: wf.ID, Version: wf.Version, Hash: wf.Hash}, FileID: file.ID})
	if err != nil {
		t.Fatal(err)
	}
	var run store.WorkflowRun
	if err = json.Unmarshal(started.Resource, &run); err != nil {
		t.Fatal(err)
	}

	// The restore hold.
	held, err := store.HoldAfterRestore(ctx, in.adminDSN)
	if err != nil || held.Held != 4 || held.ByState["queued"] != 4 {
		t.Fatalf("restore-hold: %+v %v", held, err)
	}
	status := func(d *store.Delivery) *store.Delivery {
		t.Helper()
		now, err := engine.Status(ctx, in.scope, d.ID)
		if err != nil {
			t.Fatal(err)
		}
		return now
	}
	code := func(d *store.Delivery) string {
		var o struct {
			Code     string `json:"code"`
			Previous string `json:"previous_state"`
		}
		if json.Unmarshal(d.Observation, &o) != nil {
			return ""
		}
		return o.Code + ":" + o.Previous
	}
	for _, d := range []*store.Delivery{released, cancelled, twice} {
		if now := status(d); now.State != "blocked" || code(now) != "held_after_restore:queued" || now.Revision != d.Revision+1 || now.Fence != d.Fence || now.Attempts != d.Attempts {
			t.Fatalf("%s after restore-hold: %+v", d.ID, now)
		}
	}
	if now := status(draft); now.State != "draft" || now.Revision != draft.Revision {
		t.Fatalf("the draft was held: %+v", now)
	}
	if again, err := store.HoldAfterRestore(ctx, in.adminDSN); err != nil || again.Held != 0 {
		t.Fatalf("restore-hold again: %+v %v", again, err)
	}
	// Nothing held is sent.
	if _, err = engine.Work(ctx, in.scope, released.ID); err == nil {
		t.Fatal("a worker started a held delivery")
	}
	if entries, _ := os.ReadDir(receiver.inbox); len(entries) != 1 {
		t.Fatalf("the receiver holds %d files, want only the foreign one", len(entries))
	}

	// Its owner decides, delivery by delivery.
	command := func(d *store.Delivery, key, action string) (*delivery.Result, error) {
		now := status(d)
		return engine.Command(ctx, in.scope, d.ID, key, action, now.DefinitionHash, now.Revision)
	}
	if r, err := command(released, "restore-hold-release", "release"); err != nil || r.Delivery.State != "queued" || code(r.Delivery) != "released_after_restore:" {
		t.Fatalf("release: %v %+v", err, r)
	}
	if done, err := engine.Work(ctx, in.scope, released.ID); err != nil || done.State != "succeeded" {
		t.Fatalf("the released delivery: %v %+v", err, done)
	}
	if got, err := os.ReadFile(filepath.Join(receiver.inbox, released.ID+"-released.csv")); err != nil || !bytes.Equal(got, data) {
		t.Fatal("the released delivery did not arrive", err)
	}
	if r, err := command(cancelled, "restore-hold-cancel", "cancel"); err != nil || r.Delivery.State != "cancelled" || code(r.Delivery) != "cancelled_after_restore:" {
		t.Fatalf("cancel: %v %+v", err, r)
	}
	if _, err = command(twice, "restore-hold-twice-1", "release"); err != nil {
		t.Fatal(err)
	}
	if _, err = command(twice, "restore-hold-twice-2", "release"); !errors.Is(err, store.ErrState) {
		t.Fatal("a queued delivery was released again", err)
	}
	for _, action := range []string{"release", "cancel"} {
		if _, err = command(foreign, "restore-hold-foreign-"+action, action); !errors.Is(err, store.ErrState) {
			t.Fatalf("%s of a delivery blocked for another reason: %v", action, err)
		}
	}
	// The run's own delivery was held too: the run needs attention and sends
	// nothing until its owner releases that delivery; then the run's next
	// work delivers it.
	view, err := in.flows.Status(ctx, in.scope, run.ID)
	if err != nil || len(view.Steps) != 1 || view.Steps[0].State != "blocked" || view.ObservedState != "attention" {
		t.Fatalf("the run after restore-hold: %v %+v", err, view)
	}
	step := &store.Delivery{ID: view.Steps[0].DeliveryID}
	if _, err = in.flows.Work(ctx, in.scope, run.ID, "restore-hold-run-work-held"); err == nil {
		if after, _ := in.flows.Status(ctx, in.scope, run.ID); after.Steps[0].State != "blocked" {
			t.Fatal("the run's held delivery moved without its owner", after.Steps[0])
		}
	}
	if _, err = os.Stat(filepath.Join(receiver.inbox, step.ID+"-run.csv")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("the run's held delivery reached the receiver", err)
	}
	if r, err := command(step, "restore-hold-run-release", "release"); err != nil || r.Delivery.State != "queued" {
		t.Fatalf("release the run's delivery: %v %+v", err, r)
	}
	if worked, err := in.flows.Work(ctx, in.scope, run.ID, "restore-hold-run-work"); err != nil || worked.Status == nil || worked.Status.Run.State != "succeeded" {
		t.Fatalf("the run after its delivery was released: %v %+v", err, worked)
	}
	if got, err := os.ReadFile(filepath.Join(receiver.inbox, step.ID+"-run.csv")); err != nil || !bytes.Equal(got, data) {
		t.Fatal("the run's released delivery did not arrive", err)
	}
}
