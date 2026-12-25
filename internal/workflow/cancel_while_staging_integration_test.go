//go:build integration

package workflow

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/delivery"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/jackc/pgx/v5/pgconn"
)

// silentReceiver accepts TCP connections and never says a word, so an SFTP
// attempt waits in the SSH greeting until a cancellation ends it, or until it
// gives a silent server up after a minute: an attempt held in staging on
// purpose.
func silentReceiver(t *testing.T) (string, <-chan net.Conn) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	held := make(chan net.Conn, 8)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			held <- c
		}
	}()
	t.Cleanup(func() {
		l.Close()
		for {
			select {
			case c := <-held:
				c.Close()
			default:
				return
			}
		}
	})
	return l.Addr().String(), held
}

// observed is the code of a delivery's observation.
func observed(raw json.RawMessage) string {
	var o struct {
		Code string `json:"code"`
	}
	if json.Unmarshal(raw, &o) != nil {
		return ""
	}
	return o.Code
}

type attemptOutcome struct {
	err  error
	took time.Duration
}

// heldAttempt starts work in the background and waits until it reaches the
// silent receiver, so the delivery is staging with a live lease.
func heldAttempt(t *testing.T, held <-chan net.Conn, work func() error) <-chan attemptOutcome {
	t.Helper()
	done := make(chan attemptOutcome, 1)
	began := time.Now()
	go func() {
		err := work()
		done <- attemptOutcome{err, time.Since(began)}
	}()
	select {
	case c := <-held:
		t.Cleanup(func() { c.Close() })
	case o := <-done:
		t.Fatalf("the attempt ended before reaching the receiver: %v", o.err)
	case <-time.After(30 * time.Second):
		t.Fatal("the attempt never reached the receiver")
	}
	return done
}

// TestCancelWhileStagingStopsTheAttemptBeforeItPublishes pins active
// cancellation. Staging is the part of an attempt before its publication
// intent: the worker holds the lease and writes a stage name (or uploads
// parts) that the receiver does not treat as delivered. Cancelling then is
// honest, and it used to be refused ("operation does not match the current
// resource state") for both a direct delivery and a workflow run.
//
// Direct delivery: the worker renews its lease every five seconds and each
// renewal is a revision, so the cancel names the revision the operator saw
// before a renewal; it is still the same attempt and is accepted, while a
// revision from before the attempt was claimed is refused as stale. Migration
// 176's guard accepts staging to cancelled only with the lease cleared and a
// cancellation code, so a write that keeps the lease, or names another
// reason, is refused by the database itself. After the cancel the delivery
// is cancelled with the same fence and attempt count, the held worker stops
// at its next renewal (long before a silent server is given up) reporting the
// refusal, and no later work runs.
//
// Workflow run: cancelling the run while its step stages cancels the step's
// delivery (workflow_cancelled_while_staging) and the run, and the held
// worker stops the same way.
func TestCancelWhileStagingStopsTheAttemptBeforeItPublishes(t *testing.T) {
	t.Run("direct delivery", func(t *testing.T) {
		f := setup(t)
		address, held := silentReceiver(t)
		sender := &delivery.Service{Custody: f.s.Custody}
		created, err := sender.Create(f.ctx, f.scope, "cancel-staging-direct", delivery.Request{FileID: f.file.ID, Address: address, User: f.request.User,
			Directory: f.request.Directory, Filename: "cancelled.csv", HostPublicFile: f.request.HostPublicFile, KeyFile: f.request.KeyFile, KeyPublicFile: f.request.KeyPublicFile})
		if err != nil {
			t.Fatal(err)
		}
		queued, err := sender.Command(f.ctx, f.scope, created.Delivery.ID, "cancel-staging-direct-queue", "approve", created.Delivery.DefinitionHash, created.Delivery.Revision)
		if err != nil {
			t.Fatal(err)
		}
		id := queued.Delivery.ID
		done := heldAttempt(t, held, func() error { _, err := sender.Work(f.ctx, f.scope, id); return err })
		seen, err := sender.Status(f.ctx, f.scope, id)
		if err != nil || seen.State != "staging" || seen.Fence != 1 || seen.LeaseOwner == "" {
			t.Fatalf("the held attempt is not staging: %+v %v", seen, err)
		}
		// Wait for a renewal, so the revision the operator saw is behind.
		for deadline := time.Now().Add(12 * time.Second); ; time.Sleep(200 * time.Millisecond) {
			now, err := sender.Status(f.ctx, f.scope, id)
			if err != nil {
				t.Fatal(err)
			}
			if now.Revision > seen.Revision && now.State == "staging" && now.Fence == seen.Fence {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("no lease renewal while staging: %+v", now)
			}
		}

		// The database refuses a cancellation that keeps the lease or names
		// no cancellation.
		forged := func(keepLease bool, code string) error {
			t.Helper()
			tx, err := f.s.Custody.DB.Begin(f.ctx, f.scope)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Tx.Rollback(f.ctx)
			d, err := tx.Delivery(f.ctx, id, true)
			if err != nil {
				t.Fatal(err)
			}
			previous := d.Revision
			d.Revision++
			d.State = "cancelled"
			if !keepLease {
				d.LeaseOwner, d.LeaseUntil = "", nil
			}
			d.Observation = json.RawMessage(`{"code":"` + code + `"}`)
			return tx.SaveDelivery(f.ctx, d, previous)
		}
		for _, c := range []struct {
			keep bool
			code string
		}{{true, "cancelled_while_staging"}, {false, "operator_said_so"}} {
			var refused *pgconn.PgError
			if err := forged(c.keep, c.code); !errors.As(err, &refused) || refused.Code != "23514" {
				t.Fatalf("the guard accepted staging to cancelled (lease kept %t, code %s): %v", c.keep, c.code, err)
			}
		}

		// A revision from before the claim is stale; the one seen while
		// staging is the same attempt.
		if _, err = sender.Command(f.ctx, f.scope, id, "cancel-staging-direct-stale", "cancel", queued.Delivery.DefinitionHash, queued.Delivery.Revision); !errors.Is(err, store.ErrRevision) {
			t.Fatalf("a cancel aimed at the queued revision: %v", err)
		}
		cancelled, err := sender.Command(f.ctx, f.scope, id, "cancel-staging-direct-now", "cancel", seen.DefinitionHash, seen.Revision)
		if err != nil {
			t.Fatalf("a cancel aimed at the staging attempt: %v", err)
		}
		cancelledAt := time.Now()
		c := cancelled.Delivery
		if c.State != "cancelled" || c.LeaseOwner != "" || c.LeaseUntil != nil || c.Fence != 1 || c.Attempts != 1 || observed(c.Observation) != "cancelled_while_staging" {
			t.Fatalf("the cancelled delivery: %+v %s", c, c.Observation)
		}
		select {
		case o := <-done:
			if o.err == nil || errors.Is(o.err, context.Canceled) {
				t.Fatalf("the cancelled attempt reported %v", o.err)
			}
			if stopped := time.Since(cancelledAt); stopped > 7*time.Second || o.took >= time.Minute {
				t.Fatalf("the attempt stopped %s after the cancel, %s after it began", stopped, o.took)
			}
			t.Logf("the cancelled attempt stopped %s after the cancel, reporting %q", time.Since(cancelledAt).Round(time.Millisecond), o.err)
		case <-time.After(60 * time.Second):
			t.Fatal("the attempt kept going after the cancel")
		}
		if _, err = sender.Work(f.ctx, f.scope, id); !errors.Is(err, store.ErrState) {
			t.Fatalf("work after the cancel: %v", err)
		}
		if after, err := sender.Status(f.ctx, f.scope, id); err != nil || after.State != "cancelled" || after.Revision != c.Revision {
			t.Fatalf("the cancelled delivery changed afterwards: %+v %v", after, err)
		}
	})

	t.Run("workflow run", func(t *testing.T) {
		f := setup(t)
		address, held := silentReceiver(t)
		request := f.request
		request.Address = address
		registered, err := f.s.RegisterConnection(f.ctx, f.scope, "register-cancel-staging", request)
		if err != nil {
			t.Fatal(err)
		}
		var connection ConnectionView
		if err = json.Unmarshal(registered.Resource, &connection); err != nil {
			t.Fatal(err)
		}
		wf := f.approved(t, Definition{Schema: 1, Name: "cancel while staging", Steps: []Step{{ID: "only", Kind: "sftp.deliver",
			Connection: Reference{ID: connection.ID, Version: connection.Version, Hash: connection.Hash}, Filename: "cancelled.csv"}}})
		started, err := f.s.Run(f.ctx, f.scope, "run-cancel-staging", RunRequest{Workflow: Reference{ID: wf.ID, Version: wf.Version, Hash: wf.Hash}, FileID: f.file.ID})
		if err != nil {
			t.Fatal(err)
		}
		var run store.WorkflowRun
		if err = json.Unmarshal(started.Resource, &run); err != nil {
			t.Fatal(err)
		}
		done := heldAttempt(t, held, func() error { _, err := f.s.Work(f.ctx, f.scope, run.ID, "work-cancel-staging"); return err })
		status, err := f.s.Status(f.ctx, f.scope, run.ID)
		if err != nil || len(status.Steps) != 1 {
			t.Fatal(err)
		}
		sender := &delivery.Service{Custody: f.s.Custody}
		if d, err := sender.Status(f.ctx, f.scope, status.Steps[0].DeliveryID); err != nil || d.State != "staging" {
			t.Fatalf("the step is not staging: %+v %v", d, err)
		}
		if _, err = f.s.Cancel(f.ctx, f.scope, run.ID, "cancel-staging-run", Decision{Hash: wf.Hash, Revision: status.Run.Revision}); err != nil {
			t.Fatalf("cancelling a run whose step stages: %v", err)
		}
		cancelledAt := time.Now()
		d, err := sender.Status(f.ctx, f.scope, status.Steps[0].DeliveryID)
		if err != nil || d.State != "cancelled" || d.LeaseOwner != "" || observed(d.Observation) != "workflow_cancelled_while_staging" {
			t.Fatalf("the step's delivery after the run's cancel: %+v %v", d, err)
		}
		select {
		case o := <-done:
			if o.err == nil || errors.Is(o.err, context.Canceled) {
				t.Fatalf("the cancelled run's attempt reported %v", o.err)
			}
			if stopped := time.Since(cancelledAt); stopped > 7*time.Second || o.took >= time.Minute {
				t.Fatalf("the attempt stopped %s after the cancel, %s after it began", stopped, o.took)
			}
			t.Logf("the cancelled run's attempt stopped %s after the cancel, reporting %q", time.Since(cancelledAt).Round(time.Millisecond), o.err)
		case <-time.After(60 * time.Second):
			t.Fatal("the run's attempt kept going after the cancel")
		}
		after, err := f.s.Status(f.ctx, f.scope, run.ID)
		if err != nil || after.ObservedState != "cancelled" {
			t.Fatalf("the cancelled run: %+v %v", after, err)
		}
	})
}
