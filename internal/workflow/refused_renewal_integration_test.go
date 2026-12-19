//go:build integration

package workflow

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/store"
)

// TestARefusedLeaseRenewalIsWhatTheStoppedAttemptReports pins what a
// delivery attempt says when its lease renewal is refused. While an attempt
// works, a helper renews its lease every five seconds; each renewal rechecks
// the attempt's authority, so revoking the receiver's connection refuses the
// next one, and that refusal stops the attempt. The attempt used to report
// the stop as a bare "context canceled", which told an operator nothing
// about why. Now the refusal is the cancellation's cause and the attempt
// reports it.
//
// The receiver here accepts the TCP connection and then never says a word,
// so the attempt waits in the SSH greeting, where only its own fifteen-second
// idle bound or a cancellation can end it. The connection is revoked while
// it waits: the attempt must end within that bound (so the refused renewal
// ended it), and with the revocation's refusal (operation state conflict:
// the connection is no longer active), not a cancellation.
func TestARefusedLeaseRenewalIsWhatTheStoppedAttemptReports(t *testing.T) {
	f := setup(t)
	silent, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	held := make(chan net.Conn, 4)
	go func() {
		for {
			c, err := silent.Accept()
			if err != nil {
				return
			}
			held <- c
		}
	}()
	request := f.request
	request.Address = silent.Addr().String()
	registered, err := f.s.RegisterConnection(f.ctx, f.scope, "register-silent-receiver", request)
	if err != nil {
		t.Fatal(err)
	}
	var connection ConnectionView
	if err = json.Unmarshal(registered.Resource, &connection); err != nil {
		t.Fatal(err)
	}
	wf := f.approved(t, Definition{Schema: 1, Name: "silent receiver", Steps: []Step{{ID: "only", Kind: "sftp.deliver",
		Connection: Reference{ID: connection.ID, Version: connection.Version, Hash: connection.Hash}, Filename: "silent.csv"}}})
	started, err := f.s.Run(f.ctx, f.scope, "run-silent-receiver", RunRequest{Workflow: Reference{ID: wf.ID, Version: wf.Version, Hash: wf.Hash}, FileID: f.file.ID})
	if err != nil {
		t.Fatal(err)
	}
	var run store.WorkflowRun
	if err = json.Unmarshal(started.Resource, &run); err != nil {
		t.Fatal(err)
	}

	type outcome struct {
		err  error
		took time.Duration
	}
	done := make(chan outcome, 1)
	began := time.Now()
	go func() {
		_, err := f.s.Work(f.ctx, f.scope, run.ID, "work-silent-receiver")
		done <- outcome{err, time.Since(began)}
	}()
	select {
	case c := <-held:
		defer c.Close()
	case o := <-done:
		t.Fatalf("the attempt ended before reaching the receiver: %v", o.err)
	case <-time.After(30 * time.Second):
		t.Fatal("the attempt never reached the receiver")
	}
	if _, err = f.s.RevokeConnection(f.ctx, f.scope, connection.ID, connection.Version, "revoke-silent-receiver",
		Decision{Hash: connection.Hash, Revision: connection.Revision}); err != nil {
		t.Fatal(err)
	}
	select {
	case o := <-done:
		if !errors.Is(o.err, store.ErrState) || errors.Is(o.err, context.Canceled) {
			t.Fatalf("the attempt whose renewal was refused reported %v", o.err)
		}
		if o.took >= 15*time.Second {
			t.Fatalf("the attempt ran %s: the receiver's idle bound ended it, not the refused renewal", o.took)
		}
		t.Logf("the refused renewal stopped the attempt after %s and the attempt reported %q", o.took.Round(time.Millisecond), o.err)
	case <-time.After(60 * time.Second):
		t.Fatal("the attempt kept waiting after its renewal was refused")
	}
}
