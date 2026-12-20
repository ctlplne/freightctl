//go:build integration

package workflow

import (
	"encoding/json"
	"errors"
	"slices"
	"testing"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
)

// TestRunsListOnlyTheCallersOwnRunsUnderItsGrant lists runs on real
// PostgreSQL: two runs of an approved workflow page in ID order, each as
// recorded (workflow revision, file, state, reason, revision, latest
// change); another account with run permission lists none of them, an
// account without a workflow permission is refused, and a malformed page
// request is refused. When an account manager changes the starter's grant,
// its runs leave the list and blocked_by_access_change says unfinished runs
// wait on the old grant.
func TestRunsListOnlyTheCallersOwnRunsUnderItsGrant(t *testing.T) {
	f := setup(t)
	wf := f.approved(t, f.definition())
	request := RunRequest{Workflow: Reference{ID: wf.ID, Version: wf.Version, Hash: wf.Hash}, FileID: f.file.ID}
	started := map[string]store.WorkflowRun{}
	for _, key := range []string{"list-run-1", "list-run-2"} {
		r, err := f.s.Run(f.ctx, f.scope, key, request)
		if err != nil {
			t.Fatal(err)
		}
		var run store.WorkflowRun
		if err = json.Unmarshal(r.Resource, &run); err != nil {
			t.Fatal(err)
		}
		started[run.ID] = run
	}
	ids := make([]string, 0, len(started))
	for id := range started {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	first, err := f.s.Runs(f.ctx, f.scope, "", 1)
	if err != nil || len(first.Runs) != 1 || first.Next != ids[0] || first.Runs[0].ID != ids[0] || first.BlockedByAccessChange {
		t.Fatalf("first page %+v %v", first, err)
	}
	second, err := f.s.Runs(f.ctx, f.scope, first.Next, 1)
	if err != nil || len(second.Runs) != 1 || second.Next != "" || second.Runs[0].ID != ids[1] {
		t.Fatalf("second page %+v %v", second, err)
	}
	for _, row := range append(first.Runs, second.Runs...) {
		run := started[row.ID]
		if row.Workflow != request.Workflow || row.FileID != f.file.ID || row.State != run.State || row.Reason != run.Reason || row.Revision != run.Revision || row.ChangedAt.IsZero() {
			t.Fatalf("row %+v for %+v", row, run)
		}
	}
	account := func(label string, permissions ...string) (string, store.Scope) {
		t.Helper()
		token := []byte(secure.Digest([]byte("run list " + label + " " + secure.NewID())))
		id := secure.NewID()
		if _, err := f.s.Custody.DB.ChangeAccount(f.ctx, f.scope, "run-list-"+label, store.AccountCommand{Operation: "create", ID: id, CredentialHash: secure.Digest(token),
			Policy: &store.AccountPolicy{Label: label, Root: "/", Permissions: permissions}}); err != nil {
			t.Fatal(label, err)
		}
		return id, store.Scope{Tenant: f.scope.Tenant, Partner: f.scope.Partner, TokenHash: secure.Digest(token)}
	}
	_, runner := account("runner", "read", "workflow_execute")
	if page, err := f.s.Runs(f.ctx, runner, "", 10); err != nil || len(page.Runs) != 0 || page.BlockedByAccessChange {
		t.Fatalf("another account listed %+v %v", page, err)
	}
	_, reader := account("reader", "read", "list")
	if _, err = f.s.Runs(f.ctx, reader, "", 10); !errors.Is(err, store.ErrForbidden) {
		t.Fatal("an account without a workflow permission listed runs", err)
	}
	for _, bad := range []struct {
		after string
		limit int
	}{{"", 0}, {"", 101}, {"not-a-uuid", 10}} {
		if _, err = f.s.Runs(f.ctx, f.scope, bad.after, bad.limit); !errors.Is(err, ErrInput) {
			t.Fatalf("page %+v: %v", bad, err)
		}
	}
	// Filtered by state: the runs in their state page one at a time, none
	// needs attention, and an unknown state is refused.
	state := started[ids[0]].State
	if started[ids[1]].State != state {
		t.Fatalf("the two runs are in %s and %s", state, started[ids[1]].State)
	}
	if one, err := f.s.RunsInState(f.ctx, f.scope, "", state, 1); err != nil || len(one.Runs) != 1 || one.Runs[0].ID != ids[0] || one.Next != ids[0] {
		t.Fatalf("first %s page %+v %v", state, one, err)
	} else if two, err := f.s.RunsInState(f.ctx, f.scope, one.Next, state, 1); err != nil || len(two.Runs) != 1 || two.Runs[0].ID != ids[1] || two.Next != "" {
		t.Fatalf("second %s page %+v %v", state, two, err)
	}
	if none, err := f.s.RunsInState(f.ctx, f.scope, "", "attention", 10); err != nil || len(none.Runs) != 0 {
		t.Fatalf("runs needing attention %+v %v", none, err)
	}
	if _, err = f.s.RunsInState(f.ctx, f.scope, "", "done", 10); !errors.Is(err, ErrInput) {
		t.Fatal("an unknown state", err)
	}
	// An account manager changes the starter's grant.
	_, manager := account("manager", slices.Clone(store.DefaultPermissions)...)
	who, err := f.s.Custody.DB.Identity(f.ctx, f.scope)
	if err != nil {
		t.Fatal(err)
	}
	narrowed := slices.DeleteFunc(slices.Clone(store.DefaultPermissions), func(p string) bool { return p == "ai_disclose" })
	if _, err = f.s.Custody.DB.ChangeAccount(f.ctx, manager, "run-list-regrant", store.AccountCommand{Operation: "update", ID: who.Actor, ExpectedRevision: 1,
		Policy: &store.AccountPolicy{Label: "Administrator", Root: "/", Permissions: narrowed}}); err != nil {
		t.Fatal(err)
	}
	if page, err := f.s.Runs(f.ctx, f.scope, "", 10); err != nil || len(page.Runs) != 0 || !page.BlockedByAccessChange {
		t.Fatalf("after a new grant %+v %v", page, err)
	}
}
