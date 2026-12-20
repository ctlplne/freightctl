//go:build integration

package workflow

import (
	"bytes"
	"encoding/json"
	"errors"
	"testing"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
)

// Rolling back drafts an earlier version's exact definition again as the
// newest version. It approves nothing: the new draft needs its own approval
// before anything runs under it, and versions approved before keep their
// meaning. A stale view, another definition hash or an account that may not
// manage workflows is refused before anything is drafted; a retry with the
// same key replays; the same key with another meaning is refused; and a
// version whose connection has since been revoked cannot come back.
func TestRollbackDraftsAnEarlierVersionForANewApproval(t *testing.T) {
	f := setup(t)
	d := f.definition()
	v1 := f.approved(t, d)
	changed := d
	changed.Steps = append([]Step(nil), d.Steps...)
	changed.Steps[0].Filename = "changed.csv"
	drafted, err := f.s.Draft(f.ctx, f.scope, "rollback-v2", DraftRequest{ID: v1.ID, ExpectedVersion: 1, Definition: changed})
	var v2 store.Configuration
	if err != nil || json.Unmarshal(drafted.Resource, &v2) != nil {
		t.Fatal(err)
	}
	if _, err = f.s.Decide(f.ctx, f.scope, v2.ID, v2.Version, "rollback-v2-approve", "approve", Decision{Hash: v2.Hash, Revision: v2.Revision}); err != nil {
		t.Fatal(err)
	}
	versions := func() int {
		t.Helper()
		var n int
		if err := f.admin.QueryRow(f.ctx, `SELECT count(*) FROM workflow_revisions WHERE workflow_id=$1`, v1.ID).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	// Refused before anything is drafted.
	approver := store.AccountCommand{Operation: "create", ID: secure.NewID(), CredentialHash: secure.Digest([]byte("rollback-approver-only")),
		Policy: &store.AccountPolicy{Label: "Approver only", Root: "/", Permissions: []string{"read", "workflow_approve"}}}
	if _, err = f.s.Custody.DB.ChangeAccount(f.ctx, f.scope, "rollback-approver-only", approver); err != nil {
		t.Fatal(err)
	}
	onlyApproves := store.Scope{Tenant: f.scope.Tenant, Partner: f.scope.Partner, TokenHash: approver.CredentialHash}
	for name, c := range map[string]struct {
		scope   store.Scope
		id      string
		version int
		request RollbackRequest
		want    error
	}{
		"another definition hash":       {f.scope, v1.ID, 1, RollbackRequest{Hash: v2.Hash, ExpectedVersion: 2}, store.ErrRevision},
		"a version added meanwhile":     {f.scope, v1.ID, 1, RollbackRequest{Hash: v1.Hash, ExpectedVersion: 3}, store.ErrRevision},
		"the newest version itself":     {f.scope, v1.ID, 2, RollbackRequest{Hash: v2.Hash, ExpectedVersion: 2}, ErrInput},
		"an unknown workflow":           {f.scope, secure.NewID(), 1, RollbackRequest{Hash: v1.Hash, ExpectedVersion: 2}, store.ErrNotFound},
		"an account that only approves": {onlyApproves, v1.ID, 1, RollbackRequest{Hash: v1.Hash, ExpectedVersion: 2}, store.ErrForbidden},
	} {
		if _, err := f.s.Rollback(f.ctx, c.scope, "refused-"+secure.NewID(), c.id, c.version, c.request); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
	}
	if n := versions(); n != 2 {
		t.Fatalf("a refused rollback drafted something: %d versions", n)
	}

	// Version 1's exact definition comes back as version 3, a draft.
	request := RollbackRequest{Hash: v1.Hash, ExpectedVersion: 2}
	rolled, err := f.s.Rollback(f.ctx, f.scope, "rollback-to-1", v1.ID, 1, request)
	var v3 store.Configuration
	if err != nil || json.Unmarshal(rolled.Resource, &v3) != nil {
		t.Fatal("rollback", err)
	}
	if v3.ID != v1.ID || v3.Version != 3 || v3.State != "draft" || v3.Hash != v1.Hash || !bytes.Equal(v3.Definition, v1.Definition) {
		t.Fatalf("version 3 is not version 1's exact definition as a draft: %+v", v3)
	}
	if again, err := f.s.Rollback(f.ctx, f.scope, "rollback-to-1", v1.ID, 1, request); err != nil || !again.Replayed || !bytes.Equal(again.Resource, rolled.Resource) {
		t.Fatal("a retry with the same key did not replay", err)
	}
	if _, err = f.s.Rollback(f.ctx, f.scope, "rollback-to-1", v1.ID, 1, RollbackRequest{Hash: v1.Hash, ExpectedVersion: 3}); !errors.Is(err, store.ErrConflict) {
		t.Fatal("the same key with another meaning", err)
	}
	if n := versions(); n != 3 {
		t.Fatalf("replays drafted more: %d versions", n)
	}
	var restored, newVersion int
	var hash string
	if err = f.admin.QueryRow(f.ctx, `SELECT (payload->>'restored_version')::int,(payload->>'new_version')::int,payload->>'definition_hash' FROM events WHERE kind='WorkflowRollbackDrafted' AND resource_id=$1`, v1.ID).Scan(&restored, &newVersion, &hash); err != nil ||
		restored != 1 || newVersion != 3 || hash != v1.Hash {
		t.Fatal("the rollback event", restored, newVersion, hash, err)
	}

	// Nothing runs under the draft until it is approved; then it runs as
	// version 1 did.
	if _, err = f.s.Run(f.ctx, f.scope, "run-unapproved-rollback", RunRequest{Workflow: Reference{ID: v3.ID, Version: 3, Hash: v3.Hash}, FileID: f.file.ID}); !errors.Is(err, store.ErrState) {
		t.Fatal("a rolled-back draft ran before approval", err)
	}
	if _, err = f.s.Decide(f.ctx, f.scope, v3.ID, 3, "rollback-v3-approve", "approve", Decision{Hash: v3.Hash, Revision: v3.Revision}); err != nil {
		t.Fatal(err)
	}
	ran, err := f.s.Run(f.ctx, f.scope, "run-rollback", RunRequest{Workflow: Reference{ID: v3.ID, Version: 3, Hash: v3.Hash}, FileID: f.file.ID})
	var run store.WorkflowRun
	if err != nil || json.Unmarshal(ran.Resource, &run) != nil || run.WorkflowVersion != 3 {
		t.Fatal("the approved rollback did not run as version 3", err)
	}

	// A version whose connection was revoked since cannot come back.
	if _, err = f.s.RevokeConnection(f.ctx, f.scope, f.connection.ID, f.connection.Version, "rollback-revoke-connection", Decision{Hash: f.connection.Hash, Revision: f.connection.Revision}); err != nil {
		t.Fatal(err)
	}
	if _, err = f.s.Rollback(f.ctx, f.scope, "rollback-to-2", v1.ID, 2, RollbackRequest{Hash: v2.Hash, ExpectedVersion: 3}); err == nil {
		t.Fatal("a version naming a revoked connection came back")
	}
	if n := versions(); n != 3 {
		t.Fatalf("a refused rollback drafted something: %d versions", n)
	}
}
