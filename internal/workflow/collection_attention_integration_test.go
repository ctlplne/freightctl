//go:build integration

package workflow

import (
	"encoding/json"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
)

func collectionAttention(t *testing.T, f *fixture, scope store.Scope) store.AttentionSection {
	t.Helper()
	a, err := f.s.Custody.DB.Attention(f.ctx, scope, 2*time.Hour)
	if err != nil || len(a.Sections) != 10 {
		t.Fatalf("attention: %+v %v", a, err)
	}
	for _, s := range a.Sections {
		if s.Kind == "collection_missing" {
			return s
		}
	}
	t.Fatal("collection_missing section absent")
	return store.AttentionSection{}
}

// A collection whose cutoff passes before any worker claims it can never be
// claimed again; attention is where that missing file becomes visible.
func TestAttentionListsCollectionsThatMissedOrApproachTheirCutoff(t *testing.T) {
	f, _, x := collectionFixture(t)
	if s := collectionAttention(t, f, f.scope); !s.Visible || len(s.Items) != 0 {
		t.Fatalf("empty workspace listed collections: %+v", s)
	}
	x.Timeout = 1
	missed, _ := startCollection(t, f, x, "attention-missed")
	time.Sleep(time.Until(missed.Deadline) + 100*time.Millisecond)
	s := collectionAttention(t, f, f.scope)
	if len(s.Items) != 1 || s.Items[0].ResourceID != missed.ID || s.Items[0].Detail != "missed_deadline after 0 attempt(s)" || !s.Items[0].At.Equal(missed.Deadline) {
		t.Fatalf("missed cutoff: %+v", s)
	}
	if v, err := f.s.CollectionStatus(f.ctx, f.scope, missed.ID); err != nil || v.Job.State != "queued" {
		t.Fatalf("fixture premise: past-cutoff job should still read queued, got %+v %v", v, err)
	}
	cancel, err := f.s.CancelCollection(f.ctx, f.scope, missed.ID, "attention-cancel", Decision{Hash: missed.Hash, Revision: missed.Revision})
	if err != nil {
		t.Fatal(err)
	}
	var action CollectionAction
	if json.Unmarshal(cancel.Resource, &action) != nil || action.State != "cancelled" {
		t.Fatalf("cancel: %s", cancel.Resource)
	}
	x.Timeout = 600
	soon, _ := startCollection(t, f, x, "attention-soon")
	s = collectionAttention(t, f, f.scope)
	if len(s.Items) != 1 || s.Items[0].ResourceID != soon.ID || s.Items[0].Detail != "deadline_soon after 0 attempt(s)" {
		t.Fatalf("cancelled job listed or open job missing: %+v", s)
	}

	// An account without workflow authority sees the section hidden, and a
	// workflow account never sees another account's collections.
	for _, permissions := range [][]string{{"read", "list"}, {"workflow_execute"}} {
		account := store.AccountCommand{Operation: "create", ID: secure.NewID(), CredentialHash: secure.Digest([]byte(permissions[0] + "-collection-attention")), Policy: &store.AccountPolicy{Label: "Collection observer", Root: "/", Permissions: permissions}}
		if _, err = f.s.Custody.DB.ChangeAccount(f.ctx, f.scope, "collection-attention-"+permissions[0], account); err != nil {
			t.Fatal(err)
		}
		other := store.Scope{Tenant: f.scope.Tenant, Partner: f.scope.Partner, TokenHash: account.CredentialHash}
		got := collectionAttention(t, f, other)
		if want := permissions[0] == "workflow_execute"; got.Visible != want || len(got.Items) != 0 {
			t.Fatalf("%v saw %+v", permissions, got)
		}
	}
}
