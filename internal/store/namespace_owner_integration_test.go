//go:build integration

package store

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/jackc/pgx/v5/pgconn"
)

// TestAdministratorGivesAnEntryToAnotherAccount proves on real PostgreSQL
// that an administrator may give an entry to another current account of
// the partner with setstat owner_id, like chown, after which the new
// owner's bits apply and the old owner gets only the other bits; that the
// owner itself may not give it away; that an unknown, revoked or other
// partner's account cannot receive it; that owner_id rides only on
// setstat; that a retry replays; and that PostgreSQL refuses an owner
// change written by a non-administrator, to a revoked account, or with any
// event but an attribute change, even with a well-formed journal event.
func TestAdministratorGivesAnEntryToAnotherAccount(t *testing.T) {
	f := newBrowserFixture(t)
	ctx := f.ctx
	account := func(label string, permissions ...string) (string, Scope) {
		t.Helper()
		hash := secure.Digest([]byte("owner test " + label + secure.NewID()))
		id := secure.NewID()
		if _, err := f.db.ChangeAccount(ctx, f.scope, secure.NewID(), AccountCommand{Operation: "create", ID: id, CredentialHash: hash,
			Policy: &AccountPolicy{Label: label, Root: "/", Permissions: permissions}}); err != nil {
			t.Fatal(err)
		}
		return id, Scope{Tenant: f.scope.Tenant, Partner: f.scope.Partner, TokenHash: hash}
	}
	aliceID, alice := account("alice", "read", "write", "list", "manage_paths")
	bobID, bob := account("bob", "read", "write", "list", "manage_paths")
	carolID, _ := account("carol", "read", "list")
	path := func(s Scope, key string, c PathCommand) (*PathResult, error) {
		t.Helper()
		tx, err := f.db.Begin(ctx, s)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Tx.Rollback(ctx)
		r, err := tx.ApplyPathCommand(ctx, key, c, 1000)
		if err == nil {
			err = tx.Tx.Commit(ctx)
		}
		return r, err
	}
	entry := func(s Scope, p string) *PathEntry {
		t.Helper()
		tx, err := f.db.Begin(ctx, s)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Tx.Rollback(ctx)
		e, err := tx.Entry(ctx, p)
		if err != nil {
			t.Fatal(p, err)
		}
		return e
	}
	may := func(s Scope, p string, mask uint32) error {
		t.Helper()
		tx, err := f.db.Begin(ctx, s)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Tx.Rollback(ctx)
		e, err := tx.Entry(ctx, p)
		if err != nil {
			t.Fatal(p, err)
		}
		return tx.EntryMode(e, mask)
	}
	open, private := uint32(0o777), uint32(0o700)
	if _, err := path(f.scope, "owner-mkdir-shared", PathCommand{Operation: "mkdir", Path: "/shared", Mode: &open}); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{"/shared/alice", "/shared/forged"} {
		if _, err := path(alice, "owner-mkdir-"+dir[8:], PathCommand{Operation: "mkdir", Path: dir, Mode: &private}); err != nil {
			t.Fatal(err)
		}
	}
	if e := entry(f.scope, "/shared/alice"); e.Owner != aliceID || may(alice, "/shared/alice", 7) != nil || !errors.Is(may(bob, "/shared/alice", 1), ErrForbidden) {
		t.Fatal("alice's private folder", e)
	}

	// The owner, without admin, may not give its folder away.
	give := func(s Scope, key, p, owner string) (*PathResult, error) {
		t.Helper()
		return path(s, key, PathCommand{Operation: "setstat", Path: p, Owner: &owner, ExpectedRevision: ptr(entry(f.scope, p).Revision)})
	}
	if _, err := give(alice, "owner-alice-gives", "/shared/alice", bobID); !errors.Is(err, ErrForbidden) {
		t.Fatal("a non-administrator gave its folder away", err)
	}
	// Nobody can receive it who may not sign in here now.
	revoked := entry(f.scope, "/shared/alice").Revision
	// A new account is at revision 1.
	if _, err := f.db.ChangeAccount(ctx, f.scope, secure.NewID(), AccountCommand{Operation: "revoke", ID: carolID, ExpectedRevision: 1}); err != nil {
		t.Fatal("revoke carol", err)
	}
	otherToken := filepath.Join(t.TempDir(), "other-partner")
	if err := secure.WriteToken(otherToken); err != nil {
		t.Fatal(err)
	}
	other := Scope{Tenant: f.scope.Tenant, Partner: secure.NewID()}
	if err := Provision(ctx, f.adminPath, other.Tenant, other.Partner, otherToken); err != nil {
		t.Fatal(err)
	}
	secret, err := secure.ReadSecret(otherToken, 64)
	if err != nil {
		t.Fatal(err)
	}
	other.TokenHash = secure.Digest(secret.Bytes)
	secret.Close()
	otherIdentity, err := f.db.Identity(ctx, other)
	if err != nil {
		t.Fatal(err)
	}
	for name, owner := range map[string]string{"unknown": secure.NewID(), "revoked": carolID, "other partner": otherIdentity.Actor} {
		if _, err = give(f.scope, "owner-to-"+strings.ReplaceAll(name, " ", "-"), "/shared/alice", owner); !errors.Is(err, ErrNotFound) {
			t.Fatalf("an administrator gave a folder to an %s account: %v", name, err)
		}
	}
	if e := entry(f.scope, "/shared/alice"); e.Revision != revoked || e.Owner != aliceID {
		t.Fatal("a refused change moved the folder", e)
	}
	// owner_id rides only on setstat, and names an account.
	bobUpper := strings.ToUpper(bobID)
	if _, err = path(f.scope, "owner-on-rename", PathCommand{Operation: "rename", Path: "/shared/alice", Target: "/shared/alice2", Owner: &bobUpper, ExpectedRevision: ptr(revoked)}); !errors.Is(err, ErrState) {
		t.Fatal("owner_id rode on a rename", err)
	}
	if _, err = give(f.scope, "owner-not-an-id", "/shared/alice", "bob"); !errors.Is(err, ErrState) {
		t.Fatal("owner_id named no account", err)
	}

	// The administrator gives it to bob: bob's owner bits apply now, and
	// alice, no longer the owner, gets the other bits (none).
	given, err := give(f.scope, "owner-admin-gives", "/shared/alice", bobUpper)
	if err != nil || given.Entry.Owner != bobID || given.Entry.Mode != private || given.Entry.Revision != revoked+1 {
		t.Fatal("the administrator could not give the folder", err, given)
	}
	if may(bob, "/shared/alice", 7) != nil || !errors.Is(may(alice, "/shared/alice", 1), ErrForbidden) {
		t.Fatal("the new owner's bits do not apply")
	}
	administrator, err := f.db.Identity(ctx, f.scope)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := f.db.Begin(ctx, f.scope)
	if err != nil {
		t.Fatal(err)
	}
	var kind, payloadOwner, by string
	if err = tx.Tx.QueryRow(ctx, `SELECT kind,payload->>'owner_actor_id',actor_id::text FROM events WHERE event_id=$1`, given.Entry.EventID).Scan(&kind, &payloadOwner, &by); err != nil ||
		kind != "PathAttrsChanged" || payloadOwner != bobID || by != administrator.Actor {
		t.Fatal("the journal event does not name who gave the folder to whom", kind, payloadOwner, by, err)
	}
	tx.Tx.Rollback(ctx)
	// A retry replays; the same key cannot mean another owner.
	if again, err := path(f.scope, "owner-admin-gives", PathCommand{Operation: "setstat", Path: "/shared/alice", Owner: &bobUpper, ExpectedRevision: ptr(revoked)}); err != nil || !again.Replayed || again.Entry.Owner != bobID {
		t.Fatal("a retried change did not replay", err, again)
	}
	if _, err = path(f.scope, "owner-admin-gives", PathCommand{Operation: "setstat", Path: "/shared/alice", Owner: &aliceID, ExpectedRevision: ptr(revoked)}); err == nil {
		t.Fatal("one key gave the folder to two owners")
	}

	// PostgreSQL refuses owner changes the Go checks would not make, even
	// with the exact journal event the projection needs.
	forge := func(s Scope, p, owner, kind string) error {
		t.Helper()
		tx, err := f.db.Begin(ctx, s)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Tx.Rollback(ctx)
		old, err := tx.Entry(ctx, p)
		if err != nil {
			t.Fatal(err)
		}
		next := *old
		next.Revision++
		next.Owner = owner
		return tx.SaveEntry(ctx, old, &next, kind, secure.NewID())
	}
	var pe *pgconn.PgError
	if err = forge(alice, "/shared/forged", bobID, "PathAttrsChanged"); !errors.As(err, &pe) || pe.Code != "23514" {
		t.Fatal("a non-administrator's owner change was written", err)
	}
	if err = forge(f.scope, "/shared/forged", carolID, "PathAttrsChanged"); !errors.As(err, &pe) || pe.Code != "23514" {
		t.Fatal("an owner change to a revoked account was written", err)
	}
	if err = forge(f.scope, "/shared/forged", bobID, "PathMoved"); !errors.As(err, &pe) || pe.Code != "23514" {
		t.Fatal("an owner change rode on a move", err)
	}
	if e := entry(f.scope, "/shared/forged"); e.Owner != aliceID {
		t.Fatal("a forged owner change stuck", e)
	}
}
