//go:build integration

package store

import (
	"errors"
	"strings"
	"testing"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/jackc/pgx/v5/pgconn"
)

// TestAccountGroupsGiveFolderAccessOnlyToMembers proves on real PostgreSQL
// that a folder naming an account group gives its group bits only to the
// group's members and its other bits to everyone else; that new entries
// take their folder's group and moves keep their own; that only an
// administrator or an owner who belongs to the group may name it; that
// membership changes apply at the next transaction and retiring a group
// closes its folders to former members; and that the database refuses
// forged groups and forged entry groups.
func TestAccountGroupsGiveFolderAccessOnlyToMembers(t *testing.T) {
	f := newBrowserFixture(t)
	ctx := f.ctx
	account := func(label string, permissions ...string) (string, Scope) {
		t.Helper()
		hash := secure.Digest([]byte("group test " + label + secure.NewID()))
		id := secure.NewID()
		if _, err := f.db.ChangeAccount(ctx, f.scope, secure.NewID(), AccountCommand{Operation: "create", ID: id, CredentialHash: hash,
			Policy: &AccountPolicy{Label: label, Root: "/", Permissions: permissions}}); err != nil {
			t.Fatal(err)
		}
		return id, Scope{Tenant: f.scope.Tenant, Partner: f.scope.Partner, TokenHash: hash}
	}
	aliceID, alice := account("alice", "read", "write", "list", "manage_paths")
	bobID, bob := account("bob", "read", "write", "list", "manage_paths")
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
	shared := uint32(0o770)
	for _, dir := range []string{"/finance", "/open"} {
		if _, err := path(f.scope, "groups-mkdir-"+dir[1:], PathCommand{Operation: "mkdir", Path: dir, Mode: &shared}); err != nil {
			t.Fatal(err)
		}
	}

	// Group rules.
	for name, in := range map[string]AccountGroupInput{
		"empty label":    {Label: "", Members: []string{aliceID}},
		"unknown member": {Label: "Finance", Members: []string{secure.NewID()}},
		"twice":          {Label: "Finance", Members: []string{aliceID, aliceID}},
		"not an id":      {Label: "Finance", Members: []string{"alice"}},
	} {
		if _, err := f.db.ChangeAccountGroup(ctx, f.scope, AccountGroupCommand{Operation: "create", ID: secure.NewID(), Group: &in}); !errors.Is(err, ErrGroupInput) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	finance := AccountGroupInput{Label: "Finance", Members: []string{strings.ToUpper(aliceID)}}
	if _, err := f.db.ChangeAccountGroup(ctx, alice, AccountGroupCommand{Operation: "create", ID: secure.NewID(), Group: &finance}); !errors.Is(err, ErrForbidden) {
		t.Fatal("a non-manager made a group", err)
	}
	groupID := secure.NewID()
	created, err := f.db.ChangeAccountGroup(ctx, f.scope, AccountGroupCommand{Operation: "create", ID: groupID, Group: &finance})
	if err != nil || created.Group.Revision != 1 || len(created.Group.Members) != 1 || created.Group.Members[0] != aliceID {
		t.Fatal("create", err, created)
	}
	if again, err := f.db.ChangeAccountGroup(ctx, f.scope, AccountGroupCommand{Operation: "create", ID: groupID, Group: &finance}); err != nil || !again.Replayed {
		t.Fatal("a retried create", err, again)
	}
	if _, err = f.db.ChangeAccountGroup(ctx, f.scope, AccountGroupCommand{Operation: "create", ID: secure.NewID(), Group: &AccountGroupInput{Label: "finance", Members: []string{}}}); !errors.Is(err, ErrExists) {
		t.Fatal("a second active group took the same label", err)
	}

	// Naming the group on a folder: an owner outside the group may not; an
	// administrator may.
	g := groupID
	if _, err = path(bob, "groups-bob-names", PathCommand{Operation: "setstat", Path: "/open", Group: &g, ExpectedRevision: ptr(entry(f.scope, "/open").Revision)}); !errors.Is(err, ErrForbidden) {
		t.Fatal("a non-owner named a group", err)
	}
	upper := strings.ToUpper(groupID)
	if _, err = path(f.scope, "groups-admin-names", PathCommand{Operation: "setstat", Path: "/finance", Group: &upper, ExpectedRevision: ptr(entry(f.scope, "/finance").Revision)}); err != nil {
		t.Fatal("the administrator could not name the group", err)
	}
	if e := entry(f.scope, "/finance"); e.Group != groupID || e.Mode != 0o770 {
		t.Fatal("the folder's group", e)
	}

	// Members get the group bits; everyone else the other bits (none).
	if err = may(alice, "/finance", 7); err != nil {
		t.Fatal("a member was refused the group bits", err)
	}
	if err = may(bob, "/finance", 1); !errors.Is(err, ErrForbidden) {
		t.Fatal("a non-member traversed the group's folder", err)
	}
	if err = may(bob, "/open", 7); err != nil {
		t.Fatal("an ungrouped folder lost its group bits", err)
	}
	if _, err = path(bob, "groups-bob-inside", PathCommand{Operation: "mkdir", Path: "/finance/bob"}); !errors.Is(err, ErrForbidden) {
		t.Fatal("a non-member made a folder inside the group's folder", err)
	}
	if _, err = path(alice, "groups-alice-inside", PathCommand{Operation: "mkdir", Path: "/finance/q1", Mode: &shared}); err != nil {
		t.Fatal("a member could not make a folder", err)
	}
	q1 := entry(alice, "/finance/q1")
	if q1.Group != groupID {
		t.Fatal("a new folder did not take its folder's group", q1)
	}

	// A move keeps the entry's own group; the owner may clear it.
	if _, err = path(alice, "groups-alice-move", PathCommand{Operation: "rename", Path: "/finance/q1", Target: "/open/q1", ExpectedRevision: &q1.Revision}); err != nil {
		t.Fatal(err)
	}
	moved := entry(alice, "/open/q1")
	if moved.Group != groupID {
		t.Fatal("a move changed the entry's group", moved)
	}
	if err = may(bob, "/open/q1", 1); !errors.Is(err, ErrForbidden) {
		t.Fatal("a moved group folder opened to a non-member", err)
	}
	none := ""
	if _, err = path(alice, "groups-alice-clears", PathCommand{Operation: "setstat", Path: "/open/q1", Group: &none, ExpectedRevision: &moved.Revision}); err != nil {
		t.Fatal("the owner could not clear the group", err)
	}
	if err = may(bob, "/open/q1", 7); err != nil {
		t.Fatal("a cleared folder did not give its group bits to everyone", err)
	}
	if _, err = path(alice, "groups-alice-unknown", PathCommand{Operation: "setstat", Path: "/open/q1", Group: ptrS(secure.NewID()), ExpectedRevision: ptr(entry(alice, "/open/q1").Revision)}); !errors.Is(err, ErrForbidden) {
		t.Fatal("an owner named a group it is not in", err)
	}
	if _, err = path(f.scope, "groups-admin-unknown", PathCommand{Operation: "setstat", Path: "/open", Group: ptrS(secure.NewID()), ExpectedRevision: ptr(entry(f.scope, "/open").Revision)}); !errors.Is(err, ErrNotFound) {
		t.Fatal("an unknown group was named", err)
	}
	if _, err = path(f.scope, "groups-mkdir-group", PathCommand{Operation: "mkdir", Path: "/x", Group: &g}); !errors.Is(err, ErrState) {
		t.Fatal("a group was named outside setstat", err)
	}

	// Adding bob applies at his next transaction; retiring closes the folder
	// to former members.
	if _, err = f.db.ChangeAccountGroup(ctx, f.scope, AccountGroupCommand{Operation: "update", ID: groupID, ExpectedRevision: 1, Group: &AccountGroupInput{Label: "Finance", Members: []string{aliceID, bobID}}}); err != nil {
		t.Fatal(err)
	}
	if err = may(bob, "/finance", 7); err != nil {
		t.Fatal("a new member was refused", err)
	}
	if _, err = f.db.ChangeAccountGroup(ctx, f.scope, AccountGroupCommand{Operation: "update", ID: groupID, ExpectedRevision: 1, Group: &finance}); !errors.Is(err, ErrRevision) {
		t.Fatal("a stale update", err)
	}
	if _, err = f.db.ChangeAccountGroup(ctx, f.scope, AccountGroupCommand{Operation: "retire", ID: groupID, ExpectedRevision: 2}); err != nil {
		t.Fatal(err)
	}
	if err = may(alice, "/finance", 1); !errors.Is(err, ErrForbidden) {
		t.Fatal("a retired group still opened its folder", err)
	}
	if _, err = path(f.scope, "groups-admin-retired", PathCommand{Operation: "setstat", Path: "/open", Group: &g, ExpectedRevision: ptr(entry(f.scope, "/open").Revision)}); !errors.Is(err, ErrNotFound) {
		t.Fatal("a retired group was named", err)
	}
	if _, err = f.db.ChangeAccountGroup(ctx, f.scope, AccountGroupCommand{Operation: "update", ID: groupID, ExpectedRevision: 3, Group: &finance}); !errors.Is(err, ErrGroupRetired) {
		t.Fatal("a retired group was changed", err)
	}
	if list, err := f.db.AccountGroups(ctx, f.scope); err != nil || len(list) != 1 || list[0].State != "retired" {
		t.Fatal("list", err, list)
	}

	// The database itself refuses forgeries and shows members no rows.
	forge := func(s Scope, sql string, args ...any) error {
		t.Helper()
		tx, err := f.db.Begin(ctx, s)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Tx.Rollback(ctx)
		_, err = tx.Tx.Exec(ctx, sql, args...)
		return err
	}
	var pe *pgconn.PgError
	if err = forge(f.scope, `INSERT INTO account_groups(tenant_id,partner_id,group_id,label,members,state,revision,changed_by,changed_event_id)
		SELECT tenant_id,partner_id,$1,'Forged','{}','active',1,changed_by,changed_event_id FROM account_groups LIMIT 1`, secure.NewID()); !errors.As(err, &pe) || (pe.Code != "42501" && pe.Code != "23505") {
		t.Fatal("a group without its own event was accepted", err)
	}
	if err = forge(f.scope, `UPDATE namespace_entries SET group_id=NULL WHERE path='/finance'`); err == nil {
		t.Fatal("an entry's group changed without its event")
	}
	if err = forge(f.scope, `DELETE FROM account_groups`); err == nil {
		t.Fatal("a group was deleted")
	}
	carolID, carol := account("carol", "read", "list")
	_ = carolID
	tx, err := f.db.Begin(ctx, carol)
	if err != nil {
		t.Fatal(err)
	}
	var visible int
	var member bool
	if err = tx.Tx.QueryRow(ctx, `SELECT count(*) FROM account_groups`).Scan(&visible); err != nil || visible != 0 {
		t.Fatal("an account outside every group saw groups", visible, err)
	}
	if err = tx.Tx.QueryRow(ctx, `SELECT freightctl_group_member($1,$2,$3,$4)`, f.scope.Tenant, f.scope.Partner, groupID, aliceID).Scan(&member); err != nil || member {
		t.Fatal("membership of a retired group", member, err)
	}
	if err = tx.Tx.QueryRow(ctx, `SELECT freightctl_group_member($1,$2,$3,$4)`, secure.NewID(), f.scope.Partner, groupID, aliceID).Scan(&member); err != nil || member {
		t.Fatal("membership answered for another tenant", member, err)
	}
	tx.Tx.Rollback(ctx)
}

func ptr(v int64) *int64    { return &v }
func ptrS(v string) *string { return &v }
