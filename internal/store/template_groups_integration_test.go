//go:build integration

package store

import (
	"errors"
	"slices"
	"testing"

	secure "github.com/ctlplne/freightctl/internal/crypto"
)

// TestTemplateGroupsJoinEveryAccountMadeFromThem proves on real PostgreSQL
// that a template may name only an active group, that every account made
// from it joins the group in the same transaction (a retry does not add it
// twice), and that a retired group makes the template refuse new accounts
// without making any.
func TestTemplateGroupsJoinEveryAccountMadeFromThem(t *testing.T) {
	f := newBrowserFixture(t)
	ctx := f.ctx
	groupID := secure.NewID()
	if _, err := f.db.ChangeAccountGroup(ctx, f.scope, AccountGroupCommand{Operation: "create", ID: groupID, Group: &AccountGroupInput{Label: "Suppliers", Members: []string{}}}); err != nil {
		t.Fatal(err)
	}
	unknown := AccountTemplateInput{Label: "Ghost", Root: "/", Permissions: []string{"read"}, Group: secure.NewID()}
	if _, err := f.db.ChangeAccountTemplate(ctx, f.scope, AccountTemplateCommand{Operation: "create", ID: secure.NewID(), Template: &unknown}); !errors.Is(err, ErrGroupNotFound) {
		t.Fatal("a template named an unknown group", err)
	}
	templateID := secure.NewID()
	in := AccountTemplateInput{Label: "Supplier", Root: "/", Permissions: []string{"read", "list"}, Group: groupID}
	created, err := f.db.ChangeAccountTemplate(ctx, f.scope, AccountTemplateCommand{Operation: "create", ID: templateID, Template: &in})
	if err != nil || created.Template.Group != groupID {
		t.Fatal("create", err, created)
	}
	if again, err := f.db.ChangeAccountTemplate(ctx, f.scope, AccountTemplateCommand{Operation: "create", ID: templateID, Template: &in}); err != nil || !again.Replayed {
		t.Fatal("a retried create", err, again)
	}
	members := func() ([]string, int64) {
		t.Helper()
		list, err := f.db.AccountGroups(ctx, f.scope)
		if err != nil || len(list) != 1 {
			t.Fatal(err, list)
		}
		return list[0].Members, list[0].Revision
	}
	make := func(key, label string) (*TemplateAccountResult, error) {
		return f.db.CreateAccountFromTemplate(ctx, f.scope, key, TemplateAccountInput{TemplateID: templateID, TemplateRevision: 1, ID: secure.NewID(), Label: label,
			CredentialHash: secure.Digest([]byte(key + secure.NewID()))}, 1000)
	}
	first, err := make("template-group-a", "Acme")
	if err != nil || first.Group != groupID {
		t.Fatal("first account", err, first)
	}
	if m, rev := members(); len(m) != 1 || m[0] != first.Account.ID || rev != 2 {
		t.Fatal("the account did not join the group", m, rev)
	}
	replay, err := f.db.CreateAccountFromTemplate(ctx, f.scope, "template-group-a", TemplateAccountInput{TemplateID: templateID, TemplateRevision: 1, ID: first.Account.ID, Label: "Acme",
		CredentialHash: secure.Digest([]byte("other"))}, 1000)
	if err != nil || !replay.Replayed {
		t.Fatal("a retry", err, replay)
	}
	if _, rev := members(); rev != 2 {
		t.Fatal("a retry changed the group", rev)
	}
	second, err := make("template-group-b", "Globex")
	if err != nil {
		t.Fatal(err)
	}
	if m, rev := members(); len(m) != 2 || !slices.Contains(m, second.Account.ID) || rev != 3 || !slices.IsSorted(m) {
		t.Fatal("the second account did not join", m, rev)
	}
	if _, err = f.db.ChangeAccountGroup(ctx, f.scope, AccountGroupCommand{Operation: "retire", ID: groupID, ExpectedRevision: 3}); err != nil {
		t.Fatal(err)
	}
	third, err := make("template-group-c", "Initech")
	if !errors.Is(err, ErrGroupRetired) || third != nil {
		t.Fatal("a retired group still took accounts", err, third)
	}
	tx, err := f.db.Begin(ctx, f.scope)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Tx.Rollback(ctx)
	var count int
	if err = tx.Tx.QueryRow(ctx, `SELECT count(*) FROM credentials WHERE account_label='Initech'`).Scan(&count); err != nil || count != 0 {
		t.Fatal("a refused account was made", count, err)
	}
	if _, err = tx.Tx.Exec(ctx, `UPDATE account_templates SET group_id=NULL WHERE template_id=$1`, templateID); err == nil {
		t.Fatal("a template's group changed without its event")
	}
}
