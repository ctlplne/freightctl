//go:build integration

package store

import (
	"errors"
	"strings"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/jackc/pgx/v5/pgconn"
)

// TestAccountTemplatesCreateConsistentAccountsWithHomeFolders keeps account
// templates on real PostgreSQL: an account manager creates, replays,
// updates and retires them; accounts made from a template get exactly its
// permissions, a lifetime counted from their making, and with home folders
// a new group-writable folder of their own in the same transaction; a retry
// returns the same account; stale and retired templates, a home folder that
// already exists and non-managers are refused; raw SQL forgeries fail.
func TestAccountTemplatesCreateConsistentAccountsWithHomeFolders(t *testing.T) {
	f := newBrowserFixture(t)
	ctx := f.ctx
	for _, dir := range []string{"/partners", "/shared"} {
		tx, err := f.db.Begin(ctx, f.scope)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = tx.ApplyPathCommand(ctx, secure.NewID(), PathCommand{Operation: "mkdir", Path: dir}, 1000); err != nil {
			t.Fatal(err)
		}
		if err = tx.Tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
	readerHash := secure.Digest([]byte("template-reader"))
	if _, err := f.db.ChangeAccount(ctx, f.scope, secure.NewID(), AccountCommand{Operation: "create", ID: secure.NewID(), CredentialHash: readerHash,
		Policy: &AccountPolicy{Label: "reader", Root: "/", Permissions: []string{"read", "list"}}}); err != nil {
		t.Fatal(err)
	}
	reader := Scope{Tenant: f.scope.Tenant, Partner: f.scope.Partner, TokenHash: readerHash}
	thirty := 30
	uploader := AccountTemplateInput{Label: "Partner uploader", Root: "/partners", HomeFolders: true, Permissions: []string{"write", "list", "read"}, LifetimeDays: &thirty}
	for name, edit := range map[string]func(*AccountTemplateInput){
		"empty label":        func(in *AccountTemplateInput) { in.Label = "" },
		"relative root":      func(in *AccountTemplateInput) { in.Root = "partners" },
		"control root":       func(in *AccountTemplateInput) { in.Root = "/.freightctl" },
		"unknown permission": func(in *AccountTemplateInput) { in.Permissions = []string{"read", "superpower"} },
		"duplicate":          func(in *AccountTemplateInput) { in.Permissions = []string{"read", "read"} },
		"no permissions":     func(in *AccountTemplateInput) { in.Permissions = nil },
		"zero days":          func(in *AccountTemplateInput) { zero := 0; in.LifetimeDays = &zero },
		"eleven years":       func(in *AccountTemplateInput) { long := 3651; in.LifetimeDays = &long },
	} {
		bad := uploader
		bad.Permissions = append([]string(nil), uploader.Permissions...)
		edit(&bad)
		if _, err := f.db.ChangeAccountTemplate(ctx, f.scope, AccountTemplateCommand{Operation: "create", ID: secure.NewID(), Template: &bad}); !errors.Is(err, ErrTemplateInput) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	if _, err := f.db.ChangeAccountTemplate(ctx, reader, AccountTemplateCommand{Operation: "create", ID: secure.NewID(), Template: &uploader}); !errors.Is(err, ErrForbidden) {
		t.Fatal("a reader created a template", err)
	}
	templateID := secure.NewID()
	created, err := f.db.ChangeAccountTemplate(ctx, f.scope, AccountTemplateCommand{Operation: "create", ID: templateID, Template: &uploader})
	if err != nil || created.Template.Revision != 1 || strings.Join(created.Template.Permissions, ",") != "list,read,write" || created.Replayed {
		t.Fatalf("create: %+v %v", created, err)
	}
	if again, err := f.db.ChangeAccountTemplate(ctx, f.scope, AccountTemplateCommand{Operation: "create", ID: templateID, Template: &uploader}); err != nil || !again.Replayed {
		t.Fatal("a retried create", again, err)
	}
	if _, err = f.db.ChangeAccountTemplate(ctx, f.scope, AccountTemplateCommand{Operation: "create", ID: secure.NewID(), Template: &uploader}); !errors.Is(err, ErrExists) {
		t.Fatal("a second active template took the same label", err)
	}
	if _, err = f.db.AccountTemplates(ctx, reader); !errors.Is(err, ErrForbidden) {
		t.Fatal("a reader listed templates", err)
	}

	// An account from the template: exactly its permissions, a lifetime from
	// now, and its own new home folder.
	make := func(key, label string, revision int64) (*TemplateAccountResult, error) {
		return f.db.CreateAccountFromTemplate(ctx, f.scope, key, TemplateAccountInput{TemplateID: templateID, TemplateRevision: revision, ID: secure.NewID(), Label: label,
			CredentialHash: secure.Digest([]byte("credential-" + key))}, 1000)
	}
	before := time.Now()
	dana, err := make("from-template-dana", "Dana Supplier (EU)", 1)
	if err != nil {
		t.Fatal(err)
	}
	if dana.HomeFolder != "/partners/dana-supplier-eu" || dana.Account.Root != "/partners/dana-supplier-eu" || strings.Join(dana.Account.Permissions, ",") != "list,read,write" ||
		dana.Account.ExpiresAt == nil || dana.Account.ExpiresAt.Before(before.Add(30*24*time.Hour-time.Minute)) || dana.Account.ExpiresAt.After(time.Now().Add(30*24*time.Hour+time.Minute)) {
		t.Fatalf("account from template: %+v", dana)
	}
	home, err := f.db.Begin(ctx, f.scope)
	if err != nil {
		t.Fatal(err)
	}
	entry, err := home.Entry(ctx, "/partners/dana-supplier-eu")
	home.Tx.Rollback(ctx)
	if err != nil || entry.Kind != "dir" || entry.Mode != 0o770 {
		t.Fatal("home folder", entry, err)
	}
	if again, err := f.db.CreateAccountFromTemplate(ctx, f.scope, "from-template-dana", TemplateAccountInput{TemplateID: templateID, TemplateRevision: 1, ID: dana.Account.ID,
		Label: "Dana Supplier (EU)", CredentialHash: secure.Digest([]byte("credential-from-template-dana"))}, 1000); err != nil || !again.Replayed || again.Account.ID != dana.Account.ID ||
		again.HomeFolder != "/partners/dana-supplier-eu" || again.TemplateID != templateID || again.TemplateRevision != 1 || again.Group != dana.Group {
		t.Fatal("a retried account creation", again, err)
	}
	// The same key with another meaning is a different request, and a key
	// first used for an ordinary account command is not a template's.
	if _, err = f.db.CreateAccountFromTemplate(ctx, f.scope, "from-template-dana", TemplateAccountInput{TemplateID: templateID, TemplateRevision: 1, ID: dana.Account.ID,
		Label: "Dana Supplier (US)", CredentialHash: secure.Digest([]byte("credential-from-template-dana"))}, 1000); !errors.Is(err, ErrConflict) {
		t.Fatal("the same key with another label", err)
	}
	plain := secure.NewID()
	if _, err = f.db.ChangeAccount(ctx, f.scope, "plain-account-key", AccountCommand{Operation: "create", ID: plain, CredentialHash: secure.Digest([]byte("plain-credential")),
		Policy: &AccountPolicy{Label: "Plain", Root: "/partners", Permissions: []string{"list", "read"}}}); err != nil {
		t.Fatal(err)
	}
	if _, err = f.db.CreateAccountFromTemplate(ctx, f.scope, "plain-account-key", TemplateAccountInput{TemplateID: templateID, TemplateRevision: 1, ID: plain,
		Label: "Plain", CredentialHash: secure.Digest([]byte("plain-credential"))}, 1000); !errors.Is(err, ErrConflict) {
		t.Fatal("a template answer for an ordinary account command's key", err)
	}
	if _, err = make("from-template-dana-2", "Dana Supplier EU", 1); !errors.Is(err, ErrExists) {
		t.Fatal("a second account took an existing home folder", err)
	}
	if _, err = make("from-template-bad", "!!!", 1); !errors.Is(err, ErrTemplateInput) {
		t.Fatal("a label with no usable folder name", err)
	}
	if _, err = f.db.CreateAccountFromTemplate(ctx, reader, "from-template-reader", TemplateAccountInput{TemplateID: templateID, TemplateRevision: 1, ID: secure.NewID(), Label: "Eve",
		CredentialHash: secure.Digest([]byte("eve"))}, 1000); !errors.Is(err, ErrForbidden) {
		t.Fatal("a reader made an account", err)
	}

	// Updating moves the revision; an account made from the old revision is
	// refused, the new one applies; retiring stops it.
	shared := AccountTemplateInput{Label: "Partner uploader", Root: "/shared", Permissions: []string{"read", "list"}}
	if _, err = f.db.ChangeAccountTemplate(ctx, f.scope, AccountTemplateCommand{Operation: "update", ID: templateID, ExpectedRevision: 2, Template: &shared}); !errors.Is(err, ErrRevision) {
		t.Fatal("a stale update", err)
	}
	updated, err := f.db.ChangeAccountTemplate(ctx, f.scope, AccountTemplateCommand{Operation: "update", ID: templateID, ExpectedRevision: 1, Template: &shared})
	if err != nil || updated.Template.Revision != 2 || updated.Template.HomeFolders || updated.Template.LifetimeDays != nil {
		t.Fatalf("update: %+v %v", updated, err)
	}
	if _, err = make("from-template-old", "Finn", 1); !errors.Is(err, ErrRevision) {
		t.Fatal("an account was made from a stale revision", err)
	}
	finn, err := make("from-template-finn", "Finn", 2)
	if err != nil || finn.HomeFolder != "" || finn.Account.Root != "/shared" || finn.Account.ExpiresAt != nil {
		t.Fatalf("account from the new revision: %+v %v", finn, err)
	}
	if _, err = f.db.ChangeAccountTemplate(ctx, f.scope, AccountTemplateCommand{Operation: "retire", ID: templateID, ExpectedRevision: 2}); err != nil {
		t.Fatal(err)
	}
	if _, err = make("from-template-late", "Gus", 3); !errors.Is(err, ErrTemplateRetired) {
		t.Fatal("a retired template made an account", err)
	}
	if _, err = f.db.ChangeAccountTemplate(ctx, f.scope, AccountTemplateCommand{Operation: "update", ID: templateID, ExpectedRevision: 3, Template: &shared}); !errors.Is(err, ErrTemplateRetired) {
		t.Fatal("a retired template was updated", err)
	}
	if list, err := f.db.AccountTemplates(ctx, f.scope); err != nil || len(list) != 1 || list[0].State != "retired" || list[0].Revision != 3 {
		t.Fatal("list", list, err)
	}

	// The database refuses changes that bypass the Go code.
	refused := func(name, code string, scope Scope, sql string, args ...any) {
		t.Helper()
		tx, err := f.db.Begin(ctx, scope)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Tx.Rollback(ctx)
		_, err = tx.Tx.Exec(ctx, sql, args...)
		var pg *pgconn.PgError
		if !errors.As(err, &pg) || pg.Code != code {
			t.Fatalf("%s was not refused with %s: %v", name, code, err)
		}
	}
	refused("reviving a retired template", "42501", f.scope, `UPDATE account_templates SET state='active',revision=4`)
	refused("deleting a template", "42501", f.scope, `DELETE FROM account_templates`)
	refused("a template without its event", "42501", f.scope, `INSERT INTO account_templates(tenant_id,partner_id,template_id,label,namespace_root,home_folders,permissions,lifetime_days,state,revision,changed_by,changed_event_id)
		SELECT tenant_id,partner_id,$1,'forged','/',false,ARRAY['admin'],NULL,'active',1,changed_by,$2 FROM account_templates`, secure.NewID(), secure.NewID())
	tx, err := f.db.Begin(ctx, reader)
	if err != nil {
		t.Fatal(err)
	}
	var visible int
	if err = tx.Tx.QueryRow(ctx, `SELECT count(*) FROM account_templates`).Scan(&visible); err != nil || visible != 0 {
		t.Fatal("a reader saw templates", visible, err)
	}
	tx.Tx.Rollback(ctx)
}
