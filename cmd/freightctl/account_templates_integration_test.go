//go:build integration

package main

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
)

// TestAccountTemplateCLISavesListsAndMakesAccounts runs the real command
// entry point against PostgreSQL: an account manager saves a home-folder
// template, lists it, and makes an account from it with a credential made by
// freightctl token, whose digest only reaches SQL; a retry returns the same
// account; a reader is refused.
func TestAccountTemplateCLISavesListsAndMakesAccounts(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	adminRef, runtimeRef := os.Getenv("FREIGHTCTL_TEST_ADMIN_FILE"), os.Getenv("FREIGHTCTL_TEST_RUNTIME_FILE")
	if adminRef == "" || runtimeRef == "" {
		t.Fatal("real PostgreSQL references required")
	}
	dir := t.TempDir()
	scope := store.Scope{Tenant: secure.NewID(), Partner: secure.NewID()}
	adminToken, readerToken, newToken := filepath.Join(dir, "admin"), filepath.Join(dir, "reader"), filepath.Join(dir, "new")
	for _, p := range []string{adminToken, readerToken, newToken} {
		if err := secure.WriteToken(p); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.Provision(ctx, adminRef, scope.Tenant, scope.Partner, adminToken); err != nil {
		t.Fatal(err)
	}
	digest := func(p string) string {
		s, err := secure.ReadSecret(p, 64)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		return secure.Digest(s.Bytes)
	}
	scope.TokenHash = digest(adminToken)
	db, err := store.Open(ctx, runtimeRef)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Pool.Close)
	if _, err = db.ChangeAccount(ctx, scope, "cli-template-reader", store.AccountCommand{Operation: "create", ID: secure.NewID(), CredentialHash: digest(readerToken),
		Policy: &store.AccountPolicy{Label: "reader", Root: "/", Permissions: []string{"read", "list"}}}); err != nil {
		t.Fatal(err)
	}
	tx, err := db.Begin(ctx, scope)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = tx.ApplyPathCommand(ctx, "cli-template-mkdir", store.PathCommand{Operation: "mkdir", Path: "/partners"}, 1000); err != nil {
		t.Fatal(err)
	}
	if err = tx.Tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	command := func(token, name string, extra ...string) ([]byte, error) {
		t.Helper()
		output, err := os.CreateTemp(dir, "command-output-*")
		if err != nil {
			t.Fatal(err)
		}
		previous := os.Stdout
		os.Stdout = output
		defer func() { os.Stdout = previous; output.Close() }()
		err = run(append([]string{name, "-dsn-file", runtimeRef, "-token-file", token, "-tenant", scope.Tenant, "-partner", scope.Partner}, extra...))
		if _, e := output.Seek(0, 0); e != nil {
			t.Fatal(e)
		}
		body, e := io.ReadAll(io.LimitReader(output, 32<<10))
		if e != nil {
			t.Fatal(e)
		}
		return body, err
	}
	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	templateID := secure.NewID()
	save := write("template.json", `{"operation":"create","id":"`+templateID+`","expected_revision":0,"template":{"label":"Partner uploader","namespace_root":"/partners","home_folders":true,"permissions":["write","read","list"],"lifetime_days":30}}`)
	if _, err = command(readerToken, "account-template-save", "-request-file", save); !errors.Is(err, store.ErrForbidden) {
		t.Fatal("a reader saved a template", err)
	}
	if out, err := command(adminToken, "account-template-save", "-request-file", save); err != nil || !strings.Contains(string(out), `"revision":1`) || !strings.Contains(string(out), `"permissions":["list","read","write"]`) {
		t.Fatal("save", err, string(out))
	}
	if out, err := command(adminToken, "account-template-list"); err != nil || !strings.Contains(string(out), templateID) {
		t.Fatal("list", err, string(out))
	}
	accountID := secure.NewID()
	make := write("make.json", `{"template_id":"`+templateID+`","template_revision":1,"id":"`+accountID+`","label":"Nora New"}`)
	out, err := command(adminToken, "account-create-from-template", "-request-file", make, "-new-token-file", newToken, "-idempotency-key", "cli-template-account")
	if err != nil || !strings.Contains(string(out), `"home_folder":"/partners/nora-new"`) || !strings.Contains(string(out), accountID) {
		t.Fatal("make", err, string(out))
	}
	secret, err := secure.ReadSecret(newToken, 64)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(out), string(secret.Bytes)) {
		t.Fatal("the new credential reached stdout")
	}
	secret.Close()
	if out, err = command(adminToken, "account-create-from-template", "-request-file", make, "-new-token-file", newToken, "-idempotency-key", "cli-template-account"); err != nil || !strings.Contains(string(out), `"replayed":true`) {
		t.Fatal("retry", err, string(out))
	}
	nora := store.Scope{Tenant: scope.Tenant, Partner: scope.Partner, TokenHash: digest(newToken)}
	tx, err = db.Begin(ctx, nora)
	if err != nil || tx.Root != "/partners/nora-new" || !tx.Has("write") {
		t.Fatal("the new account's sign-in", err)
	}
	tx.Tx.Rollback(ctx)
}
