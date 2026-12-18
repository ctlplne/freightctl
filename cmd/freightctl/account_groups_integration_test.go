//go:build integration

package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
)

// TestAccountGroupCLISavesAndListsGroups runs account-group-save and
// account-group-list through the real command entry point on PostgreSQL:
// a reader is refused, a manager creates and lists a group, and an unknown
// member is refused by name.
func TestAccountGroupCLISavesAndListsGroups(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	adminRef, runtimeRef := os.Getenv("FREIGHTCTL_TEST_ADMIN_FILE"), os.Getenv("FREIGHTCTL_TEST_RUNTIME_FILE")
	if adminRef == "" || runtimeRef == "" {
		t.Fatal("real PostgreSQL references required")
	}
	dir := t.TempDir()
	scope := store.Scope{Tenant: secure.NewID(), Partner: secure.NewID()}
	adminToken, readerToken := filepath.Join(dir, "admin"), filepath.Join(dir, "reader")
	for _, p := range []string{adminToken, readerToken} {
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
	readerID := secure.NewID()
	if _, err = db.ChangeAccount(ctx, scope, "cli-group-reader", store.AccountCommand{Operation: "create", ID: readerID, CredentialHash: digest(readerToken),
		Policy: &store.AccountPolicy{Label: "reader", Root: "/", Permissions: []string{"read", "list"}}}); err != nil {
		t.Fatal(err)
	}
	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	run := func(token, name string, extra ...string) (string, error) {
		t.Helper()
		var out bytes.Buffer
		previous := os.Stdout
		r, w, _ := os.Pipe()
		os.Stdout = w
		done := make(chan struct{})
		go func() { out.ReadFrom(r); close(done) }()
		err := run(append([]string{name, "-dsn-file", runtimeRef, "-token-file", token, "-tenant", scope.Tenant, "-partner", scope.Partner}, extra...))
		w.Close()
		os.Stdout = previous
		<-done
		return out.String(), err
	}
	groupID := secure.NewID()
	save := write("group.json", `{"operation":"create","id":"`+groupID+`","expected_revision":0,"group":{"label":"Finance","members":["`+readerID+`"]}}`)
	if _, err = run(readerToken, "account-group-save", "-request-file", save); !errors.Is(err, store.ErrForbidden) {
		t.Fatal("a reader saved a group", err)
	}
	if out, err := run(adminToken, "account-group-save", "-request-file", save); err != nil || !strings.Contains(out, `"revision":1`) || !strings.Contains(out, readerID) {
		t.Fatal("save", err, out)
	}
	if out, err := run(adminToken, "account-group-list"); err != nil || !strings.Contains(out, groupID) {
		t.Fatal("list", err, out)
	}
	unknown := write("unknown.json", `{"operation":"create","id":"`+secure.NewID()+`","expected_revision":0,"group":{"label":"Ghosts","members":["`+secure.NewID()+`"]}}`)
	if _, err = run(adminToken, "account-group-save", "-request-file", unknown); !errors.Is(err, store.ErrGroupInput) {
		t.Fatal("an unknown member", err)
	}
}
