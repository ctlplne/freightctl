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
	"github.com/jackc/pgx/v5"
)

// TestAccountInactivityCLISetsReadsAndReactivates runs account-inactivity,
// account-inactivity-set and account-reactivate through the real command
// entry point on PostgreSQL: a reader and malformed days are refused, a
// manager turns the rule on, an account unused past it is refused at
// sign-in and counted, and reactivation lets it sign in again.
func TestAccountInactivityCLISetsReadsAndReactivates(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	adminRef, runtimeRef := os.Getenv("FREIGHTCTL_TEST_ADMIN_FILE"), os.Getenv("FREIGHTCTL_TEST_RUNTIME_FILE")
	if adminRef == "" || runtimeRef == "" {
		t.Fatal("real PostgreSQL references required")
	}
	dir := t.TempDir()
	scope := store.Scope{Tenant: secure.NewID(), Partner: secure.NewID()}
	tokens := map[string]string{}
	for _, name := range []string{"admin", "reader", "worker"} {
		tokens[name] = filepath.Join(dir, name)
		if err := secure.WriteToken(tokens[name]); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.Provision(ctx, adminRef, scope.Tenant, scope.Partner, tokens["admin"]); err != nil {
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
	scope.TokenHash = digest(tokens["admin"])
	db, err := store.Open(ctx, runtimeRef)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Pool.Close)
	ids := map[string]string{"reader": secure.NewID(), "worker": secure.NewID()}
	for _, name := range []string{"reader", "worker"} {
		if _, err = db.ChangeAccount(ctx, scope, "cli-inactivity-"+name, store.AccountCommand{Operation: "create", ID: ids[name], CredentialHash: digest(tokens[name]),
			Policy: &store.AccountPolicy{Label: name, Root: "/", Permissions: []string{"read", "list"}}}); err != nil {
			t.Fatal(err)
		}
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
	if _, err = run(tokens["reader"], "account-inactivity-set", "-inactive-days", "30"); !errors.Is(err, store.ErrForbidden) {
		t.Fatal("a reader set the rule", err)
	}
	if _, err = run(tokens["admin"], "account-inactivity-set", "-inactive-days", "5"); !errors.Is(err, store.ErrInactivityInput) {
		t.Fatal("five days accepted", err)
	}
	if out, err := run(tokens["admin"], "account-inactivity-set", "-inactive-days", "30", "-expected-revision", "0"); err != nil || !strings.Contains(out, `"inactive_days":30`) || !strings.Contains(out, `"revision":1`) {
		t.Fatal("set", err, out)
	}

	// Forty days pass for the worker only, as the database owner.
	ref, err := secure.ReadSecret(adminRef, 4096)
	if err != nil {
		t.Fatal(err)
	}
	admin, err := pgx.Connect(ctx, string(ref.Bytes))
	ref.Close()
	if err != nil {
		t.Fatal("admin connection failed")
	}
	defer admin.Close(ctx)
	tx, err := admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, sql := range []string{`SET LOCAL session_replication_role=replica`,
		`UPDATE account_activity SET last_used_at=last_used_at-interval '40 days' WHERE tenant_id='` + scope.Tenant + `' AND actor_id='` + ids["worker"] + `'`,
		`UPDATE account_inactivity_policies SET enabled_at=enabled_at-interval '40 days' WHERE tenant_id='` + scope.Tenant + `'`} {
		if _, err = tx.Exec(ctx, sql); err != nil {
			t.Fatal(err)
		}
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err = run(tokens["worker"], "account-inactivity"); !errors.Is(err, store.ErrUnauthorized) {
		t.Fatal("a stopped account signed in", err)
	}
	if out, err := run(tokens["admin"], "account-inactivity", "-inactive-days", "7"); err != nil || !strings.Contains(out, `"stopped_accounts":1`) || !strings.Contains(out, `"would_stop":1`) {
		t.Fatal("read with preview", err, out)
	}
	if out, err := run(tokens["admin"], "account-reactivate", "-account-id", ids["worker"]); err != nil || !strings.Contains(out, `"reactivated":true`) || !strings.Contains(out, `"state":"active"`) {
		t.Fatal("reactivate", err, out)
	}
	// Signed in again, the worker is refused only for not being a manager.
	if _, err = run(tokens["worker"], "account-inactivity"); !errors.Is(err, store.ErrForbidden) {
		t.Fatal("a reactivated account could not sign in", err)
	}
}
