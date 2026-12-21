//go:build integration && (darwin || linux)

package main

import (
	"context"
	"encoding/json"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/jackc/pgx/v5"
)

// Run the built command through its public file-reference interface.
func TestNativeAuditHistoryCLIReadsOnlyAuthorizedPostgreSQLMetadata(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	adminRef, runtimeRef := os.Getenv("FREIGHTCTL_TEST_ADMIN_FILE"), os.Getenv("FREIGHTCTL_TEST_RUNTIME_FILE")
	if adminRef == "" || runtimeRef == "" {
		t.Fatal("actual task-owned PostgreSQL references required")
	}
	secret, err := secure.ReadSecret(adminRef, 4096)
	if err != nil {
		t.Fatal(err)
	}
	admin, err := pgx.Connect(ctx, string(secret.Bytes))
	secret.Close()
	if err != nil {
		t.Fatal("fixture administration connection failed")
	}
	database := "freightctl_cli_audit_" + strings.ReplaceAll(secure.NewID(), "-", "")
	if _, err = admin.Exec(ctx, "CREATE DATABASE "+pgx.Identifier{database}.Sanitize()); err != nil {
		admin.Close(ctx)
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanup, stop := context.WithTimeout(context.Background(), 10*time.Second)
		defer stop()
		if _, err := admin.Exec(cleanup, "DROP DATABASE "+pgx.Identifier{database}.Sanitize()+" WITH (FORCE)"); err != nil {
			t.Error(err)
		}
		admin.Close(cleanup)
	})
	refs := make([]string, 0, 2)
	for _, original := range []string{adminRef, runtimeRef} {
		value, err := secure.ReadSecret(original, 4096)
		if err != nil {
			t.Fatal(err)
		}
		dsn, err := url.Parse(string(value.Bytes))
		value.Close()
		if err != nil {
			t.Fatal("fixture reference parse failed")
		}
		dsn.Path = "/" + database
		path := filepath.Join(t.TempDir(), "database.dsn")
		if err = os.WriteFile(path, []byte(dsn.String()), 0600); err != nil {
			t.Fatal(err)
		}
		refs = append(refs, path)
	}
	if err = store.Migrate(ctx, refs[0], filepath.Join(filepath.Dir(adminRef), "pg-runtime-password")); err != nil {
		t.Fatal(err)
	}
	adminToken := filepath.Join(t.TempDir(), "admin.token")
	if err = secure.WriteToken(adminToken); err != nil {
		t.Fatal(err)
	}
	scope := store.Scope{Tenant: secure.NewID(), Partner: secure.NewID()}
	if err = store.Provision(ctx, refs[0], scope.Tenant, scope.Partner, adminToken); err != nil {
		t.Fatal(err)
	}
	value, err := secure.ReadSecret(adminToken, 64)
	if err != nil {
		t.Fatal(err)
	}
	scope.TokenHash = secure.Digest(value.Bytes)
	value.Close()
	db, err := store.Open(ctx, refs[1])
	if err != nil {
		t.Fatal(err)
	}
	defer db.Pool.Close()
	ordinaryToken := filepath.Join(t.TempDir(), "ordinary.token")
	if err = secure.WriteToken(ordinaryToken); err != nil {
		t.Fatal(err)
	}
	value, err = secure.ReadSecret(ordinaryToken, 64)
	if err != nil {
		t.Fatal(err)
	}
	ordinaryHash := secure.Digest(value.Bytes)
	value.Close()
	actor := secure.NewID()
	if _, err = db.ChangeAccount(ctx, scope, "ordinary-"+actor, store.AccountCommand{Operation: "create", ID: actor, CredentialHash: ordinaryHash, Policy: &store.AccountPolicy{Label: "Ordinary reader", Root: "/", Permissions: []string{"read", "list"}}}); err != nil {
		t.Fatal(err)
	}
	resource := secure.NewID()
	const marker = "SECRET-AUDIT-CLI-PAYLOAD"
	written := map[string]bool{}
	for i := 0; i < 5; i++ {
		tx, err := db.Begin(ctx, scope)
		if err != nil {
			t.Fatal(err)
		}
		id, err := tx.Append(ctx, "AuditCLIProof", resource, map[string]string{"private": marker})
		if err != nil {
			tx.Tx.Rollback(ctx)
			t.Fatal(err)
		}
		if err = tx.Tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		written[id] = true
	}
	countEvents := func() int64 {
		t.Helper()
		tx, err := db.Begin(ctx, scope)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Tx.Rollback(ctx)
		var count int64
		if err = tx.Tx.QueryRow(ctx, "SELECT count(*) FROM events").Scan(&count); err != nil {
			t.Fatal(err)
		}
		return count
	}
	before := countEvents()
	binary := filepath.Join(t.TempDir(), "freightctl")
	build := exec.CommandContext(ctx, "sh", "scripts/go.sh", "build", "-trimpath", "-buildvcs=false", "-o", binary, "./cmd/freightctl")
	build.Dir = filepath.Join("..", "..")
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("native command build failed: %v: %s", err, output)
	}
	requestFile := func(r store.AuditHistoryRequest) string {
		t.Helper()
		wire, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(t.TempDir(), "request.json")
		if err = os.WriteFile(path, wire, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	command := func(token, tenant string, r store.AuditHistoryRequest) ([]byte, error) {
		t.Helper()
		cmd := exec.CommandContext(ctx, binary, "audit-history", "-dsn-file", refs[1], "-token-file", token, "-tenant", tenant, "-partner", scope.Partner, "-request-file", requestFile(r))
		return cmd.CombinedOutput()
	}
	r := store.AuditHistoryRequest{Resource: resource, Kinds: []string{"AuditCLIProof"}, Limit: 2}
	seen := map[string]bool{}
	for {
		output, err := command(adminToken, scope.Tenant, r)
		if err != nil {
			t.Fatal("authorized native audit search failed", err)
		}
		if strings.Contains(string(output), marker) {
			t.Fatal("private event payload escaped into CLI metadata")
		}
		var page store.AuditHistoryPage
		if err = json.Unmarshal(output, &page); err != nil || page.Tenant != scope.Tenant || page.Partner != scope.Partner || page.Payloads != "omitted" || len(page.Events) == 0 || len(page.Events) > 2 {
			t.Fatal("native CLI returned an invalid audit page", err)
		}
		for _, event := range page.Events {
			if !written[event.ID] || seen[event.ID] || event.Kind != "AuditCLIProof" || event.Resource != resource {
				t.Fatal("native CLI skipped, repeated or changed an audit event")
			}
			seen[event.ID] = true
		}
		if page.Next == "" {
			break
		}
		r.After = page.Next
	}
	if len(seen) != len(written) || countEvents() != before {
		t.Fatal("native audit search missed an event or wrote to the journal")
	}
	for _, refusal := range []struct {
		token, tenant string
		request       store.AuditHistoryRequest
		reason        string
	}{
		{ordinaryToken, scope.Tenant, store.AuditHistoryRequest{Resource: resource, Limit: 1}, store.ErrForbidden.Error()},
		{adminToken, secure.NewID(), store.AuditHistoryRequest{Resource: resource, Limit: 1}, store.ErrUnauthorized.Error()},
		{adminToken, scope.Tenant, store.AuditHistoryRequest{Resource: secure.NewID(), Kinds: []string{"AuditCLIProof"}, Limit: 2, After: r.After}, store.ErrConflict.Error()},
	} {
		output, err := command(refusal.token, refusal.tenant, refusal.request)
		if err == nil || !strings.Contains(string(output), refusal.reason) || strings.Contains(string(output), marker) || strings.Contains(string(output), "\"events\"") {
			t.Fatal("native CLI disclosed audit metadata to an unauthorized request")
		}
	}
	if countEvents() != before {
		t.Fatal("refused native audit search wrote to the journal")
	}
}
