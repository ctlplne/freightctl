//go:build integration

package main

import (
	"context"
	"encoding/json"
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

// TestShareCLIIssuesListsRecallsAndKeepsSecretsOffStdout runs the real
// command entry point against PostgreSQL: the link secret and passcode go
// only to a new protected file, and an account without deliver is refused.
func TestShareCLIIssuesListsRecallsAndKeepsSecretsOffStdout(t *testing.T) {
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
	if _, err = db.ChangeAccount(ctx, scope, "cli-reader", store.AccountCommand{Operation: "create", ID: secure.NewID(), CredentialHash: digest(readerToken),
		Policy: &store.AccountPolicy{Label: "cli reader", Root: "/", Permissions: []string{"read", "list"}}}); err != nil {
		t.Fatal(err)
	}
	tx, err := db.Begin(ctx, scope)
	if err != nil {
		t.Fatal(err)
	}
	file := &store.File{ID: secure.NewID(), Size: 5, SHA256: secure.Digest([]byte("bytes")), Policy: "integrity-only-v1"}
	if err = tx.Accept(ctx, "cli-share-file", store.Meaning(file.Size, file.SHA256), file); err != nil {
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
	request := filepath.Join(dir, "share.json")
	if err = os.WriteFile(request, []byte(`{"file_id":"`+file.ID+`","file_name":"bytes.txt","recipient":"Acme receiving desk","expires_in_seconds":86400,"max_downloads":3}`), 0600); err != nil {
		t.Fatal(err)
	}
	secrets := filepath.Join(dir, "share-secrets.json")
	out, err := command(adminToken, "share-create", "-request-file", request, "-idempotency-key", "cli-share", "-output", secrets)
	if err != nil {
		t.Fatal(err, string(out))
	}
	saved, err := os.ReadFile(secrets)
	if err != nil {
		t.Fatal(err)
	}
	var issue store.ShareIssue
	if json.Unmarshal(saved, &issue) != nil || len(issue.Secret) != 64 || len(issue.Passcode) != 11 {
		t.Fatalf("secrets file: %s", saved)
	}
	if info, err := os.Stat(secrets); err != nil || info.Mode().Perm()&0o077 != 0 {
		t.Fatal("secrets file is readable by others")
	}
	if strings.Contains(string(out), issue.Secret) || strings.Contains(string(out), issue.Passcode) || !strings.Contains(string(out), issue.Share.ID) {
		t.Fatalf("stdout: %s", out)
	}
	// A replay writes nothing: the secrets were shown once.
	if out, err = command(adminToken, "share-create", "-request-file", request, "-idempotency-key", "cli-share", "-output", filepath.Join(dir, "again.json")); err != nil || !strings.Contains(string(out), `"replayed":true`) {
		t.Fatal("replay", err, string(out))
	}
	if _, err = os.Stat(filepath.Join(dir, "again.json")); !os.IsNotExist(err) {
		t.Fatal("a replay wrote a secrets file")
	}
	if _, err = command(adminToken, "share-create", "-request-file", request, "-idempotency-key", "cli-share-2", "-output", secrets); err == nil {
		t.Fatal("overwrote an existing secrets file")
	}
	if _, err = command(readerToken, "share-create", "-request-file", request, "-idempotency-key", "reader-share", "-output", filepath.Join(dir, "reader.json")); !errors.Is(err, store.ErrForbidden) {
		t.Fatal("an account without deliver issued a link", err)
	}
	out, err = command(adminToken, "share-list")
	if err != nil || !strings.Contains(string(out), issue.Share.ID) || !strings.Contains(string(out), `"status":"available"`) {
		t.Fatal("list", err, string(out))
	}
	if out, err = command(readerToken, "share-status", "-share-id", issue.Share.ID); !errors.Is(err, store.ErrShareNotFound) {
		t.Fatal("another account saw the link", err, string(out))
	}
	out, err = command(adminToken, "share-recall", "-share-id", issue.Share.ID, "-idempotency-key", "cli-recall")
	if err != nil || !strings.Contains(string(out), `"status":"recalled"`) {
		t.Fatal("recall", err, string(out))
	}
	out, err = command(adminToken, "share-status", "-share-id", issue.Share.ID)
	if err != nil || !strings.Contains(string(out), `"last_operation":"recall"`) {
		t.Fatal("status", err, string(out))
	}
}
