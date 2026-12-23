//go:build integration

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/store"
)

// TestRetentionCLIHoldsDeletesAndReplays runs the real command entry point
// against PostgreSQL and a private custody directory.
func TestRetentionCLIHoldsDeletesAndReplays(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	adminRef, runtimeRef := os.Getenv("FREIGHTCTL_TEST_ADMIN_FILE"), os.Getenv("FREIGHTCTL_TEST_RUNTIME_FILE")
	if adminRef == "" || runtimeRef == "" {
		t.Fatal("real PostgreSQL references required")
	}
	scope := store.Scope{Tenant: secure.NewID(), Partner: secure.NewID()}
	token := filepath.Join(t.TempDir(), "token")
	if err := secure.WriteToken(token); err != nil {
		t.Fatal(err)
	}
	if err := store.Provision(ctx, adminRef, scope.Tenant, scope.Partner, token); err != nil {
		t.Fatal(err)
	}
	secret, err := secure.ReadSecret(token, 64)
	if err != nil {
		t.Fatal(err)
	}
	scope.TokenHash = secure.Digest(secret.Bytes)
	secret.Close()
	storage := filepath.Join(t.TempDir(), "custody")
	disk, err := custody.Open(storage)
	if err != nil {
		t.Fatal(err)
	}
	db, err := store.Open(ctx, runtimeRef)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Pool.Close)
	service := &custody.Service{DB: db, Disk: disk, MaxFile: 1 << 20, MaxStored: 8 << 20}
	data := []byte("retention from the command line")
	file, _, err := service.Accept(ctx, scope, "cli-retention", int64(len(data)), secure.Digest(data), bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	disk.Close()

	command := func(name string, extra ...string) ([]byte, error) {
		t.Helper()
		output, err := os.CreateTemp(t.TempDir(), "command-output-*")
		if err != nil {
			t.Fatal(err)
		}
		previous := os.Stdout
		os.Stdout = output
		defer func() { os.Stdout = previous; output.Close() }()
		err = run(append([]string{name, "-dsn-file", runtimeRef, "-token-file", token, "-tenant", scope.Tenant, "-partner", scope.Partner, "-storage", storage}, extra...))
		if _, e := output.Seek(0, 0); e != nil {
			t.Fatal(e)
		}
		body, e := io.ReadAll(io.LimitReader(output, 32<<10))
		if e != nil {
			t.Fatal(e)
		}
		return body, err
	}
	policy := filepath.Join(t.TempDir(), "policy.json")
	if err = os.WriteFile(policy, []byte(`{"expected_revision":0,"minimum_seconds":0,"expire_after_seconds":null}`), 0o600); err != nil {
		t.Fatal(err)
	}
	var result store.RetentionResult
	if out, err := command("retention-policy-set", "-request-file", policy, "-idempotency-key", "cli-policy"); err != nil || json.Unmarshal(out, &result) != nil || result.Policy.Revision != 1 {
		t.Fatalf("policy: %v %s", err, out)
	}
	out, err := command("legal-hold-place", "-file-id", file.ID, "-case-reference", "CLI-7", "-idempotency-key", "cli-hold")
	if err != nil || json.Unmarshal(out, &result) != nil || result.Hold == nil {
		t.Fatalf("hold: %v %s", err, out)
	}
	hold := result.Hold.ID
	if _, err = command("file-delete", "-file-id", file.ID, "-idempotency-key", "cli-delete-held"); !errors.Is(err, store.ErrLegalHold) {
		t.Fatalf("deleted under hold: %v", err)
	}
	if _, err = command("legal-hold-release", "-hold-id", hold, "-idempotency-key", "cli-release"); err != nil {
		t.Fatal(err)
	}
	if out, err = command("file-delete", "-file-id", file.ID, "-idempotency-key", "cli-delete"); err != nil || json.Unmarshal(out, &result) != nil || result.Deletion.State != "deleted" {
		t.Fatalf("delete: %v %s", err, out)
	}
	var view store.FileRetention
	if out, err = command("retention-status", "-file-id", file.ID); err != nil || json.Unmarshal(out, &view) != nil || view.State != "deleted" || view.SHA256 != secure.Digest(data) {
		t.Fatalf("status: %v %s", err, out)
	}
	if _, err = os.Lstat(filepath.Join(storage, custody.Name(scope.Tenant, scope.Partner, file.ID))); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("custody object survived CLI deletion: %v", err)
	}
	var sweep custody.SweepResult
	if out, err = command("retention-sweep", "-idempotency-key", "cli-sweep", "-retention-limit", "10"); err != nil || json.Unmarshal(out, &sweep) != nil || len(sweep.Deleted) != 0 {
		t.Fatalf("sweep: %v %s", err, out)
	}
	if _, err = command("retention-sweep", "-idempotency-key", "cli-sweep", "-retention-limit", "101"); !errors.Is(err, store.ErrRetentionInput) && !errors.Is(err, store.ErrLimit) {
		t.Fatalf("unbounded sweep accepted: %v", err)
	}

	// The worker finishes a deletion that began before the server died, and
	// says what it did in one line.
	disk, err = custody.OpenExisting(storage)
	if err != nil {
		t.Fatal(err)
	}
	service.Disk = disk
	late, _, err := service.Accept(ctx, scope, "cli-interrupted", int64(len(data)), secure.Digest(data), bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	disk.Close()
	if _, err = db.StartFileDeletion(ctx, scope, "cli-began", late.ID, "operator"); err != nil {
		t.Fatal(err)
	}
	if out, err = command("retention-worker", "-once"); err != nil || bytes.Count(out, []byte("\n")) != 1 || json.Unmarshal(out, &sweep) != nil || len(sweep.Deleted) != 1 || sweep.Deleted[0] != late.ID {
		t.Fatalf("worker: %v %s", err, out)
	}
	if _, err = os.Lstat(filepath.Join(storage, custody.Name(scope.Tenant, scope.Partner, late.ID))); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the interrupted deletion left its bytes: %v", err)
	}
	for _, wrong := range []string{"1s", "48h"} {
		if _, err = command("retention-worker", "-once", "-poll", wrong); !errors.Is(err, store.ErrRetentionInput) {
			t.Fatalf("poll %s: %v", wrong, err)
		}
	}
}
