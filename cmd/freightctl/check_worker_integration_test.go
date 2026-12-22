//go:build integration

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/checks"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/jackc/pgx/v5"
)

// TestCheckWorkerProcessGetsAnUploadersFilesThrough: the built program works
// in the background with an account that only checks and releases, while
// another account, which may only upload, sends files. Good ones appear under
// their names, a broken one never does, and the worker ends when its account
// is revoked.
func TestCheckWorkerProcessGetsAnUploadersFilesThrough(t *testing.T) {
	adminRef, runtimeRef := os.Getenv("FREIGHTCTL_TEST_ADMIN_FILE"), os.Getenv("FREIGHTCTL_TEST_RUNTIME_FILE")
	if adminRef == "" || runtimeRef == "" {
		t.Fatal("real PostgreSQL references required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	dir := t.TempDir()
	binary := filepath.Join(dir, "freightctl")
	if out, err := exec.CommandContext(ctx, "go", "build", "-o", binary, ".").CombinedOutput(); err != nil {
		t.Fatal(err, string(out))
	}
	tenant, partner := secure.NewID(), secure.NewID()
	enroll := func(name string, grants ...string) store.Scope {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := secure.WriteToken(path); err != nil {
			t.Fatal(err)
		}
		if err := store.ProvisionPolicy(ctx, adminRef, tenant, partner, path, grants, "/"); err != nil {
			t.Fatal(err)
		}
		secret, err := secure.ReadSecret(path, 64)
		if err != nil {
			t.Fatal(err)
		}
		defer secret.Close()
		return store.Scope{Tenant: tenant, Partner: partner, TokenHash: secure.Digest(secret.Bytes)}
	}
	admin := enroll("admin", store.DefaultPermissions...)
	sender := enroll("sender", "write", "list")
	enroll("checker", "read", "write", "intake_manage", "check_run", "check_release")
	db, err := store.Open(ctx, runtimeRef)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Pool.Close()
	storage := filepath.Join(dir, "custody")
	disk, err := custody.Open(storage)
	if err != nil {
		t.Fatal(err)
	}
	defer disk.Close()
	service := &custody.Service{DB: db, Disk: disk, MaxFile: 1 << 20, MaxStored: 8 << 20, NamespaceMaxEntries: 1000}
	policy, err := checks.Normalize(checks.Policy{Schema: 1, Kind: "csv", Columns: []checks.Column{{Name: "account", Type: "text", Required: true}, {Name: "amount", Type: "decimal", Required: true, Precision: 12, Scale: 2}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = (&checks.Service{Custody: service}).Register(ctx, admin, "policy", checks.PolicyRequest{Definition: policy}); err != nil {
		t.Fatal(err)
	}
	send := func(path, text string) {
		t.Helper()
		if _, _, err := service.AcceptAt(ctx, sender, secure.NewID(), int64(len(text)), secure.Digest([]byte(text)), strings.NewReader(text), custody.UploadTarget{Path: path}); err != nil {
			t.Fatal(err)
		}
	}
	command := func(token string, args ...string) *exec.Cmd {
		return exec.CommandContext(ctx, binary, append(args, "--dsn-file", runtimeRef, "--token-file", filepath.Join(dir, token), "--tenant", tenant, "--partner", partner)...)
	}
	send("/first.csv", "account,amount\n0001,10.00\n")
	send("/broken.csv", "account,amount\n0002,a lot\n")

	// One pass only checks. Everybody's files are listed with their owner.
	out, err := command("checker", "check-worker", "--storage", storage, "--once").Output()
	var done checks.WorkResult
	if err != nil || json.Unmarshal(out, &done) != nil || done != (checks.WorkResult{Checked: 2, Passed: 1, Rejected: 1}) {
		t.Fatalf("one pass: %v %s", err, out)
	}
	out, err = command("checker", "check-list", "--all-accounts").Output()
	var page checks.Page
	if err != nil || json.Unmarshal(out, &page) != nil || len(page.Checks) != 2 || page.Checks[0].AccountID == "" {
		t.Fatalf("the list of all accounts: %v %s", err, out)
	}
	if out, err = command("sender", "check-worker", "--storage", storage, "--once").CombinedOutput(); err == nil || !strings.Contains(string(out), store.ErrForbidden.Error()) {
		t.Fatalf("an account that only uploads worked as a checker: %v %s", err, out)
	}

	var stdout, stderr bytes.Buffer
	worker := command("checker", "check-worker", "--storage", storage, "--release-passed", "--poll", "1s")
	worker.Stdout, worker.Stderr = &stdout, &stderr
	if err = worker.Start(); err != nil {
		t.Fatal(err)
	}
	ended := make(chan error, 1)
	go func() { ended <- worker.Wait() }()
	defer worker.Process.Signal(syscall.SIGKILL)
	send("/second.csv", "account,amount\n0003,15.50\n")
	for _, path := range []string{"/first.csv", "/second.csv"} {
		for {
			if _, err = service.StatPath(ctx, admin, path); err == nil {
				break
			}
			select {
			case err = <-ended:
				t.Fatal("the worker ended", err, stderr.String())
			case <-ctx.Done():
				t.Fatal(path, "was not released in time")
			case <-time.After(200 * time.Millisecond):
			}
		}
	}
	if _, err = service.StatPath(ctx, admin, "/broken.csv"); err == nil {
		t.Fatal("a file its check refused was published")
	}
	secret, err := secure.ReadSecret(adminRef, 4096)
	if err != nil {
		t.Fatal(err)
	}
	owner, err := pgx.Connect(ctx, string(secret.Bytes))
	secret.Close()
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close(ctx)
	token, err := secure.ReadSecret(filepath.Join(dir, "checker"), 64)
	if err != nil {
		t.Fatal(err)
	}
	defer token.Close()
	if _, err = owner.Exec(ctx, `UPDATE credentials SET revoked_at=now() WHERE token_hash=$1`, secure.Digest(token.Bytes)); err != nil {
		t.Fatal(err)
	}
	select {
	case err = <-ended:
		if err == nil || !strings.Contains(stderr.String(), store.ErrUnauthorized.Error()) {
			t.Fatal("the worker did not say why it ended", err, stderr.String())
		}
	case <-ctx.Done():
		t.Fatal("the worker went on with a revoked account")
	}
}
