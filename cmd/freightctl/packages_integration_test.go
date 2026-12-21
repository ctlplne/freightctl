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

// TestPackageCLIProposesApprovesRecallsAndKeepsSecretsOffStdout runs the
// real command entry point against PostgreSQL as two accounts: the sender
// proposes (secrets only to a new protected file), the named approver
// approves the exact manifest from a request file, and the sender recalls.
func TestPackageCLIProposesApprovesRecallsAndKeepsSecretsOffStdout(t *testing.T) {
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
	approverID := secure.NewID()
	if _, err = db.ChangeAccount(ctx, scope, "cli-approver", store.AccountCommand{Operation: "create", ID: approverID, CredentialHash: digest(readerToken),
		Policy: &store.AccountPolicy{Label: "cli approver", Root: "/", Permissions: []string{"read", "list", "inspect", "workflow_approve"}}}); err != nil {
		t.Fatal(err)
	}
	tx, err := db.Begin(ctx, scope)
	if err != nil {
		t.Fatal(err)
	}
	file := &store.File{ID: secure.NewID(), Size: 5, SHA256: secure.Digest([]byte("bytes")), Policy: "integrity-only-v1"}
	if err = tx.Accept(ctx, "cli-package-file", store.Meaning(file.Size, file.SHA256), file); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.ApplyPathCommand(ctx, "cli-package-publish", store.PathCommand{Operation: "publish", Path: "/bytes.txt", FileID: file.ID}, 1000); err != nil {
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
	request := filepath.Join(dir, "package.json")
	if err = os.WriteFile(request, []byte(`{"recipient":"Acme receiving desk","reviewer_id":"`+approverID+`","expires_in_seconds":86400,"max_downloads":2,"files":[{"file_id":"`+file.ID+`","file_name":"bytes.txt"}]}`), 0600); err != nil {
		t.Fatal(err)
	}
	secrets := filepath.Join(dir, "package-secrets.json")
	out, err := command(adminToken, "package-create", "-request-file", request, "-idempotency-key", "cli-package", "-output", secrets)
	if err != nil {
		t.Fatal(err, string(out))
	}
	saved, err := os.ReadFile(secrets)
	if err != nil {
		t.Fatal(err)
	}
	var issue store.PackageIssue
	if json.Unmarshal(saved, &issue) != nil || len(issue.Secret) != 64 || len(issue.Passcode) != 11 {
		t.Fatalf("secrets file: %s", saved)
	}
	if info, err := os.Stat(secrets); err != nil || info.Mode().Perm()&0o077 != 0 {
		t.Fatal("secrets file is readable by others")
	}
	if strings.Contains(string(out), issue.Secret) || strings.Contains(string(out), issue.Passcode) || !strings.Contains(string(out), issue.Package.ID) {
		t.Fatalf("stdout: %s", out)
	}
	if out, err = command(adminToken, "package-create", "-request-file", request, "-idempotency-key", "cli-package", "-output", filepath.Join(dir, "again.json")); err != nil || !strings.Contains(string(out), `"replayed":true`) {
		t.Fatal("replay", err, string(out))
	}
	if _, err = os.Stat(filepath.Join(dir, "again.json")); !os.IsNotExist(err) {
		t.Fatal("a replay wrote a secrets file")
	}
	if _, err = command(readerToken, "package-create", "-request-file", request, "-idempotency-key", "approver-package", "-output", filepath.Join(dir, "approver.json")); !errors.Is(err, store.ErrForbidden) {
		t.Fatal("an account without deliver proposed a package", err)
	}
	// The approver reads the exact manifest, then approves it from a file.
	out, err = command(readerToken, "package-status", "-package-id", issue.Package.ID)
	var reviewed store.Package
	if err != nil || json.Unmarshal(out, &reviewed) != nil || reviewed.Role != "reviewer" || reviewed.Status != "awaiting_approval" || len(reviewed.Members) != 1 {
		t.Fatal("approver status", err, string(out))
	}
	decision := filepath.Join(dir, "decision.json")
	if err = os.WriteFile(decision, []byte(`{"manifest_sha256":"`+reviewed.ManifestSHA256+`"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = command(adminToken, "package-approve", "-package-id", issue.Package.ID, "-request-file", decision, "-idempotency-key", "self-approve"); !errors.Is(err, store.ErrPackageNotFound) {
		t.Fatal("the sender approved their own package", err)
	}
	out, err = command(readerToken, "package-approve", "-package-id", issue.Package.ID, "-request-file", decision, "-idempotency-key", "cli-approve")
	if err != nil || !strings.Contains(string(out), `"status":"available"`) {
		t.Fatal("approve", err, string(out))
	}
	out, err = command(adminToken, "package-list")
	if err != nil || !strings.Contains(string(out), issue.Package.ID) || !strings.Contains(string(out), `"role":"sender"`) {
		t.Fatal("list", err, string(out))
	}
	if _, err = command(readerToken, "package-recall", "-package-id", issue.Package.ID, "-idempotency-key", "approver-recall"); !errors.Is(err, store.ErrForbidden) {
		t.Fatal("the approver recalled the package", err)
	}
	out, err = command(adminToken, "package-recall", "-package-id", issue.Package.ID, "-idempotency-key", "cli-recall")
	if err != nil || !strings.Contains(string(out), `"status":"recalled"`) {
		t.Fatal("recall", err, string(out))
	}
	// The partner's approval rule: shown to anyone, set by an account
	// manager from a request file, and then binding on new proposals.
	if out, err = command(readerToken, "package-approval-rule"); err != nil || strings.TrimSpace(string(out)) != `{"revision":0,"approvers":1}` {
		t.Fatal("rule", err, string(out))
	}
	twoApprovers := filepath.Join(dir, "rule.json")
	if err = os.WriteFile(twoApprovers, []byte(`{"expected_revision":0,"approvers":2}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = command(readerToken, "package-approval-rule-set", "-request-file", twoApprovers, "-idempotency-key", "reader-rule"); !errors.Is(err, store.ErrForbidden) {
		t.Fatal("an approver set the rule", err)
	}
	if out, err = command(adminToken, "package-approval-rule-set", "-request-file", twoApprovers, "-idempotency-key", "cli-rule"); err != nil ||
		!strings.Contains(string(out), `"policy":{"revision":1,"approvers":2}`) {
		t.Fatal("set rule", err, string(out))
	}
	if _, err = command(adminToken, "package-create", "-request-file", request, "-idempotency-key", "one-approver", "-output", filepath.Join(dir, "one.json")); !errors.Is(err, store.ErrPackageSecondApprover) {
		t.Fatal("one approver under the two-approver rule", err)
	}
}
