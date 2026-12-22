//go:build integration

package main

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/ctlplne/freightctl/internal/workflow"
)

// TestFormCLIPublishesExportsStartsAndClosesWithSecretsOffStdout runs the
// real command entry point against PostgreSQL as a form owner: publish (the
// link secret only in a new protected file), list, status, a CSV export with
// formula-neutralized answers, an owner start, and close. A reader without
// workflow_execute cannot publish.
func TestFormCLIPublishesExportsStartsAndClosesWithSecretsOffStdout(t *testing.T) {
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
	if _, err = db.ChangeAccount(ctx, scope, "cli-form-reader", store.AccountCommand{Operation: "create", ID: secure.NewID(), CredentialHash: digest(readerToken),
		Policy: &store.AccountPolicy{Label: "cli reader", Root: "/", Permissions: []string{"read", "write", "list"}}}); err != nil {
		t.Fatal(err)
	}
	tx, err := db.Begin(ctx, scope)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = tx.ApplyPathCommand(ctx, "cli-form-inbox", store.PathCommand{Operation: "mkdir", Path: "/forms"}, 1000); err != nil {
		t.Fatal(err)
	}
	if err = tx.Tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	flows := &workflow.Service{Custody: &custody.Service{DB: db}}
	draft, err := flows.Draft(ctx, scope, "cli-form-workflow", workflow.DraftRequest{Definition: workflow.Definition{Schema: 2, Name: "Review a form", Steps: []workflow.Step{},
		Program: &workflow.Program{Nodes: []workflow.ProgramNode{{Kind: "keep_local", Reason: "local_review_required"}}}}})
	if err != nil {
		t.Fatal(err)
	}
	var w store.Configuration
	if err = json.Unmarshal(draft.Resource, &w); err != nil {
		t.Fatal(err)
	}
	if decided, err := flows.Decide(ctx, scope, w.ID, w.Version, "cli-form-approve", "approve", workflow.Decision{Hash: w.Hash, Revision: w.Revision}); err != nil || json.Unmarshal(decided.Resource, &w) != nil {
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
	request, _ := json.Marshal(store.FormInput{Title: "Supplier invoices", Inbox: "/forms", MaxBytes: 1024, Extensions: []string{".csv"},
		Fields:   []store.FormField{{ID: "company", Label: "Company", Kind: "text", Required: true}},
		Workflow: store.FormWorkflow{ID: w.ID, Version: w.Version, Hash: w.Hash}, MaxSubmissions: 10, ExpiresInSeconds: 86400})
	requestFile := filepath.Join(dir, "form.json")
	if err = os.WriteFile(requestFile, request, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = command(readerToken, "form-publish", "-request-file", requestFile, "-idempotency-key", "reader-publish", "-output", filepath.Join(dir, "reader-form.json")); !errors.Is(err, store.ErrForbidden) && !errors.Is(err, store.ErrFormWorkflow) {
		t.Fatal("an account without workflow_execute published a form", err)
	}
	secrets := filepath.Join(dir, "form-link.json")
	out, err := command(adminToken, "form-publish", "-request-file", requestFile, "-idempotency-key", "cli-publish", "-output", secrets)
	if err != nil {
		t.Fatal(err, string(out))
	}
	saved, err := os.ReadFile(secrets)
	if err != nil {
		t.Fatal(err)
	}
	var issue store.FormIssue
	if json.Unmarshal(saved, &issue) != nil || len(issue.Secret) != 64 || issue.Form.Status != "open" {
		t.Fatalf("link file: %s", saved)
	}
	if info, err := os.Stat(secrets); err != nil || info.Mode().Perm()&0o077 != 0 {
		t.Fatal("the link file is readable by others")
	}
	if strings.Contains(string(out), issue.Secret) || !strings.Contains(string(out), issue.Form.ID) {
		t.Fatalf("stdout: %s", out)
	}
	if out, err = command(adminToken, "form-publish", "-request-file", requestFile, "-idempotency-key", "cli-publish", "-output", filepath.Join(dir, "again.json")); err != nil || !strings.Contains(string(out), `"replayed":true`) {
		t.Fatal("replay", err, string(out))
	}
	if _, err = os.Stat(filepath.Join(dir, "again.json")); !os.IsNotExist(err) {
		t.Fatal("a replay wrote a link file")
	}

	// A submitter answers through the link in production; the same calls here,
	// with serve's default file limit. A service with no limit stores nothing,
	// so it would refuse every submission.
	service := &custody.Service{DB: db, MaxFile: 64 << 20}
	owner, err := service.FormScope(ctx, scope.Tenant, scope.Partner, issue.Form.ID, issue.Secret)
	if err != nil {
		t.Fatal(err)
	}
	content := []byte("invoice\nA-17\n")
	receipt, err := service.ReceiveFormSubmission(ctx, owner, issue.Form.ID, "cli-submit", store.SubmissionInput{Answers: json.RawMessage(`{"company":"@SUM(A1)"}`),
		FileName: "a.csv", FileSize: int64(len(content)), FileSHA256: secure.Digest(content)})
	if err != nil {
		t.Fatal(err)
	}
	if out, err = command(adminToken, "form-start", "-form-id", issue.Form.ID, "-submission-id", receipt.ID); !errors.Is(err, store.ErrSubmissionState) {
		t.Fatal("started a submission without its bytes", err, string(out))
	}
	if out, err = command(adminToken, "form-status", "-form-id", issue.Form.ID); err != nil || !strings.Contains(string(out), receipt.ID) || strings.Contains(string(out), issue.Secret) {
		t.Fatal("status", err, string(out))
	}
	if out, err = command(adminToken, "form-list"); err != nil || !strings.Contains(string(out), issue.Form.ID) {
		t.Fatal("list", err, string(out))
	}
	export := filepath.Join(dir, "submissions.csv")
	if out, err = command(adminToken, "form-export", "-form-id", issue.Form.ID, "-output", export); err != nil || !strings.Contains(string(out), `"submissions":1`) {
		t.Fatal("export", err, string(out))
	}
	raw, err := os.ReadFile(export)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(bytes.NewReader(raw)).ReadAll()
	if err != nil || len(rows) != 3 || rows[1][11] != "'@SUM(A1)" || rows[2][0] != "# end" || rows[2][1] != "1" {
		t.Fatalf("export: %q %v", raw, err)
	}
	if _, err = command(adminToken, "form-export", "-form-id", issue.Form.ID, "-output", export); err == nil {
		t.Fatal("overwrote an existing export")
	}
	if out, err = command(adminToken, "form-close", "-form-id", issue.Form.ID, "-idempotency-key", "cli-close"); err != nil || !strings.Contains(string(out), `"status":"closed"`) {
		t.Fatal("close", err, string(out))
	}
	if _, err = command(readerToken, "form-status", "-form-id", issue.Form.ID); !errors.Is(err, store.ErrFormNotFound) {
		t.Fatal("another account read the owner's form", err)
	}

	// A passcode form: the passcode goes only to the new protected file,
	// beside the link secret, never to stdout.
	guarded, _ := json.Marshal(store.FormInput{Title: "Guarded invoices", Inbox: "/forms", MaxBytes: 1024, Extensions: []string{".csv"},
		Fields:   []store.FormField{{ID: "company", Label: "Company", Kind: "text", Required: true}},
		Workflow: store.FormWorkflow{ID: w.ID, Version: w.Version, Hash: w.Hash}, MaxSubmissions: 10, ExpiresInSeconds: 86400, PasscodeRequired: true})
	guardedFile := filepath.Join(dir, "guarded.json")
	if err = os.WriteFile(guardedFile, guarded, 0o600); err != nil {
		t.Fatal(err)
	}
	guardedSecrets := filepath.Join(dir, "guarded-link.json")
	if out, err = command(adminToken, "form-publish", "-request-file", guardedFile, "-idempotency-key", "cli-guarded", "-output", guardedSecrets); err != nil {
		t.Fatal(err, string(out))
	}
	saved, err = os.ReadFile(guardedSecrets)
	var guardedIssue store.FormIssue
	if err != nil || json.Unmarshal(saved, &guardedIssue) != nil || len(guardedIssue.Passcode) != 11 || !guardedIssue.Form.PasscodeRequired {
		t.Fatalf("passcode file: %v %s", err, saved)
	}
	if strings.Contains(string(out), guardedIssue.Passcode) || strings.Contains(string(out), guardedIssue.Secret) || !strings.Contains(string(out), `"passcode_required":true`) {
		t.Fatalf("stdout carried a secret: %s", out)
	}
}
