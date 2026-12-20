//go:build integration

package workflow

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
)

// TestSecureFormPasscodeCountsLocksAndDatabaseRefusals: a form published
// with a passcode shows it once and asks every submission for it, like a
// combination lock under the link's key. A missing or wrong passcode is
// counted, a right one clears the count, the fifth wrong one in a row locks
// the form for 15 minutes even for the right passcode, and once the lock has
// passed the right passcode works again. A form without a passcode is
// unchanged. PostgreSQL refuses passcode rows that bypass these rules, each
// beside a valid control.
func TestSecureFormPasscodeCountsLocksAndDatabaseRefusals(t *testing.T) {
	f := setup(t)
	ctx := f.ctx
	d := Definition{Schema: 2, Name: "Review a guarded submission", Steps: []Step{}, Program: &Program{Nodes: []ProgramNode{{Kind: "keep_local", Reason: "local_review_required"}}}}
	w := f.approved(t, d)
	if _, err := f.s.Custody.PathCommand(ctx, f.scope, "passcode-form-inbox", store.PathCommand{Operation: "mkdir", Path: "/guarded"}); err != nil {
		t.Fatal(err)
	}
	input := store.FormInput{Title: "Guarded invoices", Fields: []store.FormField{{ID: "company", Label: "Company", Kind: "text", Required: true}}, Inbox: "/guarded", MaxBytes: 4096,
		Extensions: []string{".csv"}, Workflow: store.FormWorkflow{ID: w.ID, Version: w.Version, Hash: w.Hash}, MaxSubmissions: 20, ExpiresInSeconds: 86400, PasscodeRequired: true}
	issue, err := f.s.Custody.DB.PublishForm(ctx, f.scope, "passcode-publish", input)
	if err != nil || len(issue.Passcode) != 11 || issue.Passcode[5] != '-' || !issue.Form.PasscodeRequired {
		t.Fatal("publish with a passcode", issue, err)
	}
	if again, err := f.s.Custody.DB.PublishForm(ctx, f.scope, "passcode-publish", input); err != nil || !again.Replayed || again.Passcode != "" || again.Secret != "" {
		t.Fatal("a replay showed the passcode again", again, err)
	}
	plainInput := input
	plainInput.PasscodeRequired = false
	plain, err := f.s.Custody.DB.PublishForm(ctx, f.scope, "plain-publish", plainInput)
	if err != nil || plain.Passcode != "" || plain.Form.PasscodeRequired {
		t.Fatal("a form without a passcode", plain, err)
	}
	owner, err := f.s.Custody.FormScope(ctx, f.scope.Tenant, f.scope.Partner, issue.Form.ID, issue.Secret)
	if err != nil {
		t.Fatal(err)
	}
	if public, err := f.s.Custody.PublicForm(ctx, owner, issue.Form.ID); err != nil || !public.PasscodeRequired {
		t.Fatal("the public form does not ask for the passcode", public, err)
	}
	content := []byte("company,total\nAcme,10\n")
	n := 0
	submit := func(passcode string) error {
		n++
		_, err := f.s.Custody.ReceiveFormSubmission(ctx, owner, issue.Form.ID, "passcode-submit-"+string(rune('a'+n)), store.SubmissionInput{
			Answers: json.RawMessage(`{"company":"Acme"}`), FileName: "invoice.csv", FileSize: int64(len(content)), FileSHA256: secure.Digest(content), Passcode: passcode})
		return err
	}
	status := func() *store.Form {
		t.Helper()
		s, err := f.s.Custody.DB.FormStatus(ctx, f.scope, issue.Form.ID)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	wrong := "0000-00000"
	if issue.Passcode == "00000-00000" {
		wrong = "11111-11111"
	}
	if err = submit(""); !errors.Is(err, store.ErrFormPasscode) {
		t.Fatal("a missing passcode", err)
	}
	if err = submit(wrong); !errors.Is(err, store.ErrFormPasscode) {
		t.Fatal("a wrong passcode", err)
	}
	if s := status(); s.PasscodeFailures != 2 || s.LockedUntil != nil || s.LastOperation != "fail" || s.Submissions != 0 {
		t.Fatal("two counted failures", s)
	}
	// Case, spaces and look-alike letters are forgiven, as for share links.
	if err = submit(strings.ToLower(issue.Passcode)); err != nil {
		t.Fatal("the right passcode", err)
	}
	if s := status(); s.PasscodeFailures != 0 || s.Submissions != 1 {
		t.Fatal("a submission clears the count", s)
	}
	for i := 1; i <= store.FormPasscodeFailures; i++ {
		err = submit(wrong)
		if i < store.FormPasscodeFailures && !errors.Is(err, store.ErrFormPasscode) || i == store.FormPasscodeFailures && !errors.Is(err, store.ErrFormLocked) {
			t.Fatal("wrong passcode", i, err)
		}
	}
	s := status()
	if s.PasscodeFailures != 5 || s.LockedUntil == nil || s.LockedUntil.Sub(time.Now()) > store.FormPasscodeLockout || s.LockedUntil.Sub(time.Now()) < store.FormPasscodeLockout-time.Minute {
		t.Fatal("the fifth wrong passcode locks for 15 minutes", s)
	}
	if err = submit(issue.Passcode); !errors.Is(err, store.ErrFormLocked) {
		t.Fatal("the right passcode during the lock", err)
	}
	if err = submit(wrong); !errors.Is(err, store.ErrFormLocked) || status().PasscodeFailures != 5 {
		t.Fatal("a wrong passcode during the lock is not counted", err)
	}

	// PostgreSQL refuses passcode rows that bypass the Go checks.
	var pg *pgconn.PgError
	attempt := func(operation string, failures int, locked *time.Time, edit string) error {
		t.Helper()
		tx, err := f.s.Custody.DB.Begin(ctx, f.scope)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Tx.Rollback(ctx)
		cur, err := f.s.Custody.DB.FormStatus(ctx, f.scope, issue.Form.ID)
		if err != nil {
			t.Fatal(err)
		}
		var digest string
		if err = tx.Tx.QueryRow(ctx, `SELECT encode(sha256(convert_to(fields::text,'UTF8')),'hex') FROM secure_forms WHERE form_id=$1`, issue.Form.ID).Scan(&digest); err != nil {
			t.Fatal(err)
		}
		submissions := cur.Submissions
		if operation == "submit" {
			submissions++
		}
		payload := map[string]any{"form_id": cur.ID, "title": cur.Title, "inbox": cur.Inbox, "fields_sha256": digest, "extensions": cur.Extensions, "max_bytes": cur.MaxBytes,
			"workflow_id": cur.Workflow.ID, "workflow_version": cur.Workflow.Version, "workflow_hash": cur.Workflow.Hash, "max_submissions": cur.MaxSubmissions,
			"submissions": submissions, "expires_at": cur.ExpiresAt, "state": cur.State, "operation": operation, "revision": cur.Revision + 1, "submission_id": nil,
			"passcode_required": true, "passcode_failures": failures, "locked_until": locked}
		if operation == "submit" {
			payload["submission_id"] = secure.NewID()
		}
		event, err := tx.Append(ctx, "SecureFormChanged", issue.Form.ID, payload)
		if err != nil {
			t.Fatal(err)
		}
		_, err = tx.Tx.Exec(ctx, `UPDATE secure_forms SET submissions=$2,operation=$3,revision=$4,passcode_failures=$5,locked_until=$6,changed_event_id=$7`+edit+` WHERE form_id=$1`,
			issue.Form.ID, submissions, operation, cur.Revision+1, failures, locked, event)
		return err
	}
	refused := func(name string, err error) {
		t.Helper()
		if !errors.As(err, &pg) || pg.Code != "23514" {
			t.Fatalf("PostgreSQL accepted %s: %v", name, err)
		}
	}
	later := time.Now().Add(10 * time.Minute).UTC().Truncate(time.Microsecond)
	refused("a submission while locked", attempt("submit", 0, nil, ""))
	refused("a lock lifted early by a failure", attempt("fail", 1, nil, ""))
	if _, err = f.admin.Exec(ctx, `BEGIN;ALTER TABLE secure_forms DISABLE TRIGGER secure_form_guard;UPDATE secure_forms SET locked_until=clock_timestamp()-interval '1 second' WHERE form_id='`+issue.Form.ID+`';ALTER TABLE secure_forms ENABLE TRIGGER secure_form_guard;COMMIT`); err != nil {
		t.Fatal("let the lock pass", err)
	}
	refused("a lock set before the fifth failure", attempt("fail", 1, &later, ""))
	refused("a count that skips", attempt("fail", 3, nil, ""))
	refused("a lock longer than 15 minutes", func() error { long := time.Now().Add(20 * time.Minute).UTC(); return attempt("fail", 5, &long, "") }())
	// The runtime role cannot even write the passcode's column.
	if err = attempt("fail", 1, nil, ",passcode_hash=repeat('a',64)"); !errors.As(err, &pg) || pg.Code != "42501" {
		t.Fatal("PostgreSQL let the runtime role change a form's passcode", err)
	}
	if err = attempt("fail", 1, nil, ""); err != nil {
		t.Fatal("the valid control failure was refused", err)
	}
	if err = attempt("submit", 0, nil, ""); err != nil {
		t.Fatal("the valid control submission was refused", err)
	}

	// After the lock, the right passcode works and clears the count.
	if err = submit(issue.Passcode); err != nil {
		t.Fatal("the right passcode after the lock", err)
	}
	if s := status(); s.PasscodeFailures != 0 || s.LockedUntil != nil || s.Submissions != 2 {
		t.Fatal("after the lock", s)
	}
	// A form without a passcode never counts: a stray passcode is ignored.
	plainOwner, err := f.s.Custody.FormScope(ctx, f.scope.Tenant, f.scope.Partner, plain.Form.ID, plain.Secret)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.s.Custody.ReceiveFormSubmission(ctx, plainOwner, plain.Form.ID, "plain-submit", store.SubmissionInput{
		Answers: json.RawMessage(`{"company":"Acme"}`), FileName: "invoice.csv", FileSize: int64(len(content)), FileSHA256: secure.Digest(content), Passcode: wrong}); err != nil {
		t.Fatal("a form without a passcode", err)
	}
	refusedPlain := func() error {
		tx, err := f.s.Custody.DB.Begin(ctx, f.scope)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Tx.Rollback(ctx)
		_, err = tx.Tx.Exec(ctx, `UPDATE secure_forms SET passcode_failures=1,operation='fail',revision=revision+1 WHERE form_id=$1`, plain.Form.ID)
		return err
	}
	refused("a failure counted on a form without a passcode", refusedPlain())
}
