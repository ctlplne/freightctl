//go:build integration

package workflow

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
)

// TestSecureFormsValidateAcceptStartAndDatabaseRefusals publishes a form bound
// to an approved local-only workflow, submits answers and a file through the
// link under the owner's authority, and checks that every refusal holds in Go
// and in PostgreSQL.
func TestSecureFormsValidateAcceptStartAndDatabaseRefusals(t *testing.T) {
	f := setup(t)
	ctx := f.ctx
	d := Definition{Schema: 2, Name: "Review a form submission", Steps: []Step{}, Program: &Program{Nodes: []ProgramNode{{Kind: "keep_local", Reason: "local_review_required"}}}}
	w := f.approved(t, d)
	if _, err := f.s.Custody.PathCommand(ctx, f.scope, "form-inbox", store.PathCommand{Operation: "mkdir", Path: "/forms"}); err != nil {
		t.Fatal(err)
	}
	fields := []store.FormField{
		{ID: "company", Label: "Company", Kind: "text", Required: true},
		{ID: "notes", Label: "Notes", Kind: "paragraph"},
		{ID: "contact", Label: "Contact email", Kind: "email", Required: true},
		{ID: "amount", Label: "Invoice total", Kind: "number", Required: true},
		{ID: "due", Label: "Due date", Kind: "date"},
		{ID: "region", Label: "Region", Kind: "choice", Options: []string{"EU", "US"}, Required: true},
		{ID: "consent", Label: "I may share this file", Kind: "checkbox", Required: true},
	}
	input := store.FormInput{Title: "Supplier invoices", Instructions: "Upload one invoice.\nPDF or CSV only.", Fields: fields, Inbox: "/forms", MaxBytes: 4096,
		Extensions: []string{".pdf", ".csv"}, Workflow: store.FormWorkflow{ID: w.ID, Version: w.Version, Hash: w.Hash}, MaxSubmissions: 3, ExpiresInSeconds: 86400}

	// One defect each is refused before anything is written.
	for name, change := range map[string]func(*store.FormInput){
		"empty title":        func(i *store.FormInput) { i.Title = "" },
		"padded title":       func(i *store.FormInput) { i.Title = " Invoices" },
		"bidi title":         func(i *store.FormInput) { i.Title = "Invoices‮" },
		"root inbox":         func(i *store.FormInput) { i.Inbox = "/" },
		"relative inbox":     func(i *store.FormInput) { i.Inbox = "forms" },
		"control inbox":      func(i *store.FormInput) { i.Inbox = "/.freightctl/forms" },
		"zero bytes":         func(i *store.FormInput) { i.MaxBytes = 0 },
		"bad extension":      func(i *store.FormInput) { i.Extensions = []string{"pdf"} },
		"repeated extension": func(i *store.FormInput) { i.Extensions = []string{".pdf", ".pdf"} },
		"no extension":       func(i *store.FormInput) { i.Extensions = nil },
		"short lifetime":     func(i *store.FormInput) { i.ExpiresInSeconds = 60 },
		"long lifetime":      func(i *store.FormInput) { i.ExpiresInSeconds = 91 * 86400 },
		"no submissions":     func(i *store.FormInput) { i.MaxSubmissions = 0 },
		"bad workflow hash":  func(i *store.FormInput) { i.Workflow.Hash = "x" },
		"duplicate field": func(i *store.FormInput) {
			i.Fields = append(i.Fields, store.FormField{ID: "company", Label: "Again", Kind: "text"})
		},
		"bad field id": func(i *store.FormInput) {
			i.Fields = []store.FormField{{ID: "Company", Label: "Company", Kind: "text"}}
		},
		"unknown kind": func(i *store.FormInput) { i.Fields = []store.FormField{{ID: "x", Label: "X", Kind: "html"}} },
		"one option": func(i *store.FormInput) {
			i.Fields = []store.FormField{{ID: "x", Label: "X", Kind: "choice", Options: []string{"a"}}}
		},
		"repeated option": func(i *store.FormInput) {
			i.Fields = []store.FormField{{ID: "x", Label: "X", Kind: "choice", Options: []string{"a", "a"}}}
		},
		"options on text": func(i *store.FormInput) {
			i.Fields = []store.FormField{{ID: "x", Label: "X", Kind: "text", Options: []string{"a", "b"}}}
		},
		"text too long": func(i *store.FormInput) {
			i.Fields = []store.FormField{{ID: "x", Label: "X", Kind: "text", MaxLength: 501}}
		},
		"too many fields":      func(i *store.FormInput) { i.Fields = make([]store.FormField, 25) },
		"control instructions": func(i *store.FormInput) { i.Instructions = "a\u0007b" },
	} {
		bad := input
		bad.Fields = append([]store.FormField(nil), input.Fields...)
		change(&bad)
		if _, err := f.s.Custody.DB.PublishForm(ctx, f.scope, secure.NewID(), bad); !errors.Is(err, store.ErrFormInput) {
			t.Fatal(name, err)
		}
	}
	stale := input
	stale.Workflow.Hash = strings.Repeat("0", 64)
	if _, err := f.s.Custody.DB.PublishForm(ctx, f.scope, secure.NewID(), stale); !errors.Is(err, store.ErrFormWorkflow) {
		t.Fatal("published against an unapproved workflow hash", err)
	}
	missing := input
	missing.Inbox = "/nowhere"
	if _, err := f.s.Custody.DB.PublishForm(ctx, f.scope, secure.NewID(), missing); !errors.Is(err, store.ErrNotFound) {
		t.Fatal("published into a missing inbox", err)
	}
	reader, _ := approvalPeer(t, f, "form reader", []string{"read", "list"})
	if _, err := f.s.Custody.DB.PublishForm(ctx, reader, secure.NewID(), input); !errors.Is(err, store.ErrForbidden) {
		t.Fatal("an account without write and workflow_execute published a form", err)
	}

	issue, err := f.s.Custody.DB.PublishForm(ctx, f.scope, "publish-1", input)
	if err != nil || len(issue.Secret) != 64 || issue.Form.Status != "open" || issue.Form.Extensions[0] != ".csv" {
		t.Fatal(issue, err)
	}
	if again, err := f.s.Custody.DB.PublishForm(ctx, f.scope, "publish-1", input); err != nil || !again.Replayed || again.Secret != "" || again.Form.ID != issue.Form.ID {
		t.Fatal("publish replay", again, err)
	}
	changed := input
	changed.Title = "Other"
	if _, err = f.s.Custody.DB.PublishForm(ctx, f.scope, "publish-1", changed); !errors.Is(err, store.ErrConflict) {
		t.Fatal("publish key reused for another form", err)
	}

	tenant, partner, formID := f.scope.Tenant, f.scope.Partner, issue.Form.ID
	if _, err = f.s.Custody.FormScope(ctx, tenant, partner, formID, strings.Repeat("a", 64)); !errors.Is(err, store.ErrFormNotFound) {
		t.Fatal("a wrong secret opened the form", err)
	}
	if _, err = f.s.Custody.FormScope(ctx, tenant, partner, secure.NewID(), issue.Secret); !errors.Is(err, store.ErrFormNotFound) {
		t.Fatal("the secret opened another form id", err)
	}
	owner, err := f.s.Custody.FormScope(ctx, tenant, partner, formID, issue.Secret)
	if err != nil {
		t.Fatal(err)
	}
	public, err := f.s.Custody.PublicForm(ctx, owner, formID)
	if err != nil || len(public.Fields) != len(fields) || public.MaxBytes != 4096 {
		t.Fatal(public, err)
	}
	if b, _ := json.Marshal(public); bytes.Contains(b, []byte("/forms")) || bytes.Contains(b, []byte(w.Hash)) {
		t.Fatal("the public form exposed its inbox or workflow")
	}

	content := []byte("invoice,amount\nA-17,1200.00\n")
	good := `{"company":"Acme =SUM(A1)","contact":"ap@acme.example","amount":"1200.00","region":"EU","consent":true,"notes":"two\nlines","due":"2026-12-31"}`
	declare := func(answers, name string, body []byte) store.SubmissionInput {
		return store.SubmissionInput{Answers: json.RawMessage(answers), FileName: name, FileSize: int64(len(body)), FileSHA256: secure.Digest(body)}
	}
	for name, answers := range map[string]string{
		"unknown key":       `{"company":"Acme","contact":"ap@acme.example","amount":"1","region":"EU","consent":true,"extra":"x"}`,
		"duplicate key":     `{"company":"Acme","company":"Other","contact":"ap@acme.example","amount":"1","region":"EU","consent":true}`,
		"missing required":  `{"contact":"ap@acme.example","amount":"1","region":"EU","consent":true}`,
		"wrong type":        `{"company":7,"contact":"ap@acme.example","amount":"1","region":"EU","consent":true}`,
		"empty string":      `{"company":"","contact":"ap@acme.example","amount":"1","region":"EU","consent":true}`,
		"padded text":       `{"company":" Acme","contact":"ap@acme.example","amount":"1","region":"EU","consent":true}`,
		"bidi override":     `{"company":"Acme‮gnp.exe","contact":"ap@acme.example","amount":"1","region":"EU","consent":true}`,
		"control character": `{"company":"Ac\u0000me","contact":"ap@acme.example","amount":"1","region":"EU","consent":true}`,
		"line in text":      `{"company":"Ac\nme","contact":"ap@acme.example","amount":"1","region":"EU","consent":true}`,
		"named email":       `{"company":"Acme","contact":"AP <ap@acme.example>","amount":"1","region":"EU","consent":true}`,
		"leading zero":      `{"company":"Acme","contact":"ap@acme.example","amount":"01","region":"EU","consent":true}`,
		"number as number":  `{"company":"Acme","contact":"ap@acme.example","amount":1,"region":"EU","consent":true}`,
		"impossible date":   `{"company":"Acme","contact":"ap@acme.example","amount":"1","region":"EU","consent":true,"due":"2026-02-30"}`,
		"unknown option":    `{"company":"Acme","contact":"ap@acme.example","amount":"1","region":"APAC","consent":true}`,
		"no consent":        `{"company":"Acme","contact":"ap@acme.example","amount":"1","region":"EU","consent":false}`,
		"trailing data":     `{"company":"Acme","contact":"ap@acme.example","amount":"1","region":"EU","consent":true}{}`,
		"array":             `[]`,
	} {
		if _, err = f.s.Custody.ReceiveFormSubmission(ctx, owner, formID, secure.NewID(), declare(answers, "invoice.csv", content)); !errors.Is(err, store.ErrFormAnswers) {
			t.Fatal(name, err)
		}
	}
	for name, in := range map[string]store.SubmissionInput{
		"wrong extension": declare(good, "invoice.exe", content),
		"double dot only": declare(good, ".csv", content),
		"path":            declare(good, "../invoice.csv", content),
		"too large":       {Answers: json.RawMessage(good), FileName: "invoice.csv", FileSize: 4097, FileSHA256: secure.Digest(content)},
		"bad digest":      {Answers: json.RawMessage(good), FileName: "invoice.csv", FileSize: 3, FileSHA256: "abc"},
	} {
		if _, err = f.s.Custody.ReceiveFormSubmission(ctx, owner, formID, secure.NewID(), in); !errors.Is(err, store.ErrFormFile) {
			t.Fatal(name, err)
		}
	}
	receipt, err := f.s.Custody.ReceiveFormSubmission(ctx, owner, formID, "submit-1", declare(good, "Invoice.CSV", content))
	if err != nil || receipt.Ordinal != 1 || receipt.State != "received" || receipt.Replayed {
		t.Fatal(receipt, err)
	}
	if again, err := f.s.Custody.ReceiveFormSubmission(ctx, owner, formID, "submit-1", declare(good, "Invoice.CSV", content)); err != nil || !again.Replayed || again.ID != receipt.ID {
		t.Fatal("submission replay", again, err)
	}
	if _, err = f.s.Custody.ReceiveFormSubmission(ctx, owner, formID, "submit-1", declare(strings.Replace(good, "EU", "US", 1), "Invoice.CSV", content)); !errors.Is(err, store.ErrSubmissionConflict) {
		t.Fatal("a submission key was reused for different answers", err)
	}

	// The bytes must be exactly what was declared.
	if _, err = f.s.CompleteFormSubmission(ctx, owner, formID, receipt.ID, int64(len(content))+1, bytes.NewReader(append(content, 'x'))); !errors.Is(err, store.ErrFormFile) {
		t.Fatal("accepted a different length", err)
	}
	forged := bytes.ToUpper(content)
	if _, err = f.s.CompleteFormSubmission(ctx, owner, formID, receipt.ID, int64(len(forged)), bytes.NewReader(forged)); err == nil {
		t.Fatal("accepted bytes whose SHA-256 differs from the declaration")
	}
	done, err := f.s.CompleteFormSubmission(ctx, owner, formID, receipt.ID, int64(len(content)), bytes.NewReader(content))
	if err != nil || done.State != "started" {
		t.Fatal(done, err)
	}
	if again, err := f.s.CompleteFormSubmission(ctx, owner, formID, receipt.ID, int64(len(content)), strings.NewReader("")); err != nil || again.State != "started" {
		t.Fatal("a retried upload did not return the started submission", again, err)
	}
	status, err := f.s.Custody.DB.FormStatus(ctx, f.scope, formID)
	if err != nil || status.Submissions != 1 || len(status.Recent) != 1 {
		t.Fatal(status, err)
	}
	sub := status.Recent[0]
	if sub.FileID == "" || sub.RunID == "" || !bytes.Contains(sub.Answers, []byte(`"Acme =SUM(A1)"`)) {
		t.Fatal(sub)
	}
	path := "/forms/1-" + sub.ID[:8] + "-Invoice.CSV"
	file, stored, err := f.s.Custody.DownloadPath(ctx, f.scope, path)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(stored)
	stored.Close()
	if file.ID != sub.FileID || !bytes.Equal(got, content) {
		t.Fatal("the inbox does not hold the exact submitted bytes")
	}
	var runs int
	var runFile, runWorkflow string
	if err = f.admin.QueryRow(ctx, `SELECT count(*),max(file_id::text),max(workflow_id::text) FROM workflow_runs WHERE tenant_id=$1`, tenant).Scan(&runs, &runFile, &runWorkflow); err != nil || runs != 1 || runFile != sub.FileID || runWorkflow != w.ID {
		t.Fatal("expected exactly one run of the form's workflow on the submitted file", runs, runFile, runWorkflow, err)
	}
	if again, err := f.s.StartFormSubmission(ctx, f.scope, formID, sub.ID); err != nil || again.RunID != sub.RunID {
		t.Fatal("owner restart of a started submission", again, err)
	}

	// The limit counts submissions; closing stops everything new, including
	// the bytes of a submission received before the close.
	second, err := f.s.Custody.ReceiveFormSubmission(ctx, owner, formID, "submit-2", declare(good, "two.pdf", []byte("%PDF-1.7 two")))
	if err != nil || second.Ordinal != 2 {
		t.Fatal(second, err)
	}
	third, err := f.s.Custody.ReceiveFormSubmission(ctx, owner, formID, "submit-3", declare(good, "three.pdf", []byte("%PDF-1.7 three")))
	if err != nil || third.Ordinal != 3 {
		t.Fatal(third, err)
	}
	if _, err = f.s.Custody.ReceiveFormSubmission(ctx, owner, formID, "submit-4", declare(good, "four.pdf", []byte("x"))); !errors.Is(err, store.ErrFormFull) {
		t.Fatal("exceeded the submission limit", err)
	}
	if _, err = f.s.Custody.PublicForm(ctx, owner, formID); !errors.Is(err, store.ErrFormFull) {
		t.Fatal("a full form still shows its questions", err)
	}
	closed, err := f.s.Custody.DB.CloseForm(ctx, f.scope, "close-1", formID)
	if err != nil || closed.Form.Status != "closed" {
		t.Fatal(closed, err)
	}
	if again, err := f.s.Custody.DB.CloseForm(ctx, f.scope, "close-1", formID); err != nil || !again.Replayed {
		t.Fatal("close replay", again, err)
	}
	if _, err = f.s.Custody.DB.CloseForm(ctx, f.scope, secure.NewID(), formID); !errors.Is(err, store.ErrFormClosed) {
		t.Fatal("closed twice", err)
	}
	body := []byte("%PDF-1.7 two")
	if _, err = f.s.CompleteFormSubmission(ctx, owner, formID, second.ID, int64(len(body)), bytes.NewReader(body)); !errors.Is(err, store.ErrFormClosed) {
		t.Fatal("a closed form accepted bytes", err)
	}

	// A second form; the owner's authority change makes its link unavailable.
	input.MaxSubmissions = 5
	other, err := f.s.Custody.DB.PublishForm(ctx, f.scope, "publish-2", input)
	if err != nil {
		t.Fatal(err)
	}

	// The database refuses forgeries that bypass the Go code, each beside a
	// valid control.
	attempt := func(scope store.Scope, work func(tx *store.Transaction) error) error {
		t.Helper()
		tx, err := f.s.Custody.DB.Begin(ctx, scope)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Tx.Rollback(ctx)
		return work(tx)
	}
	refused := func(name, code string, err error) {
		t.Helper()
		var pg *pgconn.PgError
		if !errors.As(err, &pg) || pg.Code != code {
			t.Fatalf("%s was not refused with %s: %v", name, code, err)
		}
	}
	runOn := func(file string) string {
		t.Helper()
		result, err := f.s.Run(ctx, f.scope, secure.NewID(), RunRequest{Workflow: Reference{ID: w.ID, Version: w.Version, Hash: w.Hash}, FileID: file})
		if err != nil {
			t.Fatal(err)
		}
		var run struct {
			ID string `json:"id"`
		}
		if json.Unmarshal(result.Resource, &run) != nil || run.ID == "" {
			t.Fatal("run without an ID")
		}
		return run.ID
	}
	owner2 := func(i *store.FormIssue) store.Scope {
		t.Helper()
		scope, err := f.s.Custody.FormScope(ctx, tenant, partner, i.Form.ID, i.Secret)
		if err != nil {
			t.Fatal(err)
		}
		return scope
	}
	accepted := func(name string, err error) {
		t.Helper()
		if err != nil {
			t.Fatalf("control %s was refused: %v", name, err)
		}
	}
	accepted("a submission received through the Go path", attempt(f.scope, func(tx *store.Transaction) error {
		_, err := tx.ReceiveSubmission(ctx, other.Form.ID, secure.NewID(), declare(good, "x.csv", content))
		return err
	}))
	refused("a submission with no submit change", "23514", attempt(f.scope, func(tx *store.Transaction) error {
		_, err := tx.Tx.Exec(ctx, `INSERT INTO secure_form_submissions(tenant_id,partner_id,submission_id,form_id,ordinal,request_hash,answers,file_name,file_size,file_sha256,state,received_event_id,received_at)
			SELECT tenant_id,partner_id,$2,form_id,1,$3,'{}'::jsonb,'x.csv',1,$3,'received',changed_event_id,clock_timestamp() FROM secure_forms WHERE form_id=$1`, other.Form.ID, secure.NewID(), strings.Repeat("a", 64))
		return err
	}))
	refused("a rewritten file declaration", "42501", attempt(f.scope, func(tx *store.Transaction) error {
		if _, err := tx.ReceiveSubmission(ctx, other.Form.ID, secure.NewID(), declare(good, "x.csv", content)); err != nil {
			return err
		}
		_, err := tx.Tx.Exec(ctx, `UPDATE secure_form_submissions SET file_size=999999 WHERE form_id=$1`, other.Form.ID)
		return err
	}))
	refused("rewritten answers", "42501", attempt(f.scope, func(tx *store.Transaction) error {
		_, err := tx.Tx.Exec(ctx, `UPDATE secure_form_submissions SET answers='{"company":"Other"}'::jsonb WHERE submission_id=$1`, sub.ID)
		return err
	}))
	refused("a started submission sent back", "23514", attempt(f.scope, func(tx *store.Transaction) error {
		_, err := tx.Tx.Exec(ctx, `UPDATE secure_form_submissions SET state='accepted',run_id=NULL,started_event_id=NULL,started_at=NULL WHERE submission_id=$1`, sub.ID)
		return err
	}))
	refused("a deleted submission", "42501", attempt(f.scope, func(tx *store.Transaction) error {
		_, err := tx.Tx.Exec(ctx, `DELETE FROM secure_form_submissions WHERE submission_id=$1`, sub.ID)
		return err
	}))
	refused("a moved inbox", "42501", attempt(f.scope, func(tx *store.Transaction) error {
		_, err := tx.Tx.Exec(ctx, `UPDATE secure_forms SET inbox='/elsewhere' WHERE form_id=$1`, other.Form.ID)
		return err
	}))
	refused("a reopened form", "23514", attempt(f.scope, func(tx *store.Transaction) error {
		_, err := tx.Tx.Exec(ctx, `UPDATE secure_forms SET state='active',operation='submit',revision=revision+1 WHERE form_id=$1`, formID)
		return err
	}))
	accepted("acceptance of the exact declared file", attempt(f.scope, func(tx *store.Transaction) error {
		r, err := tx.ReceiveSubmission(ctx, other.Form.ID, "forgery-accept", declare(good, "x.csv", content))
		if err != nil {
			return err
		}
		return tx.AcceptSubmission(ctx, other.Form.ID, r.ID, sub.FileID, path)
	}))
	// The same exact file also published outside the inbox: real bytes and a
	// real path, only in the wrong folder.
	if _, err = f.s.Custody.PathCommand(ctx, f.scope, "form-outside-copy", store.PathCommand{Operation: "publish", Path: "/outside-copy.csv", FileID: sub.FileID}); err != nil {
		t.Fatal(err)
	}
	refused("acceptance of a file outside the inbox", "23514", attempt(f.scope, func(tx *store.Transaction) error {
		r, err := tx.ReceiveSubmission(ctx, other.Form.ID, "forgery-outside", declare(good, "x.csv", content))
		if err != nil {
			return err
		}
		return tx.AcceptSubmission(ctx, other.Form.ID, r.ID, sub.FileID, "/outside-copy.csv")
	}))
	refused("acceptance of a different file", "23514", attempt(f.scope, func(tx *store.Transaction) error {
		r, err := tx.ReceiveSubmission(ctx, other.Form.ID, "forgery-file", declare(good, "x.csv", []byte("other bytes")))
		if err != nil {
			return err
		}
		return tx.AcceptSubmission(ctx, other.Form.ID, r.ID, sub.FileID, path)
	}))
	refused("a start naming a run of another file", "23514", attempt(f.scope, func(tx *store.Transaction) error {
		r, err := tx.ReceiveSubmission(ctx, other.Form.ID, "forgery-run", declare(good, "x.csv", content))
		if err != nil {
			return err
		}
		if err = tx.AcceptSubmission(ctx, other.Form.ID, r.ID, sub.FileID, path); err != nil {
			return err
		}
		return tx.StartSubmission(ctx, other.Form.ID, r.ID, runOn(f.file.ID))
	}))
	accepted("a start naming a new run of the same workflow on the same file", attempt(f.scope, func(tx *store.Transaction) error {
		r, err := tx.ReceiveSubmission(ctx, other.Form.ID, "forgery-run-control", declare(good, "x.csv", content))
		if err != nil {
			return err
		}
		if err = tx.AcceptSubmission(ctx, other.Form.ID, r.ID, sub.FileID, path); err != nil {
			return err
		}
		return tx.StartSubmission(ctx, other.Form.ID, r.ID, runOn(sub.FileID))
	}))

	// Forgeries that skip the Go checks entirely: the event and the row
	// change are written by hand, exactly as the store would write them, so
	// only the database guard stands in the way.
	formPayload := func(tx *store.Transaction, g *store.Form, submission any) map[string]any {
		t.Helper()
		fields, _ := json.Marshal(g.Fields)
		var digest string
		if err := tx.Tx.QueryRow(ctx, `SELECT encode(sha256(convert_to($1::text::jsonb::text,'UTF8')),'hex')`, string(fields)).Scan(&digest); err != nil {
			t.Fatal(err)
		}
		return map[string]any{"form_id": g.ID, "title": g.Title, "inbox": g.Inbox, "fields_sha256": digest, "extensions": g.Extensions, "max_bytes": g.MaxBytes,
			"workflow_id": g.Workflow.ID, "workflow_version": g.Workflow.Version, "workflow_hash": g.Workflow.Hash, "max_submissions": g.MaxSubmissions,
			"submissions": g.Submissions, "expires_at": g.ExpiresAt, "state": g.State, "operation": g.LastOperation, "revision": g.Revision, "submission_id": submission,
			// Migration 182: every form change names its passcode state.
			"passcode_required": g.PasscodeRequired, "passcode_failures": g.PasscodeFailures, "locked_until": g.LockedUntil}
	}
	forgePublish := func(tx *store.Transaction, wf store.FormWorkflow) error {
		var now time.Time
		if err := tx.Tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
			return err
		}
		now = now.UTC().Truncate(time.Microsecond)
		g := &store.Form{ID: secure.NewID(), Title: "Forged", Fields: []store.FormField{}, Inbox: "/forms", MaxBytes: 10, Extensions: []string{".csv"}, Workflow: wf,
			MaxSubmissions: 1, ExpiresAt: now.Add(time.Hour), State: "active", Revision: 1, LastOperation: "publish"}
		event, err := tx.Append(ctx, "SecureFormChanged", g.ID, formPayload(tx, g, nil))
		if err != nil {
			return err
		}
		_, err = tx.Tx.Exec(ctx, `INSERT INTO secure_forms(tenant_id,partner_id,form_id,actor_id,credential_hash,authority_revision,title,instructions,fields,inbox,max_bytes,extensions,workflow_id,workflow_version,workflow_hash,secret_hash,max_submissions,submissions,created_at,expires_at,state,operation,revision,changed_event_id)
			VALUES($1,$2,$3,$4,$5,$6,$7,'','[]'::jsonb,$8,$9,$10,$11,$12,$13,$14,1,0,$15,$16,'active','publish',1,$17)`,
			tx.Scope.Tenant, tx.Scope.Partner, g.ID, tx.Actor, tx.Scope.TokenHash, tx.AuthorityRevision, g.Title, g.Inbox, g.MaxBytes, g.Extensions, wf.ID, wf.Version, wf.Hash,
			secure.Digest([]byte(g.ID)), now, g.ExpiresAt, event)
		return err
	}
	formWorkflow := store.FormWorkflow{ID: w.ID, Version: w.Version, Hash: w.Hash}
	accepted("a hand-written publish for an approved workflow", attempt(f.scope, func(tx *store.Transaction) error { return forgePublish(tx, formWorkflow) }))
	drafted, err := f.s.Draft(ctx, f.scope, secure.NewID(), DraftRequest{Definition: Definition{Schema: 2, Name: "Not yet approved", Steps: []Step{}, Program: &Program{Nodes: []ProgramNode{{Kind: "keep_local", Reason: "local_review_required"}}}}})
	if err != nil {
		t.Fatal(err)
	}
	var unapproved store.Configuration
	if err = json.Unmarshal(drafted.Resource, &unapproved); err != nil {
		t.Fatal(err)
	}
	refused("a hand-written publish for a draft workflow", "42501", attempt(f.scope, func(tx *store.Transaction) error {
		return forgePublish(tx, store.FormWorkflow{ID: unapproved.ID, Version: unapproved.Version, Hash: unapproved.Hash})
	}))
	// An owner who may approve and run nothing: it holds an approved
	// workflow but not workflow_execute.
	noExecute, _ := approvalPeer(t, f, "form owner without execute", []string{"read", "write", "list", "workflow_manage", "workflow_approve"})
	saved := f.scope
	f.scope = noExecute
	own := f.approved(t, d)
	f.scope = saved
	refused("a hand-written publish by an owner without workflow_execute", "42501", attempt(noExecute, func(tx *store.Transaction) error {
		return forgePublish(tx, store.FormWorkflow{ID: own.ID, Version: own.Version, Hash: own.Hash})
	}))
	// Time moves only through the database administrator here: a received
	// submission made two hours old, and a form made expired.
	aged, err := f.s.Custody.ReceiveFormSubmission(ctx, owner2(other), other.Form.ID, "aged", declare(good, "x.csv", content))
	if err != nil {
		t.Fatal(err)
	}
	backdate := func(query string, args ...any) {
		t.Helper()
		tx, err := f.admin.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(ctx)
		// Replica mode skips the guards for this administrator change only.
		if _, err = tx.Exec(ctx, `SET LOCAL session_replication_role=replica`); err != nil {
			t.Fatal(err)
		}
		if _, err = tx.Exec(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
		if err = tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
	backdate(`UPDATE secure_form_submissions SET received_at=received_at-interval '2 hours' WHERE submission_id=$1`, aged.ID)
	forgeAccept := func(tx *store.Transaction, form, submission string) error {
		event, err := tx.Append(ctx, "SecureFormSubmissionAccepted", form, map[string]any{"submission_id": submission, "file_id": sub.FileID, "path": path})
		if err != nil {
			return err
		}
		_, err = tx.Tx.Exec(ctx, `UPDATE secure_form_submissions SET state='accepted',file_id=$2,accepted_event_id=$3,accepted_at=clock_timestamp() WHERE submission_id=$1`, submission, sub.FileID, event)
		return err
	}
	refused("a hand-written acceptance after the one-hour window", "23514", attempt(f.scope, func(tx *store.Transaction) error { return forgeAccept(tx, other.Form.ID, aged.ID) }))
	accepted("a hand-written acceptance inside the window", attempt(f.scope, func(tx *store.Transaction) error {
		r, err := tx.ReceiveSubmission(ctx, other.Form.ID, "forgery-accept-control", declare(good, "x.csv", content))
		if err != nil {
			return err
		}
		return forgeAccept(tx, other.Form.ID, r.ID)
	}))
	// A third form, closed with one received submission still waiting.
	closing, err := f.s.Custody.DB.PublishForm(ctx, f.scope, "publish-3", input)
	if err != nil {
		t.Fatal(err)
	}
	waiting, err := f.s.Custody.ReceiveFormSubmission(ctx, owner2(closing), closing.Form.ID, "waiting", declare(good, "x.csv", content))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.s.Custody.DB.CloseForm(ctx, f.scope, "close-3", closing.Form.ID); err != nil {
		t.Fatal(err)
	}
	refused("a hand-written acceptance on a closed form", "23514", attempt(f.scope, func(tx *store.Transaction) error { return forgeAccept(tx, closing.Form.ID, waiting.ID) }))
	// A fourth form, expired by the administrator, then counted by hand.
	lapsed, err := f.s.Custody.DB.PublishForm(ctx, f.scope, "publish-4", input)
	if err != nil {
		t.Fatal(err)
	}
	backdate(`UPDATE secure_forms SET created_at=created_at-interval '2 days',expires_at=clock_timestamp()-interval '1 second' WHERE form_id=$1`, lapsed.Form.ID)
	forgeSubmit := func(tx *store.Transaction, id string) error {
		g, err := f.s.Custody.DB.FormStatus(ctx, f.scope, id)
		if err != nil {
			return err
		}
		g.Submissions, g.LastOperation, g.Revision = g.Submissions+1, "submit", g.Revision+1
		event, err := tx.Append(ctx, "SecureFormChanged", id, formPayload(tx, g, secure.NewID()))
		if err != nil {
			return err
		}
		_, err = tx.Tx.Exec(ctx, `UPDATE secure_forms SET submissions=$2,operation='submit',revision=$3,changed_event_id=$4 WHERE form_id=$1`, id, g.Submissions, g.Revision, event)
		return err
	}
	refused("a hand-written submission count on an expired form", "23514", attempt(f.scope, func(tx *store.Transaction) error { return forgeSubmit(tx, lapsed.Form.ID) }))
	accepted("a hand-written submission count on an open form", attempt(f.scope, func(tx *store.Transaction) error { return forgeSubmit(tx, other.Form.ID) }))
	refused("another account recording a submission", "42501", attempt(reader, func(tx *store.Transaction) error {
		_, err := tx.Tx.Exec(ctx, `INSERT INTO secure_form_submissions(tenant_id,partner_id,submission_id,form_id,ordinal,request_hash,answers,file_name,file_size,file_sha256,state,received_event_id,received_at)
			VALUES($1,$2,$3,$4,1,$5,'{}'::jsonb,'x.csv',1,$5,'received',$3,clock_timestamp())`, tenant, partner, secure.NewID(), other.Form.ID, strings.Repeat("a", 64))
		return err
	}))

	// A form never outlives its owner's authority: a separate owner publishes
	// a form for their own approved workflow, then loses a permission.
	ownerPermissions := []string{"read", "write", "list", "workflow_manage", "workflow_approve", "workflow_execute"}
	peer, command := approvalPeer(t, f, "form owner", ownerPermissions)
	admin := f.scope
	f.scope = peer
	peerWorkflow := f.approved(t, d)
	f.scope = admin
	peerInput := input
	peerInput.Workflow = store.FormWorkflow{ID: peerWorkflow.ID, Version: peerWorkflow.Version, Hash: peerWorkflow.Hash}
	peerForm, err := f.s.Custody.DB.PublishForm(ctx, peer, "peer-publish", peerInput)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.s.Custody.FormScope(ctx, tenant, partner, peerForm.Form.ID, peerForm.Secret); err != nil {
		t.Fatal("control: the peer's form did not open", err)
	}
	if _, err = f.s.Custody.DB.ChangeAccount(ctx, admin, secure.NewID(), store.AccountCommand{Operation: "update", ID: command.ID, ExpectedRevision: 1,
		Policy: &store.AccountPolicy{Label: "form owner", Root: "/", Permissions: []string{"read", "list", "workflow_manage", "workflow_approve", "workflow_execute"}}}); err != nil {
		t.Fatal(err)
	}
	if _, err = f.s.Custody.FormScope(ctx, tenant, partner, peerForm.Form.ID, peerForm.Secret); !errors.Is(err, store.ErrFormUnavailable) {
		t.Fatal("a form outlived its owner's authority", err)
	}
}
