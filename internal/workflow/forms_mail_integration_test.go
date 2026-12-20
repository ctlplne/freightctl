//go:build integration

package workflow

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
)

// TestMailedFormsStayShutUntilTheRelayTakesTheEmail: a form freightctl is
// asked to email is written with a "sending" mail attempt, and until that
// attempt settles "sent" nobody can read its questions, submit to it, or
// have a passcode judged or counted -- in Go, and in PostgreSQL even for an
// otherwise valid submission or failure row. A failed email settles
// "recalled" only after the form was closed. An attempt settles once, and
// an ordinary publish cannot carry an address.
func TestMailedFormsStayShutUntilTheRelayTakesTheEmail(t *testing.T) {
	f := setup(t)
	ctx := f.ctx
	d := Definition{Schema: 2, Name: "Review a mailed submission", Steps: []Step{}, Program: &Program{Nodes: []ProgramNode{{Kind: "keep_local", Reason: "local_review_required"}}}}
	w := f.approved(t, d)
	if _, err := f.s.Custody.PathCommand(ctx, f.scope, "mailed-form-inbox", store.PathCommand{Operation: "mkdir", Path: "/mailed"}); err != nil {
		t.Fatal(err)
	}
	input := store.FormInput{Title: "Mailed statements", Fields: []store.FormField{{ID: "company", Label: "Company", Kind: "text", Required: true}}, Inbox: "/mailed", MaxBytes: 4096,
		Extensions: []string{".csv"}, Workflow: store.FormWorkflow{ID: w.ID, Version: w.Version, Hash: w.Hash}, MaxSubmissions: 20, ExpiresInSeconds: 86400,
		PasscodeRequired: true, MailTo: "ana@partner.example"}
	if _, err := f.s.Custody.DB.PublishForm(ctx, f.scope, "plain-with-mail", input); !errors.Is(err, store.ErrFormInput) {
		t.Fatal("an ordinary publish recorded a mail attempt", err)
	}
	if _, err := f.s.Custody.DB.PublishMailedForm(ctx, f.scope, "bad-domain", input, "Not A Domain"); !errors.Is(err, store.ErrFormInput) {
		t.Fatal("a malformed mail domain", err)
	}
	issue, err := f.s.Custody.DB.PublishMailedForm(ctx, f.scope, "mailed-form", input, "corp.example")
	if err != nil || issue.Form.Mail == nil || issue.Form.Mail.State != "sending" || issue.Form.Mail.Address != input.MailTo || issue.MailNotification() == "" || issue.Secret == "" {
		t.Fatal("mailed form", issue, err)
	}
	id := issue.Form.ID
	if again, err := f.s.Custody.DB.PublishMailedForm(ctx, f.scope, "mailed-form", input, "corp.example"); err != nil || !again.Replayed || again.Secret != "" ||
		again.MailNotification() != "" || again.Form.Mail == nil || again.Form.Mail.State != "sending" {
		t.Fatal("a replay must show the same attempt and mail nothing new", again, err)
	}
	owner, err := f.s.Custody.FormScope(ctx, f.scope.Tenant, f.scope.Partner, id, issue.Secret)
	if err != nil {
		t.Fatal(err)
	}
	content := []byte("company,total\nAcme,10\n")
	submit := func(key, passcode string) error {
		_, err := f.s.Custody.ReceiveFormSubmission(ctx, owner, id, key, store.SubmissionInput{
			Answers: json.RawMessage(`{"company":"Acme"}`), FileName: "statement.csv", FileSize: int64(len(content)), FileSHA256: secure.Digest(content), Passcode: passcode})
		return err
	}
	status := func(form string) *store.Form {
		t.Helper()
		s, err := f.s.Custody.DB.FormStatus(ctx, f.scope, form)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	if _, err = f.s.Custody.PublicForm(ctx, owner, id); !errors.Is(err, store.ErrFormNotReady) {
		t.Fatal("a form still sending its email showed its questions", err)
	}
	if err = submit("early-wrong", "00000-00000"); !errors.Is(err, store.ErrFormNotReady) {
		t.Fatal("a form still sending its email judged a passcode", err)
	}
	if err = submit("early-right", issue.Passcode); !errors.Is(err, store.ErrFormNotReady) {
		t.Fatal("a form still sending its email took a submission", err)
	}
	if s := status(id); s.PasscodeFailures != 0 || s.Submissions != 0 || s.Mail == nil || s.Mail.State != "sending" {
		t.Fatal("refusals while sending changed the form", s)
	}

	// PostgreSQL refuses an otherwise valid submission or failure row while
	// the email is not confirmed sent; the same rows pass once it is.
	var pg *pgconn.PgError
	attempt := func(operation string) error {
		t.Helper()
		tx, err := f.s.Custody.DB.Begin(ctx, f.scope)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Tx.Rollback(ctx)
		cur := status(id)
		var digest string
		if err = tx.Tx.QueryRow(ctx, `SELECT encode(sha256(convert_to(fields::text,'UTF8')),'hex') FROM secure_forms WHERE form_id=$1`, id).Scan(&digest); err != nil {
			t.Fatal(err)
		}
		submissions, failures := cur.Submissions, 0
		if operation == "submit" {
			submissions++
		} else {
			failures = cur.PasscodeFailures + 1
		}
		payload := map[string]any{"form_id": cur.ID, "title": cur.Title, "inbox": cur.Inbox, "fields_sha256": digest, "extensions": cur.Extensions, "max_bytes": cur.MaxBytes,
			"workflow_id": cur.Workflow.ID, "workflow_version": cur.Workflow.Version, "workflow_hash": cur.Workflow.Hash, "max_submissions": cur.MaxSubmissions,
			"submissions": submissions, "expires_at": cur.ExpiresAt, "state": cur.State, "operation": operation, "revision": cur.Revision + 1, "submission_id": nil,
			"passcode_required": true, "passcode_failures": failures, "locked_until": nil}
		if operation == "submit" {
			payload["submission_id"] = secure.NewID()
		}
		event, err := tx.Append(ctx, "SecureFormChanged", id, payload)
		if err != nil {
			t.Fatal(err)
		}
		_, err = tx.Tx.Exec(ctx, `UPDATE secure_forms SET submissions=$2,operation=$3,revision=$4,passcode_failures=$5,locked_until=NULL,changed_event_id=$6 WHERE form_id=$1`,
			id, submissions, operation, cur.Revision+1, failures, event)
		return err
	}
	refused := func(name string, err error) {
		t.Helper()
		if !errors.As(err, &pg) || pg.Code != "23514" {
			t.Fatalf("PostgreSQL accepted %s: %v", name, err)
		}
		t.Logf("PostgreSQL refused %s: %s", name, pg.Message)
	}
	refused("a submission row while the email is sending", attempt("submit"))
	refused("a counted passcode while the email is sending", attempt("fail"))
	refused("a recalled email on a form that is still open", f.s.Custody.DB.SettleFormMail(ctx, f.scope, id, "recalled", "relay_refused"))

	// The relay's 250 opens the form; the attempt settles only once.
	if err = f.s.Custody.DB.SettleFormMail(ctx, f.scope, id, "sent", "250 accepted"); err != nil {
		t.Fatal(err)
	}
	if err = f.s.Custody.DB.SettleFormMail(ctx, f.scope, id, "sent", "250 accepted"); !errors.Is(err, store.ErrFormNotFound) {
		t.Fatal("an attempt settled twice", err)
	}
	if err = attempt("submit"); err != nil {
		t.Fatal("the valid control submission row was refused", err)
	}
	if err = attempt("fail"); err != nil {
		t.Fatal("the valid control failure row was refused", err)
	}
	if public, err := f.s.Custody.PublicForm(ctx, owner, id); err != nil || public.Title != input.Title || !public.PasscodeRequired {
		t.Fatal("the emailed form after the relay took it", public, err)
	}
	if err = submit("late-wrong", "00000-00000"); !errors.Is(err, store.ErrFormPasscode) {
		t.Fatal("a wrong passcode once sent", err)
	}
	if err = submit("late-right", issue.Passcode); err != nil {
		t.Fatal("the right passcode once sent", err)
	}
	if s := status(id); s.Mail == nil || s.Mail.State != "sent" || s.Mail.Outcome != "250 accepted" || s.Submissions != 1 || s.PasscodeFailures != 0 {
		t.Fatal("after the email was sent", s)
	}

	// A refused email: the form is closed first, then the attempt settles.
	second := input
	second.Title = "Mailed statements, second"
	failed, err := f.s.Custody.DB.PublishMailedForm(ctx, f.scope, "mailed-form-refused", second, "corp.example")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.s.Custody.DB.CloseForm(ctx, f.scope, "form-mail-close:"+failed.Form.ID, failed.Form.ID); err != nil {
		t.Fatal(err)
	}
	if err = f.s.Custody.DB.SettleFormMail(ctx, f.scope, failed.Form.ID, "recalled", "relay_refused"); err != nil {
		t.Fatal(err)
	}
	if s := status(failed.Form.ID); s.Status != "closed" || s.Mail == nil || s.Mail.State != "recalled" || s.Mail.Outcome != "relay_refused" {
		t.Fatal("after a refused email", s)
	}
	refusedOwner, err := f.s.Custody.FormScope(ctx, f.scope.Tenant, f.scope.Partner, failed.Form.ID, failed.Secret)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.s.Custody.PublicForm(ctx, refusedOwner, failed.Form.ID); !errors.Is(err, store.ErrFormClosed) {
		t.Fatal("a form whose email was refused", err)
	}

	// A mail attempt can start only with the form's own publish, and only
	// with its exact event.
	plainInput := input
	plainInput.MailTo, plainInput.Title = "", "Plain statements"
	plain, err := f.s.Custody.DB.PublishForm(ctx, f.scope, "plain-form", plainInput)
	if err != nil || plain.Form.Mail != nil {
		t.Fatal("a form without email", plain, err)
	}
	late := func(form string) error {
		tx, err := f.s.Custody.DB.Begin(ctx, f.scope)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Tx.Rollback(ctx)
		notification := "<" + secure.NewID() + "@corp.example>"
		started, err := tx.Append(ctx, "SecureFormMailStarted", form, map[string]string{"form_id": form, "address": "ana@partner.example", "notification_id": notification})
		if err != nil {
			t.Fatal(err)
		}
		_, err = tx.Tx.Exec(ctx, `INSERT INTO secure_form_mails(tenant_id,partner_id,form_id,actor_id,address,notification_id,state,outcome,started_event_id)
			VALUES($1,$2,$3,$4,'ana@partner.example',$5,'sending','',$6)`, f.scope.Tenant, f.scope.Partner, form, tx.Actor, notification, started)
		if err == nil {
			err = tx.Tx.Commit(ctx)
		}
		return err
	}
	if _, err = f.s.Custody.DB.CloseForm(ctx, f.scope, "plain-close", plain.Form.ID); err != nil {
		t.Fatal(err)
	}
	refused("a mail attempt added to a form after its publish", late(plain.Form.ID))
	if s := status(plain.Form.ID); s.Mail != nil {
		t.Fatal("a refused late attempt left a mail state", s.Mail)
	}

	// The owner's list carries each form's own email state.
	list, err := f.s.Custody.DB.Forms(ctx, f.scope)
	if err != nil {
		t.Fatal(err)
	}
	states := map[string]string{}
	for _, form := range list {
		states[form.ID] = "none"
		if form.Mail != nil {
			states[form.ID] = form.Mail.State + "/" + form.Mail.Outcome
		}
	}
	if states[id] != "sent/250 accepted" || states[failed.Form.ID] != "recalled/relay_refused" || states[plain.Form.ID] != "none" {
		t.Fatal("the owner's list", states)
	}
}
