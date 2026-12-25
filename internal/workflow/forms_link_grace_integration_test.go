//go:build integration

package workflow

import (
	"bytes"
	"encoding/json"
	"errors"
	"testing"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
)

// A form's owner signs in through an identity provider, signs in again, and
// their credential runs out. With the partner's link rule somebody can still
// send a file through the form, and its workflow starts; without it, and
// after the rule's days, the form is unavailable.
func TestSecureFormOutlastsItsOwnersSignInByTheRule(t *testing.T) {
	f := setup(t)
	ctx := f.ctx
	w := f.approved(t, Definition{Schema: 2, Name: "Keep a submission", Steps: []Step{}, Program: &Program{Nodes: []ProgramNode{{Kind: "keep_local", Reason: "local_review_required"}}}})
	if _, err := f.s.Custody.PathCommand(ctx, f.scope, "form-inbox", store.PathCommand{Operation: "mkdir", Path: "/forms"}); err != nil {
		t.Fatal(err)
	}
	issue, err := f.s.Custody.DB.PublishForm(ctx, f.scope, "publish", store.FormInput{Title: "Invoices", Fields: []store.FormField{{ID: "company", Label: "Company", Kind: "text", Required: true}}, Inbox: "/forms",
		MaxBytes: 4096, Extensions: []string{".csv"}, Workflow: store.FormWorkflow{ID: w.ID, Version: w.Version, Hash: w.Hash}, MaxSubmissions: 9, ExpiresInSeconds: 86400})
	if err != nil {
		t.Fatal(err)
	}
	days := 2
	if _, err = f.s.Custody.DB.SetLinkGrace(ctx, f.scope, store.LinkGraceCommand{GraceDays: &days}); err != nil {
		t.Fatal(err)
	}
	// The fixture's account is made into one that signed in through a
	// provider again so long ago, by the database's superuser and without
	// triggers.
	signedIn := func(ago string) {
		t.Helper()
		tx, err := f.admin.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(ctx)
		if _, err = tx.Exec(ctx, `SET LOCAL session_replication_role=replica`); err != nil {
			t.Fatal(err)
		}
		tag, err := tx.Exec(ctx, `UPDATE credentials SET renewable=true,token_hash=$3,signed_in_at=clock_timestamp()-$4::interval,expires_at=clock_timestamp()-$4::interval+interval '15 minutes' WHERE (tenant_id,partner_id)=($1,$2)
			AND actor_id=(SELECT actor_id FROM secure_forms WHERE form_id=$5)`, f.scope.Tenant, f.scope.Partner, secure.Digest([]byte(secure.NewID())), ago, issue.Form.ID)
		if err != nil || tag.RowsAffected() != 1 {
			t.Fatal(tag, err)
		}
		if err = tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
	signedIn("47 hours")
	link, err := f.s.Custody.FormScope(ctx, f.scope.Tenant, f.scope.Partner, issue.Form.ID, issue.Secret)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.s.Custody.PublicForm(ctx, link, issue.Form.ID); err != nil {
		t.Fatal("the form under the rule", err)
	}
	content := []byte("invoice,amount\nA-17,1200.00\n")
	receipt, err := f.s.Custody.ReceiveFormSubmission(ctx, link, issue.Form.ID, "submit", store.SubmissionInput{Answers: json.RawMessage(`{"company":"Acme"}`), FileName: "invoice.csv", FileSize: int64(len(content)), FileSHA256: secure.Digest(content)})
	if err != nil {
		t.Fatal(err)
	}
	done, err := f.s.CompleteFormSubmission(ctx, link, issue.Form.ID, receipt.ID, int64(len(content)), bytes.NewReader(content))
	if err != nil || done.State != "started" {
		_, why := f.s.StartFormSubmission(ctx, link, issue.Form.ID, receipt.ID)
		t.Log("starting it answers", why)
		t.Fatal("a submission under the rule did not start its workflow", done, err)
	}
	// A schedule asks the same question about its owner, and for it the rule
	// does not count: only a transaction opened by a link may say so.
	for by, want := range map[string]bool{"": false, "on": true} {
		tx, err := f.admin.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(ctx)
		var owner bool
		if err = tx.QueryRow(ctx, `SELECT freightctl_schedule_owner($1::text::uuid,$2::text::uuid,x.a,ARRAY['read']) FROM (SELECT actor_id a,set_config('freightctl.tenant_id',$1::text,true),set_config('freightctl.partner_id',$2::text,true),
			set_config('freightctl.actor_id',actor_id::text,true),set_config('freightctl.by_link_rule',$4,true) FROM secure_forms WHERE form_id=$3 OFFSET 0) x`, f.scope.Tenant, f.scope.Partner, issue.Form.ID, by).Scan(&owner); err != nil || owner != want {
			t.Fatalf("an owner whose sign-in ran out, by the link rule %q: %v, want %v (%v)", by, owner, want, err)
		}
		tx.Rollback(ctx)
	}
	signedIn("49 hours")
	if link, err = f.s.Custody.FormScope(ctx, f.scope.Tenant, f.scope.Partner, issue.Form.ID, issue.Secret); err == nil {
		_, err = f.s.Custody.PublicForm(ctx, link, issue.Form.ID)
	}
	if !errors.Is(err, store.ErrFormUnavailable) {
		t.Fatal("the form after the rule's days", err)
	}
}
