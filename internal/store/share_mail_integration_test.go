//go:build integration

package store

import (
	"errors"
	"regexp"
	"testing"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/jackc/pgx/v5/pgconn"
)

// TestMailedShareLinksStayShutUntilTheRelayTakesTheEmail: a link freightctl
// is asked to email is written together with a "sending" mail attempt, and
// it cannot be retrieved (not even a passcode is counted) until the attempt
// settles "sent". It settles once. A failed email settles "recalled" only
// after the link itself was recalled. PostgreSQL refuses a retrieval of an
// unsent link even past the Go check, and refuses any other change to the
// attempt.
func TestMailedShareLinksStayShutUntilTheRelayTakesTheEmail(t *testing.T) {
	f := newBrowserFixture(t)
	ctx := f.ctx
	credential := secure.Digest([]byte("mail-sharer-credential"))
	if _, err := f.db.ChangeAccount(ctx, f.scope, "create-mail-sharer", AccountCommand{Operation: "create", ID: secure.NewID(), CredentialHash: credential,
		Policy: &AccountPolicy{Label: "mail sharer", Root: "/", Permissions: []string{"read", "write", "list", "deliver"}}}); err != nil {
		t.Fatal(err)
	}
	sharer := Scope{Tenant: f.scope.Tenant, Partner: f.scope.Partner, TokenHash: credential}
	tx, err := f.db.Begin(ctx, sharer)
	if err != nil {
		t.Fatal(err)
	}
	file := &File{ID: secure.NewID(), Size: 7, SHA256: secure.Digest([]byte("payload")), Policy: "integrity-only-v1"}
	if err = tx.Accept(ctx, secure.NewID(), Meaning(file.Size, file.SHA256), file); err != nil {
		t.Fatal(err)
	}
	if err = tx.Tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	in := ShareInput{FileID: file.ID, FileName: "payload.bin", Recipient: "Acme", ExpiresInSeconds: 3600, MaxDownloads: 2, MailTo: "ana@partner.example"}
	if _, err = f.db.CreateShare(ctx, sharer, "plain-with-mail", in); !errors.Is(err, ErrShareInput) {
		t.Fatal("an ordinary issue recorded a mail attempt", err)
	}
	for _, bad := range []struct{ to, domain string }{{"Ana@Partner.example", "corp.example"}, {"ana", "corp.example"}, {"ana@partner.example", ""}, {"ana@partner.example", "Corp"}} {
		b := in
		b.MailTo = bad.to
		if _, err = f.db.CreateMailedShare(ctx, sharer, secure.NewID(), b, bad.domain); !errors.Is(err, ErrShareInput) {
			t.Fatal("accepted", bad, err)
		}
	}
	issue, err := f.db.CreateMailedShare(ctx, sharer, "mailed-1", in, "corp.example")
	if err != nil || issue.Share.Mail == nil || issue.Share.Mail.State != "sending" || issue.Share.Mail.Address != in.MailTo || issue.Secret == "" || issue.Passcode == "" ||
		!regexp.MustCompile(`^<[0-9a-f-]{36}@corp\.example>$`).MatchString(issue.MailNotification()) {
		t.Fatal("mailed issue", issue, err)
	}
	id := issue.Share.ID
	admit := func(passcode string) (string, error) {
		t.Helper()
		d, _ := secure.ShareSecretDigest(issue.Secret)
		scope, err := f.db.ShareScope(ctx, f.scope.Tenant, f.scope.Partner, id, d)
		if err != nil {
			return "", err
		}
		tx, err := f.db.Begin(ctx, scope)
		if err != nil {
			return "", err
		}
		defer tx.Tx.Rollback(ctx)
		_, r, err := tx.AdmitShareRetrieval(ctx, id, passcode)
		if err != nil {
			return "", err
		}
		return r, tx.Tx.Commit(ctx)
	}
	// Shut while sending: neither the right nor a wrong passcode is counted.
	if _, err = admit(issue.Passcode); !errors.Is(err, ErrShareNotReady) {
		t.Fatal("a link opened before its email was confirmed", err)
	}
	if _, err = admit("00000-00000"); !errors.Is(err, ErrShareNotReady) {
		t.Fatal("a wrong passcode was judged before the email was confirmed", err)
	}
	if s, err := f.db.ShareStatus(ctx, sharer, id); err != nil || s.Failures != 0 || s.Downloads != 0 || s.Mail == nil || s.Mail.State != "sending" {
		t.Fatal("status while sending", s, err)
	}
	// PostgreSQL refuses the retrieval itself, even past the Go check.
	tx, err = f.db.Begin(ctx, sharer)
	if err != nil {
		t.Fatal(err)
	}
	old, err := tx.ownShare(ctx, id, true)
	if err != nil {
		t.Fatal(err)
	}
	next := old.Share
	next.Downloads++
	next.LastOperation = "retrieve"
	_, err = tx.saveShare(ctx, old, next, secure.NewID())
	var pe *pgconn.PgError
	if !errors.As(err, &pe) || pe.Code != "23514" || pe.Message != "a share link whose email is not confirmed sent cannot be used" {
		t.Fatal("the database let an unsent link be retrieved", err)
	}
	tx.Tx.Rollback(ctx)

	// Sent once: the link opens; settling again finds nothing to settle.
	if err = f.db.SettleShareMail(ctx, sharer, id, "sent", "250 accepted"); err != nil {
		t.Fatal(err)
	}
	if err = f.db.SettleShareMail(ctx, sharer, id, "recalled", "relay_refused"); !errors.Is(err, ErrShareNotFound) {
		t.Fatal("an attempt settled twice", err)
	}
	if r, err := admit(issue.Passcode); err != nil || r == "" {
		t.Fatal("a sent link did not open", err)
	}
	if again, err := f.db.CreateMailedShare(ctx, sharer, "mailed-1", in, "corp.example"); err != nil || !again.Replayed || again.Secret != "" || again.Share.Mail == nil ||
		again.Share.Mail.State != "sent" || again.Share.Mail.Outcome != "250 accepted" || again.MailNotification() != "" {
		t.Fatal("replay", again, err)
	}

	// A failed email: the attempt settles "recalled" only after the link.
	failed, err := f.db.CreateMailedShare(ctx, sharer, "mailed-2", ShareInput{FileID: file.ID, FileName: "payload.bin", Recipient: "Acme", ExpiresInSeconds: 3600, MaxDownloads: 1,
		MailTo: "nobody@partner.example"}, "corp.example")
	if err != nil {
		t.Fatal(err)
	}
	if err = f.db.SettleShareMail(ctx, sharer, failed.Share.ID, "recalled", "relay_refused"); !errors.As(err, &pe) || pe.Code != "23514" {
		t.Fatal("a failed email settled while its link still worked", err)
	}
	if _, err = f.db.RecallShare(ctx, sharer, "recall-2", failed.Share.ID); err != nil {
		t.Fatal(err)
	}
	if err = f.db.SettleShareMail(ctx, sharer, failed.Share.ID, "recalled", "relay_refused"); err != nil {
		t.Fatal(err)
	}
	list, err := f.db.Shares(ctx, sharer)
	if err != nil || len(list) != 2 || list[0].Mail == nil || list[0].Mail.State != "recalled" || list[0].Mail.Outcome != "relay_refused" || list[1].Mail.State != "sent" {
		t.Fatal("list", list, err)
	}

	// Nothing else may change an attempt, and none may be made up.
	tx, err = f.db.Begin(ctx, sharer)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Tx.Rollback(ctx)
	for _, attempt := range []string{
		`UPDATE file_share_mails SET address='eve@partner.example' WHERE share_id='` + id + `'`,
		`UPDATE file_share_mails SET state='sending',outcome='',settled_at=NULL,settled_event_id=NULL WHERE share_id='` + id + `'`,
		`DELETE FROM file_share_mails WHERE share_id='` + id + `'`,
	} {
		if _, err = tx.Tx.Exec(ctx, `SAVEPOINT s`); err != nil {
			t.Fatal(err)
		}
		_, err = tx.Tx.Exec(ctx, attempt)
		if !errors.As(err, &pe) || (pe.Code != "23514" && pe.Code != "42501") {
			t.Fatalf("%s: %v", attempt, err)
		}
		if _, err = tx.Tx.Exec(ctx, `ROLLBACK TO SAVEPOINT s`); err != nil {
			t.Fatal(err)
		}
	}
	plain, err := f.db.CreateShare(ctx, sharer, "plain", ShareInput{FileID: file.ID, FileName: "payload.bin", Recipient: "Acme", ExpiresInSeconds: 3600, MaxDownloads: 1})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Tx.Exec(ctx, `INSERT INTO file_share_mails(tenant_id,partner_id,share_id,actor_id,address,notification_id,state,outcome,started_event_id)
		SELECT tenant_id,partner_id,share_id,actor_id,'ana@partner.example','<`+secure.NewID()+`@corp.example>','sent','250 accepted',changed_event_id FROM file_shares WHERE share_id=$1`, plain.Share.ID); !errors.As(err, &pe) || pe.Code != "23514" {
		t.Fatal("a made-up sent attempt was accepted", err)
	}
}
