//go:build integration

package store

import (
	"errors"
	"testing"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/jackc/pgx/v5/pgconn"
)

// TestMailedPackagesStayShutUntilTheRelayTakesTheEmail: a package freightctl
// is asked to email is written with a "sending" mail attempt, and even once
// approved it cannot be opened (not even a passcode is counted) until the
// attempt settles "sent". A failed email settles "recalled" only after the
// package was recalled. Only the sender sees the email state.
func TestMailedPackagesStayShutUntilTheRelayTakesTheEmail(t *testing.T) {
	f := newBrowserFixture(t)
	ctx := f.ctx
	account := func(label string, permissions ...string) (string, Scope) {
		t.Helper()
		credential := secure.Digest([]byte("mail-package-" + label))
		id := secure.NewID()
		if _, err := f.db.ChangeAccount(ctx, f.scope, secure.NewID(), AccountCommand{Operation: "create", ID: id, CredentialHash: credential,
			Policy: &AccountPolicy{Label: label, Root: "/", Permissions: permissions}}); err != nil {
			t.Fatal(err)
		}
		return id, Scope{Tenant: f.scope.Tenant, Partner: f.scope.Partner, TokenHash: credential}
	}
	_, sender := account("sender", "read", "write", "list", "deliver")
	approverID, approver := account("approver", "read", "list", "inspect", "workflow_approve")
	tx, err := f.db.Begin(ctx, sender)
	if err != nil {
		t.Fatal(err)
	}
	file := &File{ID: secure.NewID(), Size: 5, SHA256: secure.Digest([]byte("files")), Policy: "integrity-only-v1"}
	if err = tx.Accept(ctx, secure.NewID(), Meaning(file.Size, file.SHA256), file); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.ApplyPathCommand(ctx, "publish-"+file.ID, PathCommand{Operation: "publish", Path: "/" + file.ID, FileID: file.ID}, 1000); err != nil {
		t.Fatal(err)
	}
	if err = tx.Tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	in := PackageInput{Recipient: "Acme", ReviewerID: approverID, ExpiresInSeconds: 3600, MaxDownloads: 1, Files: []PackageFile{{FileID: file.ID, FileName: "files.txt"}},
		MailTo: "ana@partner.example"}
	if _, err = f.db.CreatePackage(ctx, sender, "plain-with-mail", in); !errors.Is(err, ErrPackageInput) {
		t.Fatal("an ordinary proposal recorded a mail attempt", err)
	}
	issue, err := f.db.CreateMailedPackage(ctx, sender, "mailed-package", in, "corp.example")
	if err != nil || issue.Package.Mail == nil || issue.Package.Mail.State != "sending" || issue.MailNotification() == "" {
		t.Fatal("mailed package", issue, err)
	}
	id := issue.Package.ID
	if _, err = f.db.DecidePackage(ctx, approver, "approve", id, true, PackageDecision{ManifestSHA256: issue.Package.ManifestSHA256}); err != nil {
		t.Fatal(err)
	}
	if list, err := f.db.Packages(ctx, approver); err != nil || len(list) != 1 || list[0].Mail != nil {
		t.Fatal("the approver saw the sender's email state", list, err)
	}
	admit := func(passcode string) error {
		t.Helper()
		d, _ := secure.ShareSecretDigest(issue.Secret)
		scope, err := f.db.PackageScope(ctx, f.scope.Tenant, f.scope.Partner, id, d)
		if err != nil {
			return err
		}
		tx, err := f.db.Begin(ctx, scope)
		if err != nil {
			return err
		}
		defer tx.Tx.Rollback(ctx)
		if _, _, _, err = tx.AdmitPackage(ctx, id, passcode, 1); err != nil {
			return err
		}
		return tx.Tx.Commit(ctx)
	}
	// Approved, but shut while sending.
	if err = admit(issue.Passcode); !errors.Is(err, ErrPackageNotReady) {
		t.Fatal("an approved package opened before its email was confirmed", err)
	}
	if err = admit("00000-00000"); !errors.Is(err, ErrPackageNotReady) {
		t.Fatal("a wrong passcode was judged before the email was confirmed", err)
	}
	if err = f.db.SettlePackageMail(ctx, sender, id, "sent", "250 accepted"); err != nil {
		t.Fatal(err)
	}
	if err = f.db.SettlePackageMail(ctx, sender, id, "sent", "250 accepted"); !errors.Is(err, ErrPackageNotFound) {
		t.Fatal("an attempt settled twice", err)
	}
	if err = admit(issue.Passcode); err != nil {
		t.Fatal("a sent, approved package did not open", err)
	}

	// A failed email settles only after the package is recalled.
	failedIn := in
	failedIn.MailTo = "nobody@partner.example"
	failed, err := f.db.CreateMailedPackage(ctx, sender, "mailed-package-2", failedIn, "corp.example")
	if err != nil {
		t.Fatal(err)
	}
	var pe *pgconn.PgError
	if err = f.db.SettlePackageMail(ctx, sender, failed.Package.ID, "recalled", "relay_refused"); !errors.As(err, &pe) || pe.Code != "23514" {
		t.Fatal("a failed email settled while its package was still open", err)
	}
	if _, err = f.db.RecallPackage(ctx, sender, "recall-2", failed.Package.ID); err != nil {
		t.Fatal(err)
	}
	if err = f.db.SettlePackageMail(ctx, sender, failed.Package.ID, "recalled", "relay_refused"); err != nil {
		t.Fatal(err)
	}
	if p, err := f.db.PackageStatus(ctx, sender, failed.Package.ID); err != nil || p.State != "recalled" || p.Mail == nil || p.Mail.State != "recalled" {
		t.Fatal("after a failed email", p, err)
	}
}
