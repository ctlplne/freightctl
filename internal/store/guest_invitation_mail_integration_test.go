//go:build integration

package store

import (
	"errors"
	"regexp"
	"testing"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/jackc/pgx/v5/pgconn"
)

// TestMailedInvitationsStayShutUntilTheRelayTakesTheEmail: an invitation
// freightctl is asked to email is written together with a "sending" mail
// attempt and cannot be redeemed (not even a passcode is counted) until the
// attempt settles "sent". A failed email settles "recalled", withdrawing the
// invitation in the same transaction; the guest stays invited and a mailed
// Recover sends a new one. PostgreSQL refuses a redemption of an unsent
// invitation past the Go check, and any other change to an attempt.
func TestMailedInvitationsStayShutUntilTheRelayTakesTheEmail(t *testing.T) {
	f := newBrowserFixture(t)
	ctx := f.ctx
	tx, err := f.db.Begin(ctx, f.scope)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = tx.ApplyPathCommand(ctx, secure.NewID(), PathCommand{Operation: "mkdir", Path: "/clients"}, 1000); err != nil {
		t.Fatal(err)
	}
	if err = tx.Tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	credential := secure.Digest([]byte("mail-inviter-credential"))
	inviterID := secure.NewID()
	if _, err = f.db.ChangeAccount(ctx, f.scope, secure.NewID(), AccountCommand{Operation: "create", ID: inviterID, CredentialHash: credential,
		Policy: &AccountPolicy{Label: "mail inviter", Root: "/", Permissions: []string{"read", "write", "list"}}}); err != nil {
		t.Fatal(err)
	}
	inviter := Scope{Tenant: f.scope.Tenant, Partner: f.scope.Partner, TokenHash: credential}
	if _, err = f.db.SetGuestDelegation(ctx, f.scope, secure.NewID(), GuestDelegationInput{InviterID: inviterID, Folders: []string{"/clients"}, Permissions: []string{"read", "list"}, MaxDays: 7, MaxGuests: 3}); err != nil {
		t.Fatal(err)
	}
	in := GuestInput{Label: "Ana", Root: "/clients", Permissions: []string{"read", "list"}, ExpiresInSeconds: 2 * 86400, InvitationSeconds: 3600, MailTo: "ana@partner.example"}
	if _, err = f.db.InviteGuest(ctx, inviter, secure.NewID(), in); !errors.Is(err, ErrGuestInput) {
		t.Fatal("an ordinary invitation recorded a mail attempt", err)
	}
	bad := in
	bad.MailTo = "Ana@Partner.example"
	if _, err = f.db.InviteMailedGuest(ctx, inviter, secure.NewID(), bad, "corp.example"); !errors.Is(err, ErrGuestInput) {
		t.Fatal("an invalid address was accepted", err)
	}
	issue, err := f.db.InviteMailedGuest(ctx, inviter, "mailed-invite", in, "corp.example")
	if err != nil || issue.Invitation.Mail == nil || issue.Invitation.Mail.State != "sending" || issue.Secret == "" ||
		!regexp.MustCompile(`^<[0-9a-f-]{36}@corp\.example>$`).MatchString(issue.MailNotification()) {
		t.Fatal("mailed invitation", issue, err)
	}
	redeem := func(issue *GuestIssue, passcode string) error {
		t.Helper()
		d, _ := secure.ShareSecretDigest(issue.Secret)
		_, c, err := f.db.RedeemGuestInvitation(ctx, f.scope.Tenant, f.scope.Partner, issue.Invitation.ID, d, passcode)
		if c != nil {
			c.Close()
		}
		return err
	}
	if err = redeem(issue, issue.Passcode); !errors.Is(err, ErrInvitationNotReady) {
		t.Fatal("an invitation opened before its email was confirmed", err)
	}
	if err = redeem(issue, "00000-00000"); !errors.Is(err, ErrInvitationNotReady) {
		t.Fatal("a wrong passcode was judged before the email was confirmed", err)
	}
	if g, err := f.db.GuestStatus(ctx, inviter, issue.Guest.ID); err != nil || len(g.Invitations) != 1 || g.Invitations[0].Failures != 0 || g.Invitations[0].Mail == nil || g.Invitations[0].Mail.State != "sending" {
		t.Fatal("status while sending", g, err)
	}
	// PostgreSQL refuses the redemption itself.
	tx, err = f.db.Begin(ctx, inviter)
	if err != nil {
		t.Fatal(err)
	}
	inv := issue.Invitation
	inv.State = "redeemed"
	event, err := tx.Append(ctx, "GuestInvitationChanged", inv.ID, invitationPayload(inv, issue.Guest.ID, 2, "redeem", secure.Digest([]byte("credential"))))
	if err != nil {
		t.Fatal(err)
	}
	_, err = tx.Tx.Exec(ctx, `UPDATE guest_invitations SET state='redeemed',operation='redeem',revision=2,changed_event_id=$2 WHERE invitation_id=$1`, inv.ID, event)
	var pe *pgconn.PgError
	if !errors.As(err, &pe) || pe.Code != "23514" || pe.Message != "an invitation whose email is not confirmed sent cannot be redeemed" {
		t.Fatal("the database let an unsent invitation be redeemed", err)
	}
	tx.Tx.Rollback(ctx)

	// Sent once: the invitation opens and the guest collects a credential.
	if err = f.db.SettleGuestInvitationMail(ctx, inviter, issue.Guest.ID, issue.Invitation.ID, "sent", "250 accepted"); err != nil {
		t.Fatal(err)
	}
	if err = f.db.SettleGuestInvitationMail(ctx, inviter, issue.Guest.ID, issue.Invitation.ID, "recalled", "relay_refused"); !errors.Is(err, ErrInvitationNotFound) {
		t.Fatal("an attempt settled twice", err)
	}
	if err = redeem(issue, issue.Passcode); err != nil {
		t.Fatal("a sent invitation did not open", err)
	}
	if again, err := f.db.InviteMailedGuest(ctx, inviter, "mailed-invite", in, "corp.example"); err != nil || !again.Replayed || again.Secret != "" ||
		again.Invitation.Mail == nil || again.Invitation.Mail.State != "sent" {
		t.Fatal("replay", again, err)
	}

	// A failed email withdraws the invitation; the guest stays invited and a
	// mailed recovery for an active guest works the same way.
	second := GuestInput{Label: "Ben", Root: "/clients", Permissions: []string{"read"}, ExpiresInSeconds: 86400, InvitationSeconds: 3600, MailTo: "nobody@partner.example"}
	failed, err := f.db.InviteMailedGuest(ctx, inviter, "mailed-invite-2", second, "corp.example")
	if err != nil {
		t.Fatal(err)
	}
	if err = f.db.SettleGuestInvitationMail(ctx, inviter, failed.Guest.ID, failed.Invitation.ID, "recalled", "relay_refused"); err != nil {
		t.Fatal(err)
	}
	g, err := f.db.GuestStatus(ctx, inviter, failed.Guest.ID)
	if err != nil || g.Status != "invited" || g.Invitations[0].State != "withdrawn" || g.Invitations[0].Mail.State != "recalled" || g.Invitations[0].Mail.Outcome != "relay_refused" {
		t.Fatal("after a failed email", g, err)
	}
	if err = redeem(failed, failed.Passcode); !errors.Is(err, ErrInvitationUsed) {
		t.Fatal("a withdrawn invitation opened", err)
	}
	recovery, err := f.db.RecoverMailedGuest(ctx, inviter, "mailed-recover", issue.Guest.ID, GuestRecoverInput{InvitationSeconds: 3600, MailTo: "ana@partner.example"}, "corp.example")
	if err != nil || recovery.Invitation.Purpose != "recover" || recovery.Invitation.Mail == nil || recovery.Invitation.Mail.State != "sending" {
		t.Fatal("mailed recovery", recovery, err)
	}
	if err = redeem(recovery, recovery.Passcode); !errors.Is(err, ErrInvitationNotReady) {
		t.Fatal("a recovery opened before its email was confirmed", err)
	}

	// Nothing else may change an attempt, and none may be made up.
	tx, err = f.db.Begin(ctx, inviter)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Tx.Rollback(ctx)
	for _, attempt := range []string{
		`UPDATE guest_invitation_mails SET address='eve@partner.example' WHERE invitation_id='` + issue.Invitation.ID + `'`,
		`UPDATE guest_invitation_mails SET state='sent',outcome='250 forged' WHERE invitation_id='` + recovery.Invitation.ID + `'`,
		`DELETE FROM guest_invitation_mails WHERE invitation_id='` + issue.Invitation.ID + `'`,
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
}
