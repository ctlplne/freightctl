//go:build integration

package store

import (
	"errors"
	"testing"

	secure "github.com/ctlplne/freightctl/internal/crypto"
)

// TestMailedSignUpApprovalsStayShutUntilTheRelayTakesTheEmail: an inviter can
// approve a sign-up request and have freightctl email its passcode to the
// address the person gave. The approval and its "sending" attempt commit
// together, only for an address this server may email (an outside address
// approves nothing), and the approved invitation cannot be redeemed with the
// person's own claim until the attempt settles "sent". An ordinary approval
// cannot carry the request to email.
func TestMailedSignUpApprovalsStayShutUntilTheRelayTakesTheEmail(t *testing.T) {
	f := newBrowserFixture(t)
	ctx := f.ctx
	credential := secure.Digest([]byte("mailed-signup-inviter-" + secure.NewID()))
	inviterID := secure.NewID()
	if _, err := f.db.ChangeAccount(ctx, f.scope, secure.NewID(), AccountCommand{Operation: "create", ID: inviterID, CredentialHash: credential,
		Policy: &AccountPolicy{Label: "inviter", Root: "/", Permissions: []string{"read", "write", "list"}}}); err != nil {
		t.Fatal(err)
	}
	inviter := Scope{Tenant: f.scope.Tenant, Partner: f.scope.Partner, TokenHash: credential}
	tx, err := f.db.Begin(ctx, f.scope)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = tx.ApplyPathCommand(ctx, secure.NewID(), PathCommand{Operation: "mkdir", Path: "/suppliers"}, 1000); err != nil {
		t.Fatal(err)
	}
	if err = tx.Tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err = f.db.SetGuestDelegation(ctx, f.scope, secure.NewID(), GuestDelegationInput{InviterID: inviterID, Folders: []string{"/suppliers"},
		Permissions: []string{"list", "read", "write"}, MaxDays: 7, MaxGuests: 3}); err != nil {
		t.Fatal(err)
	}
	link, err := f.db.PublishGuestRegistrationForm(ctx, inviter, "publish-mailed", GuestRegistrationFormInput{Label: "Supplier uploads", Root: "/suppliers",
		Permissions: []string{"list", "write"}, GuestSeconds: 2 * 86400, ExpiresInSeconds: 3 * 86400, MaxRequests: 3})
	if err != nil {
		t.Fatal(err)
	}
	submit := func(key string, in GuestRegistrationInput) (*GuestRegistrationReceipt, string) {
		t.Helper()
		digest, ok := secure.ShareSecretDigest(link.Secret)
		if !ok {
			t.Fatal("a published form's secret is not a link secret")
		}
		scope, err := f.db.GuestRegistrationScope(ctx, f.scope.Tenant, f.scope.Partner, link.Form.ID, digest)
		if err != nil {
			t.Fatal(err)
		}
		tx, err := f.db.Begin(ctx, scope)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Tx.Rollback(ctx)
		receipt, claim, err := tx.SubmitGuestRegistration(ctx, link.Form.ID, key, in, MaxSignupProofBits)
		if err != nil {
			t.Fatal(err)
		}
		defer claim.Close()
		if err = tx.Tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		return receipt, string(claim.Bytes)
	}
	dana, danaClaim := submit("dana", GuestRegistrationInput{Name: "Dana", Email: "dana@partner.example"})
	eve, _ := submit("eve", GuestRegistrationInput{Name: "Eve", Email: "eve@elsewhere.example"})
	allowed := func(address string) bool {
		return ValidMailAddress(address) && MailDomain(address) == "partner.example"
	}
	in := GuestRegistrationApproveInput{InvitationSeconds: 86400, MailPasscode: true}

	if _, err = f.db.ApproveGuestRegistration(ctx, inviter, "plain-with-mail", dana.RequestID, in); !errors.Is(err, ErrRegistrationInput) {
		t.Fatal("an ordinary approval emailed a passcode", err)
	}
	if _, err = f.db.ApproveMailedGuestRegistration(ctx, inviter, "eve-mailed", eve.RequestID, in, "corp.example", allowed); !errors.Is(err, ErrRegistrationMailRecipient) {
		t.Fatal("an address outside the domains was approved for email", err)
	}
	pending := func(id string) bool {
		t.Helper()
		o, err := f.db.GuestRegistrations(ctx, inviter)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range o.Requests {
			if r.ID == id {
				return r.Status == "pending"
			}
		}
		t.Fatal("request not listed", id)
		return false
	}
	if !pending(eve.RequestID) {
		t.Fatal("a refused mailed approval still approved the request")
	}

	a, err := f.db.ApproveMailedGuestRegistration(ctx, inviter, "dana-mailed", dana.RequestID, in, "corp.example", allowed)
	if err != nil || a.Invitation.Mail == nil || a.Invitation.Mail.Address != "dana@partner.example" || a.Invitation.Mail.State != "sending" ||
		a.MailNotification() == "" || a.Passcode == "" || a.Request.Status != "approved" {
		t.Fatal("mailed approval", a, err)
	}
	if again, err := f.db.ApproveMailedGuestRegistration(ctx, inviter, "dana-mailed", dana.RequestID, in, "corp.example", allowed); err != nil || !again.Replayed ||
		again.Passcode != "" || again.MailNotification() != "" || again.Invitation.Mail == nil || again.Invitation.Mail.State != "sending" {
		t.Fatal("a replay must show the same attempt and mail nothing new", again, err)
	}
	claimDigest, ok := secure.ShareSecretDigest(danaClaim)
	if !ok {
		t.Fatal("a claim is not a link secret")
	}
	if _, _, err = f.db.RedeemGuestInvitation(ctx, f.scope.Tenant, f.scope.Partner, a.Invitation.ID, claimDigest, a.Passcode); !errors.Is(err, ErrInvitationNotReady) {
		t.Fatal("an approval whose email is unconfirmed was redeemed", err)
	}
	if err = f.db.SettleGuestInvitationMail(ctx, inviter, a.Guest.ID, a.Invitation.ID, "sent", "250 accepted"); err != nil {
		t.Fatal(err)
	}
	redeemed, secret, err := f.db.RedeemGuestInvitation(ctx, f.scope.Tenant, f.scope.Partner, a.Invitation.ID, claimDigest, a.Passcode)
	if err != nil || redeemed == nil || secret == nil {
		t.Fatal("the emailed approval did not redeem with the person's own claim", err)
	}
	secret.Close()
}
