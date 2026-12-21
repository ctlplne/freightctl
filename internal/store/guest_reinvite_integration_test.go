//go:build integration

package store

import (
	"errors"
	"testing"

	secure "github.com/ctlplne/freightctl/internal/crypto"
)

func TestGuestReinviteKeepsPendingAccountAndWithdrawsOldLink(t *testing.T) {
	f := newBrowserFixture(t)
	ctx := f.ctx
	tx, err := f.db.Begin(ctx, f.scope)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = tx.ApplyPathCommand(ctx, secure.NewID(), PathCommand{Operation: "mkdir", Path: "/inbox"}, 1000); err != nil {
		t.Fatal(err)
	}
	if err = tx.Tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	inviterID := secure.NewID()
	credential := secure.Digest([]byte("reinvite-inviter-credential"))
	if _, err = f.db.ChangeAccount(ctx, f.scope, secure.NewID(), AccountCommand{Operation: "create", ID: inviterID, CredentialHash: credential,
		Policy: &AccountPolicy{Label: "inviter", Root: "/", Permissions: []string{"read", "list", "write"}}}); err != nil {
		t.Fatal(err)
	}
	inviter := Scope{Tenant: f.scope.Tenant, Partner: f.scope.Partner, TokenHash: credential}
	if _, err = f.db.SetGuestDelegation(ctx, f.scope, secure.NewID(), GuestDelegationInput{InviterID: inviterID,
		Folders: []string{"/inbox"}, Permissions: []string{"read", "list"}, MaxDays: 7, MaxGuests: 1}); err != nil {
		t.Fatal(err)
	}
	first, err := f.db.InviteGuest(ctx, inviter, "first", GuestInput{Label: "courier", Root: "/inbox", Permissions: []string{"read", "list"},
		ExpiresInSeconds: 2 * 86400, InvitationSeconds: 3600})
	if err != nil {
		t.Fatal(err)
	}
	id := first.Guest.ID
	otherID := secure.NewID()
	otherCredential := secure.Digest([]byte("other-reinvite-inviter-credential"))
	if _, err = f.db.ChangeAccount(ctx, f.scope, secure.NewID(), AccountCommand{Operation: "create", ID: otherID, CredentialHash: otherCredential,
		Policy: &AccountPolicy{Label: "other inviter", Root: "/", Permissions: []string{"read", "list"}}}); err != nil {
		t.Fatal(err)
	}
	other := Scope{Tenant: f.scope.Tenant, Partner: f.scope.Partner, TokenHash: otherCredential}
	if _, err = f.db.ReinviteGuest(ctx, other, "not-owner", id, GuestRecoverInput{InvitationSeconds: 900}); !errors.Is(err, ErrGuestNotFound) {
		t.Fatal("another account re-invited the guest", err)
	}
	if _, err = f.db.RecoverGuest(ctx, inviter, "not-recovery", id, GuestRecoverInput{InvitationSeconds: 900}); !errors.Is(err, ErrGuestClosed) {
		t.Fatal("an invited guest must not be recovered as active", err)
	}
	second, err := f.db.ReinviteGuest(ctx, inviter, "again", id, GuestRecoverInput{InvitationSeconds: 900})
	if err != nil || second.Replayed || second.Guest.ID != id || second.Guest.Status != "invited" || second.Invitation.Purpose != "invite" || second.Invitation.ID == first.Invitation.ID {
		t.Fatal("reinvite must keep the same pending guest and issue a new invite", second, err)
	}
	if replay, err := f.db.ReinviteGuest(ctx, inviter, "again", id, GuestRecoverInput{InvitationSeconds: 900}); err != nil || !replay.Replayed || replay.Secret != "" || replay.Passcode != "" || replay.Invitation.ID != second.Invitation.ID {
		t.Fatal("replay revealed or replaced the new secret", replay, err)
	}
	if _, err = f.db.ReinviteGuest(ctx, inviter, "again", id, GuestRecoverInput{InvitationSeconds: 1800}); !errors.Is(err, ErrConflict) {
		t.Fatal("changed meaning under one key", err)
	}
	if g, err := f.db.GuestStatus(ctx, inviter, id); err != nil || len(g.Invitations) != 2 || g.Invitations[1].State != "withdrawn" {
		t.Fatal("old link was not withdrawn", g, err)
	}
	oldDigest, _ := secure.ShareSecretDigest(first.Secret)
	if _, secret, err := f.db.RedeemGuestInvitation(ctx, f.scope.Tenant, f.scope.Partner, first.Invitation.ID, oldDigest, first.Passcode); !errors.Is(err, ErrInvitationUsed) {
		if secret != nil {
			secret.Close()
		}
		t.Fatal("old invitation redeemed", err)
	}
	newDigest, _ := secure.ShareSecretDigest(second.Secret)
	redeemed, secret, err := f.db.RedeemGuestInvitation(ctx, f.scope.Tenant, f.scope.Partner, second.Invitation.ID, newDigest, second.Passcode)
	if err != nil || redeemed.AccountID != id || redeemed.Purpose != "invite" {
		t.Fatal("new invitation did not activate the same guest", redeemed, err)
	}
	secret.Close()
	if _, err = f.db.ReinviteGuest(ctx, inviter, "too-late", id, GuestRecoverInput{InvitationSeconds: 900}); !errors.Is(err, ErrGuestClosed) {
		t.Fatal("reinvited an active guest", err)
	}
}
