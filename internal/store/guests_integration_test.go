//go:build integration

package store

import (
	"errors"
	"slices"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestGuestAccountsInviteRedeemRecoverRevokeAndDatabaseRefusals(t *testing.T) {
	f := newBrowserFixture(t)
	ctx := f.ctx
	revisions := map[string]int64{}
	account := func(label, root string, permissions ...string) (string, Scope) {
		t.Helper()
		credential := secure.Digest([]byte("guest-" + label + "-credential"))
		id := secure.NewID()
		if _, err := f.db.ChangeAccount(ctx, f.scope, secure.NewID(), AccountCommand{Operation: "create", ID: id, CredentialHash: credential,
			Policy: &AccountPolicy{Label: label, Root: root, Permissions: permissions}}); err != nil {
			t.Fatal(err)
		}
		revisions[id] = 1
		return id, Scope{Tenant: f.scope.Tenant, Partner: f.scope.Partner, TokenHash: credential}
	}
	update := func(id, label, root string, permissions ...string) {
		t.Helper()
		if _, err := f.db.ChangeAccount(ctx, f.scope, secure.NewID(), AccountCommand{Operation: "update", ID: id, ExpectedRevision: revisions[id],
			Policy: &AccountPolicy{Label: label, Root: root, Permissions: permissions}}); err != nil {
			t.Fatal(err)
		}
		revisions[id]++
	}
	for _, dir := range []string{"/clients", "/clients/acme", "/clients/acme/inbox", "/clients/beta", "/internal"} {
		tx, err := f.db.Begin(ctx, f.scope)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = tx.ApplyPathCommand(ctx, secure.NewID(), PathCommand{Operation: "mkdir", Path: dir}, 1000); err != nil {
			t.Fatal(dir, err)
		}
		if err = tx.Tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
	inviterID, inviter := account("inviter", "/", "read", "write", "list", "deliver")
	otherID, other := account("other inviter", "/", "read", "write", "list")
	narrowID, _ := account("narrow inviter", "/clients/beta", "read", "list")
	live := func(s Scope) (*Transaction, error) {
		tx, err := f.db.Begin(ctx, s)
		if err != nil {
			return nil, err
		}
		tx.Tx.Rollback(ctx)
		return tx, nil
	}
	redeem := func(issue *GuestIssue, passcode string) (*GuestRedemption, Scope, error) {
		t.Helper()
		d, ok := secure.ShareSecretDigest(issue.Secret)
		if !ok {
			t.Fatal("issued secret is not a link secret")
		}
		r, credential, err := f.db.RedeemGuestInvitation(ctx, f.scope.Tenant, f.scope.Partner, issue.Invitation.ID, d, passcode)
		if err != nil {
			return nil, Scope{}, err
		}
		defer credential.Close()
		if len(credential.Bytes) != 64 {
			t.Fatal("credential shape", len(credential.Bytes))
		}
		return r, Scope{Tenant: f.scope.Tenant, Partner: f.scope.Partner, TokenHash: secure.Digest(credential.Bytes)}, nil
	}

	// No delegation, no invitations.
	acme := GuestInput{Label: "Acme auditor", Root: "/clients/acme", Permissions: []string{"read", "list"}, ExpiresInSeconds: 2 * 86400, InvitationSeconds: 3600}
	if _, err := f.db.InviteGuest(ctx, inviter, secure.NewID(), acme); !errors.Is(err, ErrGuestDelegation) {
		t.Fatal("invited without a delegation", err)
	}
	// Only an account manager delegates, and each invalid delegation carries
	// exactly one defect.
	grant := GuestDelegationInput{InviterID: inviterID, Folders: []string{"/clients/beta", "/clients/acme"}, Permissions: []string{"write", "read", "list"}, MaxDays: 7, MaxGuests: 2}
	if _, err := f.db.SetGuestDelegation(ctx, inviter, secure.NewID(), grant); !errors.Is(err, ErrForbidden) {
		t.Fatal("a regular account delegated", err)
	}
	for name, edit := range map[string]func(*GuestDelegationInput){
		"no folders": func(d *GuestDelegationInput) { d.Folders = nil },
		"nine folders": func(d *GuestDelegationInput) {
			d.Folders = []string{"/a", "/b", "/c", "/d", "/e", "/f", "/g", "/h", "/i"}
		},
		"duplicate folder":     func(d *GuestDelegationInput) { d.Folders = []string{"/clients/acme", "/clients/acme"} },
		"trailing slash":       func(d *GuestDelegationInput) { d.Folders = []string{"/clients/acme/"} },
		"dot segment":          func(d *GuestDelegationInput) { d.Folders = []string{"/clients/../internal"} },
		"deliver permission":   func(d *GuestDelegationInput) { d.Permissions = []string{"read", "deliver"} },
		"no permissions":       func(d *GuestDelegationInput) { d.Permissions = nil },
		"zero days":            func(d *GuestDelegationInput) { d.MaxDays = 0 },
		"31 days":              func(d *GuestDelegationInput) { d.MaxDays = 31 },
		"zero guests":          func(d *GuestDelegationInput) { d.MaxGuests = 0 },
		"51 guests":            func(d *GuestDelegationInput) { d.MaxGuests = 51 },
		"bad inviter":          func(d *GuestDelegationInput) { d.InviterID = "nope" },
		"unknown inviter":      func(d *GuestDelegationInput) { d.InviterID = secure.NewID() },
		"outside inviter root": func(d *GuestDelegationInput) { d.InviterID = narrowID },
	} {
		bad := grant
		bad.Folders = append([]string(nil), grant.Folders...)
		edit(&bad)
		if _, err := f.db.SetGuestDelegation(ctx, f.scope, secure.NewID(), bad); !errors.Is(err, ErrGuestInput) {
			t.Fatal("accepted invalid delegation:", name, err)
		}
	}
	missing := grant
	missing.Folders = []string{"/clients/gone"}
	if _, err := f.db.SetGuestDelegation(ctx, f.scope, secure.NewID(), missing); !errors.Is(err, ErrNotFound) {
		t.Fatal("delegated a folder that does not exist", err)
	}
	granted, err := f.db.SetGuestDelegation(ctx, f.scope, "delegate-1", grant)
	if err != nil || granted.Replayed || granted.Delegation.State != "active" || !slices.Equal(granted.Delegation.Folders, []string{"/clients/acme", "/clients/beta"}) ||
		!slices.Equal(granted.Delegation.Permissions, []string{"list", "read", "write"}) || granted.Delegation.Revision != 1 {
		t.Fatal("grant", granted, err)
	}
	if again, err := f.db.SetGuestDelegation(ctx, f.scope, "delegate-1", grant); err != nil || !again.Replayed {
		t.Fatal("delegation replay", again, err)
	}
	changedGrant := grant
	changedGrant.MaxGuests = 3
	if _, err = f.db.SetGuestDelegation(ctx, f.scope, "delegate-1", changedGrant); !errors.Is(err, ErrConflict) {
		t.Fatal("changed delegation replay", err)
	}

	// Each invalid invitation carries exactly one defect.
	for name, c := range map[string]struct {
		edit func(*GuestInput)
		want error
	}{
		"folder outside the delegation": {func(g *GuestInput) { g.Root = "/internal" }, ErrGuestDelegation},
		"delegation parent folder":      {func(g *GuestInput) { g.Root = "/clients" }, ErrGuestDelegation},
		"missing folder inside":         {func(g *GuestInput) { g.Root = "/clients/acme/missing" }, ErrNotFound},
		"deliver permission":            {func(g *GuestInput) { g.Permissions = []string{"read", "deliver"} }, ErrGuestInput},
		"duplicate permission":          {func(g *GuestInput) { g.Permissions = []string{"read", "read"} }, ErrGuestInput},
		"longer than the delegation":    {func(g *GuestInput) { g.ExpiresInSeconds = 8 * 86400; g.InvitationSeconds = 3600 }, ErrGuestDelegation},
		"shorter than an hour":          {func(g *GuestInput) { g.ExpiresInSeconds = 1800; g.InvitationSeconds = 600 }, ErrGuestInput},
		"invitation outlives guest":     {func(g *GuestInput) { g.ExpiresInSeconds = 3600; g.InvitationSeconds = 7200 }, ErrGuestInput},
		"invitation under 5 minutes":    {func(g *GuestInput) { g.InvitationSeconds = 60 }, ErrGuestInput},
		"label with a newline":          {func(g *GuestInput) { g.Label = "Acme\nauditor" }, ErrGuestInput},
		"label padded":                  {func(g *GuestInput) { g.Label = " Acme" }, ErrGuestInput},
		"relative folder":               {func(g *GuestInput) { g.Root = "clients/acme" }, ErrGuestInput},
	} {
		bad := acme
		bad.Permissions = append([]string(nil), acme.Permissions...)
		c.edit(&bad)
		if _, err := f.db.InviteGuest(ctx, inviter, secure.NewID(), bad); !errors.Is(err, c.want) {
			t.Fatal("accepted invalid invitation:", name, err)
		}
	}
	if _, err = f.db.InviteGuest(ctx, other, secure.NewID(), acme); !errors.Is(err, ErrGuestDelegation) {
		t.Fatal("an account without its own delegation invited", err)
	}
	issue, err := f.db.InviteGuest(ctx, inviter, "invite-acme", acme)
	if err != nil || issue.Replayed || len(issue.Secret) != 64 || len(issue.Passcode) != 11 || issue.Guest.Status != "invited" || issue.Invitation.Purpose != "invite" ||
		issue.Guest.Root != "/clients/acme" || !slices.Equal(issue.Guest.Permissions, []string{"list", "read"}) {
		t.Fatal("invite", issue, err)
	}
	guestID := issue.Guest.ID
	if again, err := f.db.InviteGuest(ctx, inviter, "invite-acme", acme); err != nil || !again.Replayed || again.Secret != "" || again.Passcode != "" || again.Guest.ID != guestID {
		t.Fatal("an invitation replay must not show secrets again", again, err)
	}
	if _, err = f.db.GuestStatus(ctx, other, guestID); !errors.Is(err, ErrGuestNotFound) {
		t.Fatal("another inviter saw the guest", err)
	}
	if g, err := f.db.GuestStatus(ctx, f.scope, guestID); err != nil || g.Status != "invited" || len(g.Invitations) != 1 {
		t.Fatal("an account manager sees every guest", g, err)
	}

	// Redemption: the link and passcode, once.
	wrong := "00000-00000"
	if wrong == issue.Passcode {
		wrong = "11111-11111"
	}
	if _, _, err = redeem(issue, wrong); !errors.Is(err, ErrInvitationPasscode) {
		t.Fatal("wrong passcode", err)
	}
	if _, err = f.db.GuestInvitationScope(ctx, f.scope.Tenant, f.scope.Partner, issue.Invitation.ID, secure.Digest([]byte("not the secret"))); !errors.Is(err, ErrInvitationNotFound) {
		t.Fatal("a wrong link secret found the invitation", err)
	}
	first, guest, err := redeem(issue, issue.Passcode)
	if err != nil || first.AccountID != guestID || first.Purpose != "invite" || first.Root != "/clients/acme" || !first.ExpiresAt.Equal(issue.Guest.ExpiresAt) {
		t.Fatal("redeem", first, err)
	}
	if _, _, err = redeem(issue, issue.Passcode); !errors.Is(err, ErrInvitationUsed) {
		t.Fatal("an invitation redeemed twice", err)
	}
	tx, err := live(guest)
	if err != nil || tx.Actor != guestID || tx.Root != "/clients/acme" || !slices.Equal(tx.Permissions, []string{"list", "read"}) || tx.ExpiresAt == nil {
		t.Fatal("the guest's credential", tx, err)
	}
	if g, err := f.db.GuestStatus(ctx, inviter, guestID); err != nil || g.Status != "active" || g.Invitations[0].Status != "redeemed" || g.Invitations[0].Failures != 0 {
		t.Fatal("status after redemption", g, err)
	}
	// A guest holds nothing beyond its badge: no delegation of its own, no
	// sending, and it cannot be made an inviter.
	if _, err = f.db.InviteGuest(ctx, guest, secure.NewID(), acme); !errors.Is(err, ErrGuestDelegation) {
		t.Fatal("a guest invited a guest", err)
	}
	if _, err = f.db.CreateShare(ctx, guest, secure.NewID(), ShareInput{FileID: secure.NewID(), FileName: "x", Recipient: "x", ExpiresInSeconds: 600, MaxDownloads: 1}); !errors.Is(err, ErrForbidden) {
		t.Fatal("a guest made a share link", err)
	}
	asInviter := grant
	asInviter.InviterID = guestID
	asInviter.Folders = []string{"/clients/acme"}
	if _, err = f.db.SetGuestDelegation(ctx, f.scope, secure.NewID(), asInviter); !errors.Is(err, ErrGuestInput) {
		t.Fatal("a guest was made an inviter", err)
	}

	// Recovery replaces the credential at redemption, not before.
	recovery, err := f.db.RecoverGuest(ctx, inviter, "recover-1", guestID, GuestRecoverInput{InvitationSeconds: 900})
	if err != nil || recovery.Invitation.Purpose != "recover" || len(recovery.Secret) != 64 {
		t.Fatal("recover", recovery, err)
	}
	if _, err = live(guest); err != nil {
		t.Fatal("the old credential stopped before recovery was redeemed", err)
	}
	superseding, err := f.db.RecoverGuest(ctx, inviter, "recover-2", guestID, GuestRecoverInput{InvitationSeconds: 900})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = redeem(recovery, recovery.Passcode); !errors.Is(err, ErrInvitationUsed) {
		t.Fatal("a superseded recovery invitation still worked", err)
	}
	if _, err = f.db.RecoverGuest(ctx, other, secure.NewID(), guestID, GuestRecoverInput{InvitationSeconds: 900}); !errors.Is(err, ErrGuestNotFound) {
		t.Fatal("another account recovered the guest", err)
	}
	recovered, renewed, err := redeem(superseding, superseding.Passcode)
	if err != nil || recovered.Purpose != "recover" || recovered.AccountID != guestID {
		t.Fatal("recovery redemption", recovered, err)
	}
	if _, err = live(guest); !errors.Is(err, ErrUnauthorized) {
		t.Fatal("the replaced credential still worked", err)
	}
	if _, err = live(renewed); err != nil {
		t.Fatal("the recovered credential", err)
	}
	guest = renewed

	// Five wrong passcodes lock an invitation.
	locked, err := f.db.RecoverGuest(ctx, inviter, "recover-lock", guestID, GuestRecoverInput{InvitationSeconds: 900})
	if err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 5; i++ {
		_, _, err = redeem(locked, wrong)
		if i < 5 && !errors.Is(err, ErrInvitationPasscode) || i == 5 && !errors.Is(err, ErrInvitationLocked) {
			t.Fatal("passcode failure", i, err)
		}
	}
	if _, _, err = redeem(locked, locked.Passcode); !errors.Is(err, ErrInvitationLocked) {
		t.Fatal("a locked invitation opened with the right passcode", err)
	}
	// An expired invitation does not open.
	lapsed, err := f.db.RecoverGuest(ctx, inviter, "recover-lapsed", guestID, GuestRecoverInput{InvitationSeconds: 900})
	if err != nil {
		t.Fatal(err)
	}
	admin, err := connect(ctx, f.adminPath)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	if _, err = admin.Exec(ctx, `BEGIN;ALTER TABLE guest_invitations DISABLE TRIGGER guest_invitation_guard;UPDATE guest_invitations SET created_at=clock_timestamp()-interval '1 hour',expires_at=clock_timestamp()-interval '1 second' WHERE invitation_id='`+lapsed.Invitation.ID+`';ALTER TABLE guest_invitations ENABLE TRIGGER guest_invitation_guard;COMMIT`); err != nil {
		t.Fatal(err)
	}
	if _, _, err = redeem(lapsed, lapsed.Passcode); !errors.Is(err, ErrInvitationExpired) {
		t.Fatal("an expired invitation opened", err)
	}

	// An invitation is issued under the inviter's exact credential: rotating
	// it ends the invitation, but not the guest it already made.
	pending, err := f.db.RecoverGuest(ctx, inviter, "recover-rotated", guestID, GuestRecoverInput{InvitationSeconds: 900})
	if err != nil {
		t.Fatal(err)
	}
	rotated := secure.Digest([]byte("guest-inviter-rotated"))
	if _, err = f.db.ChangeAccount(ctx, f.scope, secure.NewID(), AccountCommand{Operation: "rotate", ID: inviterID, ExpectedRevision: revisions[inviterID], CredentialHash: rotated}); err != nil {
		t.Fatal(err)
	}
	revisions[inviterID]++
	inviter.TokenHash = rotated
	if _, _, err = redeem(pending, pending.Passcode); !errors.Is(err, ErrInvitationInviter) {
		t.Fatal("an invitation outlived its inviter's credential", err)
	}
	if _, err = live(guest); err != nil {
		t.Fatal("rotating the inviter's credential stopped the guest", err)
	}

	// The delegation and the inviter's own authority cover the guest at
	// every request.
	suspended := func(why string) {
		t.Helper()
		if _, err := live(guest); !errors.Is(err, ErrUnauthorized) {
			t.Fatal("guest still works after", why, err)
		}
		if g, err := f.db.GuestStatus(ctx, f.scope, guestID); err != nil || g.Status != "suspended" {
			t.Fatal("status after", why, g, err)
		}
	}
	restored := func(why string) {
		t.Helper()
		if _, err := live(guest); err != nil {
			t.Fatal("guest did not resume after", why, err)
		}
	}
	listOnly := grant
	listOnly.Permissions = []string{"list"}
	if _, err = f.db.SetGuestDelegation(ctx, f.scope, secure.NewID(), listOnly); err != nil {
		t.Fatal(err)
	}
	suspended("the delegation dropped read")
	if _, err = f.db.SetGuestDelegation(ctx, f.scope, secure.NewID(), grant); err != nil {
		t.Fatal(err)
	}
	restored("the delegation restored read")
	betaOnly := grant
	betaOnly.Folders = []string{"/clients/beta"}
	if _, err = f.db.SetGuestDelegation(ctx, f.scope, secure.NewID(), betaOnly); err != nil {
		t.Fatal(err)
	}
	suspended("the delegation dropped the guest's folder")
	if _, err = f.db.RecoverGuest(ctx, inviter, secure.NewID(), guestID, GuestRecoverInput{InvitationSeconds: 900}); !errors.Is(err, ErrGuestClosed) {
		t.Fatal("recovered an uncovered guest", err)
	}
	if _, err = f.db.SetGuestDelegation(ctx, f.scope, secure.NewID(), grant); err != nil {
		t.Fatal(err)
	}
	restored("the delegation restored the folder")
	if _, err = f.db.WithdrawGuestDelegation(ctx, f.scope, "withdraw-1", inviterID); err != nil {
		t.Fatal(err)
	}
	suspended("the delegation was withdrawn")
	if _, err = f.db.InviteGuest(ctx, inviter, secure.NewID(), acme); !errors.Is(err, ErrGuestDelegation) {
		t.Fatal("invited under a withdrawn delegation", err)
	}
	if _, err = f.db.WithdrawGuestDelegation(ctx, f.scope, secure.NewID(), inviterID); !errors.Is(err, ErrGuestDelegation) {
		t.Fatal("withdrew twice", err)
	}
	if _, err = f.db.SetGuestDelegation(ctx, f.scope, secure.NewID(), grant); err != nil {
		t.Fatal(err)
	}
	restored("the delegation was granted again")
	update(inviterID, "inviter", "/", "write", "list", "deliver")
	suspended("the inviter lost read")
	update(inviterID, "inviter", "/clients/beta", "read", "write", "list", "deliver")
	suspended("the inviter's root moved away from the guest's folder")
	update(inviterID, "inviter", "/", "read", "write", "list", "deliver")
	restored("the inviter's authority was restored")

	// The delegation's guest limit counts invited and active guests.
	beta := acme
	beta.Label, beta.Root, beta.Permissions = "Beta uploader", "/clients/beta", []string{"list", "write"}
	second, err := f.db.InviteGuest(ctx, inviter, "invite-beta", beta)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.db.InviteGuest(ctx, inviter, secure.NewID(), beta); !errors.Is(err, ErrGuestLimit) {
		t.Fatal("exceeded the guest limit", err)
	}
	overview, err := f.db.Guests(ctx, inviter)
	if err != nil || overview.Delegation == nil || overview.Delegation.OpenGuests != 2 || len(overview.Guests) != 2 || overview.Manager {
		t.Fatal("overview", overview, err)
	}
	if o, err := f.db.Guests(ctx, other); err != nil || o.Delegation != nil || len(o.Guests) != 0 {
		t.Fatal("an account without a delegation sees no guests", o, err)
	}

	// An account manager revokes an invited guest: its invitation closes.
	if _, err = f.db.RevokeGuest(ctx, other, secure.NewID(), second.Guest.ID); !errors.Is(err, ErrGuestNotFound) {
		t.Fatal("another account revoked the guest", err)
	}
	gone, err := f.db.RevokeGuest(ctx, f.scope, "revoke-beta", second.Guest.ID)
	if err != nil || gone.Guest.Status != "revoked" || gone.Guest.Invitations[0].Status != "withdrawn" {
		t.Fatal("manager revocation", gone, err)
	}
	if _, _, err = redeem(second, second.Passcode); !errors.Is(err, ErrInvitationUsed) {
		t.Fatal("a revoked guest's invitation opened", err)
	}
	// The inviter revokes its active guest: the credential stops at once.
	revoked, err := f.db.RevokeGuest(ctx, inviter, "revoke-acme", guestID)
	if err != nil || revoked.Guest.Status != "revoked" {
		t.Fatal("revoke", revoked, err)
	}
	if again, err := f.db.RevokeGuest(ctx, inviter, "revoke-acme", guestID); err != nil || !again.Replayed {
		t.Fatal("revocation replay", again, err)
	}
	if _, err = f.db.RevokeGuest(ctx, inviter, secure.NewID(), guestID); !errors.Is(err, ErrGuestClosed) {
		t.Fatal("revoked twice", err)
	}
	if _, err = live(guest); !errors.Is(err, ErrUnauthorized) {
		t.Fatal("a revoked guest authenticated", err)
	}
	if _, err = f.db.RecoverGuest(ctx, inviter, secure.NewID(), guestID, GuestRecoverInput{InvitationSeconds: 900}); !errors.Is(err, ErrGuestClosed) {
		t.Fatal("recovered a revoked guest", err)
	}

	// A guest that reaches its expiry stops, with nothing to clean up.
	third, err := f.db.InviteGuest(ctx, inviter, "invite-expiring", acme)
	if err != nil {
		t.Fatal(err)
	}
	_, expiring, err := redeem(third, third.Passcode)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = admin.Exec(ctx, `BEGIN;ALTER TABLE guest_accounts DISABLE TRIGGER guest_account_guard;UPDATE guest_accounts SET created_at=clock_timestamp()-interval '2 hours',expires_at=clock_timestamp()-interval '1 second' WHERE guest_id='`+third.Guest.ID+`';ALTER TABLE guest_accounts ENABLE TRIGGER guest_account_guard;COMMIT`); err != nil {
		t.Fatal(err)
	}
	if _, err = live(expiring); !errors.Is(err, ErrUnauthorized) {
		t.Fatal("an expired guest authenticated", err)
	}
	if g, err := f.db.GuestStatus(ctx, inviter, third.Guest.ID); err != nil || g.Status != "expired" {
		t.Fatal("expired status", g, err)
	}

	// The database refuses forgeries that bypass the Go code, each beside a
	// valid control.
	attempt := func(scope Scope, work func(tx *Transaction) error) error {
		t.Helper()
		tx, err := f.db.Begin(ctx, scope)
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
	accepted := func(name string, err error) {
		t.Helper()
		if err != nil {
			t.Fatalf("valid control %s failed: %v", name, err)
		}
	}
	rawGuest := func(edit func(*Guest), proof bool) func(tx *Transaction) error {
		return func(tx *Transaction) error {
			now, err := tx.DatabaseTime(ctx)
			if err != nil {
				return err
			}
			now = now.UTC().Truncate(time.Microsecond)
			g := Guest{ID: secure.NewID(), InviterID: inviterID, Label: "forged", Root: "/clients/acme", Permissions: []string{"list", "read"}, CreatedAt: now,
				ExpiresAt: now.Add(48 * time.Hour), State: "invited", Revision: 1, LastOperation: "invite"}
			edit(&g)
			event := secure.NewID()
			if proof {
				if event, err = tx.Append(ctx, "GuestAccountChanged", g.ID, guestPayload(g)); err != nil {
					return err
				}
			}
			_, err = tx.Tx.Exec(ctx, `INSERT INTO guest_accounts(tenant_id,partner_id,guest_id,inviter_id,label,namespace_root,permissions,created_at,expires_at,state,operation,revision,changed_event_id) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)`,
				f.scope.Tenant, f.scope.Partner, g.ID, g.InviterID, g.Label, g.Root, g.Permissions, g.CreatedAt, g.ExpiresAt, g.State, g.LastOperation, g.Revision, event)
			return err
		}
	}
	keep := func(work func(tx *Transaction) error) func(tx *Transaction) error {
		return func(tx *Transaction) error {
			if err := work(tx); err != nil {
				return err
			}
			return tx.Tx.Commit(ctx)
		}
	}
	accepted("a guest written with exact proof", attempt(inviter, rawGuest(func(*Guest) {}, true)))
	refused("a guest with no event", "23514", attempt(inviter, rawGuest(func(*Guest) {}, false)))
	refused("a guest outside the delegated folders", "42501", attempt(inviter, rawGuest(func(g *Guest) { g.Root = "/internal" }, true)))
	refused("a guest with more than the delegation", "42501", attempt(inviter, rawGuest(func(g *Guest) { g.Permissions = []string{"deliver", "read"} }, true)))
	refused("a guest that outlives the delegation", "42501", attempt(inviter, rawGuest(func(g *Guest) { g.ExpiresAt = g.CreatedAt.Add(8 * 24 * time.Hour) }, true)))
	refused("a guest invited in another's name", "42501", attempt(other, rawGuest(func(*Guest) {}, true)))
	refused("a guest that starts active", "42501", attempt(inviter, rawGuest(func(g *Guest) { g.State = "active" }, true)))
	refused("a guest whose id is an existing account", "42501", attempt(inviter, rawGuest(func(g *Guest) { g.ID = otherID }, true)))
	refused("a credential issued without redemption", "42501", attempt(inviter, func(tx *Transaction) error {
		var forged Guest
		if err := rawGuest(func(g *Guest) { forged = *g }, true)(tx); err != nil {
			return err
		}
		var event string
		if err := tx.Tx.QueryRow(ctx, `SELECT changed_event_id::text FROM guest_accounts WHERE guest_id=$1`, forged.ID).Scan(&event); err != nil {
			return err
		}
		_, err := tx.Tx.Exec(ctx, `INSERT INTO guest_credentials(tenant_id,partner_id,guest_id,revision,operation,credential_hash,event_id) VALUES($1,$2,$3,1,'issue',$4,$5)`,
			f.scope.Tenant, f.scope.Partner, forged.ID, secure.Digest([]byte("forged")), event)
		return err
	}))
	// The limit is two open guests; one is active (the controls above rolled
	// back) and the forged control above committed none, so one more fits.
	var openGuests int
	if err = admin.QueryRow(ctx, `SELECT count(*) FROM guest_accounts WHERE inviter_id=$1 AND state IN ('invited','active') AND expires_at>clock_timestamp()`, inviterID).Scan(&openGuests); err != nil || openGuests != 0 {
		t.Fatal("open guests", openGuests, err)
	}
	accepted("a committed control guest", attempt(inviter, keep(rawGuest(func(*Guest) {}, true))))
	accepted("a second committed control guest", attempt(inviter, keep(rawGuest(func(*Guest) {}, true))))
	refused("a guest past the delegation's limit", "23514", attempt(inviter, rawGuest(func(*Guest) {}, true)))

	refused("the runtime writing a credential directly", "42501", attempt(inviter, func(tx *Transaction) error {
		_, err := tx.Tx.Exec(ctx, `INSERT INTO credentials(tenant_id,partner_id,actor_id,token_hash,permissions,namespace_root) VALUES($1,$2,$3,$4,ARRAY['read'],'/')`,
			f.scope.Tenant, f.scope.Partner, secure.NewID(), secure.Digest([]byte("forged")))
		return err
	}))
	refused("widening a guest's folder", "42501", attempt(inviter, func(tx *Transaction) error {
		_, err := tx.Tx.Exec(ctx, `UPDATE guest_accounts SET namespace_root='/' WHERE guest_id=$1`, third.Guest.ID)
		return err
	}))
	refused("rewriting the credential journal", "42501", attempt(inviter, func(tx *Transaction) error {
		_, err := tx.Tx.Exec(ctx, `UPDATE guest_credentials SET credential_hash=$2 WHERE guest_id=$1`, guestID, secure.Digest([]byte("x")))
		return err
	}))
	// A credential issued without a redeemed invitation: an invited guest
	// with an exact GuestAccountChanged event is not enough.
	rawDelegation := func(inviter string, folders []string) func(tx *Transaction) error {
		return func(tx *Transaction) error {
			d := GuestDelegation{InviterID: inviter, Folders: folders, Permissions: []string{"read"}, MaxDays: 1, MaxGuests: 1, State: "active", Revision: 1}
			event, err := tx.Append(ctx, "GuestDelegationChanged", inviter, delegationPayload(d, "grant"))
			if err != nil {
				return err
			}
			_, err = tx.Tx.Exec(ctx, `INSERT INTO guest_delegations(tenant_id,partner_id,inviter_id,folders,permissions,max_days,max_guests,state,operation,granted_by,revision,changed_event_id) VALUES($1,$2,$3,$4,$5,1,1,'active','grant',$6,1,$7)`,
				f.scope.Tenant, f.scope.Partner, inviter, folders, d.Permissions, tx.Actor, event)
			return err
		}
	}
	accepted("a delegation written by an account manager", attempt(f.scope, rawDelegation(otherID, []string{"/clients/beta"})))
	refused("a delegation written by a regular account", "42501", attempt(other, rawDelegation(otherID, []string{"/clients/beta"})))
	refused("a delegation to a guest", "23514", attempt(f.scope, rawDelegation(guestID, []string{"/clients/acme"})))
	refused("a delegation outside the inviter's root", "23514", attempt(f.scope, rawDelegation(narrowID, []string{"/clients/acme"})))
	refused("a delegation with unsorted folders", "23514", attempt(f.scope, rawDelegation(otherID, []string{"/clients/beta", "/clients/acme"})))
	refused("a delegation of a missing folder", "23514", attempt(f.scope, rawDelegation(otherID, []string{"/clients/gone"})))
	refused("an invitation for a revoked guest", "42501", attempt(inviter, func(tx *Transaction) error {
		g, err := scanGuest(tx.Tx.QueryRow(ctx, `SELECT `+guestColumns+` FROM guest_accounts WHERE guest_id=$1`, guestID))
		if err != nil {
			return err
		}
		g.State = "active"
		_, _, err = tx.issueInvitation(ctx, g, 900)
		return err
	}))

	// A guest's authority never outlives its inviter's: revoking the inviter
	// suspends a guest that worked a moment before, with no guest write.
	// An expired guest can still be revoked, which ends it for good.
	if _, err = f.db.RevokeGuest(ctx, inviter, secure.NewID(), third.Guest.ID); err != nil {
		t.Fatal(err)
	}
	// The two forgery controls above are real invited guests, so the
	// account manager raises the limit to make room.
	roomier := grant
	roomier.MaxGuests = 3
	if _, err = f.db.SetGuestDelegation(ctx, f.scope, secure.NewID(), roomier); err != nil {
		t.Fatal(err)
	}
	fourth, err := f.db.InviteGuest(ctx, inviter, "invite-orphan", acme)
	if err != nil {
		t.Fatal(err)
	}
	_, orphan, err := redeem(fourth, fourth.Passcode)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = live(orphan); err != nil {
		t.Fatal("control: the guest did not work before its inviter was revoked", err)
	}
	if _, err = f.db.ChangeAccount(ctx, f.scope, secure.NewID(), AccountCommand{Operation: "revoke", ID: inviterID, ExpectedRevision: revisions[inviterID]}); err != nil {
		t.Fatal(err)
	}
	if _, err = live(orphan); !errors.Is(err, ErrUnauthorized) {
		t.Fatal("a guest outlived its revoked inviter", err)
	}
	if g, err := f.db.GuestStatus(ctx, f.scope, fourth.Guest.ID); err != nil || g.Status != "suspended" {
		t.Fatal("status after the inviter was revoked", g, err)
	}

	var events int
	if err = admin.QueryRow(ctx, `SELECT count(*) FROM events WHERE tenant_id=$1 AND kind IN ('GuestDelegationChanged','GuestAccountChanged','GuestInvitationChanged')`, f.scope.Tenant).Scan(&events); err != nil || events == 0 {
		t.Fatal("guest events", events, err)
	}
	// acme: issue, rotate, revoke; the expiring guest: issue, revoke; the
	// orphaned guest: issue. The beta guest was never redeemed, so its
	// revocation wrote no credential fact, and revoking an inviter writes
	// none for its guests.
	var credentials int
	if err = admin.QueryRow(ctx, `SELECT count(*) FROM guest_credentials WHERE tenant_id=$1`, f.scope.Tenant).Scan(&credentials); err != nil || credentials != 6 {
		t.Fatal("credential journal rows", credentials, err)
	}
}
