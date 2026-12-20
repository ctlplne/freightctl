//go:build integration

package store

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/jackc/pgx/v5/pgconn"
)

// TestGuestRegistrationSignUpApproveRedeemDeclineAndDatabaseRefusals walks
// self-service guest sign-up on real PostgreSQL: an inviter publishes a form
// inside its delegation, people with the link ask for access, the inviter
// approves one (who then redeems claim plus passcode for a credential and
// signs in), an account manager declines one, one expires, forms close, fill
// up and stop when the inviter's authority or delegation changes, and raw
// SQL forgeries are refused beside valid controls.
func TestGuestRegistrationSignUpApproveRedeemDeclineAndDatabaseRefusals(t *testing.T) {
	f := newBrowserFixture(t)
	ctx := f.ctx
	revisions := map[string]int64{}
	account := func(label, root string, permissions ...string) (string, Scope) {
		t.Helper()
		credential := secure.Digest([]byte("registration-" + label + "-credential"))
		id := secure.NewID()
		if _, err := f.db.ChangeAccount(ctx, f.scope, secure.NewID(), AccountCommand{Operation: "create", ID: id, CredentialHash: credential,
			Policy: &AccountPolicy{Label: label, Root: root, Permissions: permissions}}); err != nil {
			t.Fatal(err)
		}
		revisions[id] = 1
		return id, Scope{Tenant: f.scope.Tenant, Partner: f.scope.Partner, TokenHash: credential}
	}
	for _, dir := range []string{"/clients", "/clients/acme", "/clients/beta", "/internal"} {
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
	inviterID, inviter := account("inviter", "/", "read", "write", "list")
	otherID, other := account("other", "/", "read", "write", "list")
	var managerID string
	if tx, err := f.db.Begin(ctx, f.scope); err != nil {
		t.Fatal(err)
	} else {
		managerID = tx.Actor
		tx.Tx.Rollback(ctx)
	}
	// submitWith sends a request whose proof of work has bits leading zero
	// bits; submit sends one strong enough for any load.
	var submitWith func(link *GuestRegistrationFormIssue, key string, in GuestRegistrationInput, bits int) (*GuestRegistrationReceipt, string, error)
	submit := func(link *GuestRegistrationFormIssue, key string, in GuestRegistrationInput) (*GuestRegistrationReceipt, string, error) {
		t.Helper()
		return submitWith(link, key, in, MaxSignupProofBits)
	}
	submitWith = func(link *GuestRegistrationFormIssue, key string, in GuestRegistrationInput, bits int) (*GuestRegistrationReceipt, string, error) {
		t.Helper()
		digest, ok := secure.ShareSecretDigest(link.Secret)
		if !ok {
			t.Fatal("a published form's secret is not a link secret")
		}
		scope, err := f.db.GuestRegistrationScope(ctx, f.scope.Tenant, f.scope.Partner, link.Form.ID, digest)
		if err != nil {
			return nil, "", err
		}
		tx, err := f.db.Begin(ctx, scope)
		if err != nil {
			return nil, "", err
		}
		defer tx.Tx.Rollback(ctx)
		receipt, claim, err := tx.SubmitGuestRegistration(ctx, link.Form.ID, key, in, bits)
		if err != nil || receipt.Replayed {
			return receipt, "", err
		}
		defer claim.Close()
		if err = tx.Tx.Commit(ctx); err != nil {
			return nil, "", err
		}
		return receipt, string(claim.Bytes), nil
	}
	view := func(link *GuestRegistrationFormIssue) (*PublicGuestRegistrationForm, error) {
		t.Helper()
		digest, _ := secure.ShareSecretDigest(link.Secret)
		scope, err := f.db.GuestRegistrationScope(ctx, f.scope.Tenant, f.scope.Partner, link.Form.ID, digest)
		if err != nil {
			return nil, err
		}
		tx, err := f.db.Begin(ctx, scope)
		if err != nil {
			return nil, err
		}
		defer tx.Tx.Rollback(ctx)
		return tx.PublicGuestRegistrationForm(ctx, link.Form.ID)
	}
	status := func(request, claim string) (*GuestRegistrationStatus, error) {
		t.Helper()
		digest, ok := secure.ShareSecretDigest(claim)
		if !ok {
			t.Fatal("a claim is not a link secret")
		}
		return f.db.GuestRegistrationStatus(ctx, f.scope.Tenant, f.scope.Partner, request, digest)
	}

	// No delegation, no form.
	acme := GuestRegistrationFormInput{Label: "Acme supplier access", Root: "/clients/acme", Permissions: []string{"write", "list"},
		GuestSeconds: 2 * 86400, ExpiresInSeconds: 3 * 86400, MaxRequests: 3}
	if _, err := f.db.PublishGuestRegistrationForm(ctx, inviter, secure.NewID(), acme); !errors.Is(err, ErrGuestDelegation) {
		t.Fatal("published without a delegation", err)
	}
	grant := GuestDelegationInput{InviterID: inviterID, Folders: []string{"/clients/acme", "/clients/beta"}, Permissions: []string{"list", "read", "write"}, MaxDays: 7, MaxGuests: 3}
	if _, err := f.db.SetGuestDelegation(ctx, f.scope, secure.NewID(), grant); err != nil {
		t.Fatal(err)
	}
	// Each invalid form carries exactly one defect.
	for name, edit := range map[string]func(*GuestRegistrationFormInput){
		"empty label":          func(in *GuestRegistrationFormInput) { in.Label = "" },
		"padded label":         func(in *GuestRegistrationFormInput) { in.Label = " Acme" },
		"overriding label":     func(in *GuestRegistrationFormInput) { in.Label = "Acme ‮esrever" },
		"relative folder":      func(in *GuestRegistrationFormInput) { in.Root = "clients/acme" },
		"deliver permission":   func(in *GuestRegistrationFormInput) { in.Permissions = []string{"list", "deliver"} },
		"duplicate permission": func(in *GuestRegistrationFormInput) { in.Permissions = []string{"list", "list"} },
		"guest under an hour":  func(in *GuestRegistrationFormInput) { in.GuestSeconds = 3599 },
		"guest over 30 days":   func(in *GuestRegistrationFormInput) { in.GuestSeconds = 30*86400 + 1 },
		"form under an hour":   func(in *GuestRegistrationFormInput) { in.ExpiresInSeconds = 3599 },
		"form over 30 days":    func(in *GuestRegistrationFormInput) { in.ExpiresInSeconds = 30*86400 + 1 },
		"no requests":          func(in *GuestRegistrationFormInput) { in.MaxRequests = 0 },
		"201 requests":         func(in *GuestRegistrationFormInput) { in.MaxRequests = 201 },
	} {
		bad := acme
		bad.Permissions = append([]string(nil), acme.Permissions...)
		edit(&bad)
		if _, err := f.db.PublishGuestRegistrationForm(ctx, inviter, secure.NewID(), bad); !errors.Is(err, ErrRegistrationInput) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	for name, c := range map[string]struct {
		edit func(*GuestRegistrationFormInput)
		want error
	}{
		"beyond max days":    {func(in *GuestRegistrationFormInput) { in.GuestSeconds = 8 * 86400 }, ErrGuestDelegation},
		"undelegated folder": {func(in *GuestRegistrationFormInput) { in.Root = "/internal" }, ErrGuestDelegation},
		"missing folder":     {func(in *GuestRegistrationFormInput) { in.Root = "/clients/acme/missing" }, ErrNotFound},
	} {
		bad := acme
		c.edit(&bad)
		if _, err := f.db.PublishGuestRegistrationForm(ctx, inviter, secure.NewID(), bad); !errors.Is(err, c.want) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	if _, err := f.db.PublishGuestRegistrationForm(ctx, other, secure.NewID(), acme); !errors.Is(err, ErrGuestDelegation) {
		t.Fatal("an account without a delegation published", err)
	}
	link, err := f.db.PublishGuestRegistrationForm(ctx, inviter, "publish-acme", acme)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := secure.ShareSecretDigest(link.Secret); !ok || link.Replayed || link.Form.Status != "open" || link.Form.Requests != 0 || link.Form.InviterID != inviterID ||
		strings.Join(link.Form.Permissions, ",") != "list,write" || link.Form.GuestSeconds != 2*86400 || !link.Form.ExpiresAt.Equal(link.Form.CreatedAt.Add(3*24*time.Hour)) {
		t.Fatalf("published form: %+v", link.Form)
	}
	if again, err := f.db.PublishGuestRegistrationForm(ctx, inviter, "publish-acme", acme); err != nil || !again.Replayed || again.Secret != "" || again.Form.ID != link.Form.ID {
		t.Fatal("publish replay", again, err)
	}
	changed := acme
	changed.MaxRequests = 4
	if _, err := f.db.PublishGuestRegistrationForm(ctx, inviter, "publish-acme", changed); !errors.Is(err, ErrConflict) {
		t.Fatal("a reused key published a different form", err)
	}

	// The link alone finds the form, only in its own tenant and partner.
	if _, err := f.db.GuestRegistrationScope(ctx, f.scope.Tenant, f.scope.Partner, link.Form.ID, secure.Digest([]byte("wrong"))); !errors.Is(err, ErrRegistrationFormNotFound) {
		t.Fatal("a wrong link secret found the form", err)
	}
	digest, _ := secure.ShareSecretDigest(link.Secret)
	if _, err := f.db.GuestRegistrationScope(ctx, secure.NewID(), f.scope.Partner, link.Form.ID, digest); !errors.Is(err, ErrRegistrationFormNotFound) {
		t.Fatal("the form was found from another tenant", err)
	}
	if public, err := view(link); err != nil || public.Label != acme.Label || strings.Join(public.Permissions, ",") != "list,write" || public.GuestSeconds != 2*86400 {
		t.Fatal("public view", public, err)
	}

	// Each invalid request carries exactly one defect.
	ask := GuestRegistrationInput{Name: "Dana Supplier", Email: "dana@supplier.example", Organization: "Supplier Ltd", Message: "We send monthly invoices.\nPlease let us upload them."}
	for name, edit := range map[string]func(*GuestRegistrationInput){
		"empty name":         func(in *GuestRegistrationInput) { in.Name = "" },
		"padded name":        func(in *GuestRegistrationInput) { in.Name = "Dana " },
		"overriding name":    func(in *GuestRegistrationInput) { in.Name = "Dana ‮admin" },
		"decomposed name":    func(in *GuestRegistrationInput) { in.Name = "René" },
		"129 character name": func(in *GuestRegistrationInput) { in.Name = strings.Repeat("a", 129) },
		"no at sign":         func(in *GuestRegistrationInput) { in.Email = "dana" },
		"display name":       func(in *GuestRegistrationInput) { in.Email = "Dana <dana@supplier.example>" },
		"no dot in domain":   func(in *GuestRegistrationInput) { in.Email = "dana@localhost" },
		"padded org":         func(in *GuestRegistrationInput) { in.Organization = "Supplier Ltd " },
		"bell in message":    func(in *GuestRegistrationInput) { in.Message = "ring\a" },
		"long message":       func(in *GuestRegistrationInput) { in.Message = strings.Repeat("m", 2001) },
	} {
		bad := ask
		edit(&bad)
		if _, _, err := submit(link, secure.NewID(), bad); !errors.Is(err, ErrRegistrationInput) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	first, claim, err := submit(link, "ask-dana", ask)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := secure.ShareSecretDigest(claim); !ok || first.Replayed || !first.ExpiresAt.Equal(first.CreatedAt.Add(RegistrationRequestLifetime)) {
		t.Fatal("first request", first, len(claim))
	}
	if again, again2, err := submit(link, "ask-dana", ask); err != nil || !again.Replayed || again2 != "" || again.RequestID != first.RequestID {
		t.Fatal("request replay", again, err)
	}
	altered := ask
	altered.Message = "Something else"
	if _, _, err := submit(link, "ask-dana", altered); !errors.Is(err, ErrConflict) {
		t.Fatal("a reused key sent different details", err)
	}
	second, secondClaim, err := submit(link, "ask-eve", GuestRegistrationInput{Name: "Eve Unknown", Email: "eve@unknown.example"})
	if err != nil {
		t.Fatal(err)
	}
	third, thirdClaim, err := submit(link, "ask-finn", GuestRegistrationInput{Name: "Finn Late", Email: "finn@late.example", Organization: "Late Co"})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = submit(link, "ask-gus", GuestRegistrationInput{Name: "Gus Full", Email: "gus@full.example"}); !errors.Is(err, ErrRegistrationFormFull) {
		t.Fatal("a full form took a fourth request", err)
	}
	if _, err = view(link); !errors.Is(err, ErrRegistrationFormFull) {
		t.Fatal("a full form was shown as open", err)
	}

	// The claim shows its own request and nothing else.
	if s, err := status(first.RequestID, claim); err != nil || s.Status != "pending" || s.Invitation != nil {
		t.Fatal("pending status", s, err)
	}
	if _, err = status(first.RequestID, secondClaim); !errors.Is(err, ErrRegistrationNotFound) {
		t.Fatal("another request's claim showed this one", err)
	}

	// Inviters see their own forms and requests, undecided first; an account
	// manager sees all; anyone else sees none.
	overview := func(s Scope) *GuestRegistrationOverview {
		t.Helper()
		o, err := f.db.GuestRegistrations(ctx, s)
		if err != nil {
			t.Fatal(err)
		}
		return o
	}
	if o := overview(inviter); !o.Inviter || o.Manager || len(o.Forms) != 1 || o.Forms[0].Status != "full" || o.Forms[0].Pending != 3 || len(o.Requests) != 3 ||
		o.Requests[0].Name != "Finn Late" || o.Requests[2].Email != ask.Email || o.Requests[2].Message != ask.Message || o.Requests[2].FormLabel != acme.Label {
		t.Fatalf("inviter overview: %+v", o)
	}
	if o := overview(other); o.Inviter || o.Manager || len(o.Forms) != 0 || len(o.Requests) != 0 {
		t.Fatalf("an unrelated account saw sign-ups: %+v", o)
	}
	if o := overview(f.scope); !o.Manager || len(o.Forms) != 1 || len(o.Requests) != 3 {
		t.Fatalf("manager overview: %+v", o)
	}
	// Attention lists the requests waiting for a decision, soonest to expire
	// first: the inviter's own, or all for an account manager.
	attention := func(s Scope) AttentionSection {
		t.Helper()
		a, err := f.db.Attention(ctx, s, 24*time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		for _, x := range a.Sections {
			if x.Kind == "guest_registration_requests" {
				return x
			}
		}
		t.Fatal("no guest_registration_requests section")
		return AttentionSection{}
	}
	if w := attention(inviter); !w.Visible || len(w.Items) != 3 || w.Items[0].ResourceID != first.RequestID || w.Items[0].Label != ask.Name ||
		w.Items[0].Detail != "waiting_for_decision" || !w.Items[0].At.Equal(first.ExpiresAt) {
		t.Fatalf("inviter attention: %+v", w)
	}
	if w := attention(other); w.Visible || len(w.Items) != 0 {
		t.Fatalf("an unrelated account's attention: %+v", w)
	}
	if w := attention(f.scope); !w.Visible || len(w.Items) != 3 {
		t.Fatalf("manager attention: %+v", w)
	}

	// Only the inviter approves, inviting exactly the person who asked.
	if _, err = f.db.ApproveGuestRegistration(ctx, f.scope, secure.NewID(), first.RequestID, GuestRegistrationApproveInput{InvitationSeconds: 3600}); !errors.Is(err, ErrRegistrationNotInviter) {
		t.Fatal("an account manager approved", err)
	}
	if _, err = f.db.ApproveGuestRegistration(ctx, other, secure.NewID(), first.RequestID, GuestRegistrationApproveInput{InvitationSeconds: 3600}); !errors.Is(err, ErrRegistrationNotFound) {
		t.Fatal("an unrelated account saw the request", err)
	}
	if _, err = f.db.ApproveGuestRegistration(ctx, inviter, secure.NewID(), first.RequestID, GuestRegistrationApproveInput{InvitationSeconds: 3 * 86400}); !errors.Is(err, ErrRegistrationInput) {
		t.Fatal("an invitation outlived its guest", err)
	}
	approval, err := f.db.ApproveGuestRegistration(ctx, inviter, "approve-dana", first.RequestID, GuestRegistrationApproveInput{InvitationSeconds: 86400})
	if err != nil {
		t.Fatal(err)
	}
	if approval.Replayed || approval.Passcode == "" || approval.Request.Status != "approved" || approval.Request.DecidedBy == nil || *approval.Request.DecidedBy != inviterID ||
		approval.Request.DecidedAt == nil || approval.Request.GuestID == nil || *approval.Request.GuestID != approval.Guest.ID ||
		approval.Guest.Label != ask.Name || approval.Guest.Root != "/clients/acme" || strings.Join(approval.Guest.Permissions, ",") != "list,write" ||
		!approval.Guest.ExpiresAt.Equal(approval.Guest.CreatedAt.Add(48*time.Hour)) || approval.Invitation.Status != "pending" || approval.Invitation.Purpose != "invite" {
		t.Fatalf("approval: %+v", approval)
	}
	if again, err := f.db.ApproveGuestRegistration(ctx, inviter, "approve-dana", first.RequestID, GuestRegistrationApproveInput{InvitationSeconds: 86400}); err != nil ||
		!again.Replayed || again.Passcode != "" || again.Guest.ID != approval.Guest.ID || again.Invitation.ID != approval.Invitation.ID {
		t.Fatal("approval replay", again, err)
	}
	if _, err = f.db.ApproveGuestRegistration(ctx, inviter, secure.NewID(), first.RequestID, GuestRegistrationApproveInput{InvitationSeconds: 86400}); !errors.Is(err, ErrRegistrationDecided) {
		t.Fatal("a request was approved twice", err)
	}
	if s, err := status(first.RequestID, claim); err != nil || s.Status != "approved" || s.Invitation == nil || s.Invitation.ID != approval.Invitation.ID || s.Invitation.Status != "pending" {
		t.Fatal("approved status", s, err)
	}

	// The claim is the invitation's link: with the passcode it redeems a
	// credential that signs in to exactly the form's folder.
	claimDigest, _ := secure.ShareSecretDigest(claim)
	if _, _, err = f.db.RedeemGuestInvitation(ctx, f.scope.Tenant, f.scope.Partner, approval.Invitation.ID, claimDigest, "00000-00000"); !errors.Is(err, ErrInvitationPasscode) {
		t.Fatal("a wrong passcode redeemed", err)
	}
	redeemed, credential, err := f.db.RedeemGuestInvitation(ctx, f.scope.Tenant, f.scope.Partner, approval.Invitation.ID, claimDigest, approval.Passcode)
	if err != nil {
		t.Fatal(err)
	}
	guestScope := Scope{Tenant: f.scope.Tenant, Partner: f.scope.Partner, TokenHash: secure.Digest(credential.Bytes)}
	credential.Close()
	if redeemed.AccountID != approval.Guest.ID || redeemed.Root != "/clients/acme" || redeemed.Label != ask.Name {
		t.Fatalf("redemption: %+v", redeemed)
	}
	if tx, err := f.db.Begin(ctx, guestScope); err != nil || tx.Actor != approval.Guest.ID || tx.Root != "/clients/acme" || tx.Has("read") || !tx.Has("write") {
		t.Fatal("the new guest's sign-in", err)
	} else {
		tx.Tx.Rollback(ctx)
	}
	if s, err := status(first.RequestID, claim); err != nil || s.Invitation == nil || s.Invitation.Status != "redeemed" {
		t.Fatal("redeemed status", s, err)
	}

	// An account manager declines; a declined request is final.
	if _, err = f.db.DeclineGuestRegistration(ctx, other, secure.NewID(), second.RequestID); !errors.Is(err, ErrRegistrationNotFound) {
		t.Fatal("an unrelated account declined", err)
	}
	declined, err := f.db.DeclineGuestRegistration(ctx, f.scope, "decline-eve", second.RequestID)
	if err != nil || declined.Request.Status != "declined" || declined.Request.DecidedBy == nil || *declined.Request.DecidedBy != managerID || declined.Request.GuestID != nil {
		t.Fatal("decline", declined, err)
	}
	if again, err := f.db.DeclineGuestRegistration(ctx, f.scope, "decline-eve", second.RequestID); err != nil || !again.Replayed {
		t.Fatal("decline replay", again, err)
	}
	if _, err = f.db.DeclineGuestRegistration(ctx, inviter, secure.NewID(), second.RequestID); !errors.Is(err, ErrRegistrationDecided) {
		t.Fatal("a request was declined twice", err)
	}
	if _, err = f.db.ApproveGuestRegistration(ctx, inviter, secure.NewID(), second.RequestID, GuestRegistrationApproveInput{InvitationSeconds: 3600}); !errors.Is(err, ErrRegistrationDecided) {
		t.Fatal("a declined request was approved", err)
	}
	if s, err := status(second.RequestID, secondClaim); err != nil || s.Status != "declined" || s.Invitation != nil {
		t.Fatal("declined status", s, err)
	}

	// A request left undecided for seven days expires: it can no longer be
	// approved, only declined.
	admin, err := connect(ctx, f.adminPath)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	if _, err = admin.Exec(ctx, `BEGIN;ALTER TABLE guest_registration_requests DISABLE TRIGGER guest_registration_request_guard;UPDATE guest_registration_requests SET created_at=created_at-interval '8 days',expires_at=expires_at-interval '8 days' WHERE request_id='`+third.RequestID+`';ALTER TABLE guest_registration_requests ENABLE TRIGGER guest_registration_request_guard;COMMIT`); err != nil {
		t.Fatal(err)
	}
	if _, err = f.db.ApproveGuestRegistration(ctx, inviter, secure.NewID(), third.RequestID, GuestRegistrationApproveInput{InvitationSeconds: 3600}); !errors.Is(err, ErrRegistrationExpired) {
		t.Fatal("an expired request was approved", err)
	}
	if s, err := status(third.RequestID, thirdClaim); err != nil || s.Status != "expired" {
		t.Fatal("expired status", s, err)
	}
	if d, err := f.db.DeclineGuestRegistration(ctx, inviter, secure.NewID(), third.RequestID); err != nil || d.Request.Status != "declined" {
		t.Fatal("declining an expired request", d, err)
	}
	if w := attention(inviter); !w.Visible || len(w.Items) != 0 {
		t.Fatalf("decided or expired requests still wait in attention: %+v", w)
	}

	// The proof of work stiffens with use: eight requests accepted in ten
	// minutes raise the form's difficulty from 16 to 17 bits, a new request
	// with a 16-bit proof is refused, one with 17 is taken, and a replay of
	// an accepted request is never refused for the price it paid then.
	busy := GuestRegistrationFormInput{Label: "Busy desk", Root: "/clients/acme", Permissions: []string{"read", "list"}, GuestSeconds: 86400, ExpiresInSeconds: 86400, MaxRequests: 20}
	busyLink, err := f.db.PublishGuestRegistrationForm(ctx, inviter, "publish-busy", busy)
	if err != nil {
		t.Fatal(err)
	}
	if v, err := view(busyLink); err != nil || v.ProofBits != MinSignupProofBits {
		t.Fatalf("a quiet form's difficulty: %+v %v", v, err)
	}
	for i := 0; i < 8; i++ {
		if _, _, err = submitWith(busyLink, fmt.Sprintf("busy-%d", i), GuestRegistrationInput{Name: fmt.Sprintf("Reader %d", i), Email: "reader@busy.example"}, MinSignupProofBits); err != nil {
			t.Fatal("a request at the starting difficulty", i, err)
		}
	}
	if v, err := view(busyLink); err != nil || v.ProofBits != MinSignupProofBits+1 {
		t.Fatalf("the difficulty after eight requests: %+v %v", v, err)
	}
	if _, _, err = submitWith(busyLink, "busy-weak", GuestRegistrationInput{Name: "Weak", Email: "weak@busy.example"}, MinSignupProofBits); !errors.Is(err, ErrRegistrationProofWeak) {
		t.Fatal("a 16-bit proof under load", err)
	}
	if replay, _, err := submitWith(busyLink, "busy-0", GuestRegistrationInput{Name: "Reader 0", Email: "reader@busy.example"}, MinSignupProofBits); err != nil || !replay.Replayed {
		t.Fatal("a replay was refused for its proof", err)
	}
	if _, _, err = submitWith(busyLink, "busy-strong", GuestRegistrationInput{Name: "Strong", Email: "strong@busy.example"}, MinSignupProofBits+1); err != nil {
		t.Fatal("a 17-bit proof under load", err)
	}
	for bits, recent := range map[int]int{16: 7, 17: 15, 18: 16, 21: 255, 22: 256} {
		if got := SignupProofBits(recent); got != bits {
			t.Errorf("SignupProofBits(%d) = %d, want %d", recent, got, bits)
		}
	}
	if got := SignupProofBits(1 << 30); got != MaxSignupProofBits {
		t.Errorf("the difficulty is not capped: %d", got)
	}

	// Closing stops new requests but leaves taken ones decidable.
	beta := GuestRegistrationFormInput{Label: "Beta readers", Root: "/clients/beta", Permissions: []string{"read", "list"}, GuestSeconds: 86400, ExpiresInSeconds: 86400, MaxRequests: 10}
	betaLink, err := f.db.PublishGuestRegistrationForm(ctx, inviter, "publish-beta", beta)
	if err != nil {
		t.Fatal(err)
	}
	waiting, _, err := submit(betaLink, "ask-hal", GuestRegistrationInput{Name: "Hal Reader", Email: "hal@reader.example"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.db.CloseGuestRegistrationForm(ctx, other, secure.NewID(), betaLink.Form.ID); !errors.Is(err, ErrRegistrationFormNotFound) {
		t.Fatal("an unrelated account closed the form", err)
	}
	closed, err := f.db.CloseGuestRegistrationForm(ctx, inviter, "close-beta", betaLink.Form.ID)
	if err != nil || closed.Form.Status != "closed" || closed.Form.Requests != 1 {
		t.Fatal("close", closed, err)
	}
	if again, err := f.db.CloseGuestRegistrationForm(ctx, inviter, "close-beta", betaLink.Form.ID); err != nil || !again.Replayed {
		t.Fatal("close replay", again, err)
	}
	if _, err = f.db.CloseGuestRegistrationForm(ctx, f.scope, secure.NewID(), betaLink.Form.ID); !errors.Is(err, ErrRegistrationFormClosed) {
		t.Fatal("a closed form closed again", err)
	}
	if _, err = view(betaLink); !errors.Is(err, ErrRegistrationFormClosed) {
		t.Fatal("a closed form was shown", err)
	}
	if _, _, err = submit(betaLink, "ask-ivy", GuestRegistrationInput{Name: "Ivy Late", Email: "ivy@late.example"}); !errors.Is(err, ErrRegistrationFormClosed) {
		t.Fatal("a closed form took a request", err)
	}
	if a, err := f.db.ApproveGuestRegistration(ctx, inviter, secure.NewID(), waiting.RequestID, GuestRegistrationApproveInput{InvitationSeconds: 3600}); err != nil || a.Guest.Root != "/clients/beta" {
		t.Fatal("approving a request taken before the form closed", a, err)
	}

	// A form stops when the inviter's authority changes: the link finds no
	// credential carrying the recorded authority revision.
	later, err := f.db.PublishGuestRegistrationForm(ctx, inviter, "publish-later", beta)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.db.ChangeAccount(ctx, f.scope, secure.NewID(), AccountCommand{Operation: "update", ID: inviterID, ExpectedRevision: revisions[inviterID],
		Policy: &AccountPolicy{Label: "inviter", Root: "/", Permissions: []string{"read", "write", "list", "manage_paths"}}}); err != nil {
		t.Fatal(err)
	}
	revisions[inviterID]++
	if _, _, err = submit(later, "ask-jo", GuestRegistrationInput{Name: "Jo After", Email: "jo@after.example"}); !errors.Is(err, ErrRegistrationUnavailable) {
		t.Fatal("a form outlived its inviter's authority", err)
	}
	statuses := func() map[string]string {
		out := map[string]string{}
		for _, x := range overview(inviter).Forms {
			out[x.ID] = x.Status
		}
		return out
	}
	// The first form is also full; a closed, expired or full form says so
	// before saying its inviter's authority changed.
	if s := statuses(); s[later.Form.ID] != "unavailable" || s[link.Form.ID] != "full" || s[betaLink.Form.ID] != "closed" {
		t.Fatalf("statuses after an authority change: %v", s)
	}
	// A form published under the new authority works until the delegation
	// is withdrawn, and again once it is granted again.
	current, err := f.db.PublishGuestRegistrationForm(ctx, inviter, "publish-current", beta)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = submit(current, "ask-kim", GuestRegistrationInput{Name: "Kim Now", Email: "kim@now.example"}); err != nil {
		t.Fatal(err)
	}
	if _, err = f.db.WithdrawGuestDelegation(ctx, f.scope, secure.NewID(), inviterID); err != nil {
		t.Fatal(err)
	}
	if _, _, err = submit(current, "ask-lee", GuestRegistrationInput{Name: "Lee Withdrawn", Email: "lee@withdrawn.example"}); !errors.Is(err, ErrRegistrationUnavailable) {
		t.Fatal("a form outlived its delegation", err)
	}
	if _, err = view(current); !errors.Is(err, ErrRegistrationUnavailable) {
		t.Fatal("a form without a delegation was shown", err)
	}
	if _, err = f.db.SetGuestDelegation(ctx, f.scope, secure.NewID(), grant); err != nil {
		t.Fatal(err)
	}
	if _, _, err = submit(current, "ask-lee", GuestRegistrationInput{Name: "Lee Withdrawn", Email: "lee@withdrawn.example"}); err != nil {
		t.Fatal("a form did not resume with its delegation", err)
	}

	// At most 20 open forms per inviter; unavailable and full forms still
	// count until closed or expired.
	open := 0
	for _, x := range overview(inviter).Forms {
		if x.State == "open" && x.Status != "expired" {
			open++
		}
	}
	for i := open; i < RegistrationMaxOpenForms; i++ {
		if _, err = f.db.PublishGuestRegistrationForm(ctx, inviter, secure.NewID(), beta); err != nil {
			t.Fatal(i, err)
		}
	}
	if _, err = f.db.PublishGuestRegistrationForm(ctx, inviter, secure.NewID(), beta); !errors.Is(err, ErrRegistrationFormLimit) {
		t.Fatal("a 21st open form was published", err)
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
	if _, err = f.db.CloseGuestRegistrationForm(ctx, inviter, secure.NewID(), later.Form.ID); err != nil {
		t.Fatal(err)
	}
	rawForm := func(edit func(*GuestRegistrationForm), proof bool) func(tx *Transaction) error {
		return func(tx *Transaction) error {
			now, err := tx.DatabaseTime(ctx)
			if err != nil {
				return err
			}
			now = now.UTC().Truncate(time.Microsecond)
			g := GuestRegistrationForm{ID: secure.NewID(), InviterID: tx.Actor, Label: "forged", Root: "/clients/acme", Permissions: []string{"list"}, GuestSeconds: 3600,
				CreatedAt: now, ExpiresAt: now.Add(2 * time.Hour), MaxRequests: 1, State: "open", Revision: 1, LastOperation: "publish"}
			edit(&g)
			event := secure.NewID()
			if proof {
				if event, err = tx.Append(ctx, "GuestRegistrationFormChanged", g.ID, registrationFormPayload(g)); err != nil {
					return err
				}
			}
			_, err = tx.Tx.Exec(ctx, `INSERT INTO guest_registration_forms(tenant_id,partner_id,form_id,inviter_id,authority_revision,label,namespace_root,permissions,guest_seconds,secret_hash,created_at,expires_at,max_requests,requests,state,operation,revision,changed_event_id)
				VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18)`,
				f.scope.Tenant, f.scope.Partner, g.ID, g.InviterID, tx.AuthorityRevision, g.Label, g.Root, g.Permissions, g.GuestSeconds, secure.Digest([]byte(g.ID)),
				g.CreatedAt, g.ExpiresAt, g.MaxRequests, g.Requests, g.State, g.LastOperation, g.Revision, event)
			return err
		}
	}
	accepted("an exact form", attempt(inviter, rawForm(func(*GuestRegistrationForm) {}, true)))
	refused("a form without its event", "23514", attempt(inviter, rawForm(func(*GuestRegistrationForm) {}, false)))
	refused("a form outside the delegation", "42501", attempt(inviter, rawForm(func(g *GuestRegistrationForm) { g.Root = "/internal" }, true)))
	refused("a form starting with requests", "42501", attempt(inviter, rawForm(func(g *GuestRegistrationForm) { g.Requests = 1 }, true)))
	refused("a form for another inviter", "42501", attempt(other, rawForm(func(g *GuestRegistrationForm) { g.InviterID = inviterID }, true)))
	refused("a form by an inviter without a delegation", "42501", attempt(other, rawForm(func(*GuestRegistrationForm) {}, true)))
	changeForm := func(id string, edit func(*GuestRegistrationForm)) func(tx *Transaction) error {
		return func(tx *Transaction) error {
			g, err := tx.visibleRegistrationForm(ctx, id, true)
			if err != nil {
				return err
			}
			g.Revision++
			edit(g)
			event, err := tx.Append(ctx, "GuestRegistrationFormChanged", g.ID, registrationFormPayload(*g))
			if err != nil {
				return err
			}
			_, err = tx.Tx.Exec(ctx, `UPDATE guest_registration_forms SET requests=$2,state=$3,operation=$4,revision=$5,changed_event_id=$6 WHERE form_id=$1`,
				g.ID, g.Requests, g.State, g.LastOperation, g.Revision, event)
			return err
		}
	}
	accepted("closing a form", attempt(inviter, changeForm(current.Form.ID, func(g *GuestRegistrationForm) { g.State, g.LastOperation = "closed", "close" })))
	// The runtime role cannot write a form's terms or a person's details at
	// all: only counts, states and decisions are updatable columns.
	refused("relabelling a form", "42501", attempt(inviter, func(tx *Transaction) error {
		_, err := tx.Tx.Exec(ctx, `UPDATE guest_registration_forms SET label='renamed' WHERE form_id=$1`, current.Form.ID)
		return err
	}))
	refused("counting a request without its event", "23514", attempt(inviter, changeForm(current.Form.ID, func(g *GuestRegistrationForm) {
		g.Requests, g.LastOperation = g.Requests+1, "request"
	})))
	refused("reopening a closed form", "23514", attempt(inviter, changeForm(later.Form.ID, func(g *GuestRegistrationForm) {
		g.State, g.LastOperation = "open", "publish"
	})))
	refused("a request that skips its form", "42501", attempt(inviter, func(tx *Transaction) error {
		now, err := tx.DatabaseTime(ctx)
		if err != nil {
			return err
		}
		now = now.UTC().Truncate(time.Microsecond)
		r := GuestRegistrationRequest{ID: secure.NewID(), FormID: current.Form.ID, InviterID: inviterID, Ordinal: 3, Name: "Forged", Email: "forged@x.example",
			CreatedAt: now, ExpiresAt: now.Add(RegistrationRequestLifetime), State: "pending", Revision: 1}
		event, err := tx.Append(ctx, "GuestRegistrationRequestChanged", r.ID, registrationRequestPayload(r, "submit"))
		if err != nil {
			return err
		}
		_, err = tx.Tx.Exec(ctx, `INSERT INTO guest_registration_requests(tenant_id,partner_id,request_id,form_id,inviter_id,ordinal,request_hash,name,email,organization,message,claim_hash,created_at,expires_at,state,operation,revision,changed_event_id)
			VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,'','',$10,$11,$12,'pending','submit',1,$13)`,
			f.scope.Tenant, f.scope.Partner, r.ID, r.FormID, inviterID, r.Ordinal, secure.Digest([]byte("forged-key")), r.Name, r.Email, secure.Digest([]byte("forged-claim")), r.CreatedAt, r.ExpiresAt, event)
		return err
	}))
	var pending GuestRegistrationRequest
	for _, r := range overview(inviter).Requests {
		if r.Status == "pending" {
			pending = r
			break
		}
	}
	if pending.ID == "" {
		t.Fatal("no pending request left for the forgery checks")
	}
	approveRaw := func(guest string) func(tx *Transaction) error {
		return func(tx *Transaction) error {
			r, err := tx.visibleRegistrationRequest(ctx, pending.ID, true)
			if err != nil {
				return err
			}
			var invitation string
			if err = tx.Tx.QueryRow(ctx, `SELECT invitation_id::text FROM guest_invitations WHERE guest_id=$1 ORDER BY created_at LIMIT 1`, guest).Scan(&invitation); err != nil {
				return err
			}
			actor := tx.Actor
			r.State, r.Revision, r.DecidedBy, r.GuestID, r.InvitationID = "approved", r.Revision+1, &actor, &guest, &invitation
			event, err := tx.Append(ctx, "GuestRegistrationRequestChanged", r.ID, registrationRequestPayload(*r, "approve"))
			if err != nil {
				return err
			}
			_, err = tx.Tx.Exec(ctx, `UPDATE guest_registration_requests SET state='approved',operation='approve',decided_by=$2,guest_id=$3,invitation_id=$4,revision=$5,changed_event_id=$6 WHERE request_id=$1`,
				r.ID, actor, guest, invitation, r.Revision, event)
			return err
		}
	}
	refused("approving with someone else's guest", "42501", attempt(inviter, approveRaw(approval.Guest.ID)))
	declineRaw := func(tx *Transaction) error {
		r, err := tx.visibleRegistrationRequest(ctx, pending.ID, true)
		if err != nil {
			return err
		}
		actor := tx.Actor
		r.State, r.Revision, r.DecidedBy = "declined", r.Revision+1, &actor
		event, err := tx.Append(ctx, "GuestRegistrationRequestChanged", r.ID, registrationRequestPayload(*r, "decline"))
		if err != nil {
			return err
		}
		_, err = tx.Tx.Exec(ctx, `UPDATE guest_registration_requests SET state='declined',operation='decline',decided_by=$2,revision=$3,changed_event_id=$4 WHERE request_id=$1`, r.ID, actor, r.Revision, event)
		return err
	}
	accepted("declining exactly", attempt(inviter, declineRaw))
	refused("declining with another decider recorded", "23514", attempt(inviter, func(tx *Transaction) error {
		r, err := tx.visibleRegistrationRequest(ctx, pending.ID, true)
		if err != nil {
			return err
		}
		r.State, r.Revision, r.DecidedBy = "declined", r.Revision+1, &otherID
		event, err := tx.Append(ctx, "GuestRegistrationRequestChanged", r.ID, registrationRequestPayload(*r, "decline"))
		if err != nil {
			return err
		}
		_, err = tx.Tx.Exec(ctx, `UPDATE guest_registration_requests SET state='declined',operation='decline',decided_by=$2,revision=$3,changed_event_id=$4 WHERE request_id=$1`, r.ID, otherID, r.Revision, event)
		return err
	}))
	refused("rewriting what a person typed", "42501", attempt(inviter, func(tx *Transaction) error {
		_, err := tx.Tx.Exec(ctx, `UPDATE guest_registration_requests SET email='attacker@evil.example',revision=revision+1 WHERE request_id=$1`, pending.ID)
		return err
	}))
	refused("deleting a request", "42501", attempt(inviter, func(tx *Transaction) error {
		_, err := tx.Tx.Exec(ctx, `DELETE FROM guest_registration_requests WHERE request_id=$1`, pending.ID)
		return err
	}))
	if err := attempt(other, func(tx *Transaction) error {
		tag, err := tx.Tx.Exec(ctx, `UPDATE guest_registration_requests SET state='declined' WHERE request_id=$1`, pending.ID)
		if err == nil && tag.RowsAffected() != 0 {
			t.Fatal("an unrelated account reached another inviter's request")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}

	// Events carry a digest of what was typed, never the words themselves.
	var leaked int
	if err = admin.QueryRow(ctx, `SELECT count(*) FROM events WHERE tenant_id=$1 AND kind LIKE 'GuestRegistration%' AND (payload::text LIKE '%supplier.example%' OR payload::text LIKE '%monthly invoices%')`, f.scope.Tenant).Scan(&leaked); err != nil || leaked != 0 {
		t.Fatal("an event held typed details", leaked, err)
	}
}
