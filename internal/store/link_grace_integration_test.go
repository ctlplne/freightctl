//go:build integration

package store

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// person is an account that signs in through an identity provider: every
// sign-in renews its credential.
type person struct {
	t        *testing.T
	f        *browserFixture
	admin    *pgxpool.Pool
	id       string
	policy   AccountPolicy
	revision int64
	scope    Scope
}

func newPerson(t *testing.T, f *browserFixture, admin *pgxpool.Pool, label string, permissions ...string) *person {
	t.Helper()
	p := &person{t: t, f: f, admin: admin, id: secure.NewID(), policy: AccountPolicy{Label: label, Root: "/", Permissions: permissions}, revision: 1}
	expires := time.Now().Add(15 * time.Minute).UTC().Truncate(time.Second)
	p.policy.ExpiresAt = &expires
	p.scope = Scope{Tenant: f.scope.Tenant, Partner: f.scope.Partner, TokenHash: secure.Digest([]byte(secure.NewID()))}
	p.change(AccountCommand{Operation: "create", CredentialHash: p.scope.TokenHash, Policy: &p.policy, Renewable: true})
	p.revision = 1
	return p
}

func (p *person) change(c AccountCommand) {
	p.t.Helper()
	c.ID = p.id
	if c.Operation != "create" {
		c.ExpectedRevision = p.revision
	}
	r, err := p.f.db.ChangeAccount(p.f.ctx, p.f.scope, secure.NewID(), c)
	if err != nil {
		p.t.Fatal(c.Operation, err)
	}
	p.revision = r.Account.Revision
}

// signIn is what a sign-in with unchanged groups does.
func (p *person) signIn() {
	p.t.Helper()
	expires := time.Now().Add(15 * time.Minute).UTC().Truncate(time.Second)
	p.policy.ExpiresAt = &expires
	p.scope.TokenHash = secure.Digest([]byte(secure.NewID()))
	p.change(AccountCommand{Operation: "renew", CredentialHash: p.scope.TokenHash, Policy: &p.policy})
}

// passed lets time pass since the latest sign-in: the credential, good for 15
// minutes, has run out. The clock cannot be moved, so the row is, by the
// database's superuser and without its triggers.
func (p *person) passed(ago time.Duration) {
	p.t.Helper()
	tx, err := p.admin.Begin(p.f.ctx)
	if err != nil {
		p.t.Fatal(err)
	}
	defer tx.Rollback(p.f.ctx)
	if _, err = tx.Exec(p.f.ctx, `SET LOCAL session_replication_role=replica`); err != nil {
		p.t.Fatal(err)
	}
	tag, err := tx.Exec(p.f.ctx, `UPDATE credentials SET signed_in_at=clock_timestamp()-$2::interval,expires_at=clock_timestamp()-$2::interval+interval '15 minutes' WHERE actor_id=$1 AND signed_in_at IS NOT NULL`, p.id, ago)
	if err != nil || tag.RowsAffected() != 1 {
		p.t.Fatal("no sign-in to move", err)
	}
	if err = tx.Commit(p.f.ctx); err != nil {
		p.t.Fatal(err)
	}
}

func setGrace(t *testing.T, f *browserFixture, days int) {
	t.Helper()
	r, err := f.db.LinkGrace(f.ctx, f.scope)
	if err != nil {
		t.Fatal(err)
	}
	c := LinkGraceCommand{ExpectedRevision: r.Revision}
	if days > 0 {
		c.GraceDays = &days
	}
	if _, err = f.db.SetLinkGrace(f.ctx, f.scope, c); err != nil {
		t.Fatal(err)
	}
}

// A person who signs in through an identity provider hands out one of
// everything. Without a rule all of it stops at their next sign-in, as it
// always has. With one it lives on until so many days after their latest
// sign-in, and ends at once with everything freightctl knows of: a changed
// policy, a rotated credential, a revoked account.
func TestLinksOutlastTheirCreatorsSignInByTheRule(t *testing.T) {
	f := newBrowserFixture(t)
	ctx := f.ctx
	admin, err := connect(ctx, f.adminPath)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	for _, dir := range []string{"/clients", "/clients/acme"} {
		tx, err := f.db.Begin(ctx, f.scope)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Tx.Rollback(ctx)
		if _, err = tx.ApplyPathCommand(ctx, secure.NewID(), PathCommand{Operation: "mkdir", Path: dir}, 1000); err != nil {
			t.Fatal(err)
		}
		if err = tx.Tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
	approver := secure.NewID()
	approverScope := Scope{Tenant: f.scope.Tenant, Partner: f.scope.Partner, TokenHash: secure.Digest([]byte("grace-approver"))}
	if _, err = f.db.ChangeAccount(ctx, f.scope, secure.NewID(), AccountCommand{Operation: "create", ID: approver, CredentialHash: approverScope.TokenHash,
		Policy: &AccountPolicy{Label: "approver", Root: "/", Permissions: []string{"read", "list", "inspect", "workflow_approve"}}}); err != nil {
		t.Fatal(err)
	}

	// handOut makes a person and one of everything a person hands out, and
	// says which of it works.
	type works map[string]bool
	all := works{"share": true, "package": true, "invitation": true, "guest": true, "sign-up form": true}
	none := works{"share": false, "package": false, "invitation": false, "guest": false, "sign-up form": false}
	handOut := func(label string) (*person, func() works) {
		t.Helper()
		p := newPerson(t, f, admin, label, "read", "write", "list", "deliver")
		tx, err := f.db.Begin(ctx, p.scope)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Tx.Rollback(ctx)
		content := "manifest of " + label
		file := &File{ID: secure.NewID(), Size: int64(len(content)), SHA256: secure.Digest([]byte(content)), Policy: "integrity-only-v1"}
		if err = tx.Accept(ctx, secure.NewID(), Meaning(file.Size, file.SHA256), file); err != nil {
			t.Fatal(err)
		}
		if _, err = tx.ApplyPathCommand(ctx, secure.NewID(), PathCommand{Operation: "publish", Path: "/" + file.ID, FileID: file.ID}, 1000); err != nil {
			t.Fatal(err)
		}
		if err = tx.Tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		if _, err = f.db.SetGuestDelegation(ctx, f.scope, secure.NewID(), GuestDelegationInput{InviterID: p.id, Folders: []string{"/clients/acme"}, Permissions: []string{"read", "list"}, MaxDays: 30, MaxGuests: 9}); err != nil {
			t.Fatal(err)
		}
		digest := func(secret string) string {
			t.Helper()
			d, ok := secure.ShareSecretDigest(secret)
			if !ok {
				t.Fatal("not a link secret")
			}
			return d
		}
		share, err := f.db.CreateShare(ctx, p.scope, secure.NewID(), ShareInput{FileID: file.ID, FileName: "manifest.csv", Recipient: "Acme", ExpiresInSeconds: 86400, MaxDownloads: 20})
		if err != nil {
			t.Fatal(err)
		}
		pack, err := f.db.CreatePackage(ctx, p.scope, secure.NewID(), PackageInput{Recipient: "Acme", ReviewerID: approver, ExpiresInSeconds: 86400, MaxDownloads: 20, Files: []PackageFile{{FileID: file.ID, FileName: "manifest.csv"}}})
		if err != nil {
			t.Fatal(err)
		}
		if _, err = f.db.DecidePackage(ctx, approverScope, secure.NewID(), pack.Package.ID, true, PackageDecision{ManifestSHA256: pack.Package.ManifestSHA256}); err != nil {
			t.Fatal(err)
		}
		guest := GuestInput{Label: "guest of " + label, Root: "/clients/acme", Permissions: []string{"read", "list"}, ExpiresInSeconds: 20 * 86400, InvitationSeconds: 86400}
		invited := func(purpose string) (*GuestIssue, error) {
			g := guest
			g.Label += " " + purpose
			return f.db.InviteGuest(ctx, p.scope, secure.NewID(), g)
		}
		first, err := invited("active")
		if err != nil {
			t.Fatal(err)
		}
		_, credential, err := f.db.RedeemGuestInvitation(ctx, f.scope.Tenant, f.scope.Partner, first.Invitation.ID, digest(first.Secret), first.Passcode)
		if err != nil {
			t.Fatal(err)
		}
		active := Scope{Tenant: f.scope.Tenant, Partner: f.scope.Partner, TokenHash: secure.Digest(credential.Bytes)}
		credential.Close()
		pending, err := invited("pending")
		if err != nil {
			t.Fatal(err)
		}
		sheet, err := f.db.PublishGuestRegistrationForm(ctx, p.scope, secure.NewID(), GuestRegistrationFormInput{Label: "sheet of " + label, Root: "/clients/acme", Permissions: []string{"read", "list"},
			GuestSeconds: 86400, ExpiresInSeconds: 20 * 86400, MaxRequests: 9})
		if err != nil {
			t.Fatal(err)
		}
		begin := func(s Scope, err error) (*Transaction, error) {
			if err != nil {
				return nil, err
			}
			return f.db.Begin(ctx, s)
		}
		// Each question does what the holder of the link does and takes it
		// back, except that the invitation is only redeemed once it is known
		// to be refused or wanted (redeemed below).
		question := map[string]func() error{
			"share": func() error {
				tx, err := begin(f.db.ShareScope(ctx, f.scope.Tenant, f.scope.Partner, share.Share.ID, digest(share.Secret)))
				if err != nil {
					return err
				}
				defer tx.Tx.Rollback(ctx)
				_, _, err = tx.AdmitShareRetrieval(ctx, share.Share.ID, share.Passcode)
				return err
			},
			"package": func() error {
				tx, err := begin(f.db.PackageScope(ctx, f.scope.Tenant, f.scope.Partner, pack.Package.ID, digest(pack.Secret)))
				if err != nil {
					return err
				}
				defer tx.Tx.Rollback(ctx)
				_, _, _, err = tx.AdmitPackage(ctx, pack.Package.ID, pack.Passcode, 1)
				return err
			},
			"invitation": func() error {
				tx, err := begin(f.db.GuestInvitationScope(ctx, f.scope.Tenant, f.scope.Partner, pending.Invitation.ID, digest(pending.Secret)))
				if err != nil {
					return err
				}
				tx.Tx.Rollback(ctx)
				return nil
			},
			"guest": func() error { return beginAndEnd(ctx, f.db, active) },
			"sign-up form": func() error {
				tx, err := begin(f.db.GuestRegistrationScope(ctx, f.scope.Tenant, f.scope.Partner, sheet.Form.ID, digest(sheet.Secret)))
				if err != nil {
					return err
				}
				defer tx.Tx.Rollback(ctx)
				form, err := tx.PublicGuestRegistrationForm(ctx, sheet.Form.ID)
				if err != nil {
					return err
				}
				// The database checks the inviter once more when a request is
				// written.
				_, claim, err := tx.SubmitGuestRegistration(ctx, form.ID, secure.NewID(), GuestRegistrationInput{Name: "Ana Diaz", Email: "ana@acme.example"}, MaxSignupProofBits)
				if err == nil {
					claim.Close()
				}
				return err
			},
		}
		return p, func() works {
			t.Helper()
			answer := works{}
			for name, ask := range question {
				err := ask()
				if err != nil && !errors.Is(err, ErrUnauthorized) && !errors.Is(err, ErrRegistrationUnavailable) {
					t.Fatal(name, err)
				}
				answer[name] = err == nil
			}
			return answer
		}
	}
	expect := func(when string, ask func() works, want works) {
		t.Helper()
		for name, ok := range ask() {
			if ok != want[name] {
				t.Errorf("%s: the %s works: %v, want %v", when, name, ok, want[name])
			}
		}
	}

	ana, ask := handOut("ana")
	expect("just made", ask, all)
	// A guest and a sign-up form have always followed the person's present
	// credential; the others the one they were made with.
	ana.signIn()
	expect("after another sign-in, no rule", ask, works{"guest": true, "sign-up form": true})
	ana.passed(time.Hour)
	expect("after the sign-in ran out, no rule", ask, none)

	setGrace(t, f, 2)
	expect("after the sign-in ran out, two days", ask, all)
	ana.passed(47 * time.Hour)
	expect("47 hours after the sign-in, two days", ask, all)
	ana.passed(49 * time.Hour)
	expect("49 hours after the sign-in, two days", ask, none)
	setGrace(t, f, 3)
	expect("49 hours after the sign-in, three days", ask, all)
	setGrace(t, f, 0)
	expect("rule turned off", ask, none)
	setGrace(t, f, 2)
	ana.signIn()
	expect("back within the rule", ask, all)
	ana.passed(time.Hour)
	// The rule covers what was handed out, never the person's own sign-in.
	if err = beginAndEnd(ctx, f.db, ana.scope); !errors.Is(err, ErrUnauthorized) {
		t.Fatal("the rule kept a person signed in", err)
	}

	// What freightctl does know ends everything at once.
	ends := map[string]func(p *person){
		"rotated": func(p *person) {
			p.change(AccountCommand{Operation: "rotate", CredentialHash: secure.Digest([]byte(secure.NewID()))})
		},
		"revoked": func(p *person) { p.change(AccountCommand{Operation: "revoke"}) },
	}
	for name, end := range ends {
		p, ask := handOut(name)
		p.signIn()
		p.passed(time.Hour)
		expect("before "+name, ask, all)
		end(p)
		expect(name, ask, none)
		if a, err := f.db.Account(ctx, f.scope, p.id); err != nil || a.SignedInAt != nil {
			t.Error(name, "account still counts as signed in", err)
		}
	}
	// A changed policy ends the links, which were made under the old one. The
	// guests and the person's sign-up form ask what the person may do now.
	p, ask := handOut("changed")
	p.passed(time.Hour)
	policy := p.policy
	expires := time.Now().Add(10 * time.Minute).UTC().Truncate(time.Second)
	policy.ExpiresAt, policy.Permissions = &expires, []string{"deliver", "inspect", "list", "read", "write"}
	p.change(AccountCommand{Operation: "update", Policy: &policy})
	expect("changed", ask, works{"guest": true})
	p.policy = policy
	if a, err := f.db.Account(ctx, f.scope, p.id); err != nil || a.SignedInAt != nil {
		t.Error("a policy change counts as a sign-in", err)
	}

	// The invitation is really redeemed under the rule, by a guest who then
	// signs in.
	q, _ := handOut("redeems")
	issue, err := f.db.InviteGuest(ctx, q.scope, secure.NewID(), GuestInput{Label: "late guest", Root: "/clients/acme", Permissions: []string{"read", "list"}, ExpiresInSeconds: 2 * 86400, InvitationSeconds: 86400})
	if err != nil {
		t.Fatal(err)
	}
	q.signIn()
	q.passed(time.Hour)
	d, _ := secure.ShareSecretDigest(issue.Secret)
	_, credential, err := f.db.RedeemGuestInvitation(ctx, f.scope.Tenant, f.scope.Partner, issue.Invitation.ID, d, issue.Passcode)
	if err != nil {
		t.Fatal("an invitation under the rule", err)
	}
	guest := Scope{Tenant: f.scope.Tenant, Partner: f.scope.Partner, TokenHash: secure.Digest(credential.Bytes)}
	credential.Close()
	if err = beginAndEnd(ctx, f.db, guest); err != nil {
		t.Fatal("a guest under the rule", err)
	}

	// An ordinary account with an expiry does not sign in through a provider.
	// Its expiry is a decision, and the rule leaves it alone.
	ordinary := &person{t: t, f: f, admin: admin, id: secure.NewID(), scope: Scope{Tenant: f.scope.Tenant, Partner: f.scope.Partner, TokenHash: secure.Digest([]byte("grace-ordinary"))}}
	soon := time.Now().Add(2 * time.Second).UTC()
	ordinary.change(AccountCommand{Operation: "create", CredentialHash: ordinary.scope.TokenHash, Policy: &AccountPolicy{Label: "ordinary", Root: "/", Permissions: []string{"read"}, ExpiresAt: &soon}})
	link := ordinary.scope
	link.Creator, link.AuthorityRevision = ordinary.id, 1
	if err = beginAndEnd(ctx, f.db, link); err != nil {
		t.Fatal("a link of an unexpired ordinary account", err)
	}
	// The database answers for itself: another authority, another credential
	// or a revoked account, each beside a credential that has not run out.
	alive := func(id, credential string, authority int64) bool {
		t.Helper()
		var live bool
		if err := admin.QueryRow(ctx, `SELECT freightctl_link_creator_live($1,$2,$3,$4,$5)`, f.scope.Tenant, f.scope.Partner, id, credential, authority).Scan(&live); err != nil {
			t.Fatal(err)
		}
		return live
	}
	steady := &person{t: t, f: f, admin: admin, id: secure.NewID(), scope: Scope{Tenant: f.scope.Tenant, Partner: f.scope.Partner, TokenHash: secure.Digest([]byte("grace-steady"))}}
	steady.change(AccountCommand{Operation: "create", CredentialHash: steady.scope.TokenHash, Policy: &AccountPolicy{Label: "steady", Root: "/", Permissions: []string{"read"}}})
	if !alive(steady.id, steady.scope.TokenHash, 1) || alive(steady.id, steady.scope.TokenHash, 2) || alive(steady.id, f.scope.TokenHash, 1) {
		t.Fatal("a link needs its creator's credential and authority")
	}
	if !alive(q.id, q.scope.TokenHash, 1) || alive(q.id, q.scope.TokenHash, 2) {
		t.Fatal("a link under the rule needs its creator's authority")
	}
	steady.change(AccountCommand{Operation: "revoke"})
	if alive(steady.id, steady.scope.TokenHash, 1) || alive(steady.id, steady.scope.TokenHash, 2) {
		t.Fatal("a revoked account's credential, not run out, keeps its links")
	}
	time.Sleep(time.Until(soon) + 100*time.Millisecond)
	if err = beginAndEnd(ctx, f.db, link); !errors.Is(err, ErrUnauthorized) {
		t.Fatal("the rule moved an ordinary account's expiry", err)
	}
}

func beginAndEnd(ctx context.Context, db *Store, s Scope) error {
	tx, err := db.Begin(ctx, s)
	if err != nil {
		return err
	}
	return tx.Tx.Rollback(ctx)
}

// The rule is set by account managers only, one revision at a time, with its
// event; nobody can write a sign-in that did not happen.
func TestLinkGraceRuleIsSetByManagersAndGuardedByTheDatabase(t *testing.T) {
	f := newBrowserFixture(t)
	ctx := f.ctx
	admin, err := connect(ctx, f.adminPath)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	days := func(n int) *int { return &n }
	reader := newPerson(t, f, admin, "reader", "read", "list")
	if r, err := f.db.LinkGrace(ctx, reader.scope); err != nil || r.GraceDays != nil || r.Revision != 0 || r.ObservedAt.IsZero() {
		t.Fatal("a partner without a rule", r, err)
	}
	for _, bad := range []LinkGraceCommand{{GraceDays: days(0)}, {GraceDays: days(91)}, {GraceDays: days(-1)}, {GraceDays: days(7), ExpectedRevision: -1}} {
		if _, err = f.db.SetLinkGrace(ctx, f.scope, bad); !errors.Is(err, ErrLinkGraceInput) {
			t.Fatal("malformed rule", err)
		}
	}
	if _, err = f.db.SetLinkGrace(ctx, reader.scope, LinkGraceCommand{GraceDays: days(7)}); !errors.Is(err, ErrForbidden) {
		t.Fatal("somebody without accounts_manage set the rule", err)
	}
	if _, err = f.db.SetLinkGrace(ctx, f.scope, LinkGraceCommand{GraceDays: days(7), ExpectedRevision: 1}); !errors.Is(err, ErrRevision) {
		t.Fatal("stale revision", err)
	}
	set, err := f.db.SetLinkGrace(ctx, f.scope, LinkGraceCommand{GraceDays: days(7)})
	if err != nil || set.Replayed || set.Rule.Revision != 1 || *set.Rule.GraceDays != 7 {
		t.Fatal(set, err)
	}
	if again, err := f.db.SetLinkGrace(ctx, f.scope, LinkGraceCommand{GraceDays: days(7)}); err != nil || !again.Replayed || again.Rule.Revision != 1 {
		t.Fatal("replay", again, err)
	}
	if _, err = f.db.SetLinkGrace(ctx, f.scope, LinkGraceCommand{GraceDays: days(8)}); !errors.Is(err, ErrRevision) {
		t.Fatal("another change from the same revision", err)
	}
	var events int
	if err = admin.QueryRow(ctx, `SELECT count(*) FROM events e JOIN link_grace_policies g ON (g.tenant_id,g.partner_id,g.changed_event_id)=(e.tenant_id,e.partner_id,e.event_id) WHERE e.kind='LinkGraceChanged' AND e.payload='{"grace_days":7,"revision":1}'`).Scan(&events); err != nil || events != 1 {
		t.Fatal("the change's event", events, err)
	}
	// Another partner of the same tenant neither sees nor inherits it.
	other := Scope{Tenant: f.scope.Tenant, Partner: secure.NewID()}
	path := filepath.Join(t.TempDir(), "other")
	if err = secure.WriteToken(path); err != nil {
		t.Fatal(err)
	}
	if err = Provision(ctx, f.adminPath, other.Tenant, other.Partner, path); err != nil {
		t.Fatal(err)
	}
	token, err := secure.ReadSecret(path, 64)
	if err != nil {
		t.Fatal(err)
	}
	other.TokenHash = secure.Digest(token.Bytes)
	token.Close()
	if r, err := f.db.LinkGrace(ctx, other); err != nil || r.GraceDays != nil || r.Revision != 0 {
		t.Fatal("another partner's rule", r, err)
	}

	// Straight SQL through the server's own role.
	forge := func(name string, scope Scope, q string, args ...any) {
		t.Helper()
		tx, err := f.db.Begin(ctx, scope)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Tx.Rollback(ctx)
		tag, err := tx.Tx.Exec(ctx, q, args...)
		var refused *pgconn.PgError
		if err == nil && tag.RowsAffected() == 0 {
			return // row security hides the row
		}
		if !errors.As(err, &refused) || (refused.Code != "42501" && refused.Code != "23514") {
			t.Errorf("%s was not refused: %v", name, err)
		}
	}
	forge("a rule without an event", f.scope, `UPDATE link_grace_policies SET grace_days=90,revision=2`)
	forge("a rule changed by a reader", reader.scope, `UPDATE link_grace_policies SET grace_days=90,revision=2`)
	forge("a rule deleted", f.scope, `DELETE FROM link_grace_policies`)
	forge("a forged sign-in", f.scope, `UPDATE credentials SET signed_in_at=clock_timestamp()`)
	// The guard behind row security: as the superuser, whom row security does
	// not stop, a reader's change with a proper event, and a manager's with
	// an event that says something else.
	var manager string
	if err = admin.QueryRow(ctx, `SELECT changed_by::text FROM link_grace_policies WHERE partner_id=$1`, f.scope.Partner).Scan(&manager); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		actor, payload string
		ok             bool
	}{
		"a reader's change":               {reader.id, `{"grace_days":90,"revision":2}`, false},
		"a change its event does not say": {manager, `{"grace_days":9,"revision":2}`, false},
		"a manager's change":              {manager, `{"grace_days":90,"revision":2}`, true},
	} {
		tx, err := admin.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(ctx)
		event := secure.NewID()
		if _, err = tx.Exec(ctx, `SELECT set_config('freightctl.tenant_id',$1,true),set_config('freightctl.partner_id',$2,true),set_config('freightctl.actor_id',$3,true)`, f.scope.Tenant, f.scope.Partner, c.actor); err != nil {
			t.Fatal(err)
		}
		if _, err = tx.Exec(ctx, `INSERT INTO events(tenant_id,partner_id,event_id,actor_id,kind,resource_id,payload) VALUES($1,$2,$3,$4,'LinkGraceChanged',$2,$5)`, f.scope.Tenant, f.scope.Partner, event, c.actor, c.payload); err != nil {
			t.Fatal(name, err)
		}
		_, err = tx.Exec(ctx, `UPDATE link_grace_policies SET grace_days=90,revision=2,changed_by=$2,changed_event_id=$3 WHERE partner_id=$1`, f.scope.Partner, c.actor, event)
		var refused *pgconn.PgError
		if c.ok != (err == nil) || (!c.ok && (!errors.As(err, &refused) || refused.Code != "42501")) {
			t.Errorf("%s: %v", name, err)
		}
		tx.Rollback(ctx)
	}
	// Not even the owner of the table can state a sign-in: the trigger does.
	reader.change(AccountCommand{Operation: "rotate", CredentialHash: secure.Digest([]byte("rotated-reader"))})
	if _, err = admin.Exec(ctx, `UPDATE credentials SET signed_in_at=clock_timestamp() WHERE actor_id=$1`, reader.id); err != nil {
		t.Fatal(err)
	}
	if a, err := f.db.Account(ctx, f.scope, reader.id); err != nil || a.SignedInAt != nil {
		t.Fatal("a sign-in was stated and not made", a, err)
	}
	reader.revision++ // the statement above counts as a change of the account
	reader.signIn()
	if a, err := f.db.Account(ctx, f.scope, reader.id); err != nil || a.SignedInAt == nil || time.Since(*a.SignedInAt) > time.Minute {
		t.Fatal("a sign-in after the rotation", a, err)
	}
}
