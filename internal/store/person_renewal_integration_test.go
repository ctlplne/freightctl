//go:build integration

package store

import (
	"errors"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/jackc/pgx/v5/pgconn"
)

// A person account created before renewal existed (not renewable) becomes
// renewable at one rotation, which moves its authority like any rotation.
// From then on an unchanged sign-in renews: the authority stays, and every
// browser session holding the replaced credential is recorded as ended, so
// renewed-away sessions never fill the eight-session admission bound. The
// switch is one way, and the database refuses it from anything but a
// rotation even when the application layer is bypassed.
func TestPersonRenewalEndsReplacedSessionsAndSwitchesOnOnce(t *testing.T) {
	f := newBrowserFixture(t)
	admin, err := connect(f.ctx, f.adminPath)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	expiry := time.Now().Add(10 * time.Minute).UTC().Truncate(time.Second)
	policy := AccountPolicy{Label: "oidc Ana", Root: "/", Permissions: []string{"list", "read", "write"}, ExpiresAt: &expiry}
	person := AccountCommand{Operation: "create", ID: secure.NewID(), CredentialHash: secure.Digest([]byte("person-proof-one")), Policy: &policy}
	if r, err := f.db.ChangeAccount(f.ctx, f.scope, "create-person", person); err != nil || r.Account.Renewable {
		t.Fatal("an account created without renewal", err)
	}
	sessions := func(credential string) []string {
		t.Helper()
		scope := Scope{Tenant: f.scope.Tenant, Partner: f.scope.Partner, TokenHash: credential}
		hashes := []string{}
		for i := 0; i < 8; i++ {
			hash := secure.Digest([]byte(secure.NewID()))
			if _, _, _, err := f.db.CreateBrowserSession(f.ctx, scope, secure.NewID(), hash, time.Minute); err != nil {
				t.Fatalf("session %d of credential %.8s: %v", i+1, credential, err)
			}
			hashes = append(hashes, hash)
		}
		return hashes
	}
	ended := func(hashes []string, change *string) {
		t.Helper()
		for _, hash := range hashes {
			if _, _, err := f.db.BrowserScope(f.ctx, f.scope.Tenant, f.scope.Partner, hash); !errors.Is(err, ErrUnauthorized) {
				t.Fatal("a replaced session still authenticates", err)
			}
		}
		var active, events int
		if err := admin.QueryRow(f.ctx, `SELECT count(*) FROM browser_sessions WHERE actor_id=$1 AND state='active'`, person.ID).Scan(&active); err != nil || active != 0 {
			t.Fatal("replaced sessions are still recorded active:", active, err)
		}
		if err := admin.QueryRow(f.ctx, `SELECT count(*) FROM events WHERE kind='BrowserSessionChanged' AND payload->>'account_change_event_id'=$1`, *change).Scan(&events); err != nil || events != len(hashes) {
			t.Fatal("each ended session needs an event naming the account change:", events, err)
		}
	}

	// The first sign-in after the upgrade rotates and switches renewal on.
	before := sessions(person.CredentialHash)
	upgrade := AccountCommand{Operation: "rotate", ID: person.ID, ExpectedRevision: 1, CredentialHash: secure.Digest([]byte("person-proof-two")), Renewable: true}
	upgraded, err := f.db.ChangeAccount(f.ctx, f.scope, "upgrade-person", upgrade)
	if err != nil || !upgraded.Account.Renewable || upgraded.Account.AuthorityRevision != 2 {
		t.Fatal("a rotation must switch renewal on and move the authority", err, upgraded)
	}
	ended(before, upgraded.Account.EventID)
	if again, err := f.db.ChangeAccount(f.ctx, f.scope, "upgrade-person", upgrade); err != nil || !again.Replayed || !again.Account.Renewable {
		t.Fatal("the upgrade's retry receipt", err)
	}

	// The next unchanged sign-in renews: same authority, every session of the
	// replaced credential ended and recorded, and the bound free again.
	open := sessions(upgrade.CredentialHash)
	next := time.Now().Add(5 * time.Minute).UTC().Truncate(time.Second)
	renewedPolicy := policy
	renewedPolicy.ExpiresAt = &next
	renew := AccountCommand{Operation: "renew", ID: person.ID, ExpectedRevision: 2, CredentialHash: secure.Digest([]byte("person-proof-three")), Policy: &renewedPolicy}
	renewed, err := f.db.ChangeAccount(f.ctx, f.scope, "renew-person", renew)
	if err != nil || renewed.Account.AuthorityRevision != 2 {
		t.Fatal("an unchanged sign-in must keep the authority", err, renewed)
	}
	ended(open, renewed.Account.EventID)
	current := sessions(renew.CredentialHash)
	scope := Scope{Tenant: f.scope.Tenant, Partner: f.scope.Partner, TokenHash: renew.CredentialHash}
	if _, _, _, err = f.db.CreateBrowserSession(f.ctx, scope, "ninth", secure.Digest([]byte(secure.NewID())), time.Minute); !errors.Is(err, ErrLimit) {
		t.Fatal("the eight-session bound must still hold for live sessions", err)
	}
	for _, hash := range current {
		if _, b, err := f.db.BrowserScope(f.ctx, f.scope.Tenant, f.scope.Partner, hash); err != nil || b.Authority != 2 {
			t.Fatal("a session of the renewed credential", err)
		}
	}
	var revoked int
	if err = admin.QueryRow(f.ctx, `SELECT count(*) FROM browser_sessions WHERE actor_id=$1 AND state='revoked'`, person.ID).Scan(&revoked); err != nil || revoked != 16 {
		t.Fatal("renewal ended sessions it should not have, or missed some:", revoked, err)
	}

	// Switching renewal on another way, or off at all, is refused.
	ordinary := AccountCommand{Operation: "create", ID: secure.NewID(), CredentialHash: secure.Digest([]byte("ordinary-person")), Policy: &AccountPolicy{Label: "Person", Root: "/", Permissions: []string{"read"}}}
	if _, err = f.db.ChangeAccount(f.ctx, f.scope, "create-ordinary-person", ordinary); err != nil {
		t.Fatal(err)
	}
	if _, err = f.db.ChangeAccount(f.ctx, f.scope, "update-renewable", AccountCommand{Operation: "update", ID: ordinary.ID, ExpectedRevision: 1, Policy: &AccountPolicy{Label: "Person", Root: "/", Permissions: []string{"read"}}, Renewable: true}); !errors.Is(err, ErrAccountInput) {
		t.Fatal("a policy update switched renewal on", err)
	}
	refusedBy := func(err error, reason string) bool {
		var pe *pgconn.PgError
		return errors.As(err, &pe) && pe.Code == "23514" && pe.Message == reason
	}
	// Even the database owner writing the row directly meets the trigger.
	if _, err = admin.Exec(f.ctx, `UPDATE credentials SET renewable=true WHERE actor_id=$1`, ordinary.ID); !refusedBy(err, "credential renewability can be switched on only by a rotation that moves the authority revision") {
		t.Fatal("renewal switched on outside a rotation:", err)
	}
	if _, err = admin.Exec(f.ctx, `UPDATE credentials SET renewable=false WHERE actor_id=$1`, person.ID); !refusedBy(err, "credential renewability cannot be switched off") {
		t.Fatal("renewal switched off:", err)
	}
	var renewable bool
	if err = admin.QueryRow(f.ctx, `SELECT renewable FROM credentials WHERE actor_id=$1`, person.ID).Scan(&renewable); err != nil || !renewable {
		t.Fatal("renewability changed", err)
	}
}
