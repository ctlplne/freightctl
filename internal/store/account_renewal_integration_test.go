//go:build integration

package store

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/jackc/pgx/v5/pgconn"
)

// A renewable account (a token exchange agent) gets a new credential and a
// near expiry without moving its authority revision, but only while its
// label, permissions and root stay exactly the same. Every other change
// still moves it, and the database refuses a forged renewal even when the
// application layer is bypassed.
func TestRenewableAccountKeepsAuthorityOnlyForAnUnchangedRenewal(t *testing.T) {
	f := newBrowserFixture(t)
	expiry := time.Now().Add(10 * time.Minute).UTC().Truncate(time.Second)
	policy := AccountPolicy{Label: "oidc-agent agent-orders", Root: "/", Permissions: []string{"list", "read"}, ExpiresAt: &expiry}
	create := AccountCommand{Operation: "create", ID: secure.NewID(), CredentialHash: secure.Digest([]byte("renewal-proof-one")), Policy: &policy, Renewable: true}
	created, err := f.db.ChangeAccount(f.ctx, f.scope, "create-renewable", create)
	if err != nil || !created.Account.Renewable || created.Account.AuthorityRevision != 1 {
		t.Fatal("renewable account creation", err, created)
	}
	agent := Scope{Tenant: f.scope.Tenant, Partner: f.scope.Partner, TokenHash: create.CredentialHash}
	session := secure.Digest([]byte(secure.NewID()))
	if _, _, _, err = f.db.CreateBrowserSession(f.ctx, agent, "renewal-session", session, time.Minute); err != nil {
		t.Fatal(err)
	}

	next := time.Now().Add(5 * time.Minute).UTC().Truncate(time.Second)
	renewed := policy
	renewed.ExpiresAt = &next
	renew := AccountCommand{Operation: "renew", ID: create.ID, ExpectedRevision: 1, CredentialHash: secure.Digest([]byte("renewal-proof-two")), Policy: &renewed}
	r, err := f.db.ChangeAccount(f.ctx, f.scope, "renew-one", renew)
	if err != nil {
		t.Fatal(err)
	}
	if r.Account.AuthorityRevision != 1 || r.Account.Revision != 2 || r.Account.State != "active" || !r.Account.Renewable || r.Account.ExpiresAt == nil || !r.Account.ExpiresAt.Equal(next) {
		t.Fatalf("renewal moved authority or lost the new expiry: %+v", r.Account)
	}
	if _, err = f.db.Identity(f.ctx, agent); !errors.Is(err, ErrUnauthorized) {
		t.Fatal("the renewed-away credential still authenticates", err)
	}
	if _, _, err = f.db.BrowserScope(f.ctx, agent.Tenant, agent.Partner, session); !errors.Is(err, ErrUnauthorized) {
		t.Fatal("a session of the old credential survived renewal", err)
	}
	agent.TokenHash = renew.CredentialHash
	identity, err := f.db.Identity(f.ctx, agent)
	if err != nil || identity.AuthorityRevision != 1 {
		t.Fatal("the renewed credential must authenticate under the same authority", err)
	}
	if again, err := f.db.ChangeAccount(f.ctx, f.scope, "renew-one", renew); err != nil || !again.Replayed {
		t.Fatal("renewal response-loss replay", err)
	}

	ordinary := AccountCommand{Operation: "create", ID: secure.NewID(), CredentialHash: secure.Digest([]byte("ordinary-proof")), Policy: &AccountPolicy{Label: "Person", Root: "/", Permissions: []string{"read"}}}
	if _, err = f.db.ChangeAccount(f.ctx, f.scope, "create-ordinary", ordinary); err != nil {
		t.Fatal(err)
	}
	soon := time.Now().Add(time.Minute).UTC().Truncate(time.Second)
	past := time.Now().Add(-time.Minute).UTC().Truncate(time.Second)
	far := time.Now().Add(25 * time.Hour).UTC().Truncate(time.Second)
	refused := []struct {
		name    string
		command AccountCommand
		want    error
	}{
		{"an ordinary account", AccountCommand{Operation: "renew", ID: ordinary.ID, ExpectedRevision: 1, CredentialHash: secure.Digest([]byte("x1")), Policy: &AccountPolicy{Label: "Person", Root: "/", Permissions: []string{"read"}, ExpiresAt: &soon}}, ErrForbidden},
		{"changed permissions", AccountCommand{Operation: "renew", ID: create.ID, ExpectedRevision: 2, CredentialHash: secure.Digest([]byte("x2")), Policy: &AccountPolicy{Label: policy.Label, Root: "/", Permissions: []string{"read"}, ExpiresAt: &soon}}, ErrAccountInput},
		{"changed label", AccountCommand{Operation: "renew", ID: create.ID, ExpectedRevision: 2, CredentialHash: secure.Digest([]byte("x3")), Policy: &AccountPolicy{Label: "renamed", Root: "/", Permissions: []string{"list", "read"}, ExpiresAt: &soon}}, ErrAccountInput},
		{"the same credential", AccountCommand{Operation: "renew", ID: create.ID, ExpectedRevision: 2, CredentialHash: renew.CredentialHash, Policy: &AccountPolicy{Label: policy.Label, Root: "/", Permissions: []string{"list", "read"}, ExpiresAt: &soon}}, ErrState},
		{"an expiry in the past", AccountCommand{Operation: "renew", ID: create.ID, ExpectedRevision: 2, CredentialHash: secure.Digest([]byte("x4")), Policy: &AccountPolicy{Label: policy.Label, Root: "/", Permissions: []string{"list", "read"}, ExpiresAt: &past}}, ErrAccountInput},
		{"an expiry over a day ahead", AccountCommand{Operation: "renew", ID: create.ID, ExpectedRevision: 2, CredentialHash: secure.Digest([]byte("x5")), Policy: &AccountPolicy{Label: policy.Label, Root: "/", Permissions: []string{"list", "read"}, ExpiresAt: &far}}, ErrAccountInput},
		{"no expiry", AccountCommand{Operation: "renew", ID: create.ID, ExpectedRevision: 2, CredentialHash: secure.Digest([]byte("x6")), Policy: &AccountPolicy{Label: policy.Label, Root: "/", Permissions: []string{"list", "read"}}}, ErrAccountInput},
		{"a stale revision", AccountCommand{Operation: "renew", ID: create.ID, ExpectedRevision: 1, CredentialHash: secure.Digest([]byte("x7")), Policy: &AccountPolicy{Label: policy.Label, Root: "/", Permissions: []string{"list", "read"}, ExpiresAt: &soon}}, ErrRevision},
		{"renewable on a policy update", AccountCommand{Operation: "update", ID: ordinary.ID, ExpectedRevision: 1, Policy: &AccountPolicy{Label: "Person", Root: "/", Permissions: []string{"read"}}, Renewable: true}, ErrAccountInput},
		{"renewable on a renewal", AccountCommand{Operation: "renew", ID: create.ID, ExpectedRevision: 2, CredentialHash: secure.Digest([]byte("x8")), Policy: &AccountPolicy{Label: policy.Label, Root: "/", Permissions: []string{"list", "read"}, ExpiresAt: &soon}, Renewable: true}, ErrAccountInput},
	}
	for i, c := range refused {
		if _, err = f.db.ChangeAccount(f.ctx, f.scope, "refused-renewal-"+string(rune('a'+i)), c.command); !errors.Is(err, c.want) {
			t.Errorf("renewal of %s: got %v, want %v", c.name, err, c.want)
		}
	}

	// Anything but a renewal still moves the authority of a renewable account.
	rotated, err := f.db.ChangeAccount(f.ctx, f.scope, "rotate-renewable", AccountCommand{Operation: "rotate", ID: create.ID, ExpectedRevision: 2, CredentialHash: secure.Digest([]byte("renewal-proof-three"))})
	if err != nil || rotated.Account.AuthorityRevision != 2 || !rotated.Account.Renewable {
		t.Fatal("rotation of a renewable account must move its authority", err)
	}
	narrowed, err := f.db.ChangeAccount(f.ctx, f.scope, "narrow-renewable", AccountCommand{Operation: "update", ID: create.ID, ExpectedRevision: 3, Policy: &AccountPolicy{Label: policy.Label, Root: "/", Permissions: []string{"read"}, ExpiresAt: &next}})
	if err != nil || narrowed.Account.AuthorityRevision != 3 {
		t.Fatal("a policy change of a renewable account must move its authority", err)
	}

	// An expired renewable account renews back to active under the same
	// authority: expiry is credential freshness for an agent.
	brief := time.Now().Add(2 * time.Second).UTC().Truncate(time.Millisecond)
	short := AccountCommand{Operation: "create", ID: secure.NewID(), CredentialHash: secure.Digest([]byte("short-proof")), Policy: &AccountPolicy{Label: "oidc-agent agent-short", Root: "/", Permissions: []string{"read"}, ExpiresAt: &brief}, Renewable: true}
	if _, err = f.db.ChangeAccount(f.ctx, f.scope, "create-short", short); err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Until(brief.Add(100 * time.Millisecond)))
	if a, err := f.db.Account(f.ctx, f.scope, short.ID); err != nil || a.State != "expired" {
		t.Fatal("expiry", err)
	}
	later := time.Now().Add(time.Minute).UTC().Truncate(time.Second)
	back, err := f.db.ChangeAccount(f.ctx, f.scope, "renew-expired", AccountCommand{Operation: "renew", ID: short.ID, ExpectedRevision: 1, CredentialHash: secure.Digest([]byte("short-proof-two")), Policy: &AccountPolicy{Label: "oidc-agent agent-short", Root: "/", Permissions: []string{"read"}, ExpiresAt: &later}})
	if err != nil || back.Account.State != "active" || back.Account.AuthorityRevision != 1 {
		t.Fatal("renewing an expired renewable account", err, back)
	}
	if _, err = f.db.ChangeAccount(f.ctx, f.scope, "revoke-short", AccountCommand{Operation: "revoke", ID: short.ID, ExpectedRevision: 2}); err != nil {
		t.Fatal(err)
	}
	if _, err = f.db.ChangeAccount(f.ctx, f.scope, "renew-revoked", AccountCommand{Operation: "renew", ID: short.ID, ExpectedRevision: 3, CredentialHash: secure.Digest([]byte("short-proof-three")), Policy: &AccountPolicy{Label: "oidc-agent agent-short", Root: "/", Permissions: []string{"read"}, ExpiresAt: &later}}); !errors.Is(err, ErrState) {
		t.Fatal("a revoked account renewed", err)
	}

	// The database itself refuses forged renewals written past the
	// application: narrowing permissions, renewing an ordinary account and
	// switching renewability on are each refused by the projection.
	forge := func(account string, revision, authority int64, operation string, definition accountDefinition) error {
		tx, err := f.db.Begin(f.ctx, f.scope)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Tx.Rollback(f.ctx)
		now, err := tx.DatabaseTime(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		eventID, key := secure.NewID(), "forged-"+secure.NewID()[:8]
		hash := secure.Digest([]byte(key))
		result := Account{ID: account, AccountPolicy: definition.AccountPolicy, Renewable: definition.Renewable, Revision: revision, AuthorityRevision: authority, State: "active", EventID: &eventID, ObservedAt: now}
		payload, _ := json.Marshal(map[string]any{"account_id": account, "revision": revision, "authority_revision": authority, "operation": operation, "request_key": key, "request_hash": hash, "definition": definition, "account": result})
		encoded, _ := json.Marshal(definition)
		if _, err = tx.Tx.Exec(f.ctx, `INSERT INTO events(tenant_id,partner_id,event_id,actor_id,kind,resource_id,payload,happened_at) VALUES($1,$2,$3,$4,'AccountChanged',$5,$6,$7)`, f.scope.Tenant, f.scope.Partner, eventID, tx.Actor, account, payload, now); err != nil {
			t.Fatal(err)
		}
		_, err = tx.Tx.Exec(f.ctx, `INSERT INTO account_revisions(tenant_id,partner_id,manager_actor_id,account_id,revision,authority_revision,operation,request_key,request_hash,definition,event_id) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`, f.scope.Tenant, f.scope.Partner, tx.Actor, account, revision, authority, operation, key, hash, encoded, eventID)
		return err
	}
	refusedBy := func(err error, reason string) bool {
		var pe *pgconn.PgError
		return errors.As(err, &pe) && strings.Contains(pe.Message, reason)
	}
	current, err := f.db.Account(f.ctx, f.scope, create.ID)
	if err != nil {
		t.Fatal(err)
	}
	soonest := time.Now().Add(2 * time.Minute).UTC().Truncate(time.Second)
	narrower := accountDefinition{AccountPolicy: AccountPolicy{Label: policy.Label, Root: "/", Permissions: []string{}, ExpiresAt: &soonest}, CredentialHash: secure.Digest([]byte("forged-narrow")), Renewable: true}
	if err = forge(create.ID, current.Revision+1, current.AuthorityRevision, "renew", narrower); !refusedBy(err, "renewal can change only") {
		t.Fatal("a forged renewal changed permissions without moving authority:", err)
	}
	person := accountDefinition{AccountPolicy: AccountPolicy{Label: "Person", Root: "/", Permissions: []string{"read"}, ExpiresAt: &soonest}, CredentialHash: secure.Digest([]byte("forged-person"))}
	if err = forge(ordinary.ID, 2, 1, "renew", person); !refusedBy(err, "renewal can change only") {
		t.Fatal("a forged renewal of an ordinary account was projected:", err)
	}
	person.Renewable = true
	if err = forge(ordinary.ID, 2, 1, "update", person); !refusedBy(err, "renewability can be switched on only by a rotation") {
		t.Fatal("renewability was switched on by a policy update:", err)
	}
	off := accountDefinition{AccountPolicy: current.AccountPolicy, CredentialHash: secure.Digest([]byte("forged-off"))}
	if err = forge(create.ID, current.Revision+1, current.AuthorityRevision+1, "rotate", off); !refusedBy(err, "never off") {
		t.Fatal("a forged rotation switched renewability off:", err)
	}
}
