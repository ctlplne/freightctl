//go:build integration

package store

import (
	"errors"
	"strings"
	"testing"

	secure "github.com/ctlplne/freightctl/internal/crypto"
)

// TestAccountNoticeAddressBelongsToTheAccountAndItsManagers proves
// migration 167 on real PostgreSQL: an account manager sets and clears any
// account's notice address and the account its own, each change naming the
// revision it replaces; a repeat answers the same change; another ordinary
// account can neither read nor set it; the event journal holds only the
// address's SHA-256; and a row written without its exact event is refused
// by the database.
func TestAccountNoticeAddressBelongsToTheAccountAndItsManagers(t *testing.T) {
	f := newBrowserFixture(t)
	ctx := f.ctx
	account := func(key string, permissions ...string) (string, Scope) {
		t.Helper()
		token := make([]byte, 64)
		copy(token, []byte(strings.Repeat(key, 64)))
		id := secure.NewID()
		if _, err := f.db.ChangeAccount(ctx, f.scope, "notice-"+key, AccountCommand{Operation: "create", ID: id, CredentialHash: secure.Digest(token),
			Policy: &AccountPolicy{Label: "Notice " + key, Root: "/", Permissions: permissions}}); err != nil {
			t.Fatal(err)
		}
		return id, Scope{Tenant: f.scope.Tenant, Partner: f.scope.Partner, TokenHash: secure.Digest(token)}
	}
	alice, aliceScope := account("a", "read", "list")
	bob, bobScope := account("b", "read", "list")

	// The manager sets Alice's address; the same change again is a replay.
	set := AccountNoticeCommand{AccountID: alice, Address: "alice@partner.example"}
	made, err := f.db.SetAccountNoticeAddress(ctx, f.scope, set)
	if err != nil || made.Replayed || made.Notice.Revision != 1 || made.Notice.Address != "alice@partner.example" {
		t.Fatalf("manager set: %+v %v", made, err)
	}
	if again, err := f.db.SetAccountNoticeAddress(ctx, f.scope, set); err != nil || !again.Replayed || again.Notice.Revision != 1 {
		t.Fatalf("repeat: %+v %v", again, err)
	}
	// Alice reads and changes her own; a stale revision is refused.
	if own, err := f.db.AccountNoticeAddress(ctx, aliceScope, alice); err != nil || own.Address != "alice@partner.example" || own.Revision != 1 {
		t.Fatalf("own read: %+v %v", own, err)
	}
	if _, err = f.db.SetAccountNoticeAddress(ctx, aliceScope, AccountNoticeCommand{AccountID: alice, Address: "a.smith@partner.example", ExpectedRevision: 0}); !errors.Is(err, ErrRevision) {
		t.Fatal("a stale revision was accepted", err)
	}
	if changed, err := f.db.SetAccountNoticeAddress(ctx, aliceScope, AccountNoticeCommand{AccountID: alice, Address: "a.smith@partner.example", ExpectedRevision: 1}); err != nil ||
		changed.Notice.Revision != 2 {
		t.Fatalf("own change: %+v %v", changed, err)
	}
	// Bob may not read or set Alice's address, nor may he name himself in
	// hers; he may set his own.
	if _, err = f.db.AccountNoticeAddress(ctx, bobScope, alice); !errors.Is(err, ErrForbidden) {
		t.Fatal("another account read the address", err)
	}
	if _, err = f.db.SetAccountNoticeAddress(ctx, bobScope, AccountNoticeCommand{AccountID: alice, Address: "bob@partner.example", ExpectedRevision: 2}); !errors.Is(err, ErrForbidden) {
		t.Fatal("another account set the address", err)
	}
	if _, err = f.db.SetAccountNoticeAddress(ctx, bobScope, AccountNoticeCommand{AccountID: bob, Address: "bob@partner.example"}); err != nil {
		t.Fatal("an account could not set its own address", err)
	}
	// Refusals by name.
	for name, c := range map[string]AccountNoticeCommand{
		"a malformed address": {AccountID: alice, Address: "not an address", ExpectedRevision: 2},
		"a header injection":  {AccountID: alice, Address: "a@partner.example\r\nBcc: x@y.example", ExpectedRevision: 2},
		"nothing to clear":    {AccountID: secure.NewID(), Address: ""},
		"a bad account ID":    {AccountID: "x", Address: "a@partner.example"},
	} {
		if _, err = f.db.SetAccountNoticeAddress(ctx, f.scope, c); !errors.Is(err, ErrNoticeInput) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err = f.db.SetAccountNoticeAddress(ctx, f.scope, AccountNoticeCommand{AccountID: secure.NewID(), Address: "x@partner.example"}); !errors.Is(err, ErrNotFound) {
		t.Fatal("an unknown account got an address", err)
	}
	// Clearing keeps the revision; the address is gone.
	cleared, err := f.db.SetAccountNoticeAddress(ctx, f.scope, AccountNoticeCommand{AccountID: alice, Address: "", ExpectedRevision: 2})
	if err != nil || cleared.Notice.Revision != 3 || cleared.Notice.Address != "" {
		t.Fatalf("clear: %+v %v", cleared, err)
	}
	if read, err := f.db.AccountNoticeAddress(ctx, f.scope, alice); err != nil || read.Address != "" || read.Revision != 3 {
		t.Fatalf("after clearing: %+v %v", read, err)
	}

	// The journal holds the SHA-256 of each address, never the address.
	admin, err := connect(ctx, f.adminPath)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	var events int
	var leaked bool
	if err = admin.QueryRow(ctx, `SELECT count(*),bool_or(payload::text LIKE '%partner.example%') FROM events WHERE tenant_id=$1 AND kind='AccountNoticeAddressChanged'`,
		f.scope.Tenant).Scan(&events, &leaked); err != nil || events != 4 || leaked {
		t.Fatalf("journal: %d events, address leaked %v (%v)", events, leaked, err)
	}
	var digest string
	if err = admin.QueryRow(ctx, `SELECT payload->>'address_sha256' FROM events WHERE tenant_id=$1 AND kind='AccountNoticeAddressChanged' AND payload->>'revision'='1' AND resource_id=$2`,
		f.scope.Tenant, alice).Scan(&digest); err != nil || digest != secure.Digest([]byte("alice@partner.example")) {
		t.Fatal("the first event's digest", digest, err)
	}

	// Without its exact event, the database refuses the change itself.
	tx, err := f.db.Begin(ctx, bobScope)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Tx.Rollback(ctx)
	if _, err = tx.Tx.Exec(ctx, `UPDATE account_notice_addresses SET address='bob@elsewhere.example',revision=revision+1 WHERE actor_id=$1`, bob); err == nil ||
		!strings.Contains(err.Error(), "exact event proof") {
		t.Fatal("an unproven change was stored", err)
	}
}
