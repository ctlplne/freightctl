//go:build integration

package delegation

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
)

// Every sign-in ends with the account recorded as signed in just now, also
// one that found other groups than last time; a refused sign-in ends with it
// recorded as not signed in, even if the credential had run out before.
// Links by the partner's link rule hang on exactly that (docs/link-grace.md).
func TestEverySignInIsRecordedAndARefusedOneClearsIt(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	admin, runtime := os.Getenv("FREIGHTCTL_TEST_ADMIN_FILE"), os.Getenv("FREIGHTCTL_TEST_RUNTIME_FILE")
	if admin == "" || runtime == "" {
		t.Fatal("real PostgreSQL references required")
	}
	path := filepath.Join(t.TempDir(), "manager")
	if err := secure.WriteToken(path); err != nil {
		t.Fatal(err)
	}
	tenant, partner := secure.NewID(), secure.NewID()
	if err := store.Provision(ctx, admin, tenant, partner, path); err != nil {
		t.Fatal(err)
	}
	manager, err := ManagerScope(tenant, partner, path)
	if err != nil {
		t.Fatal(err)
	}
	db, err := store.Open(ctx, runtime)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Pool.Close()
	p := &Provisioner{DB: db, Manager: manager, Kind: "oidc", Source: "https://issuer.example"}
	account := func() *store.Account {
		t.Helper()
		a, err := db.Account(ctx, manager, p.AccountID("ana"))
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	signIn := func(perms ...string) *store.Account {
		t.Helper()
		credential, _, err := p.ProvisionUntil(ctx, "ana", "ana", perms, "/", secure.NewID(), time.Now().Add(2*time.Second))
		if err != nil {
			t.Fatal(err)
		}
		digest := secure.Digest(credential.Bytes)
		credential.Close()
		if _, err = db.Identity(ctx, store.Scope{Tenant: tenant, Partner: partner, TokenHash: digest}); err != nil {
			t.Fatal("the credential a sign-in returned", err)
		}
		a := account()
		if a.SignedInAt == nil || time.Since(*a.SignedInAt) > 10*time.Second {
			t.Fatal("a sign-in was not recorded", a.SignedInAt)
		}
		return a
	}
	first := signIn("list", "read")
	again := signIn("list", "read")
	if again.AuthorityRevision != first.AuthorityRevision || !again.SignedInAt.After(*first.SignedInAt) {
		t.Fatal("an unchanged sign-in", first, again)
	}
	other := signIn("list", "read", "write")
	if other.AuthorityRevision <= again.AuthorityRevision {
		t.Fatal("other groups kept the authority", again, other)
	}
	time.Sleep(time.Until(*other.ExpiresAt) + 200*time.Millisecond)
	if a := account(); a.State != "expired" || a.SignedInAt == nil {
		t.Fatal("an expired sign-in", a)
	}
	p.Disable(ctx, "ana", secure.NewID())
	if a := account(); a.SignedInAt != nil || a.AuthorityRevision <= other.AuthorityRevision {
		t.Fatal("a refused sign-in left the earlier one standing", a)
	}
	revision := account().Revision
	p.Disable(ctx, "ana", secure.NewID())
	if a := account(); a.Revision != revision {
		t.Fatal("a second refusal changed the account again", a)
	}
}
