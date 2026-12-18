//go:build integration

package store

import (
	"errors"
	"strings"
	"testing"

	secure "github.com/ctlplne/freightctl/internal/crypto"
)

// TestSearchAccountsMatchesLabelsAndIDPrefixesLiterally proves on real
// PostgreSQL that an account search finds labels containing the query with
// case ignored, account IDs starting with it, treats % and _ literally,
// pages its matches, refuses malformed queries and stays manager-only.
func TestSearchAccountsMatchesLabelsAndIDPrefixesLiterally(t *testing.T) {
	f := newBrowserFixture(t)
	ctx := f.ctx
	ids := map[string]string{}
	for _, label := range []string{"Acme Logistics", "ACME Billing", "Globex 100%", "under_score", "Initech"} {
		ids[label] = secure.NewID()
		if _, err := f.db.ChangeAccount(ctx, f.scope, "search-"+ids[label][:8], AccountCommand{Operation: "create", ID: ids[label], CredentialHash: secure.Digest([]byte(label + secure.NewID())),
			Policy: &AccountPolicy{Label: label, Root: "/", Permissions: []string{"read"}}}); err != nil {
			t.Fatal(err)
		}
	}
	labels := func(q string) []string {
		t.Helper()
		p, err := f.db.SearchAccounts(ctx, f.scope, "", 100, q)
		if err != nil {
			t.Fatal(q, err)
		}
		var out []string
		for _, a := range p.Accounts {
			out = append(out, a.Label)
		}
		return out
	}
	has := func(got []string, want ...string) bool {
		if len(got) != len(want) {
			return false
		}
		for _, w := range want {
			found := false
			for _, g := range got {
				found = found || g == w
			}
			if !found {
				return false
			}
		}
		return true
	}
	if got := labels("acme"); !has(got, "Acme Logistics", "ACME Billing") {
		t.Fatal("case-insensitive label search", got)
	}
	if got := labels("100%"); !has(got, "Globex 100%") {
		t.Fatal("a literal percent", got)
	}
	if got := labels("%"); !has(got, "Globex 100%") {
		t.Fatal("% matched more than a literal percent", got)
	}
	if got := labels("_"); !has(got, "under_score") {
		t.Fatal("_ matched more than a literal underscore", got)
	}
	if got := labels(ids["Initech"][:13]); !has(got, "Initech") {
		t.Fatal("an account id prefix", got)
	}
	if got := labels("  Initech  "); !has(got, "Initech") {
		t.Fatal("surrounding spaces", got)
	}
	if got := labels("nobody"); len(got) != 0 {
		t.Fatal("a query matching nothing", got)
	}
	first, err := f.db.SearchAccounts(ctx, f.scope, "", 1, "acme")
	if err != nil || len(first.Accounts) != 1 || first.Next == "" {
		t.Fatal("first page", err, first)
	}
	second, err := f.db.SearchAccounts(ctx, f.scope, first.Next, 1, "acme")
	if err != nil || len(second.Accounts) != 1 || second.Accounts[0].ID == first.Accounts[0].ID || !strings.Contains(strings.ToLower(second.Accounts[0].Label), "acme") {
		t.Fatal("second page", err, second)
	}
	for _, bad := range []string{strings.Repeat("x", 65), "bell\a", "   "} {
		if _, err = f.db.SearchAccounts(ctx, f.scope, "", 10, bad); !errors.Is(err, ErrAccountInput) {
			t.Fatalf("%q: %v", bad, err)
		}
	}
	readerHash := secure.Digest([]byte("search reader " + secure.NewID()))
	if _, err = f.db.ChangeAccount(ctx, f.scope, "search-reader", AccountCommand{Operation: "create", ID: secure.NewID(), CredentialHash: readerHash,
		Policy: &AccountPolicy{Label: "reader", Root: "/", Permissions: []string{"read", "list"}}}); err != nil {
		t.Fatal(err)
	}
	if _, err = f.db.SearchAccounts(ctx, Scope{Tenant: f.scope.Tenant, Partner: f.scope.Partner, TokenHash: readerHash}, "", 10, "acme"); !errors.Is(err, ErrForbidden) {
		t.Fatal("a reader searched accounts", err)
	}
}
