//go:build integration

package store

import (
	"encoding/json"
	"errors"
	"os"
	"slices"
	"testing"

	"github.com/ctlplne/freightctl/internal/egress"
	"github.com/jackc/pgx/v5/pgconn"
)

// The operator's rules count from the moment they are set, for every tenant
// they name and for no other, and nobody but whoever administers the database
// can set them.
func TestNetworkRulesAreSetByTheOperatorAndCountAtOnce(t *testing.T) {
	f := newBrowserFixture(t)
	ctx := f.ctx
	may := func(address string) error {
		t.Helper()
		connecting, err := f.db.Connecting(ctx, f.scope.Tenant)
		if err != nil {
			t.Fatal(err)
		}
		return egress.Check(connecting, address)
	}
	first, _, err := f.db.NetworkRules(ctx)
	if err != nil || first.Revision != 0 || !first.Standard || len(first.Allow) != 2 {
		t.Fatal("without rules the standard counts", first, err)
	}
	if may("8.8.8.8:22") != nil || may("127.0.0.1:22") != nil || !errors.Is(may("10.20.1.1:22"), egress.ErrNotAllowed) {
		t.Fatal("the standard: the Internet and this machine")
	}
	inside := []egress.Rule{{Network: "10.20.0.0/16", Ports: []string{"22"}, Tenants: []string{f.scope.Tenant}}}
	for name, attempt := range map[string]struct {
		path     string
		allow    []egress.Rule
		expected int64
		want     error
	}{
		"malformed":            {f.adminPath, []egress.Rule{{Network: "10.20.0.1/16"}}, 0, egress.ErrRules},
		"a later revision":     {f.adminPath, inside, 1, ErrRevision},
		"a negative revision":  {f.adminPath, inside, -1, ErrRevision},
		"standard, never left": {f.adminPath, nil, 3, ErrRevision},
	} {
		if _, err = SetNetworkRules(ctx, attempt.path, attempt.allow, attempt.expected); !errors.Is(err, attempt.want) {
			t.Fatal(name, err)
		}
	}
	set, err := SetNetworkRules(ctx, f.adminPath, inside, 0)
	if err != nil || set.Revision != 1 || set.Standard || set.SetBy == "" || set.SetAt == nil {
		t.Fatal(set, err)
	}
	if again, err := SetNetworkRules(ctx, f.adminPath, inside, 0); err != nil || again.Revision != 1 {
		t.Fatal("the same rules are not set twice", again, err)
	}
	if err = may("10.20.1.1:22"); err != nil {
		t.Fatal("an allowed network", err)
	}
	for _, address := range []string{"10.20.1.1:23", "10.21.1.1:22", "8.8.8.8:22", "127.0.0.1:22"} {
		if !errors.Is(may(address), egress.ErrNotAllowed) {
			t.Error("outside the list:", address)
		}
	}
	if elsewhere, err := f.db.Connecting(ctx, "11111111-1111-4111-8111-111111111111"); err != nil || !errors.Is(egress.Check(elsewhere, "10.20.1.1:22"), egress.ErrNotAllowed) {
		t.Fatal("another tenant's network", err)
	}
	tx, err := f.db.Begin(ctx, f.scope)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Tx.Rollback(ctx)
	if within, err := tx.Connecting(ctx); err != nil || egress.Check(within, "10.20.1.1:22") != nil {
		t.Fatal("within a transaction", err)
	}
	tx.Tx.Rollback(ctx)
	nothing, err := SetNetworkRules(ctx, f.adminPath, []egress.Rule{}, 1)
	if err != nil || nothing.Revision != 2 || nothing.Standard || !errors.Is(may("127.0.0.1:22"), egress.ErrNotAllowed) {
		t.Fatal("an empty list allows nothing", nothing, err)
	}
	if back, err := SetNetworkRules(ctx, f.adminPath, nil, 2); err != nil || back.Revision != 3 || !back.Standard || may("8.8.8.8:22") != nil {
		t.Fatal("back to the standard", back, err)
	}
	if read, _, err := ReadNetworkRules(ctx, f.adminPath); err != nil || read.Revision != 3 {
		t.Fatal(read, err)
	}

	// A server cannot change them, not even past the code.
	forge := func(name, sql string) {
		t.Helper()
		tx, err := f.db.Begin(ctx, f.scope)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Tx.Rollback(ctx)
		var refused *pgconn.PgError
		if _, err = tx.Tx.Exec(ctx, sql); !errors.As(err, &refused) || refused.Code != "42501" {
			t.Error(name, err)
		}
	}
	var reads, writes bool
	if err = f.db.Pool.QueryRow(ctx, `SELECT has_table_privilege('network_rules','SELECT'),has_table_privilege('network_rules','INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER') OR has_any_column_privilege('network_rules','INSERT, UPDATE, REFERENCES')`).Scan(&reads, &writes); err != nil || !reads || writes {
		t.Fatal("a server reads the rules and has no other right to them", reads, writes, err)
	}
	forge("a rule by the server", `INSERT INTO network_rules(revision,allow,set_by,set_at) VALUES(4,'[{"network":"0.0.0.0/0"}]','x',now())`)
	forge("a changed rule", `UPDATE network_rules SET allow='[]'`)
	forge("a deleted rule", `DELETE FROM network_rules`)

	// Past the command, the database keeps them in order and in shape.
	admin, err := connect(ctx, f.adminPath)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	for name, sql := range map[string]string{
		"a gap":                `INSERT INTO network_rules(revision,allow,set_by,set_at) VALUES(5,'[]','x',now())`,
		"a repeated revision":  `INSERT INTO network_rules(revision,allow,set_by,set_at) VALUES(3,'[]','x',now())`,
		"history rewritten":    `UPDATE network_rules SET allow='[]' WHERE revision=1`,
		"history deleted":      `DELETE FROM network_rules WHERE revision=1`,
		"history emptied":      `TRUNCATE network_rules`,
		"no list":              `INSERT INTO network_rules(revision,allow,set_by,set_at) VALUES(4,'{}','x',now())`,
		"a name":               `INSERT INTO network_rules(revision,allow,set_by,set_at) VALUES(4,'[{"network":"partner.example"}]','x',now())`,
		"a field nobody knows": `INSERT INTO network_rules(revision,allow,set_by,set_at) VALUES(4,'[{"network":"public","port":"22"}]','x',now())`,
	} {
		var refused *pgconn.PgError
		if _, err = admin.Exec(ctx, sql); !errors.As(err, &refused) || refused.Code != "23514" {
			t.Error(name, err)
		}
	}
	// A list in the right shape that this build does not understand closes
	// every door, and can be replaced.
	if _, err = admin.Exec(ctx, `INSERT INTO network_rules(revision,allow,set_by,set_at) VALUES(4,'[{"network":"public","ports":["ssh"]}]','x',now())`); err != nil {
		t.Fatal(err)
	}
	if _, err = f.db.Connecting(ctx, f.scope.Tenant); !errors.Is(err, ErrNetworkRules) {
		t.Fatal("a list that cannot be read", err)
	}
	if fixed, err := SetNetworkRules(ctx, f.adminPath, inside, 4); err != nil || fixed.Revision != 5 || may("10.20.1.1:22") != nil {
		t.Fatal(fixed, err)
	}
	if _, err = f.db.Connecting(ctx, "nobody"); err == nil {
		t.Fatal("a tenant that is none")
	}
}

// Go refuses a definition first and PostgreSQL guards the row; they must mean
// the same address and the same rule.
func TestGoAndPostgreSQLAgreeOnAddressesAndRules(t *testing.T) {
	f := newBrowserFixture(t)
	admin, err := connect(f.ctx, f.adminPath)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	raw, err := os.ReadFile("../../web/tests/fixtures/server-addresses.json")
	var list struct{ Valid, Refused []string }
	if err != nil || json.Unmarshal(raw, &list) != nil || len(list.Valid) < 15 {
		t.Fatal("the list of addresses", err)
	}
	addresses := append(list.Valid, list.Refused...)
	for _, address := range addresses {
		var database bool
		if err = admin.QueryRow(f.ctx, `SELECT freightctl_peer_address($1)`, address).Scan(&database); err != nil {
			t.Fatal(address, err)
		}
		if ours := egress.ValidAddress(address); ours != database {
			t.Errorf("%q: Go says %v, PostgreSQL %v", address, ours, database)
		}
	}
	var null bool
	if err = admin.QueryRow(f.ctx, `SELECT freightctl_peer_address(NULL)`).Scan(&null); err != nil || null {
		t.Error("no address at all", null, err)
	}
	for _, list := range [][]egress.Rule{{}, {{Network: "public"}}, {{Network: "loopback", Ports: []string{"22", "1-9"}, Tenants: []string{f.scope.Tenant}}}, {{Network: "10.20.0.0/16"}, {Network: "10.30.0.7"}, {Network: "fd12::/16"}, {Network: "fd12::7"}},
		{{Network: "10.20.0.1/16"}}, {{Network: "10.30.0.07"}}, {{Network: "FD12::/16"}}, {{Network: "fd12:0::/16"}}, {{Network: "private"}}, {{Network: ""}}, slices.Repeat([]egress.Rule{{Network: "public"}}, 200), slices.Repeat([]egress.Rule{{Network: "public"}}, 201)} {
		raw, _ := json.Marshal(list)
		var database bool
		if err = admin.QueryRow(f.ctx, `SELECT freightctl_network_rules_shape($1::jsonb)`, string(raw)).Scan(&database); err != nil {
			t.Fatalf("%.80s %v", raw, err)
		}
		if _, err = egress.New(list); (err == nil) != database {
			t.Errorf("%.80s: Go says %v, PostgreSQL %v", raw, err, database)
		}
	}
}
