//go:build integration

package store

import (
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// TestAnIsolatedReaderWithExtraRightsIsFound: before a server relies on one
// of PostgreSQL's isolated readers it asks whether that role can still only
// read. It asks as the server, whose role sees nobody else's grants: a proof
// that reads the list of grants finds nothing wrong there, whatever the
// reader was given (D240). So each reader gets rights it must not have, one
// at a time, and the server has to hear of it.
func TestAnIsolatedReaderWithExtraRightsIsFound(t *testing.T) {
	ctx, adminPath, runtimePath, passwordPath := migrationDatabase(t)
	if err := Migrate(ctx, adminPath, passwordPath); err != nil {
		t.Fatal(err)
	}
	admin, err := connect(ctx, adminPath)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	server, err := connect(ctx, runtimePath)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	for _, c := range []struct {
		role, proof string
		grants      []string
	}{
		{"freightctl_retention_reader", "freightctl_retention_reader_safe", nil},
		{"freightctl_drain_reader", "freightctl_drain_reader_safe", nil},
		{"freightctl_limits_reader", "freightctl_limits_reader_safe", []string{"SELECT ON files", "SELECT(tenant_id) ON tenants", "INSERT ON partner_storage_limits", "INSERT ON partner_storage_rules"}},
	} {
		safe := func(want bool, after string) {
			t.Helper()
			var is bool
			began := time.Now()
			if err := server.QueryRow(ctx, `SELECT `+pgx.Identifier{c.proof}.Sanitize()+`()`).Scan(&is); err != nil || is != want {
				t.Fatalf("%s after %s: the server hears isolated=%t, %v", c.role, after, is, err)
			}
			t.Log(c.proof, is, time.Since(began).Round(100*time.Microsecond))
		}
		safe(true, "the migrations")
		for _, right := range append(c.grants, "DELETE ON files", "INSERT ON events", "UPDATE(state) ON delivery_intents", "TRUNCATE ON events", "SELECT(token_hash) ON credentials") {
			if _, err := admin.Exec(ctx, `GRANT `+right+` TO `+c.role); err != nil {
				t.Fatal(err)
			}
			safe(false, "GRANT "+right)
			if _, err := admin.Exec(ctx, `REVOKE `+right+` FROM `+c.role); err != nil {
				t.Fatal(err)
			}
			safe(true, "REVOKE "+right)
		}
	}
}
