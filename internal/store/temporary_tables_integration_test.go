//go:build integration

package store

import (
	"errors"
	"testing"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// TestRuntimeSessionsCannotShadowTablesWithTemporaryOnes migrates a clean
// database and, as the runtime role, tries to put a look-alike of the event
// ledger the guard triggers read in front of the real one: as a temporary
// table, and as a table in a "$user" schema named after the role (the first
// entry of PostgreSQL's default search path, which any session may set).
// PostgreSQL refuses both (42501). It then gives
// those privileges back the ways an operator or a restore can: TEMPORARY to
// every role (as a new or restored database does) or to the runtime by
// name, CREATE on the database or the public schema, and a "$user" schema
// the runtime may create in. Each time readiness names runtime_role with
// the specific reason, a new process is refused at its startup gate, and
// init or restore-hold takes the privilege back; a "$user" schema owned by
// someone else makes init refuse too, until the administrator drops it.
func TestRuntimeSessionsCannotShadowTablesWithTemporaryOnes(t *testing.T) {
	ctx, adminPath, runtimePath, passwordPath := migrationDatabase(t)
	if err := Migrate(ctx, adminPath, passwordPath); err != nil {
		t.Fatal(err)
	}
	admin, err := connect(ctx, adminPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(admin.Close)
	var name string
	if err = admin.QueryRow(ctx, `SELECT current_database()`).Scan(&name); err != nil {
		t.Fatal(err)
	}
	const ledger = `(tenant_id uuid,partner_id uuid,event_id uuid,actor_id uuid,resource_id uuid,kind text,payload jsonb)`
	shadow := func(label string) {
		t.Helper()
		secret, err := secure.ReadSecret(runtimePath, 4096)
		if err != nil {
			t.Fatal(err)
		}
		conn, err := pgx.Connect(ctx, string(secret.Bytes))
		secret.Close()
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close(ctx)
		for _, attempt := range []string{`CREATE TEMP TABLE events` + ledger, `CREATE SCHEMA freightctl_runtime`, `CREATE TABLE public.shadow` + ledger} {
			_, err = conn.Exec(ctx, attempt)
			var pe *pgconn.PgError
			if !errors.As(err, &pe) || pe.Code != "42501" {
				t.Fatalf("%s: a runtime session ran %q: %v", label, attempt, err)
			}
		}
	}
	shadow("after init")
	db, err := Open(ctx, runtimePath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Pool.Close)
	database := pgx.Identifier{name}.Sanitize()
	for _, c := range []struct {
		grant, fix string
		want       error
	}{
		{"GRANT TEMPORARY ON DATABASE " + database + " TO PUBLIC", "init", ErrTemporaryTables},
		{"GRANT TEMPORARY ON DATABASE " + database + " TO PUBLIC", "restore-hold", ErrTemporaryTables},
		{"GRANT TEMPORARY ON DATABASE " + database + " TO freightctl_runtime", "init", ErrTemporaryTables},
		{"GRANT CREATE ON DATABASE " + database + " TO freightctl_runtime", "init", ErrRuntimeCreate},
		{"GRANT CREATE ON SCHEMA public TO PUBLIC", "restore-hold", ErrRuntimeCreate},
		{"GRANT CREATE ON SCHEMA public TO freightctl_runtime", "init", ErrRuntimeCreate},
	} {
		if _, err = admin.Exec(ctx, c.grant); err != nil {
			t.Fatal(err)
		}
		if failed, err := db.Readiness(ctx); failed != "runtime_role" || !errors.Is(err, c.want) {
			t.Fatalf("readiness after %s: %q %v", c.grant, failed, err)
		}
		if again, err := Open(ctx, runtimePath); !errors.Is(err, c.want) {
			if again != nil {
				again.Pool.Close()
			}
			t.Fatalf("a runtime process started after %s: %v", c.grant, err)
		}
		switch c.fix {
		case "init":
			err = Migrate(ctx, adminPath, passwordPath)
		case "restore-hold":
			_, err = HoldAfterRestore(ctx, adminPath)
		}
		if err != nil {
			t.Fatal(c.fix, err)
		}
		if failed, err := db.Readiness(ctx); failed != "" || err != nil {
			t.Fatalf("readiness after %s undid %s: %q %v", c.fix, c.grant, failed, err)
		}
		shadow("after " + c.fix + " undid " + c.grant)
	}

	// The "$user" route: a schema named after the runtime role, which it
	// may create in, comes first in the search path. The look-alike can be
	// made, but no freightctl process accepts that role, and init refuses
	// to call the database ready until the administrator removes it.
	if _, err = admin.Exec(ctx, `CREATE SCHEMA freightctl_runtime; GRANT USAGE, CREATE ON SCHEMA freightctl_runtime TO freightctl_runtime`); err != nil {
		t.Fatal(err)
	}
	secret, err := secure.ReadSecret(runtimePath, 4096)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := pgx.Connect(ctx, string(secret.Bytes))
	secret.Close()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = conn.Exec(ctx, `CREATE TABLE events`+ledger); err != nil {
		t.Fatal("the look-alike in the runtime's own schema", err)
	}
	var resolved string
	if err = conn.QueryRow(ctx, `SELECT 'events'::regclass::text`).Scan(&resolved); err != nil || resolved != "events" {
		t.Fatalf("an unqualified events did not resolve to the look-alike first: %q %v", resolved, err)
	}
	conn.Close(ctx)
	if failed, err := db.Readiness(ctx); failed != "runtime_role" || !errors.Is(err, ErrRuntimeCreate) {
		t.Fatalf("readiness with a writable \"$user\" schema: %q %v", failed, err)
	}
	if err = Migrate(ctx, adminPath, passwordPath); !errors.Is(err, ErrRuntimeCreate) {
		t.Fatalf("init with a writable \"$user\" schema: %v", err)
	}
	if _, err = admin.Exec(ctx, `DROP SCHEMA freightctl_runtime CASCADE`); err != nil {
		t.Fatal(err)
	}
	if err = Migrate(ctx, adminPath, passwordPath); err != nil {
		t.Fatal(err)
	}
	if failed, err := db.Readiness(ctx); failed != "" || err != nil {
		t.Fatalf("readiness after the schema was dropped: %q %v", failed, err)
	}
}
