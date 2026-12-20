//go:build integration

package store

import (
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/jackc/pgx/v5/pgconn"
)

// TestEveryFunctionResolvesNamesInAFixedOrder gives the runtime role a
// schema it may create in, as an administrator's later grant could, and has
// a runtime session put a look-alike event ledger there and move that schema
// to the front of its own search path, as any session may (freightctl's own
// pool fixes search_path=public, but the guards must hold against direct SQL
// with the runtime role too). The session then forges a
// file projection: a real FileAccepted event's id, which satisfies the
// foreign key, with a different file and digest that only the look-alike
// row vouches for. The file-event guard must still read the real ledger and
// refuse it. Then no function freightctl defines may resolve names through
// the session's search path.
func TestEveryFunctionResolvesNamesInAFixedOrder(t *testing.T) {
	ctx, adminPath, runtimePath, passwordPath := migrationDatabase(t)
	if err := Migrate(ctx, adminPath, passwordPath); err != nil {
		t.Fatal(err)
	}
	scope := Scope{Tenant: secure.NewID(), Partner: secure.NewID()}
	tokenPath := filepath.Join(t.TempDir(), "token")
	if err := secure.WriteToken(tokenPath); err != nil {
		t.Fatal(err)
	}
	if err := Provision(ctx, adminPath, scope.Tenant, scope.Partner, tokenPath); err != nil {
		t.Fatal(err)
	}
	secret, err := secure.ReadSecret(tokenPath, 64)
	if err != nil {
		t.Fatal(err)
	}
	scope.TokenHash = secure.Digest(secret.Bytes)
	secret.Close()
	db, err := Open(ctx, runtimePath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Pool.Close()
	tx, err := db.Begin(ctx, scope)
	if err != nil {
		t.Fatal(err)
	}
	real := &File{ID: secure.NewID(), Size: 3, SHA256: secure.Digest([]byte("abc")), Policy: "integrity-only-v1"}
	if err = tx.Accept(ctx, "real", Meaning(real.Size, real.SHA256), real); err != nil {
		t.Fatal(err)
	}
	if err = tx.Tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}

	admin, err := connect(ctx, adminPath)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	if _, err = admin.Exec(ctx, `CREATE SCHEMA freightctl_runtime; GRANT USAGE, CREATE ON SCHEMA freightctl_runtime TO freightctl_runtime`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { admin.Exec(ctx, `DROP SCHEMA IF EXISTS freightctl_runtime CASCADE`) })

	tx, err = db.Begin(ctx, scope)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Tx.Rollback(ctx)
	forged, digest := secure.NewID(), secure.Digest([]byte("forged"))
	payload, _ := json.Marshal(map[string]string{"sha256": digest, "size_bytes": "3", "policy": "integrity-only-v1"})
	if _, err = tx.Tx.Exec(ctx, `CREATE TABLE freightctl_runtime.events (tenant_id uuid, partner_id uuid, event_id uuid, actor_id uuid, resource_id uuid, kind text, payload jsonb)`); err != nil {
		t.Fatal("the look-alike ledger", err)
	}
	if _, err = tx.Tx.Exec(ctx, `INSERT INTO freightctl_runtime.events VALUES ($1,$2,$3,NULL,$4,'FileAccepted',$5)`, scope.Tenant, scope.Partner, real.EventID, forged, payload); err != nil {
		t.Fatal("the forged entry", err)
	}
	// In this session an unqualified "events" now means the look-alike.
	if _, err = tx.Tx.Exec(ctx, `SET LOCAL search_path = freightctl_runtime, public`); err != nil {
		t.Fatal(err)
	}
	var seen int
	if err = tx.Tx.QueryRow(ctx, `SELECT count(*) FROM events WHERE event_id=$1 AND resource_id=$2`, real.EventID, forged).Scan(&seen); err != nil || seen != 1 {
		t.Fatalf("the session does not see the look-alike first: %d %v", seen, err)
	}
	_, err = tx.Tx.Exec(ctx, `INSERT INTO files VALUES($1,$2,$3,$4,$5,$6,$7)`, scope.Tenant, scope.Partner, forged, 3, digest, "integrity-only-v1", real.EventID)
	var pe *pgconn.PgError
	if !errors.As(err, &pe) || pe.Code != "23514" || pe.Message != "file projection requires its exact FileAccepted event" {
		t.Fatalf("a file projection vouched for only by a look-alike ledger: %v", err)
	}
	tx.Tx.Rollback(ctx)

	rows, err := admin.Query(ctx, `SELECT p.oid::regprocedure::text FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
		WHERE n.nspname='public' AND p.prokind IN ('f','p')
		  AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid='pg_proc'::regclass AND d.objid=p.oid AND d.deptype='e')
		  AND NOT ('search_path=pg_catalog, public, pg_temp' = ANY(coalesce(p.proconfig,'{}')))
		ORDER BY 1`)
	if err != nil {
		t.Fatal(err)
	}
	var loose []string
	for rows.Next() {
		var name string
		if err = rows.Scan(&name); err != nil {
			t.Fatal(err)
		}
		loose = append(loose, name)
	}
	rows.Close()
	if rows.Err() != nil || len(loose) != 0 {
		t.Fatalf("%d functions resolve names through the session's search path, such as %.200v", len(loose), loose)
	}
}
