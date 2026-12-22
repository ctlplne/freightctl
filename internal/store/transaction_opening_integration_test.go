//go:build integration

package store

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// tripCounter counts how often a question, or questions sent together, went
// to PostgreSQL and back.
type tripCounter struct{ trips atomic.Int64 }

func (c *tripCounter) TraceQueryStart(ctx context.Context, _ *pgx.Conn, _ pgx.TraceQueryStartData) context.Context {
	c.trips.Add(1)
	return ctx
}
func (c *tripCounter) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}
func (c *tripCounter) TraceBatchStart(ctx context.Context, _ *pgx.Conn, _ pgx.TraceBatchStartData) context.Context {
	c.trips.Add(1)
	return ctx
}
func (c *tripCounter) TraceBatchQuery(context.Context, *pgx.Conn, pgx.TraceBatchQueryData) {}
func (c *tripCounter) TraceBatchEnd(context.Context, *pgx.Conn, pgx.TraceBatchEndData)     {}

// TestATransactionOpensInThreeTrips: every request opens a transaction, and
// a download opens one for each 256 KiB, so each trip here is paid all the
// time.
func TestATransactionOpensInThreeTrips(t *testing.T) {
	f := newBrowserFixture(t)
	config := f.db.Pool.Config()
	counter := &tripCounter{}
	config.ConnConfig.Tracer = counter
	pool, err := pgxpool.NewWithConfig(f.ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	db := &Store{Pool: pool, fence: f.db.fence}
	for _, options := range []pgx.TxOptions{{}, {AccessMode: pgx.ReadOnly, IsoLevel: pgx.RepeatableRead}} {
		for round := range 3 {
			counter.trips.Store(0)
			tx, err := db.begin(f.ctx, f.scope, options)
			if err != nil {
				t.Fatal(err)
			}
			// The first rounds also stamp the account as used, which is a
			// transaction of its own.
			if trips := counter.trips.Load(); round > 0 && trips != 3 {
				t.Errorf("a transaction with %+v opened in %d trips, not 3", options, trips)
			}
			var level, readOnly string
			if err = tx.Tx.QueryRow(f.ctx, `SELECT current_setting('transaction_isolation'),current_setting('transaction_read_only')`).Scan(&level, &readOnly); err != nil {
				t.Fatal(err)
			}
			if want := options.AccessMode == pgx.ReadOnly; (readOnly == "on") != want || (level == "repeatable read") != want {
				t.Errorf("a transaction with %+v runs as %s, read only %s", options, level, readOnly)
			}
			if err = tx.Tx.Rollback(f.ctx); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// TestTheOpeningChecksDecideFirst: the questions travel together, but a
// check that fails must be the answer, whatever came after it, and a
// connection that has asked before must notice a change at once.
func TestTheOpeningChecksDecideFirst(t *testing.T) {
	f := newBrowserFixture(t)
	admin, err := connect(f.ctx, f.adminPath)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	config := f.db.Pool.Config()
	config.MaxConns = 2 // one of them stamps the account as used
	pool, err := pgxpool.NewWithConfig(f.ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	db, stranger := &Store{Pool: pool, fence: f.db.fence}, f.scope
	stranger.TokenHash = secure.Digest([]byte("nobody has this credential"))
	open := func(scope Scope) error {
		tx, err := db.Begin(f.ctx, scope)
		if err == nil {
			err = tx.Tx.Rollback(f.ctx)
		}
		return err
	}
	// Enough rounds for every connection to remember how it asks.
	fine := func(when string) {
		t.Helper()
		for range 12 {
			if err := open(f.scope); err != nil {
				t.Fatal(when, err)
			}
			if err := open(stranger); !errors.Is(err, ErrUnauthorized) {
				t.Fatal(when, "a stranger got", err)
			}
		}
	}
	fine("at first")
	for what, change := range map[string][2]string{
		"a table without row security": {`ALTER TABLE agents NO FORCE ROW LEVEL SECURITY`, `ALTER TABLE agents FORCE ROW LEVEL SECURITY`},
		"the account writer":           {`ALTER FUNCTION freightctl_project_account() SECURITY INVOKER`, `ALTER FUNCTION freightctl_project_account() SECURITY DEFINER`},
		"the partner writer":           {`ALTER FUNCTION freightctl_project_partner() SET search_path = public`, `ALTER FUNCTION freightctl_project_partner() SET search_path = pg_catalog, public, pg_temp`},
		"the connection writer":        {`GRANT EXECUTE ON FUNCTION freightctl_connection_provision_project() TO freightctl_runtime`, `REVOKE EXECUTE ON FUNCTION freightctl_connection_provision_project() FROM freightctl_runtime`},
		"the guest credential writer":  {`ALTER FUNCTION freightctl_project_guest_credential() SET row_security = off`, `ALTER FUNCTION freightctl_project_guest_credential() SET row_security = on`},
	} {
		if _, err = admin.Exec(f.ctx, change[0]); err != nil {
			t.Fatal(what, err)
		}
		for range 4 {
			if err := open(f.scope); !errors.Is(err, ErrIsolation) {
				t.Error(what, "was changed, and a transaction opened with", err)
			}
			if err := open(stranger); !errors.Is(err, ErrIsolation) {
				t.Error(what, "was changed, and a stranger got", err)
			}
		}
		if _, err = admin.Exec(f.ctx, change[1]); err != nil {
			t.Fatal(what, err)
		}
		fine("after " + what + " was put back")
	}
}
