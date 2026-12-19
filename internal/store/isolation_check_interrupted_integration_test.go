//go:build integration

package store

import (
	"context"
	"errors"
	"testing"
	"time"
)

// TestAnInterruptedIsolationCheckReportsWhatInterruptedIt pins what a
// transaction and readiness say when the writer-isolation check cannot
// finish. Every transaction asks PostgreSQL whether the credential writers
// are still isolated before it runs. That question can be cut short by a
// cancelled request, a deadline or a lost connection, and the answer used to
// be "required database isolation is not active" in every case, which sent
// an operator hunting for a security misconfiguration that was not there. A
// stale delivery worker whose attempt was cancelled by its refused lease
// renewal reported exactly that.
//
// Here the check is made slower without changing its answer (the original
// function still decides, a few seconds later). A transaction whose deadline
// passes during the check is refused with the deadline, not the isolation
// error; readiness, whose own bound is two seconds, says the database is
// unavailable rather than naming writer isolation; and with time to finish,
// the same check admits the transaction as before.
func TestAnInterruptedIsolationCheckReportsWhatInterruptedIt(t *testing.T) {
	f := newBrowserFixture(t)
	admin, err := connect(f.ctx, f.adminPath)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	if _, err = admin.Exec(f.ctx, `ALTER FUNCTION public.freightctl_guest_writer_safe() RENAME TO freightctl_guest_writer_safe_checked;
CREATE FUNCTION public.freightctl_guest_writer_safe() RETURNS boolean LANGUAGE sql STABLE AS $$ SELECT public.freightctl_guest_writer_safe_checked() FROM pg_sleep(3) $$;
GRANT EXECUTE ON FUNCTION public.freightctl_guest_writer_safe() TO freightctl_runtime`); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(f.ctx, 1500*time.Millisecond)
	defer cancel()
	began := time.Now()
	if tx, err := f.db.Begin(ctx, f.scope); err == nil || errors.Is(err, ErrIsolation) || !errors.Is(err, context.DeadlineExceeded) {
		if tx != nil {
			tx.Tx.Rollback(f.ctx)
		}
		t.Fatalf("a transaction whose deadline passed during the isolation check: %v", err)
	}
	if waited := time.Since(began); waited < time.Second {
		t.Fatalf("the transaction stopped after %s, before reaching the slowed check", waited)
	}

	if check, err := f.db.Readiness(f.ctx); check != "database" || err == nil || errors.Is(err, ErrIsolation) {
		t.Fatalf("readiness during an unfinished isolation check: %q %v", check, err)
	}

	tx, err := f.db.Begin(f.ctx, f.scope)
	if err != nil {
		t.Fatalf("the finished check no longer admits the transaction: %v", err)
	}
	if err = tx.Tx.Rollback(f.ctx); err != nil {
		t.Fatal(err)
	}
}
