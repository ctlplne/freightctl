package store

import (
	"context"
	"errors"
	"io"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestClusterFenceAdmitsOneClusterOnNonDecreasingTimelines(t *testing.T) {
	var f clusterFence
	steps := []struct {
		system   string
		timeline int64
		ok       bool
	}{
		{"7715019324032278568", 1, true},
		{"7715019324032278568", 1, true},  // the same primary again
		{"7715019324032278568", 2, true},  // a promoted standby
		{"7715019324032278568", 1, false}, // the old primary returns
		{"9999999999999999999", 3, false}, // another cluster
		{"", 3, false},
		{"7715019324032278568", 0, false},
		{"7715019324032278568", 3, true},
	}
	for i, s := range steps {
		err := f.observe(s.system, s.timeline)
		if (err == nil) != s.ok || err != nil && !errors.Is(err, ErrStaleCluster) {
			t.Fatalf("step %d %+v: %v", i, s, err)
		}
	}
	if f.timeline != 3 || f.system != "7715019324032278568" {
		t.Fatalf("floor %s/%d", f.system, f.timeline)
	}
}

func TestClusterFenceFlagsOnlyCancelledSynchronousWaits(t *testing.T) {
	var f clusterFence
	c1, c2, c3 := &pgconn.PgConn{}, &pgconn.PgConn{}, &pgconn.PgConn{}
	f.notice(c1, &pgconn.Notice{Severity: "WARNING", Message: "canceling wait for synchronous replication due to user request"})
	f.notice(c2, &pgconn.Notice{Severity: "WARNING", Message: "canceling the wait for synchronous replication and terminating connection due to administrator command"})
	f.notice(c3, &pgconn.Notice{Severity: "NOTICE", Message: "relation already exists, skipping"})
	f.notice(c3, &pgconn.Notice{Severity: "WARNING", Message: "there is no transaction in progress"})
	f.notice(c3, nil)
	for c, want := range map[*pgconn.PgConn]bool{c1: true, c2: true, c3: false} {
		if _, got := f.unconfirmed.Load(c); got != want {
			t.Errorf("flagged %v, want %v", got, want)
		}
	}
}

func TestCommitOutcomeNeverReportsAnUnansweredCommitAsDone(t *testing.T) {
	refused := &pgconn.PgError{Code: "40001", Message: "could not serialize access"}
	for _, c := range []struct {
		name          string
		err           error
		cancelledWait bool
		want          error
	}{
		{"confirmed", nil, false, nil},
		{"wait cancelled, success reply", nil, true, ErrCommitUnconfirmed},
		{"server refused", refused, false, refused},
		{"connection cut before any reply", io.ErrUnexpectedEOF, false, ErrCommitUnconfirmed},
		{"commit bound reached", context.DeadlineExceeded, false, ErrCommitUnconfirmed},
		{"already rolled back", pgx.ErrTxCommitRollback, false, pgx.ErrTxCommitRollback},
		{"already closed", pgx.ErrTxClosed, false, pgx.ErrTxClosed},
	} {
		if got := commitOutcome(c.err, c.cancelledWait); !errors.Is(got, c.want) || (c.want == nil) != (got == nil) {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}
