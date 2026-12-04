package store

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// ErrCommitUnconfirmed means PostgreSQL committed the transaction locally but
// did not confirm that the synchronous standby has it. With synchronous
// replication, a COMMIT whose wait for the standby is cancelled (a statement
// timeout during a partition, for example) still returns success, with only a
// WARNING. freightctl never acknowledges such a commit: the caller sees an
// unknown outcome and retries with the same idempotency key, which replays
// the result if the commit survives and repeats the operation if it does not.
var ErrCommitUnconfirmed = errors.New("database commit was not confirmed by the synchronous standby; outcome unknown, retry with the same idempotency key")

// ErrStaleCluster means a reachable read-write server belongs to another
// database cluster, or to an older timeline than one this process has
// already used. A promoted standby always starts a new timeline, so an old
// primary that comes back as read-write is refused instead of silently
// serving older state.
var ErrStaleCluster = errors.New("database server is from another cluster or an older timeline than one already in use")

// clusterFence remembers which PostgreSQL cluster and timeline this pool has
// used, and which connections reported an unconfirmed synchronous commit.
type clusterFence struct {
	// commitWait bounds one COMMIT, including PostgreSQL's wait for the
	// synchronous standby. PostgreSQL turns statement_timeout off before it
	// commits, so without this bound a commit behind an unreachable standby
	// would wait forever.
	commitWait  time.Duration
	mu          sync.Mutex
	system      string
	timeline    int64
	unconfirmed sync.Map // *pgconn.PgConn -> struct{}
}

// notice marks a connection whose COMMIT stopped waiting for the standby.
// PostgreSQL words these warnings "canceling wait for synchronous
// replication ..." or "canceling the wait for synchronous replication ...".
func (f *clusterFence) notice(c *pgconn.PgConn, n *pgconn.Notice) {
	if n != nil && strings.EqualFold(n.Severity, "WARNING") && strings.Contains(n.Message, "wait for synchronous replication") {
		f.unconfirmed.Store(c, struct{}{})
	}
}

// observe admits a server's identity. The first read-write server sets the
// cluster; later servers must be the same cluster on the same or a newer
// timeline, and a newer timeline becomes the floor.
func (f *clusterFence) observe(system string, timeline int64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if system == "" || timeline < 1 || f.system != "" && system != f.system || timeline < f.timeline {
		return ErrStaleCluster
	}
	f.system, f.timeline = system, timeline
	return nil
}

// validate runs after the server authenticated and after any
// target_session_attrs check, for every candidate host. An error makes the
// driver try the next host.
func (f *clusterFence) validate(previous pgconn.ValidateConnectFunc) pgconn.ValidateConnectFunc {
	return func(ctx context.Context, c *pgconn.PgConn) error {
		if previous != nil {
			if err := previous(ctx, c); err != nil {
				return err
			}
		}
		// The WAL file name's first 8 hex digits are the current timeline.
		// A standby has no current WAL position of its own; it is admitted
		// for reads without moving the floor.
		results, err := c.Exec(ctx, `SELECT system_identifier::text, pg_is_in_recovery(), CASE WHEN pg_is_in_recovery() THEN '' ELSE substr(pg_walfile_name(pg_current_wal_lsn()),1,8) END FROM pg_control_system()`).ReadAll()
		if err != nil || len(results) != 1 || results[0].Err != nil || len(results[0].Rows) != 1 || len(results[0].Rows[0]) != 3 {
			return errors.New("database identity unavailable")
		}
		row := results[0].Rows[0]
		if string(row[1]) == "t" {
			return nil
		}
		timeline, err := strconv.ParseInt(string(row[2]), 16, 64)
		if err != nil {
			return ErrStaleCluster
		}
		return f.observe(string(row[0]), timeline)
	}
}

// replicatedTx refuses to report success for a commit PostgreSQL did not
// confirm on the synchronous standby.
type replicatedTx struct {
	pgx.Tx
	fence *clusterFence
}

// Commit bounds the COMMIT and reports what may be claimed about it.
// A COMMIT has three outcomes. PostgreSQL answers with an error: the
// transaction rolled back. PostgreSQL answers success with a cancelled-wait
// WARNING, or never answers before the bound (the driver then cuts the
// connection): the transaction may or may not survive, so the caller gets
// ErrCommitUnconfirmed and retries with the same idempotency key.
func (t *replicatedTx) Commit(ctx context.Context) error {
	c := t.Tx.Conn().PgConn()
	t.fence.unconfirmed.Delete(c)
	if t.fence.commitWait > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, t.fence.commitWait)
		defer cancel()
	}
	err := t.Tx.Commit(ctx)
	_, flagged := t.fence.unconfirmed.LoadAndDelete(c)
	return commitOutcome(err, flagged)
}

// commitOutcome turns what the driver saw into what the caller may claim.
func commitOutcome(err error, cancelledWait bool) error {
	if cancelledWait {
		return ErrCommitUnconfirmed
	}
	var refused *pgconn.PgError
	if err != nil && !errors.Is(err, pgx.ErrTxClosed) && !errors.Is(err, pgx.ErrTxCommitRollback) && !errors.As(err, &refused) {
		return ErrCommitUnconfirmed
	}
	return err
}
