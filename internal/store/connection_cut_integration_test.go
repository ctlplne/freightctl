//go:build integration

package store

import (
	"context"
	"errors"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/jackc/pgx/v5/pgconn"
)

// relayedStore opens the runtime store through a TCP relay to the real
// PostgreSQL; cut drops every relayed connection and refuses new ones.
func relayedStore(t *testing.T, ctx context.Context) (*Store, func()) {
	t.Helper()
	runtimePath := os.Getenv("FREIGHTCTL_TEST_RUNTIME_FILE")
	if runtimePath == "" {
		t.Fatal("real PostgreSQL references required; run scripts/integration.sh")
	}
	secret, err := secure.ReadSecret(runtimePath, 4096)
	if err != nil {
		t.Fatal(err)
	}
	direct, err := url.Parse(string(secret.Bytes))
	secret.Close()
	if err != nil {
		t.Fatal("invalid fixture connection reference")
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var conns []net.Conn
	cut := func() {
		mu.Lock()
		defer mu.Unlock()
		l.Close()
		for _, c := range conns {
			c.Close()
		}
		conns = nil
	}
	t.Cleanup(cut)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			u, err := net.Dial("tcp", direct.Host)
			if err != nil {
				c.Close()
				continue
			}
			mu.Lock()
			conns = append(conns, c, u)
			mu.Unlock()
			go func() { _, _ = io.Copy(u, c); u.Close() }()
			go func() { _, _ = io.Copy(c, u); c.Close() }()
		}
	}()
	relayed := *direct
	relayed.Host = l.Addr().String()
	ref := filepath.Join(t.TempDir(), "relayed.dsn")
	if err = os.WriteFile(ref, []byte(relayed.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	db, err := Open(ctx, ref)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Pool.Close)
	return db, cut
}

// TestConnectionCutIsALostDatabaseWhicheverWayPgxReportsIt cuts a relay to
// the real PostgreSQL two ways. A held connection whose far end went away
// is pinged, as the delivery worker checks its slot: pgx hands back the
// socket's own bare error ("unexpected EOF" or "connection reset by
// peer"), without its connect or retry-aware wrapper, and only the socket's
// mark (databaseSocketError) tells it apart from someone else's network
// error. A query cut while it waits for its answer comes back as pgx's
// "conn closed", which says the same thing. Both are a lost database, so
// HTTPS answers 503 database_unavailable and the CLI says it lost the
// connection.
func TestConnectionCutIsALostDatabaseWhicheverWayPgxReportsIt(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	db, cut := relayedStore(t, ctx)
	held, err := db.Pool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	cut()
	time.Sleep(50 * time.Millisecond)
	err = held.Conn().Ping(ctx)
	held.Release()
	var connect *pgconn.ConnectError
	var driver interface{ SafeToRetry() bool }
	var socket *databaseSocketError
	if err == nil || errors.As(err, &connect) || errors.As(err, &driver) || errors.Is(err, pgconn.ErrConnClosed) || !errors.As(err, &socket) {
		t.Fatalf("the ping on a cut connection did not come back as the socket's own error: %T %v", err, err)
	}
	if !IsDatabaseUnreachable(err) {
		t.Fatalf("a ping on a cut connection is not a lost database: %T %v", err, err)
	}
	t.Logf("ping on a cut connection: %v (lost database)", err)

	db, cut = relayedStore(t, ctx)
	waited := make(chan error, 1)
	started := time.Now()
	go func() {
		_, err := db.Pool.Exec(ctx, `SELECT pg_sleep(2)`)
		waited <- err
	}()
	time.Sleep(500 * time.Millisecond)
	cut()
	err = <-waited
	if err == nil || time.Since(started) >= 2*time.Second {
		t.Fatalf("the query was answered before the cut: %v", err)
	}
	if !IsDatabaseUnreachable(err) {
		t.Fatalf("a query cut while it waited for its answer is not a lost database: %T %v", err, err)
	}
	t.Logf("query cut while it waited for its answer: %v (lost database)", err)
}
