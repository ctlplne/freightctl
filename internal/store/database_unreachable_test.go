package store

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"syscall"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

// retryAware stands in for pgconn's unexported wrapper of a query whose
// connection broke; it is told apart from other errors the same way.
type retryAware struct{ err error }

func (e retryAware) Error() string     { return "receive message failed: " + e.err.Error() }
func (e retryAware) SafeToRetry() bool { return true }
func (e retryAware) Unwrap() error     { return e.err }

func TestDatabaseUnreachableIsToldApartFromAnswersAndStops(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	// Nothing listens on port 1: a real failed connection attempt.
	_, refused := pgconn.Connect(ctx, "postgres://freightctl:x@127.0.0.1:1/freightctl?sslmode=disable&connect_timeout=2")
	var connect *pgconn.ConnectError
	if !errors.As(refused, &connect) {
		t.Fatalf("expected a connection error, got %v", refused)
	}
	reset := &net.OpError{Op: "read", Net: "tcp", Err: syscall.ECONNRESET}
	for _, c := range []struct {
		err  error
		want bool
	}{
		{refused, true},
		{fmt.Errorf("begin: %w", refused), true},
		{fmt.Errorf("lease check: %w", pgconn.ErrConnClosed), true},
		{retryAware{io.ErrUnexpectedEOF}, true},
		{retryAware{reset}, true},
		{&pgconn.PgError{Code: "53100"}, false},
		{fmt.Errorf("accept: %w", &pgconn.PgError{Code: "28P01"}), false},
		{context.Canceled, false},
		{fmt.Errorf("query: %w", context.DeadlineExceeded), false},
		{retryAware{context.Canceled}, false},
		// pgx hands back the socket's bare error when the connection breaks
		// while it waits for an answer; the socket's mark tells it apart.
		{&databaseSocketError{io.ErrUnexpectedEOF}, true},
		{fmt.Errorf("lease check: %w", &databaseSocketError{reset}), true},
		{&databaseSocketError{context.Canceled}, false},
		{io.ErrUnexpectedEOF, false},
		{reset, false},
		{ErrRevision, false},
		{nil, false},
	} {
		if got := IsDatabaseUnreachable(c.err); got != c.want {
			t.Errorf("IsDatabaseUnreachable(%v) = %t, want %t", c.err, got, c.want)
		}
	}
}

// TestDatabaseSocketsMarkTheirErrorsButNotTimeouts dials a real loopback
// socket through markDatabaseSockets: once the far end closes, a read
// returns a marked end of input that IsDatabaseUnreachable counts, while a
// read deadline (how pgx interrupts a read it cancels) comes back as the
// plain timeout, and the socket still reports its own addresses.
func TestDatabaseSocketsMarkTheirErrorsButNotTimeouts(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		c, err := l.Accept()
		if err == nil {
			accepted <- c
		}
		close(accepted)
	}()
	cfg, err := pgconn.ParseConfig("postgres://freightctl@" + l.Addr().String() + "/freightctl?sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	markDatabaseSockets(cfg)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := cfg.DialFunc(ctx, "tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if c.RemoteAddr().String() != l.Addr().String() {
		t.Fatalf("the marked socket reports %v, want %v", c.RemoteAddr(), l.Addr())
	}
	server := <-accepted
	if server == nil {
		t.Fatal("no connection accepted")
	}
	if err = c.SetReadDeadline(time.Now().Add(20 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	var network net.Error
	_, err = c.Read(make([]byte, 1))
	if _, marked := err.(*databaseSocketError); marked || !errors.As(err, &network) || !network.Timeout() {
		t.Fatalf("a read deadline came back as %T %v", err, err)
	}
	if err = c.SetReadDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
	server.Close()
	_, err = c.Read(make([]byte, 1))
	var socket *databaseSocketError
	if !errors.As(err, &socket) || !errors.Is(err, io.EOF) || !IsDatabaseUnreachable(err) {
		t.Fatalf("the far end's close came back as %T %v", err, err)
	}
}
