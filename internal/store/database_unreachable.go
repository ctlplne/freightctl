package store

import (
	"context"
	"errors"
	"io"
	"net"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

// IsDatabaseUnreachable reports whether an operation failed because
// PostgreSQL could not be reached, or the connection to it was lost, rather
// than because PostgreSQL answered with a refusal.
//
// ELI5: freightctl writes down every decision in PostgreSQL before it acts
// on it. If the line to PostgreSQL is cut (the server stopped, the network
// dropped, a firewall closed the connection), nothing after that moment was
// written down, so nothing after it was done or acknowledged. That is
// neither a refusal nor a bug: the same request works once the database is
// reachable again. Anything PostgreSQL itself answered (a full disk, a
// wrong password, a conflict) is reported as that answer instead, a bad
// TLS or protocol setting is a configuration problem rather than an
// outage, and a request the caller cancelled or let time out stopped
// itself.
func IsDatabaseUnreachable(err error) bool {
	if err == nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	var answered *pgconn.PgError
	if errors.As(err, &answered) {
		return false
	}
	if errors.Is(err, pgconn.ErrConnClosed) {
		return true
	}
	// An error from a database connection's own socket, however pgx handed
	// it back (see databaseSocketError).
	var socket *databaseSocketError
	if errors.As(err, &socket) {
		return true
	}
	// A failed connection attempt, or a query whose connection broke while
	// it was being sent (pgconn wraps that in its own retry-aware error),
	// with a network cause. A bare end of input or network error without
	// the driver's wrapper or the socket's mark is someone else's, such as
	// an interrupted client upload.
	var connect *pgconn.ConnectError
	var driver interface{ SafeToRetry() bool }
	if !errors.As(err, &connect) && !errors.As(err, &driver) {
		return false
	}
	var network net.Error
	return errors.As(err, &network) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)
}

// databaseSocketError is an error from the socket under a database
// connection. pgx wraps a failure it meets while sending a query, but hands
// back the socket's bare error ("unexpected EOF", "connection reset by
// peer") when the connection breaks while it waits for the answer. Which
// one happens depends on when the cut lands, so marking every error at the
// socket is how IsDatabaseUnreachable tells a lost database connection from
// an unrelated network error, such as an interrupted client upload, either
// way: like stamping every letter from one sender so a torn envelope is
// still recognized.
type databaseSocketError struct{ err error }

func (e *databaseSocketError) Error() string { return e.err.Error() }
func (e *databaseSocketError) Unwrap() error { return e.err }

// databaseSocket marks the errors of the socket under a database connection
// (see databaseSocketError). Timeouts pass through unmarked: pgx sets a
// deadline to interrupt a read it cancels and expects that timeout back.
type databaseSocket struct{ net.Conn }

func (c databaseSocket) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	return n, markSocket(err)
}

func (c databaseSocket) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	return n, markSocket(err)
}

func markSocket(err error) error {
	var network net.Error
	if err == nil || errors.As(err, &network) && network.Timeout() {
		return err
	}
	return &databaseSocketError{err}
}

// markDatabaseSockets makes every connection the config dials, cancel
// requests included, a databaseSocket.
func markDatabaseSockets(cfg *pgconn.Config) {
	dial := cfg.DialFunc
	if dial == nil {
		dial = (&net.Dialer{KeepAlive: 5 * time.Minute}).DialContext
	}
	cfg.DialFunc = func(ctx context.Context, network, addr string) (net.Conn, error) {
		conn, err := dial(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		return databaseSocket{conn}, nil
	}
}
