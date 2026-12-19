package store

import (
	"context"
	"errors"
	"io"
	"net"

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
	// A failed connection attempt, or a query whose connection broke
	// (pgconn wraps that in its own retry-aware error), with a network
	// cause. A bare end of input or network error without the driver's
	// wrapper is someone else's, such as an interrupted client upload.
	var connect *pgconn.ConnectError
	var driver interface{ SafeToRetry() bool }
	if !errors.As(err, &connect) && !errors.As(err, &driver) {
		return false
	}
	var network net.Error
	return errors.As(err, &network) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)
}
