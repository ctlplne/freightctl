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
