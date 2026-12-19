package store

import (
	"errors"
	"fmt"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
)

// TestDatabaseFullIsNamedOnlyForDiskFull: only PostgreSQL's disk_full
// (53100) is a full database, however deeply it is wrapped; out of memory,
// too many connections and other errors are not.
func TestDatabaseFullIsNamedOnlyForDiskFull(t *testing.T) {
	full := &pgconn.PgError{Code: "53100", Message: `could not extend file "base/16384/16400": No space left on device`}
	if !IsDatabaseFull(full) || !IsDatabaseFull(fmt.Errorf("commit: %w", full)) {
		t.Fatal("disk_full was not named")
	}
	for _, other := range []error{nil, errors.New("no space"), &pgconn.PgError{Code: "53200"}, &pgconn.PgError{Code: "53300"}, &pgconn.PgError{Code: "40001"}, ErrState} {
		if IsDatabaseFull(other) {
			t.Fatal("named full:", other)
		}
	}
}
