package sftpd

import (
	"fmt"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
)

// TestSFTPNamesAFullDatabase: an SFTP client hears a fixed reason when the
// file could not be recorded because PostgreSQL's disk is full, never
// PostgreSQL's own text, which names internal files.
func TestSFTPNamesAFullDatabase(t *testing.T) {
	full := fmt.Errorf("accept: %w", &pgconn.PgError{Code: "53100", Message: `could not extend file "base/16384/16400": No space left on device`})
	if err := protocolError(full); err != errDatabaseFull {
		t.Fatal("full database", err)
	}
}

// TestSFTPNamesAnUnreachableDatabase: when the connection to PostgreSQL is
// lost, an SFTP client hears that the database is unavailable and that
// nothing more was recorded, not the driver's "conn closed".
func TestSFTPNamesAnUnreachableDatabase(t *testing.T) {
	if err := protocolError(fmt.Errorf("accept: %w", pgconn.ErrConnClosed)); err != errDatabaseUnavailable {
		t.Fatal("unreachable database", err)
	}
	if err := protocolError(fmt.Errorf("accept: %w", &pgconn.PgError{Code: "28P01"})); err == errDatabaseUnavailable {
		t.Fatal("PostgreSQL's own answer was reported as an outage")
	}
}
