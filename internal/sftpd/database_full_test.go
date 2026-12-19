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
