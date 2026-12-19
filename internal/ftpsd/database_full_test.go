package ftpsd

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
)

// TestFTPAnswers452ForAFullDatabase: an FTP client gets 452 (insufficient
// storage) with a fixed reason when PostgreSQL's disk is full.
func TestFTPAnswers452ForAFullDatabase(t *testing.T) {
	err := publicError(fmt.Errorf("accept: %w", &pgconn.PgError{Code: "53100", Message: `could not extend file "base/16384/16400": No space left on device`}))
	var reply storageReply
	if !errors.As(err, &reply) || reply.FTPReplyCode() != 452 || !strings.Contains(reply.Error(), "database is full") || strings.Contains(reply.Error(), "base/") {
		t.Fatal("full database", err)
	}
}
