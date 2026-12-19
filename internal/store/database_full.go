package store

import (
	"errors"

	"github.com/jackc/pgx/v5/pgconn"
)

// IsDatabaseFull reports whether PostgreSQL refused a write because the
// disk holding its data is full (SQLSTATE 53100, disk_full).
//
// ELI5: freightctl writes two things for every file: the bytes, on the
// custody disk, and the record of them, in PostgreSQL. If PostgreSQL's own
// disk is full it cannot write the record, so the file is not accepted,
// just as a full custody disk turns the bytes away. Nothing is
// acknowledged that was not recorded; reads keep working, and the same
// request succeeds once an administrator frees space or adds storage.
func IsDatabaseFull(err error) bool {
	var pg *pgconn.PgError
	return errors.As(err, &pg) && pg.Code == "53100"
}
