package smtpd

import (
	"fmt"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/ctlplne/freightctl/internal/custody"
)

// A mail that finds no room is put off (4xx), so the sender's mail server
// keeps it and tries again; only a file over the limit is refused for good.
func TestNoRoomPutsAMailOff(t *testing.T) {
	for name, c := range map[string]struct {
		err    error
		code   int
		reason string
	}{
		"full disk":           {fmt.Errorf("%w (no space left on device)", custody.ErrStorageFull), 452, "storage_full"},
		"full database":       {fmt.Errorf("accept: %w", &pgconn.PgError{Code: "53100"}), 452, "storage_full"},
		"quota":               {custody.ErrCapacity, 452, "storage_quota_reached"},
		"partner's own limit": {custody.ErrPartnerCapacity, 452, "storage_quota_reached"},
		"one file too large":  {custody.ErrFileLimit, 552, "attachment_too_big"},
	} {
		if got := storeRefusal(c.err); got.code != c.code || got.reason != c.reason {
			t.Errorf("%s: %+v", name, got)
		}
	}
}
