package pesitrecv

import (
	"errors"
	"fmt"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/pesit"
)

// The partner's operator can tell a server without room, where trying again
// later helps, from a quota and from a file that is wrong.
func TestTheDiagnosticSaysWhatIsMissing(t *testing.T) {
	for name, c := range map[string]struct {
		err  error
		want pesit.Diagnostic
	}{
		"full disk":           {fmt.Errorf("%w (no space left on device)", custody.ErrStorageFull), pesit.DiagNoResources},
		"full database":       {fmt.Errorf("accept: %w", &pgconn.PgError{Code: "53100"}), pesit.DiagNoResources},
		"database away":       {fmt.Errorf("accept: %w", pgconn.ErrConnClosed), pesit.DiagNoResources},
		"partner's own limit": {custody.ErrPartnerCapacity, pesit.DiagQuota},
		"another file":        {custody.ErrIntegrity, pesit.DiagFileExists},
		"anything else":       {errors.New("other"), pesit.DiagSystem},
	} {
		var got *pesit.Refusal
		if !errors.As(diagnostic(c.err), &got) || got.Diagnostic != c.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}
