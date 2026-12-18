package sftpd

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/ctlplne/freightctl/internal/custody"
)

// A write on a full custody disk answers a failure whose message says why,
// and never the filesystem's own text, which names internal storage paths.
func TestFullStorageAnswersAFixedReason(t *testing.T) {
	cause := fmt.Errorf("%w (write /srv/custody/tenant_partner_object: no space left on device)", custody.ErrStorageFull)
	got := protocolError(cause)
	if got != errStorageFull || strings.Contains(got.Error(), "/srv/") || !strings.Contains(got.Error(), "full") {
		t.Fatalf("full storage answered %v", got)
	}
	if protocolError(errors.New("other")) == errStorageFull {
		t.Fatal("an unrelated failure claimed full storage")
	}
}
