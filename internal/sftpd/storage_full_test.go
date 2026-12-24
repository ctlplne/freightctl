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
	if got := protocolError(custody.ErrPartnerCapacity); got != errStorageQuota {
		t.Fatalf("a partner at its limit was answered %v", got)
	}
	if got := protocolError(custody.ErrFileLimit); got != errFileLimit {
		t.Fatalf("a file over the limit was answered %v", got)
	}
	for cause, want := range map[error]string{cause: errStorageFull.Error(), custody.ErrPartnerCapacity: errStorageQuota.Error(), custody.ErrFileLimit: errFileLimit.Error(),
		errors.New("open /srv/custody/x"): "artifact transfer failed"} {
		if got := scpReason(errors.Join(errSCP, cause)); got != want {
			t.Fatalf("scp prints %q for %v", got, cause)
		}
	}
	if protocolError(errors.New("other")) == errStorageFull {
		t.Fatal("an unrelated failure claimed full storage")
	}
}
