package delivery

import (
	"errors"
	"fmt"
	"testing"

	secure "github.com/ctlplne/freightctl/internal/crypto"
)

// Each named refusal of the partner's certificate gets its own observation
// code, even wrapped or joined as the transport layers return it; anything
// else is a connection failure.
func TestReceiverRefusalNamesTheCertificateCause(t *testing.T) {
	for err, want := range map[error]string{
		fmt.Errorf("%w: %w", secure.ErrFTPSClient, secure.ErrPeerCertificateExpired): "receiver_certificate_expired",
		errors.Join(secure.ErrHTTPSRead, secure.ErrPeerCertificateUntrusted):         "receiver_certificate_untrusted",
		errors.Join(secure.ErrDAVDelivery, secure.ErrPeerCertificateNameMismatch):    "receiver_certificate_name_mismatch",
		secure.ErrFTPSClient:             "receiver_connection_failed",
		errors.New("connection refused"): "receiver_connection_failed",
	} {
		if got := receiverRefusal(err); got != want {
			t.Fatalf("%v: %s, want %s", err, got, want)
		}
	}
}
