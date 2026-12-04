package api

import (
	"fmt"
	"testing"

	"github.com/ctlplne/freightctl/internal/store"
)

// An unconfirmed commit is never reported as done or as an ordinary
// failure: the caller is told to retry with the same idempotency key.
func TestUnconfirmedCommitIsAnUnknownOutcomeNotAFailure(t *testing.T) {
	for _, err := range []error{store.ErrCommitUnconfirmed, fmt.Errorf("accept: %w", store.ErrCommitUnconfirmed)} {
		if code, message := errorStatus(err); code != 503 || message != "commit_outcome_unknown_retry_same_key" {
			t.Fatalf("%v: %d %s", err, code, message)
		}
	}
}
