package api

import (
	"errors"
	"fmt"
	"testing"

	"github.com/ctlplne/freightctl/internal/store"
	"github.com/jackc/pgx/v5/pgconn"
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

// A lost connection to PostgreSQL is answered 503 database_unavailable, so
// a client can tell an outage from a refusal, unless it lost a commit's
// outcome, which keeps its own answer: retry with the same key.
func TestLostDatabaseConnectionIsNamedButALostCommitKeepsItsAnswer(t *testing.T) {
	if code, message := errorStatus(fmt.Errorf("begin: %w", pgconn.ErrConnClosed)); code != 503 || message != "database_unavailable" {
		t.Fatalf("lost connection: %d %s", code, message)
	}
	lostCommit := errors.Join(store.ErrCommitUnconfirmed, pgconn.ErrConnClosed)
	if code, message := errorStatus(lostCommit); code != 503 || message != "commit_outcome_unknown_retry_same_key" {
		t.Fatalf("lost commit: %d %s", code, message)
	}
	if code, message := errorStatus(&pgconn.PgError{Code: "28P01"}); message == "database_unavailable" {
		t.Fatalf("PostgreSQL's own answer: %d %s", code, message)
	}
}

// A request that waited in vain for somebody else's account change is told so
// by name, and not that something unexpected happened.
func TestAccountsBusyIsNamed(t *testing.T) {
	if code, message := errorStatus(fmt.Errorf("read run: %w", store.ErrAccountsBusy)); code != 503 || message != "accounts_busy" {
		t.Fatal(code, message)
	}
}
