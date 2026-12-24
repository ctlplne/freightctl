//go:build integration

package store

import (
	"errors"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
)

// TestAShortAccountChangeFailsNobodyElse: while somebody changes the
// partner's accounts, or only reads the approvals, every request that needs
// the accounts to stay as they are waits a moment instead of failing. If it
// takes too long, the request says so by name and well before anybody could
// be waiting for it in vain.
func TestAShortAccountChangeFailsNobodyElse(t *testing.T) {
	f := newBrowserFixture(t)
	endpoint, _ := endpointParticipant(t, f, []string{"read", "deliver", "list"})
	needed := func(need func(*Transaction) error) error {
		t.Helper()
		x, err := f.db.Begin(f.ctx, f.scope)
		if err != nil {
			t.Fatal(err)
		}
		defer x.Tx.Rollback(f.ctx)
		return need(x)
	}
	needs := map[string]func(*Transaction) error{
		"an approved task": func(x *Transaction) error {
			return x.CheckProcessingReview(f.ctx, secure.NewID(), 1, secure.Digest(nil))
		},
		"an artifact exchange": func(x *Transaction) error {
			return x.validateExchangeEndpointParticipants(f.ctx, ExchangeEndpointDefinition{Recipient: endpoint, Senders: []ExchangeParticipant{endpoint}})
		},
		"a received message": func(x *Transaction) error { return x.ConnectionAuthorityFence(f.ctx) },
	}
	for what, need := range needs {
		change, err := f.db.BeginApproval(f.ctx, f.scope)
		if err != nil {
			t.Fatal(err)
		}
		released := make(chan error, 1)
		go func() {
			time.Sleep(300 * time.Millisecond)
			released <- change.Tx.Rollback(f.ctx)
		}()
		began := time.Now()
		err = needed(need)
		waited := time.Since(began)
		if gone := <-released; gone != nil {
			t.Fatal(gone)
		}
		if err != nil || waited < 200*time.Millisecond {
			t.Fatalf("%s during a short account change: %v after %s", what, err, waited)
		}

		// One that does not end.
		if change, err = f.db.BeginApproval(f.ctx, f.scope); err != nil {
			t.Fatal(err)
		}
		began = time.Now()
		err = needed(need)
		waited = time.Since(began)
		change.Tx.Rollback(f.ctx)
		if !errors.Is(err, ErrAccountsBusy) || waited > 2*accountsPatience {
			t.Fatalf("%s during a long account change: %v after %s", what, err, waited)
		}
	}

	// Many hold the fence together, and an account change waits for them.
	first, err := f.db.Begin(f.ctx, f.scope)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Tx.Rollback(f.ctx)
	if err = first.fenceAccounts(f.ctx); err != nil {
		t.Fatal(err)
	}
	if err = needed(func(x *Transaction) error { return x.fenceAccounts(f.ctx) }); err != nil {
		t.Fatal("a second reader", err)
	}
	other, err := f.db.Begin(f.ctx, f.scope)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Tx.Rollback(f.ctx)
	var exclusive bool
	if err = other.Tx.QueryRow(f.ctx, `SELECT pg_try_advisory_xact_lock(hashtextextended($1,0))`, f.scope.Tenant+":"+f.scope.Partner+":accounts").Scan(&exclusive); err != nil || exclusive {
		t.Fatal("an account change beside a reader", exclusive, err)
	}
}
