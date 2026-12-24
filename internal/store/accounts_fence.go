package store

import (
	"context"
	"errors"
	"time"
)

// ErrAccountsBusy says that somebody was changing the partner's accounts or
// approvals for longer than this request could wait. Nothing was done.
var ErrAccountsBusy = errors.New("the partner's accounts or approvals are being changed right now; nothing was done, repeat the same request")

// accountsPatience is how long a request waits for that.
const accountsPatience = 2 * time.Second

// fenceAccounts keeps every account of the partner as it is until this
// transaction ends: whoever may do something now still may when it is done.
// Any number of readers hold this fence together, but not while somebody
// changes an account or decides an approval, which takes milliseconds.
//
// PostgreSQL's own function (migration 60) asks once and gives up, since it
// is asked while other locks are held: two transactions that wait for one
// another would wait forever. So one harmless click on a list could make an
// unrelated request fail. This asks again for a moment, like somebody who
// knocks a few times instead of leaving at once or camping at the door. It
// never waits inside PostgreSQL, so whoever waits for this transaction gets
// on after two seconds at the latest. The function finds the fence held.
func (t *Transaction) fenceAccounts(ctx context.Context) error {
	if t.Tx == nil {
		return ErrIsolation
	}
	began := time.Now()
	for pause := 5 * time.Millisecond; ; pause = min(2*pause, 100*time.Millisecond) {
		var held bool
		if err := t.Tx.QueryRow(ctx, `SELECT pg_try_advisory_xact_lock_shared(hashtextextended($1,0))`, t.Scope.Tenant+":"+t.Scope.Partner+":accounts").Scan(&held); err != nil {
			return err
		}
		if held {
			_, err := t.Tx.Exec(ctx, `SELECT freightctl_authority_read_lock($1,$2)`, t.Scope.Tenant, t.Scope.Partner)
			return err
		}
		if time.Since(began)+pause > accountsPatience {
			return ErrAccountsBusy
		}
		timer := time.NewTimer(pause)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}
