package store

import "context"

func (t *Transaction) AS2ReplayAuthorized(ctx context.Context, d *Delivery) (bool, error) {
	var approved bool
	err := t.Tx.QueryRow(ctx, `SELECT freightctl_as2_replay_authorized($1,$2,$3,$4,$5)`,
		t.Scope.Tenant, t.Scope.Partner, t.Actor, d.ID, d.Revision).Scan(&approved)
	return approved, err
}
