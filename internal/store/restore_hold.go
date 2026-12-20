package store

import (
	"context"
	"encoding/json"
	"time"
)

// RestoreHold is what restore-hold did: how many deliveries it held, and
// how many of those had been queued, retrying or staging.
type RestoreHold struct {
	Held    int            `json:"held"`
	ByState map[string]int `json:"by_state"`
	// Restored says this database's identity differed from the recorded
	// one (it was restored into a new database); the hold acknowledged it.
	Restored bool `json:"restored"`
}

// restoreHeld is the observation a held delivery carries: why it stopped
// and where it was when the backup was taken.
type restoreHeld struct {
	Code     string `json:"code"`
	Previous string `json:"previous_state"`
}

// HoldAfterRestore is deployment maintenance for the moment after a restore
// from backup, before any freightctl process starts: like stopping every
// parcel still on the depot's list until someone checks with its recipient,
// it moves every delivery the backup lists as queued, retrying or staging
// (except an AS2 contracted replay, which keeps its own receiver contract)
// to blocked with the observation held_after_restore, each through its own
// journaled DeliveryTransitioned event under the delivery's own actor, in
// one transaction: all of them or none. A staging delivery loses its lease,
// so a worker still running would be fenced off before its publication
// intent. Drafts, deliveries being published, ambiguous ones and finished
// ones are left as they are: drafts never sent anything, and the others
// already wait for an observation. Its owner then releases each held
// delivery (delivery-release) or cancels it (delivery-cancel) after asking
// the receiver whether it arrived. Last, it records this database's own
// identity (migration 179), which acknowledges the restore: until then
// PostgreSQL refuses every new delivery attempt in a database restored or
// copied into a new one. It needs the admin reference.
func HoldAfterRestore(ctx context.Context, adminPath string) (*RestoreHold, error) {
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	p, err := connect(ctx, adminPath)
	if err != nil {
		return nil, err
	}
	defer p.Close()
	tx, err := p.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	var allowed bool
	if err = tx.QueryRow(ctx, `SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname=current_user`).Scan(&allowed); err != nil || !allowed {
		return nil, ErrForbidden
	}
	// Serialize with schema maintenance and other deployment commands.
	if _, err = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(721815033)`); err != nil {
		return nil, err
	}
	// A restored database grants TEMPORARY to every role again; take it back
	// before any runtime process starts (see ErrTemporaryTables).
	if err = revokeShadowing(ctx, tx); err != nil {
		return nil, err
	}
	type held struct {
		tenant, partner, actor string
		d                      Delivery
	}
	rows, err := tx.Query(ctx, `SELECT tenant_id::text,partner_id::text,actor_id::text,delivery_id::text,file_id::text,definition,definition_hash,state,revision,fence,attempts,coalesce(lease_owner::text,''),lease_until,next_at,observation
		FROM delivery_intents WHERE state IN ('queued','retry','staging') AND NOT coalesce(definition->'as2' ? 'receiver_contract',false)
		ORDER BY tenant_id,partner_id,delivery_id FOR UPDATE`)
	if err != nil {
		return nil, err
	}
	var all []held
	for rows.Next() {
		var h held
		d := &h.d
		if err = rows.Scan(&h.tenant, &h.partner, &h.actor, &d.ID, &d.FileID, &d.Definition, &d.DefinitionHash, &d.State, &d.Revision, &d.Fence, &d.Attempts, &d.LeaseOwner, &d.LeaseUntil, &d.NextAt, &d.Observation); err != nil {
			rows.Close()
			return nil, err
		}
		all = append(all, h)
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return nil, err
	}
	result := &RestoreHold{ByState: map[string]int{}}
	var recorded, current uint32
	if err = tx.QueryRow(ctx, `SELECT coalesce((SELECT database_oid FROM installation_identity),0),(SELECT oid FROM pg_database WHERE datname=current_database())`).Scan(&recorded, &current); err != nil {
		return nil, err
	}
	result.Restored = recorded != current
	for i := range all {
		h := &all[i]
		if _, err = tx.Exec(ctx, `SELECT set_config('freightctl.tenant_id',$1,true),set_config('freightctl.partner_id',$2,true),set_config('freightctl.actor_id',$3,true)`, h.tenant, h.partner, h.actor); err != nil {
			return nil, err
		}
		previous, state := h.d.Revision, h.d.State
		observation, err := json.Marshal(restoreHeld{Code: "held_after_restore", Previous: state})
		if err != nil {
			return nil, err
		}
		h.d.State, h.d.Observation, h.d.LeaseOwner, h.d.LeaseUntil = "blocked", observation, "", nil
		h.d.Revision++
		t := &Transaction{Tx: tx, Scope: Scope{Tenant: h.tenant, Partner: h.partner}, Actor: h.actor}
		if err = t.SaveDelivery(ctx, &h.d, previous); err != nil {
			return nil, err
		}
		result.Held++
		result.ByState[state]++
	}
	// Acknowledge the restore: this database's own identity is recorded
	// again, and new delivery attempts may start (migration 179).
	if _, err = tx.Exec(ctx, `INSERT INTO installation_identity(singleton,database_oid,recorded_at) VALUES(true,$1,clock_timestamp())
		ON CONFLICT (singleton) DO UPDATE SET database_oid=EXCLUDED.database_oid,recorded_at=EXCLUDED.recorded_at`, current); err != nil {
		return nil, err
	}
	return result, tx.Commit(ctx)
}
