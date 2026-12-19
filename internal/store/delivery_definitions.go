package store

import (
	"context"
	"encoding/json"
	"time"
)

// DeliveryDefinitionUse is one recent delivery's definition and when its
// state last changed, for reports about what deliveries rely on.
type DeliveryDefinitionUse struct {
	ID         string          `json:"delivery_id"`
	Definition json.RawMessage `json:"definition"`
	ChangedAt  time.Time       `json:"changed_at"`
}

// RecentDeliveryDefinitions lists the caller's own deliveries whose state
// changed within since, newest first, at most limit. It needs the same
// authority as Attention's partner_certificate_expiry section: a root
// account that may read and deliver.
func (s *Store) RecentDeliveryDefinitions(ctx context.Context, scope Scope, since time.Duration, limit int) ([]DeliveryDefinitionUse, error) {
	if since < time.Hour || since > 400*24*time.Hour || since%time.Second != 0 || limit < 1 || limit > 10000 {
		return nil, ErrLimit
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	t, err := s.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	if t.Root != "/" || !t.Has("read") || !t.Has("deliver") {
		return nil, ErrForbidden
	}
	rows, err := t.Tx.Query(ctx, `SELECT d.delivery_id::text,d.definition,e.happened_at FROM delivery_intents d
		JOIN events e ON (e.tenant_id,e.partner_id,e.event_id)=(d.tenant_id,d.partner_id,d.changed_event_id)
		WHERE d.actor_id=$1 AND e.happened_at>now()-$2::bigint*interval '1 second'
		ORDER BY e.happened_at DESC,d.delivery_id LIMIT $3`, t.Actor, int64(since/time.Second), limit)
	if err != nil {
		return nil, err
	}
	out := []DeliveryDefinitionUse{}
	for rows.Next() {
		var u DeliveryDefinitionUse
		if err = rows.Scan(&u.ID, &u.Definition, &u.ChangedAt); err != nil {
			rows.Close()
			return nil, err
		}
		out = append(out, u)
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return nil, err
	}
	if err = t.Reauthorize(ctx); err != nil {
		return nil, err
	}
	return out, t.Tx.Commit(ctx)
}

// RecentAS2Preparations lists the caller's own AS2 messages prepared within
// since, newest first, at most limit: each preparation's exact definition,
// which pins our signing and the partner's encryption certificate by
// SHA-256, and when it was prepared. A prepared message is sent later, so
// its certificates matter before any delivery names them. Same authority as
// RecentDeliveryDefinitions.
func (s *Store) RecentAS2Preparations(ctx context.Context, scope Scope, since time.Duration, limit int) ([]DeliveryDefinitionUse, error) {
	if since < time.Hour || since > 400*24*time.Hour || since%time.Second != 0 || limit < 1 || limit > 10000 {
		return nil, ErrLimit
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	t, err := s.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	if t.Root != "/" || !t.Has("read") || !t.Has("deliver") {
		return nil, ErrForbidden
	}
	rows, err := t.Tx.Query(ctx, `SELECT p.prepared_id::text,p.definition_wire,e.happened_at FROM as2_prepared_messages p
		JOIN events e ON (e.tenant_id,e.partner_id,e.event_id)=(p.tenant_id,p.partner_id,p.event_id)
		WHERE p.actor_id=$1 AND e.happened_at>now()-$2::bigint*interval '1 second'
		ORDER BY e.happened_at DESC,p.prepared_id LIMIT $3`, t.Actor, int64(since/time.Second), limit)
	if err != nil {
		return nil, err
	}
	out := []DeliveryDefinitionUse{}
	for rows.Next() {
		var u DeliveryDefinitionUse
		var wire string
		if err = rows.Scan(&u.ID, &wire, &u.ChangedAt); err != nil {
			rows.Close()
			return nil, err
		}
		u.Definition = json.RawMessage(wire)
		out = append(out, u)
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return nil, err
	}
	if err = t.Reauthorize(ctx); err != nil {
		return nil, err
	}
	return out, t.Tx.Commit(ctx)
}
