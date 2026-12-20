package store

import (
	"context"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/jackc/pgx/v5"
)

type AuditSnapshot struct {
	Format     string    `json:"format"`
	ID         string    `json:"id"`
	Tenant     string    `json:"tenant_id"`
	Partner    string    `json:"partner_id"`
	At         time.Time `json:"snapshot_at"`
	EventCount int       `json:"event_count"`
	Events     []Event   `json:"events"`
	Boundary   string    `json:"protection_boundary"`
}

// SnapshotEvents uses one MVCC view: rows do not drift while the export is read.
// A separate current-authority transaction is required before disclosure.
func (s *Store) SnapshotEvents(ctx context.Context, scope Scope, maxEvents, maxBytes int) (*AuditSnapshot, error) {
	if maxEvents < 1 || maxEvents > 100000 || maxBytes < 1024 || maxBytes > secure.MaxAuditPayload {
		return nil, ErrLimit
	}
	t, err := s.begin(ctx, scope, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	if err = t.Require("audit_read"); err != nil {
		return nil, err
	}
	if t.Root != "/" {
		return nil, ErrForbidden
	}
	snapshot := &AuditSnapshot{Format: secure.AuditFormat, ID: secure.NewID(), Tenant: scope.Tenant, Partner: scope.Partner, Events: make([]Event, 0), Boundary: "Signature detects changes after export. It does not prove the database was unmodified before this snapshot or that the receiver consumed it."}
	if err = t.Tx.QueryRow(ctx, `SELECT transaction_timestamp()`).Scan(&snapshot.At); err != nil {
		return nil, err
	}
	rows, err := t.Tx.Query(ctx, `SELECT event_id::text,actor_id::text,kind,resource_id::text,payload,happened_at FROM events ORDER BY happened_at,event_id LIMIT $1`, maxEvents+1)
	if err != nil {
		return nil, err
	}
	budget := 1024
	for rows.Next() {
		var e Event
		if err = rows.Scan(&e.ID, &e.ActorID, &e.Kind, &e.ResourceID, &e.Payload, &e.At); err != nil {
			rows.Close()
			return nil, err
		}
		budget += len(e.Payload) + len(e.Kind) + 512
		if len(snapshot.Events) >= maxEvents || budget > maxBytes {
			rows.Close()
			return nil, ErrLimit
		}
		snapshot.Events = append(snapshot.Events, redactOnboardingEvent(e))
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return nil, err
	}
	snapshot.EventCount = len(snapshot.Events)
	if err = t.Tx.Commit(ctx); err != nil {
		return nil, err
	}
	return snapshot, nil
}

// EventCursor names one event's place in recorded order: its recorded time,
// then its ID, which breaks ties.
type EventCursor struct {
	At time.Time `json:"recorded_at"`
	ID string    `json:"event_id"`
}

// AuditSegmentRead is one segment's events, read in one repeatable-read
// view: PriorCount events sit at or before the cursor in that same view,
// Events follow it in recorded order, and More says further events follow
// the last of them.
type AuditSegmentRead struct {
	At         time.Time
	PriorCount int64
	Events     []Event
	More       bool
}

// SnapshotEventsAfter reads the events after a cursor (from the first when
// it is nil), at most maxEvents and maxBytes of them, and recounts in the
// same view every event at or before the cursor. Comparing that recount
// with what earlier segments held shows whether an event committed late
// into a range already read, like a page slipped into a ledger after it
// was copied.
func (s *Store) SnapshotEventsAfter(ctx context.Context, scope Scope, after *EventCursor, maxEvents, maxBytes int) (*AuditSegmentRead, error) {
	if maxEvents < 1 || maxEvents > 100000 || maxBytes < 1024 || maxBytes > secure.MaxAuditPayload || (after != nil && (!ValidID(after.ID) || after.At.IsZero())) {
		return nil, ErrLimit
	}
	t, err := s.begin(ctx, scope, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	if err = t.Require("audit_read"); err != nil {
		return nil, err
	}
	if t.Root != "/" {
		return nil, ErrForbidden
	}
	read := &AuditSegmentRead{Events: make([]Event, 0)}
	if err = t.Tx.QueryRow(ctx, `SELECT transaction_timestamp()`).Scan(&read.At); err != nil {
		return nil, err
	}
	var at any
	var id any
	if after != nil {
		at, id = after.At, after.ID
		if err = t.Tx.QueryRow(ctx, `SELECT count(*) FROM events WHERE (happened_at,event_id)<=($1::timestamptz,$2::uuid)`, at, id).Scan(&read.PriorCount); err != nil {
			return nil, err
		}
	}
	rows, err := t.Tx.Query(ctx, `SELECT event_id::text,actor_id::text,kind,resource_id::text,payload,happened_at FROM events
		WHERE $1::timestamptz IS NULL OR (happened_at,event_id)>($1::timestamptz,$2::uuid) ORDER BY happened_at,event_id LIMIT $3`, at, id, maxEvents+1)
	if err != nil {
		return nil, err
	}
	budget := 1024
	for rows.Next() {
		var e Event
		if err = rows.Scan(&e.ID, &e.ActorID, &e.Kind, &e.ResourceID, &e.Payload, &e.At); err != nil {
			rows.Close()
			return nil, err
		}
		budget += len(e.Payload) + len(e.Kind) + 512
		if len(read.Events) >= maxEvents || budget > maxBytes {
			// One event that alone exceeds the budget can never be exported.
			if len(read.Events) == 0 {
				rows.Close()
				return nil, ErrLimit
			}
			read.More = true
			break
		}
		e.At = e.At.UTC()
		read.Events = append(read.Events, redactOnboardingEvent(e))
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return nil, err
	}
	read.At = read.At.UTC()
	return read, t.Tx.Commit(ctx)
}
