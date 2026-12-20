package store

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// Delivery is a projection of immutable transition events. Definition is frozen
// at draft creation. Worker identities and lease times are issued by PostgreSQL.
type Delivery struct {
	ID             string          `json:"id"`
	FileID         string          `json:"file_id"`
	Definition     json.RawMessage `json:"definition"`
	DefinitionHash string          `json:"definition_hash"`
	State          string          `json:"state"`
	Revision       int64           `json:"revision"`
	Fence          int64           `json:"fence"`
	Attempts       int             `json:"attempts"`
	LeaseOwner     string          `json:"lease_owner"`
	LeaseUntil     *time.Time      `json:"lease_until"`
	NextAt         time.Time       `json:"next_at"`
	Observation    json.RawMessage `json:"observation"`
}

const deliveryCapacityNamespace int32 = 721815035
const deliveryCapacity int32 = 2

// DeliveryWorkerSlot caps this initial database-wide worker profile at two
// streams across processes. A retained session lock disappears on process death.
func (s *Store) DeliveryWorkerSlot(ctx context.Context) (func() error, func(), error) {
	conn, err := s.Pool.Acquire(ctx)
	if err != nil {
		return nil, nil, err
	}
	for slot := int32(0); slot < deliveryCapacity; slot++ {
		var locked bool
		if err = conn.QueryRow(ctx, `SELECT pg_try_advisory_lock($1,$2)`, deliveryCapacityNamespace, slot).Scan(&locked); err != nil {
			conn.Release()
			return nil, nil, err
		}
		if locked {
			// The HTTP upload and its response can check the slot concurrently.
			// A PostgreSQL connection handles one command at a time.
			var mu sync.Mutex
			released := false
			check := func() error {
				mu.Lock()
				defer mu.Unlock()
				if released {
					return ErrState
				}
				return conn.Conn().Ping(ctx)
			}
			release := func() {
				mu.Lock()
				defer mu.Unlock()
				if released {
					return
				}
				released = true
				cleanup, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				defer cancel()
				if _, err := conn.Exec(cleanup, `SELECT pg_advisory_unlock($1,$2)`, deliveryCapacityNamespace, slot); err != nil {
					_ = conn.Conn().Close(cleanup)
				}
				conn.Release()
			}
			return check, release, nil
		}
	}
	conn.Release()
	return nil, nil, ErrLimit
}

// DeliveryObservationSlot uses the sender's stream budget with an automatic
// transaction release, without acquiring a second pooled connection.
func (t *Transaction) DeliveryObservationSlot(ctx context.Context) error {
	for slot := int32(0); slot < deliveryCapacity; slot++ {
		var locked bool
		if err := t.Tx.QueryRow(ctx, `SELECT pg_try_advisory_xact_lock($1,$2)`, deliveryCapacityNamespace, slot).Scan(&locked); err != nil {
			return err
		}
		if locked {
			return nil
		}
	}
	return ErrLimit
}

// DeliveryStagedSince says whether every transition of this actor's
// delivery from revision through current left it staging under fence:
// the same attempt, only renewed. A staging attempt renews its lease every
// five seconds and each renewal is a revision, so a command aimed at that
// attempt asks this rather than insisting on the newest revision. A
// missing revision, another state or another fence anywhere in between
// (a publication intent, a takeover) answers false.
func (t *Transaction) DeliveryStagedSince(ctx context.Context, id string, revision, current, fence int64) (bool, error) {
	if !ValidID(id) || revision < 1 || revision > current {
		return false, nil
	}
	var seen, other int64
	err := t.Tx.QueryRow(ctx, `SELECT count(*),count(*) FILTER (WHERE payload->>'state' IS DISTINCT FROM 'staging' OR (payload->>'fence')::bigint IS DISTINCT FROM $7) FROM events
 WHERE tenant_id=$1 AND partner_id=$2 AND actor_id=$3 AND resource_id=$4 AND kind='DeliveryTransitioned' AND (payload->>'revision')::bigint BETWEEN $5 AND $6`,
		t.Scope.Tenant, t.Scope.Partner, t.Actor, id, revision, current, fence).Scan(&seen, &other)
	return err == nil && seen == current-revision+1 && other == 0, err
}

func (t *Transaction) Delivery(ctx context.Context, id string, lock bool) (*Delivery, error) {
	if !ValidID(id) {
		return nil, ErrNotFound
	}
	q := `SELECT delivery_id::text,file_id::text,definition,definition_hash,state,revision,fence,attempts,coalesce(lease_owner::text,''),lease_until,next_at,observation FROM delivery_intents WHERE delivery_id=$1 AND actor_id=$2`
	if lock {
		q += ` FOR UPDATE`
	}
	d := &Delivery{}
	err := t.Tx.QueryRow(ctx, q, id, t.Actor).Scan(&d.ID, &d.FileID, &d.Definition, &d.DefinitionHash, &d.State, &d.Revision, &d.Fence, &d.Attempts, &d.LeaseOwner, &d.LeaseUntil, &d.NextAt, &d.Observation)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	return d, err
}

// OwnedDelivery is one of the caller's own direct deliveries with the time
// of its latest change, read by the same statement so the two agree.
type OwnedDelivery struct {
	Delivery
	ChangedAt time.Time
}

// OwnedDeliveries lists, by ID after the given one, the caller's own direct
// deliveries made under its current authority revision and namespace root:
// the ones it may still read and act on. It also says whether an access
// change has left any unfinished delivery out, like a parcel booked under
// an old badge that the new badge cannot collect.
func (t *Transaction) OwnedDeliveries(ctx context.Context, after string, limit int) ([]OwnedDelivery, bool, error) {
	return t.OwnedDeliveriesInState(ctx, after, "", limit)
}

// DeliveryStates are the states a delivery can be in (migration 7).
var DeliveryStates = []string{"draft", "queued", "staging", "publishing", "retry", "succeeded", "ambiguous", "blocked", "cancelled"}

// OwnedDeliveriesInState is OwnedDeliveries limited to one state, or every
// state when state is empty.
func (t *Transaction) OwnedDeliveriesInState(ctx context.Context, after, state string, limit int) ([]OwnedDelivery, bool, error) {
	if (after != "" && !ValidID(after)) || limit < 1 || limit > 101 || (state != "" && !slices.Contains(DeliveryStates, state)) {
		return nil, false, ErrNotFound
	}
	rows, err := t.Tx.Query(ctx, `SELECT i.delivery_id::text,i.file_id::text,i.definition,i.definition_hash,i.state,i.revision,i.fence,i.attempts,coalesce(i.lease_owner::text,''),i.lease_until,i.next_at,i.observation,e.happened_at
		FROM delivery_intents i JOIN events e ON (e.tenant_id,e.partner_id,e.event_id)=(i.tenant_id,i.partner_id,i.changed_event_id)
		WHERE i.actor_id=$1 AND i.definition->>'authority_revision'=$2::bigint::text AND i.definition->>'namespace_root'=$3 AND ($4::uuid IS NULL OR i.delivery_id>$4::uuid)
		AND ($6='' OR i.state=$6)
		ORDER BY i.delivery_id LIMIT $5`, t.Actor, t.AuthorityRevision, t.Root, nullableID(after), limit, state)
	if err != nil {
		return nil, false, err
	}
	out := make([]OwnedDelivery, 0, limit)
	for rows.Next() {
		var o OwnedDelivery
		d := &o.Delivery
		if err = rows.Scan(&d.ID, &d.FileID, &d.Definition, &d.DefinitionHash, &d.State, &d.Revision, &d.Fence, &d.Attempts, &d.LeaseOwner, &d.LeaseUntil, &d.NextAt, &d.Observation, &o.ChangedAt); err != nil {
			rows.Close()
			return nil, false, err
		}
		out = append(out, o)
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return nil, false, err
	}
	var blocked bool
	err = t.Tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM delivery_intents WHERE actor_id=$1 AND state NOT IN ('succeeded','cancelled')
		AND (definition->>'authority_revision' IS DISTINCT FROM $2::bigint::text OR definition->>'namespace_root' IS DISTINCT FROM $3))`, t.Actor, t.AuthorityRevision, t.Root).Scan(&blocked)
	return out, blocked, err
}

func (t *Transaction) CompletedDeliveryEvent(ctx context.Context, d *Delivery) (string, error) {
	var event string
	err := t.Tx.QueryRow(ctx, `SELECT e.event_id::text FROM delivery_intents i
		JOIN events e ON (i.tenant_id,i.partner_id,i.actor_id,i.changed_event_id,i.delivery_id)=(e.tenant_id,e.partner_id,e.actor_id,e.event_id,e.resource_id)
		WHERE i.delivery_id=$1 AND i.actor_id=$2 AND i.revision=$3 AND i.definition_hash=$4 AND i.state='succeeded'
		AND e.kind='DeliveryTransitioned' AND e.payload->>'revision'=$3::bigint::text
		AND e.payload->>'definition_hash'=$4 AND e.payload->>'state'='succeeded' AND e.payload->'observation'=$5::jsonb`,
		d.ID, t.Actor, d.Revision, d.DefinitionHash, d.Observation).Scan(&event)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrRevision
	}
	return event, err
}

func (t *Transaction) DatabaseTime(ctx context.Context) (time.Time, error) {
	var now time.Time
	err := t.Tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now)
	return now.UTC().Truncate(time.Microsecond), err
}
func (t *Transaction) SaveDelivery(ctx context.Context, d *Delivery, previous int64) error {
	event, err := t.Append(ctx, "DeliveryTransitioned", d.ID, d)
	if err != nil {
		return err
	}
	if previous == 0 {
		_, err = t.Tx.Exec(ctx, `INSERT INTO delivery_intents(tenant_id,partner_id,actor_id,delivery_id,file_id,definition,definition_hash,state,revision,fence,attempts,lease_owner,lease_until,next_at,observation,changed_event_id) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,nullif($12,'')::uuid,$13,$14,$15,$16)`, t.Scope.Tenant, t.Scope.Partner, t.Actor, d.ID, d.FileID, d.Definition, d.DefinitionHash, d.State, d.Revision, d.Fence, d.Attempts, d.LeaseOwner, d.LeaseUntil, d.NextAt, d.Observation, event)
		return err
	}
	tag, err := t.Tx.Exec(ctx, `UPDATE delivery_intents SET state=$1,revision=$2,fence=$3,attempts=$4,lease_owner=nullif($5,'')::uuid,lease_until=$6,next_at=$7,observation=$8,changed_event_id=$9 WHERE delivery_id=$10 AND actor_id=$11 AND revision=$12`, d.State, d.Revision, d.Fence, d.Attempts, d.LeaseOwner, d.LeaseUntil, d.NextAt, d.Observation, event, d.ID, t.Actor, previous)
	if err == nil && tag.RowsAffected() != 1 {
		return ErrRevision
	}
	var pe *pgconn.PgError
	if errors.As(err, &pe) && pe.Code == "55000" {
		return ErrRestoreUnacknowledged
	}
	return err
}
func (t *Transaction) DeliveryReplay(ctx context.Context, key, meaning string) (*Delivery, error) {
	if _, err := t.Tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, t.Scope.Tenant+":"+t.Scope.Partner+":"+t.Actor+":delivery-receipt:"+key); err != nil {
		return nil, err
	}
	var prior string
	var data []byte
	err := t.Tx.QueryRow(ctx, `SELECT request_hash,result FROM delivery_receipts WHERE actor_id=$1 AND request_key=$2`, t.Actor, key).Scan(&prior, &data)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if prior != meaning {
		return nil, ErrConflict
	}
	var d Delivery
	err = json.Unmarshal(data, &d)
	return &d, err
}
func (t *Transaction) DeliveryReceipt(ctx context.Context, key, meaning string, d *Delivery) error {
	data, err := json.Marshal(d)
	if err != nil {
		return err
	}
	event, err := t.Append(ctx, "DeliveryCommandCompleted", d.ID, map[string]any{"request_key": key, "request_hash": meaning, "result": json.RawMessage(data)})
	if err != nil {
		return err
	}
	_, err = t.Tx.Exec(ctx, `INSERT INTO delivery_receipts VALUES($1,$2,$3,$4,$5,$6,$7,$8)`, t.Scope.Tenant, t.Scope.Partner, t.Actor, key, meaning, d.ID, data, event)
	return err
}

// AS4CallbackPending finds this actor's pushed AS4 delivery waiting for
// the receipt of one message to be posted back (callback agreement).
func (t *Transaction) AS4CallbackPending(ctx context.Context, messageID string) (string, error) {
	var id string
	err := t.Tx.QueryRow(ctx, `SELECT delivery_id::text FROM delivery_intents
		WHERE actor_id=$1 AND state='ambiguous' AND observation->>'code'='as4_receipt_pending' AND definition->>'schema_version'='12'
		  AND definition->'as4'->'receiver_contract'->>'receipt'='signed-nrr-callback' AND definition->'as4'->'message'->>'message_id'=$2`,
		t.Actor, messageID).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrNotFound
	}
	return id, err
}

// AS4PullOffers lists this actor's AS4 deliveries waiting on one channel for
// one pinned puller, oldest message first, at most limit of them.
func (t *Transaction) AS4PullOffers(ctx context.Context, mpc, pullerPin string, limit int) ([]string, error) {
	if limit < 1 || limit > 1000 {
		return nil, ErrLimit
	}
	rows, err := t.Tx.Query(ctx, `SELECT delivery_id::text FROM delivery_intents
		WHERE actor_id=$1 AND state='ambiguous' AND observation->>'code'='as4_pull_offered' AND definition->>'schema_version'='12'
		  AND definition->'as4'->'pull'->>'mpc'=$2 AND definition->'as4'->'pull'->>'puller_certificate_sha256'=$3
		ORDER BY definition->'as4'->'message'->>'timestamp', delivery_id LIMIT $4`, t.Actor, mpc, pullerPin, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}
