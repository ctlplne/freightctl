//go:build integration

package workflow

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/ctlplne/freightctl/internal/store"
)

// copies puts n copies of a delivery into the database, past every guard, as
// its owner can. state, nextAt and address are SQL for what may differ, where n
// is the number of the copy.
func (f *fixture) copies(t *testing.T, delivery string, n int, state, nextAt, address string) {
	t.Helper()
	tx, err := f.admin.Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(f.ctx)
	for _, sql := range []string{`SET LOCAL session_replication_role=replica`, fmt.Sprintf(`INSERT INTO delivery_intents(tenant_id,partner_id,actor_id,delivery_id,file_id,definition,definition_hash,state,revision,fence,attempts,next_at,observation,changed_event_id)
		SELECT tenant_id,partner_id,actor_id,gen_random_uuid(),file_id,jsonb_set(definition,'{destination,address}',to_jsonb(%s)),definition_hash,%s,2,0,0,%s,observation,changed_event_id
		FROM delivery_intents,generate_series(1,%d) n WHERE delivery_id='%s'`, address, state, nextAt, n, delivery)} {
		if _, err = tx.Exec(f.ctx, sql); err != nil {
			t.Fatal(err)
		}
	}
	if err = tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
}

func (f *fixture) anyDelivery(t *testing.T) (id string) {
	t.Helper()
	if err := f.admin.QueryRow(f.ctx, `SELECT delivery_id::text FROM delivery_intents ORDER BY delivery_id LIMIT 1`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

// arrived finishes n waiting deliveries, past every guard.
func (f *fixture) arrived(t *testing.T, n int) {
	t.Helper()
	if _, err := f.admin.Exec(f.ctx, fmt.Sprintf(`DO $$ BEGIN SET LOCAL session_replication_role=replica;
		UPDATE delivery_intents SET state='succeeded' WHERE delivery_id IN (SELECT delivery_id FROM delivery_intents WHERE state='retry' LIMIT %d); END $$`, n)); err != nil {
		t.Fatal(err)
	}
}

// deliveriesRead is how many deliveries PostgreSQL has looked at, in the table
// or in one of its indexes. It may still count earlier transactions of this
// connection, so only a difference says something.
func deliveriesRead(t *testing.T, f *fixture, asked *store.Transaction) (read int) {
	t.Helper()
	if err := asked.Tx.QueryRow(f.ctx, `SELECT sum(pg_stat_get_xact_tuples_returned(c)) FROM (SELECT 'delivery_intents'::regclass::oid AS c UNION ALL SELECT indexrelid FROM pg_index WHERE indrelid='delivery_intents'::regclass) x`).Scan(&read); err != nil {
		t.Fatal(err)
	}
	return read
}

// Files that wait for a partner's server for a day fill a line. An account has
// room for ten thousand of them, no more, and a finished one makes room again.
// To count them PostgreSQL reads the open ones only, not the account's whole
// history.
func TestAnAccountHasRoomForTenThousandOpenDeliveries(t *testing.T) {
	if store.MaxOpenDeliveries != 10000 {
		t.Fatal("docs/delivery-worker.md says ten thousand, the code", store.MaxOpenDeliveries)
	}
	f := setup(t)
	w := f.approved(t, f.definition())
	request := RunRequest{Workflow: Reference{ID: w.ID, Version: w.Version, Hash: w.Hash}, FileID: f.file.ID}
	if _, err := f.s.Run(f.ctx, f.scope, "first", request); err != nil {
		t.Fatal(err)
	}
	one := f.anyDelivery(t)
	const finished = 5000
	f.copies(t, one, finished, `'succeeded'`, `next_at`, `'127.0.0.1:9'::text`)
	f.copies(t, one, store.MaxOpenDeliveries-4, `(ARRAY['draft','queued','retry','ambiguous'])[n%4+1]`, `next_at`, `'127.0.0.1:9'::text`)
	if _, err := f.admin.Exec(f.ctx, `VACUUM ANALYZE delivery_intents`); err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.Run(f.ctx, f.scope, "the-last-two", request); err != nil {
		t.Fatal("no room for ten thousand", err)
	}
	if _, err := f.s.Run(f.ctx, f.scope, "two-too-many", request); !errors.Is(err, store.ErrLimit) || !strings.Contains(err.Error(), "10000 deliveries open") {
		t.Fatal("more than ten thousand", err)
	}
	asked, err := f.s.Custody.DB.Begin(f.ctx, f.scope)
	if err != nil {
		t.Fatal(err)
	}
	defer asked.Tx.Rollback(f.ctx)
	before := deliveriesRead(t, f, asked)
	open, err := asked.OpenDeliveries(f.ctx)
	if err != nil || open != store.MaxOpenDeliveries {
		t.Fatal("the account has open", open, err)
	}
	if read := deliveriesRead(t, f, asked) - before; read < store.MaxOpenDeliveries || read > store.MaxOpenDeliveries+100 {
		t.Error("PostgreSQL read the finished ones, too:", read)
	}
	asked.Tx.Rollback(f.ctx)
	f.arrived(t, 2)
	if _, err = f.s.Run(f.ctx, f.scope, "two-have-arrived", request); err != nil {
		t.Fatal("no room although two have arrived", err)
	}
}

// A schedule whose account has no room leaves the files where they are and
// says why. They are taken up as soon as there is room again.
func TestAScheduleWaitsForRoom(t *testing.T) {
	f, x, due := scheduleFixture(t, 60, "all", true)
	if _, err := f.s.Run(f.ctx, f.scope, "first", RunRequest{Workflow: x.Workflow, FileID: f.file.ID}); err != nil {
		t.Fatal(err)
	}
	f.copies(t, f.anyDelivery(t), store.MaxOpenDeliveries-1, `'retry'`, `next_at+interval '1 day'`, `'127.0.0.1:9'::text`)
	s := saveSchedule(t, f, x, "", 0, "patient")
	waitSchedule(t, f, due)
	if _, v := tickSchedule(t, f, s, "no-room"); v.Reason != "delivery_capacity" || len(v.Occurrences) != 0 || len(v.RunIDs) != 0 {
		t.Fatalf("without room: %+v", v)
	}
	f.arrived(t, 1)
	if _, v := tickSchedule(t, f, s, "room-again"); len(v.RunIDs) != 1 {
		t.Fatalf("with room again: %+v", v)
	}
}
