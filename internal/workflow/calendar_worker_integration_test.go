//go:build integration && sshpeer && (linux || darwin)

package workflow

import (
	"context"
	"errors"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/calendar"
	"github.com/ctlplne/freightctl/internal/store"
)

var plansAndSends = append([]string{"check_run"}, sendsAndApproves...)

// nightly is a schedule of this account that sends one file of the workspace on.
func (w *workerFixture) nightly(t *testing.T, in time.Duration) (due time.Time) {
	t.Helper()
	if _, err := w.fixture.s.Custody.PathCommand(w.ctx, w.scope, "incoming", store.PathCommand{Operation: "mkdir", Path: "/incoming"}); err != nil {
		t.Fatal(err)
	}
	if _, err := w.fixture.s.Custody.PathCommand(w.ctx, w.scope, "put", store.PathCommand{Operation: "publish", Path: "/incoming/settlement.csv", FileID: w.file.ID}); err != nil {
		t.Fatal(err)
	}
	wf := w.approved(t, Definition{Schema: 1, Name: "Nightly", Steps: []Step{{ID: "send", Kind: "sftp.deliver", Connection: Reference{ID: w.fixture.connection.ID, Version: w.fixture.connection.Version, Hash: w.fixture.connection.Hash}, Filename: "nightly.csv"}}})
	due = time.Now().UTC().Add(max(in, time.Second) + time.Second).Truncate(time.Second)
	saveSchedule(t, w.fixture, ScheduleSelection{Name: "Nightly", Workflow: Reference{ID: wf.ID, Version: wf.Version, Hash: wf.Hash},
		Source: ScheduleSourceSelection{Directory: "/incoming", Pattern: "*.csv"},
		Calendar: calendar.Selection{Zone: "UTC", Start: due, End: due.Add(time.Minute), Times: []string{due.Format("15:04:05")},
			Weekdays: []int{0, 1, 2, 3, 4, 5, 6}, Holidays: []string{}, Gap: "skip", Fold: "both"},
		Missed: "all", CatchUp: 4, MaxActive: 4, MaxFiles: 2, Deadline: 300, Grace: 1, ExpectedAuthority: 1}, "", 0, "nightly-calendar")
	return due
}

// Two people have calendars. One worker starts what is due, fetches what a partner
// puts out, sends it on, and does what somebody started by hand, all in the place
// of its owner. One of the two signed in through a provider yesterday.
func TestOneWorkerFollowsEverybodysCalendars(t *testing.T) {
	w := newWorkerFixture(t)
	annas, account := approvalPeer(t, w.fixture, "Anna", plansAndSends)
	postman, _ := approvalPeer(t, w.fixture, "Postman", []string{"operate"})
	anna := w.as(t, annas)
	server := "127.0.0.1:" + w.r.port
	outbox := w.outbox(t)
	for _, x := range []*workerFixture{w, anna} {
		x.fixture.connection = x.connect(t, "inbox", server, w.r.directory)
	}

	// Anna's: a file for each due time, fetched and sent on.
	scheduled, due := scheduledCollectionFor(t, anna.fixture, anna.connect(t, "outbox", server, outbox))
	wf := anna.fetches(t, "annas", ScheduledCollectionContract, "settlement-{due_utc}.ready.json", anna.connect(t, "outbox-2", server, outbox))
	scheduled.Workflow, scheduled.Source.Directory = Reference{ID: wf.ID, Version: wf.Version, Hash: wf.Hash}, "/from-annas"
	due = time.Now().UTC().Truncate(time.Second).Add(3 * time.Second)
	scheduled.Calendar.Start, scheduled.Calendar.End, scheduled.Calendar.Times = due, due.Add(time.Minute), []string{due.Format("15:04:05")}
	scheduled.Deadline, scheduled.Arrival = 300, &ScheduleArrivalSelection{LateAfter: 100, Deadline: 200, Poll: 1}
	saveSchedule(t, anna.fixture, scheduled, "", 0, "annas-calendar")
	// The other's: a file in the workspace, sent by the calendar.
	w.nightly(t, time.Until(due))
	// And a collection that somebody started by hand.
	byHand := anna.fetches(t, "byhand", CollectionContract, "now.ready.json", anna.connect(t, "outbox-3", server, outbox))
	publishStockSFTPCollection(t, outbox, "now.ready.json", []byte("abc"))
	started, _ := startCollection(t, anna.fixture, CollectionSelection{Workflow: Reference{ID: byHand.ID, Version: byHand.Version, Hash: byHand.Hash}, Timeout: 600, Authority: 1}, "by-hand")

	days := 2
	if _, err := w.fixture.s.Custody.DB.SetLinkGrace(w.ctx, w.scope, store.LinkGraceCommand{GraceDays: &days}); err != nil {
		t.Fatal(err)
	}
	w.signedInAgo(t, account.ID, "20 hours")

	ctx, stop := context.WithCancel(w.ctx)
	defer stop()
	lines := make(chan CalendarWork, 1000)
	ended := make(chan error, 2)
	defer func() {
		if t.Failed() {
			for len(lines) > 0 {
				t.Logf("the worker said %+v", <-lines)
			}
		}
	}()
	go func() {
		ended <- (&CalendarWorker{Service: w.fixture.s, Scope: postman, Fetches: 2}).Run(ctx, time.Second, func(r CalendarWork) { lines <- r })
	}()
	go func() {
		ended <- (&DeliveryWorker{Service: w.fixture.s, Scope: postman, AtOnce: 2, All: true}).Run(ctx, time.Second, func(r DeliveryWork) {
			lines <- CalendarWork{AccountID: r.AccountID, RunID: r.RunID, State: "sent " + r.State, Code: r.Code, Detail: r.Detail}
		})
	}()
	// The partner puts Anna's file out some seconds after it was due.
	time.Sleep(time.Until(due) + 3*time.Second)
	publishStockSFTPCollection(t, outbox, "settlement-"+due.Format("20060102T150405Z")+".ready.json", []byte("abc"))
	names := func() (found []string) {
		for name := range w.holds(t) {
			found = append(found, name[strings.LastIndex(name, "-")+1:])
		}
		slices.Sort(found)
		return found
	}
	soon, over := context.WithTimeout(w.ctx, 90*time.Second)
	defer over()
	until(t, soon, "everything has arrived", func() bool { return len(names()) == 3 })
	if got := names(); !slices.Equal(got, []string{"annas.csv", "byhand.csv", "nightly.csv"}) {
		t.Fatal("the partner holds", got)
	}
	runs := `SELECT count(*) FROM workflow_runs WHERE state='succeeded'`
	until(t, w.ctx, "the runs are noted as finished", func() bool {
		var n int
		if err := w.admin.QueryRow(w.ctx, runs).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n == 3
	})
	stop()
	for range 2 {
		if err := <-ended; err != nil {
			t.Fatal(err)
		}
	}
	close(lines)
	kinds := map[string]int{}
	for r := range lines {
		if r.AccountID == "" {
			t.Errorf("whose is it: %+v", r)
		}
		kinds[r.State+" "+r.Code]++
	}
	for _, said := range []string{"waiting expected_ready_manifest_not_observed", "ready verified_ready_manifest_observed", "captured batch_captured"} {
		if kinds[said] == 0 {
			t.Error("the worker never said", said, kinds)
		}
	}
	// Whatever happened in Anna's name says who did it.
	var hers, by int
	if err := w.admin.QueryRow(w.ctx, `SELECT count(*),count(*) FILTER(WHERE payload->>'operated_by'=$2) FROM events WHERE actor_id=$1 AND kind IN ('WorkflowScheduleArrivalChanged','WorkflowCollectionChanged') AND happened_at>$3`, account.ID, w.actor(t, postman), due).Scan(&hers, &by); err != nil || hers < 5 || by != hers {
		t.Errorf("%d steps in Anna's name, %d of them by the postman, %v", hers, by, err)
	}
	if v, err := w.fixture.s.CollectionStatus(w.ctx, postman, started.ID); err == nil {
		t.Error("the postman reads a collection", v)
	}
}

// With Once it does what is due, and what follows from that, and ends. What it
// cannot do it says once, and goes on with the others.
func TestTheCalendarWorkerEndsWhenNothingIsDue(t *testing.T) {
	w := newWorkerFixture(t)
	postman, carrier := approvalPeer(t, w.fixture, "Postman", []string{"operate"})
	gate, source := w.away(t)
	_, selection := prepareCollectionTest(t, w.fixture, source, false, false)
	job, _ := startCollection(t, w.fixture, selection, "away")
	said := []CalendarWork{}
	worker := &CalendarWorker{Service: w.fixture.s, Scope: postman, Once: true}
	run := func() {
		t.Helper()
		said = said[:0]
		if err := worker.Run(w.ctx, time.Second, func(r CalendarWork) { said = append(said, r) }); err != nil {
			t.Fatal(err)
		}
	}
	run()
	if len(said) != 1 || said[0].CollectionID != job.ID || said[0].State != "retry" || said[0].Code != "source_connection_unavailable" || gate.knocks.Load() != 1 {
		t.Fatalf("while the partner is away: %+v, %d knocks", said, gate.knocks.Load())
	}
	run()
	if len(said) != 0 || gate.knocks.Load() != 1 {
		t.Fatalf("before the next attempt is due: %+v, %d knocks", said, gate.knocks.Load())
	}
	// Nobody else may ask for everybody's calendars, and PostgreSQL says so, too.
	for who, scope := range map[string]store.Scope{"the owner": w.scope, "an account for a part of the workspace": w.halfPostman(t)} {
		if who == "the owner" { // the first administrator may operate as well; an ordinary owner may not
			scope, _ = approvalPeer(t, w.fixture, "Ordinary", plansAndSends)
		}
		other := &CalendarWorker{Service: w.fixture.s, Scope: scope, Once: true}
		if err := other.Run(w.ctx, time.Second, func(CalendarWork) {}); !errors.Is(err, store.ErrForbidden) {
			t.Error(who, "follows everybody's calendars:", err)
		}
		x, err := w.fixture.s.Custody.DB.Begin(w.ctx, scope)
		if err != nil {
			t.Fatal(err)
		}
		x.Tx.Rollback(w.ctx)
		for _, question := range []string{`freightctl_calendars_due('{}','{}','{}',5)`, `freightctl_runs_open('{}','{}',gen_random_uuid(),5)`} {
			if x, err = w.fixture.s.Custody.DB.Begin(w.ctx, scope); err != nil {
				t.Fatal(err)
			}
			var n int
			if err = x.Tx.QueryRow(w.ctx, `SELECT count(*) FROM `+question).Scan(&n); err == nil || !strings.Contains(err.Error(), "for an account that carries them out") {
				t.Error(who, "asks PostgreSQL for", question, n, err)
			}
			x.Tx.Rollback(w.ctx)
		}
	}
	// In the owner's place it can fetch, and still decide nothing.
	place := postman
	place.WorkOwner, place.WorkFetches = w.actor(t, w.scope), true
	tx, err := w.fixture.s.Custody.DB.Begin(w.ctx, place)
	if err != nil {
		t.Fatal(err)
	}
	has := slices.Clone(tx.Permissions)
	tx.Tx.Rollback(w.ctx)
	if slices.Sort(has); !slices.Equal(has, []string{"check_run", "deliver", "list", "read", "workflow_execute", "write"}) {
		t.Fatal("in the owner's place", has)
	}
	if _, err = w.fixture.s.RegisterConnection(w.ctx, place, "forged-connection", w.request); !errors.Is(err, store.ErrForbidden) {
		t.Error("a connection in the owner's name:", err)
	}
	if _, err = w.fixture.s.Draft(w.ctx, place, "forged-workflow", DraftRequest{Definition: w.definition()}); !errors.Is(err, store.ErrForbidden) {
		t.Error("a workflow in the owner's name:", err)
	}
	if _, err = w.fixture.s.Custody.DB.ChangeAccount(w.ctx, w.scope, "leave", store.AccountCommand{Operation: "revoke", ID: carrier.ID, ExpectedRevision: 1}); err != nil {
		t.Fatal(err)
	}
	if err = worker.Run(w.ctx, time.Second, func(CalendarWork) {}); !errors.Is(err, store.ErrUnauthorized) {
		t.Fatal("the worker goes on without an account:", err)
	}
}

// Calendars of many accounts cost PostgreSQL no more than what is due.
func TestManyCalendarsCostNoMoreThanWhatIsDue(t *testing.T) {
	w := newWorkerFixture(t)
	postman, _ := approvalPeer(t, w.fixture, "Postman", []string{"operate"})
	_, source := w.away(t)
	x, due := scheduledCollectionFor(t, w.fixture, source)
	x.Deadline, x.Arrival = 200, &ScheduleArrivalSelection{LateAfter: 100, Deadline: 150, Poll: 1}
	schedule := saveSchedule(t, w.fixture, x, "", 0, "many")
	waitSchedule(t, w.fixture, due)
	tickSchedule(t, w.fixture, schedule, "many-due")
	_, selection := prepareCollectionTest(t, w.fixture, source, false, false)
	startCollection(t, w.fixture, selection, "one")
	tx, err := w.admin.Begin(w.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(w.ctx)
	// Five thousand arrivals and collections of earlier nights, and as many
	// schedules, all over.
	for _, sql := range []string{`SET LOCAL session_replication_role=replica`,
		`INSERT INTO workflow_schedule_arrivals SELECT (jsonb_populate_record(a,jsonb_build_object('occurrence_id',gen_random_uuid(),'state','missing','collection_id',NULL))).* FROM workflow_schedule_arrivals a,generate_series(1,5000)`,
		`INSERT INTO workflow_collection_jobs SELECT (jsonb_populate_record(j,jsonb_build_object('id',gen_random_uuid(),'state','expired'))).* FROM workflow_collection_jobs j,generate_series(1,5000)`,
		`INSERT INTO workflow_schedules SELECT (jsonb_populate_record(s,jsonb_build_object('schedule_id',gen_random_uuid(),'state','revoked'))).* FROM workflow_schedules s,generate_series(1,5000)`,
		`ANALYZE workflow_schedule_arrivals`, `ANALYZE workflow_collection_jobs`, `ANALYZE workflow_schedules`} {
		if _, err = tx.Exec(w.ctx, sql); err != nil {
			t.Fatal(err)
		}
	}
	if err = tx.Commit(w.ctx); err != nil {
		t.Fatal(err)
	}
	ask, err := w.fixture.s.Custody.DB.Begin(w.ctx, postman)
	if err != nil {
		t.Fatal(err)
	}
	defer ask.Tx.Rollback(w.ctx)
	owners, err := ask.OwnersWhoPlan(w.ctx)
	if err != nil {
		t.Fatal(err)
	}
	read := func() (n int64) {
		t.Helper()
		if err := ask.Tx.QueryRow(w.ctx, `SELECT sum(pg_stat_get_xact_tuples_returned(c)+pg_stat_get_xact_tuples_fetched(c)) FROM unnest(ARRAY['workflow_schedule_arrivals','workflow_collection_jobs','workflow_schedules']::regclass[]) c`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	before := read()
	list, err := ask.CalendarsDue(w.ctx, owners, nil, roundSize)
	if err != nil || len(list) != 2 || list[0].Kind != "look" || list[1].Kind != "fetch" || list[0].Owner != w.actor(t, w.scope) {
		t.Fatalf("%+v %v", list, err)
	}
	if n := read() - before; n > 100 {
		t.Errorf("PostgreSQL read %d rows for the two that are due", n)
	}
}

// Ten thousand runs wait for a partner who is away. The worker looks at them page by
// page, and still finds the one that goes on without a transfer: everything has
// arrived, and the worker that sent it ended before it could note that.
func TestTenThousandOpenRunsCostOnePage(t *testing.T) {
	w := newWorkerFixture(t)
	postman, _ := approvalPeer(t, w.fixture, "Postman", []string{"operate"})
	waits := w.run(t, "waits", "127.0.0.1:9", "127.0.0.1:9")
	arrived := w.run(t, "arrived", "127.0.0.1:"+w.r.port)
	worker := &DeliveryWorker{Service: w.fixture.s, Scope: postman, All: true, Once: true}
	if err := worker.Run(w.ctx, time.Second, func(DeliveryWork) {}); err != nil {
		t.Fatal(err)
	}
	if v := w.runStatus(t, arrived.Run.ID); v.Run.State != "succeeded" {
		t.Fatalf("%+v", v.Run)
	}
	var columns string
	if err := w.admin.QueryRow(w.ctx, `SELECT string_agg(quote_ident(attname),',' ORDER BY attnum) FROM pg_attribute WHERE attrelid='delivery_intents'::regclass AND attnum>0 AND NOT attisdropped AND attgenerated=''`).Scan(&columns); err != nil {
		t.Fatal(err)
	}
	tx, err := w.admin.Begin(w.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(w.ctx)
	id := `md5(m.run_id::text||s.step_id)::uuid`
	unnoted := `UPDATE workflow_runs SET state='running',reason='delivery_in_progress' WHERE run_id='` + arrived.Run.ID + `'`
	for _, sql := range []string{`SET LOCAL session_replication_role=replica`, unnoted,
		// Their IDs come first, so the one that goes on is on the last page.
		`CREATE TEMP TABLE many AS SELECT ('0000'||substr(md5(i::text),5))::uuid AS run_id FROM generate_series(1,10000) i`,
		`INSERT INTO delivery_intents(` + columns + `) SELECT ` + columns + ` FROM (SELECT (jsonb_populate_record(d,jsonb_build_object('delivery_id',` + id + `))).* FROM many m, workflow_steps s JOIN delivery_intents d USING(tenant_id,partner_id,delivery_id) WHERE s.run_id='` + waits.Run.ID + `') x`,
		`INSERT INTO workflow_steps SELECT (jsonb_populate_record(s,jsonb_build_object('run_id',m.run_id,'delivery_id',` + id + `))).* FROM many m, workflow_steps s WHERE s.run_id='` + waits.Run.ID + `'`,
		`INSERT INTO workflow_runs SELECT (jsonb_populate_record(r,jsonb_build_object('run_id',m.run_id))).* FROM many m, workflow_runs r WHERE r.run_id='` + waits.Run.ID + `'`,
		`ANALYZE workflow_runs`, `ANALYZE workflow_steps`, `ANALYZE delivery_intents`} {
		if _, err = tx.Exec(w.ctx, sql); err != nil {
			t.Fatal(sql, err)
		}
	}
	if err = tx.Commit(w.ctx); err != nil {
		t.Fatal(err)
	}
	ask, err := w.fixture.s.Custody.DB.Begin(w.ctx, postman)
	if err != nil {
		t.Fatal(err)
	}
	owners, err := ask.OwnersWhoPlan(w.ctx)
	if err != nil {
		t.Fatal(err)
	}
	read := func() (n int64) {
		t.Helper()
		if err := ask.Tx.QueryRow(w.ctx, `SELECT sum(pg_stat_get_xact_tuples_returned(c)+pg_stat_get_xact_tuples_fetched(c)) FROM unnest(ARRAY['workflow_runs','workflow_steps','delivery_intents','workflow_processing']::regclass[]) c`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	before := read()
	runs, last, err := ask.OpenRuns(w.ctx, owners, "", runPage)
	if err != nil || len(runs) != 0 || last == "" {
		t.Fatal("the first page", runs, last, err)
	}
	if n := read() - before; n > 10*runPage {
		t.Errorf("PostgreSQL read %d rows for a page of %d runs", n, runPage)
	}
	ask.Tx.Rollback(w.ctx)
	// A worker that goes on finds it on its way through the pages, and one that does
	// what is due and ends looks at all of them.
	for _, once := range []bool{false, true} {
		ctx, stop := context.WithTimeout(w.ctx, time.Minute)
		said := []CalendarWork{}
		if err = (&CalendarWorker{Service: w.fixture.s, Scope: postman, Once: once}).Run(ctx, 10*time.Millisecond, func(r CalendarWork) {
			if said = append(said, r); !once {
				stop()
			}
		}); err != nil {
			t.Fatal(err)
		}
		stop()
		if len(said) != 1 || said[0].RunID != arrived.Run.ID || said[0].State != "succeeded" {
			t.Fatalf("once %t: the worker said %+v", once, said)
		}
		again, err := w.admin.Begin(w.ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer again.Rollback(w.ctx)
		for _, sql := range []string{`SET LOCAL session_replication_role=replica`, unnoted} {
			if _, err = again.Exec(w.ctx, sql); err != nil {
				t.Fatal(err)
			}
		}
		if err = again.Commit(w.ctx); err != nil {
			t.Fatal(err)
		}
	}
}

// Somebody pauses the partner's automation. What comes due then waits. The worker
// says so once, not at each question, asks again after a while, and starts it by
// itself after the pause.
func TestAPauseHoldsEverybodysCalendar(t *testing.T) {
	w := newWorkerFixture(t)
	postman, _ := approvalPeer(t, w.fixture, "Postman", []string{"operate"})
	w.fixture.connection = w.connect(t, "inbox", "127.0.0.1:"+w.r.port, w.r.directory)
	db := w.fixture.s.Custody.DB
	pause, err := db.PausePartnerAutomation(w.ctx, w.scope, "maintenance", "Their maintenance")
	if err != nil {
		t.Fatal(err)
	}
	due := w.nightly(t, 0)
	time.Sleep(time.Until(due) + time.Second)
	said := []CalendarWork{}
	if err = (&CalendarWorker{Service: w.fixture.s, Scope: postman, Once: true}).Run(w.ctx, time.Second, func(r CalendarWork) { said = append(said, r) }); err != nil {
		t.Fatal(err)
	}
	if len(said) != 1 || said[0].State != "waiting" || said[0].Code != "schedule_policy_or_capacity" || said[0].ScheduleID == "" {
		t.Fatalf("with once, during the pause: %+v", said)
	}
	said = said[:0]
	ctx, stop := context.WithTimeout(w.ctx, time.Minute)
	defer stop()
	began := time.Now()
	if err = (&CalendarWorker{Service: w.fixture.s, Scope: postman}).Run(ctx, 200*time.Millisecond, func(r CalendarWork) {
		if said = append(said, r); r.State == "started" {
			stop()
		} else if len(said) == 1 {
			if time.Since(began) < 4*time.Second {
				t.Error("it asked again at once")
			}
			if _, err := db.ResumePartnerAutomation(w.ctx, w.scope, pause.ID); err != nil {
				t.Error(err)
			}
		}
	}); err != nil {
		t.Fatal(err)
	}
	if len(said) != 2 || said[0].State != "waiting" || said[1].State != "started" || len(said[1].RunIDs) != 1 {
		t.Fatalf("the worker said %+v", said)
	}
}

// A partner's server takes the connection and says nothing. The one hand that
// fetches waits there. Meanwhile the time of a schedule comes, and it starts.
func TestASilentPartnerHoldsUpNobodysCalendar(t *testing.T) {
	w := newWorkerFixture(t)
	postman, _ := approvalPeer(t, w.fixture, "Postman", []string{"operate"})
	silent, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	knocked := make(chan struct{}, 100)
	go func() {
		for {
			c, err := silent.Accept()
			if err != nil {
				return
			}
			defer c.Close()
			knocked <- struct{}{}
		}
	}()
	w.fixture.connection = w.connect(t, "inbox", "127.0.0.1:"+w.r.port, w.r.directory)
	stuck := w.fetches(t, "stuck", CollectionContract, "now.ready.json", w.connect(t, "silent", silent.Addr().String(), w.r.directory))
	job, _ := startCollection(t, w.fixture, CollectionSelection{Workflow: Reference{ID: stuck.ID, Version: stuck.Version, Hash: stuck.Hash}, Timeout: 600, Authority: 1}, "stuck")
	w.nightly(t, 3*time.Second)
	ctx, stop := context.WithTimeout(w.ctx, 40*time.Second)
	defer stop()
	started := false
	if err = (&CalendarWorker{Service: w.fixture.s, Scope: postman, Fetches: 1}).Run(ctx, time.Second, func(r CalendarWork) {
		if r.State != "started" || started {
			return
		}
		started = true
		v, err := w.fixture.s.CollectionStatus(w.ctx, w.scope, job.ID)
		if err != nil || v.Job.State != "reading" || len(knocked) != 1 {
			t.Errorf("when the schedule started, the other hand did not wait any more: %+v %v", v, err)
		}
		stop()
	}); err != nil || !started {
		t.Fatal("the schedule waited for a partner who has nothing to do with it", err)
	}
}
