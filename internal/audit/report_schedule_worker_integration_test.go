//go:build integration

package audit

import (
	"errors"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
)

func TestReportScheduleWorkerRecordsMissedRecoversLeaseAndSignsDueWindows(t *testing.T) {
	f := fixture(t)
	d, err := f.db.CreateActivityReportDefinition(f.ctx, f.scope, store.ActivityReportDefinitionInput{
		RequestKey: "worker-definition", Name: "Worker", Kinds: []string{"WorkerFixture"}, WindowSeconds: 60,
	})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	hourly, err := f.db.CreateActivityReportSchedule(f.ctx, f.scope, store.ActivityReportScheduleInput{
		RequestKey: "worker-hourly", DefinitionID: d.ID, FirstDue: now.Add(-2 * time.Second).Format(time.RFC3339), EverySeconds: 3600, GraceSeconds: 300,
	})
	if err != nil {
		t.Fatal(err)
	}
	// Two minute-windows have expired; the third is still inside grace.
	minutely, err := f.db.CreateActivityReportSchedule(f.ctx, f.scope, store.ActivityReportScheduleInput{
		RequestKey: "worker-minutely", DefinitionID: d.ID, FirstDue: now.Add(-125 * time.Second).Format(time.RFC3339), EverySeconds: 60, GraceSeconds: 30,
	})
	if err != nil {
		t.Fatal(err)
	}
	paused, err := f.db.CreateActivityReportSchedule(f.ctx, f.scope, store.ActivityReportScheduleInput{
		RequestKey: "worker-paused", DefinitionID: d.ID, FirstDue: now.Add(-time.Second).Format(time.RFC3339), EverySeconds: 3600, GraceSeconds: 300,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.db.SetActivityReportScheduleState(f.ctx, f.scope, paused.ID, paused.Revision, false); err != nil {
		t.Fatal(err)
	}

	unconfigured := &Service{DB: f.db}
	out, err := unconfigured.WorkDueActivityReports(f.ctx, f.scope, secure.NewID(), 2*time.Second, 10)
	if !errors.Is(err, ErrUnconfigured) || len(out) != 1 || out[0].State != "missed" || out[0].ScheduleID != minutely.ID || out[0].Missed != 2 {
		t.Fatalf("unconfigured worker: %+v %v", out, err)
	}
	expectedDue := now.Add(-5 * time.Second)
	if out[0].NextDue == nil || !out[0].NextDue.Equal(expectedDue) {
		t.Fatalf("missed windows advanced to %s, want %s", out[0].NextDue, expectedDue)
	}
	if _, err = f.db.ActivityReportScheduleResult(f.ctx, f.scope, minutely.ID, expectedDue); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("failed signer retained a result: %v", err)
	}
	ids, err := f.db.DueActivityReportSchedules(f.ctx, f.scope, 10)
	if err != nil || len(ids) != 1 || ids[0] != hourly.ID {
		t.Fatalf("live lease must hide only its schedule: %v %v", ids, err)
	}

	time.Sleep(2100 * time.Millisecond)
	worker := &Service{DB: f.db, KeyFile: f.key}
	out, err = worker.WorkDueActivityReports(f.ctx, f.scope, secure.NewID(), 30*time.Second, 10)
	if err != nil || len(out) != 2 {
		t.Fatalf("recovering worker: %+v %v", out, err)
	}
	completed := map[string]ScheduledReportOutcome{}
	for _, o := range out {
		if o.State != "completed" || o.ResultID == "" || o.Due == nil || o.NextDue != nil {
			t.Fatalf("expected signed completion: %+v", o)
		}
		completed[o.ScheduleID] = o
	}
	if !completed[minutely.ID].Due.Equal(expectedDue) || !completed[hourly.ID].Due.Equal(now.Add(-2*time.Second)) {
		t.Fatalf("wrong due instants: %+v", completed)
	}
	for id, due := range map[string]time.Time{minutely.ID: expectedDue, hourly.ID: now.Add(-2 * time.Second)} {
		r, e := f.db.ActivityReportScheduleResult(f.ctx, f.scope, id, due)
		if e != nil || r.ID != completed[id].ResultID || secure.VerifySignedAudit(&r.Envelope, secure.ActivityReportFormat) != nil {
			t.Fatalf("durable signed result %s: %+v %v", id, r, e)
		}
	}
	if s, e := f.db.ActivityReportSchedule(f.ctx, f.scope, hourly.ID); e != nil || !s.NextDue.Equal(now.Add(-2*time.Second+time.Hour)) {
		t.Fatalf("hourly not advanced: %+v %v", s, e)
	}

	out, err = worker.WorkDueActivityReports(f.ctx, f.scope, secure.NewID(), 30*time.Second, 10)
	if err != nil || len(out) != 0 {
		t.Fatalf("second pass repeated work: %+v %v", out, err)
	}
	if s, e := f.db.ActivityReportSchedule(f.ctx, f.scope, paused.ID); e != nil || s.State != "paused" || s.Fence != paused.Fence+1 {
		t.Fatalf("paused schedule was worked: %+v %v", s, e)
	}
	out, err = worker.WorkDueActivityReports(f.ctx, f.other, secure.NewID(), 30*time.Second, 10)
	if err != nil || len(out) != 0 {
		t.Fatalf("other tenant saw due work: %+v %v", out, err)
	}
	if _, err = worker.WorkDueActivityReports(f.ctx, f.scope, "not-an-id", 30*time.Second, 10); !errors.Is(err, store.ErrExchangeInput) {
		t.Fatalf("invalid worker identity accepted: %v", err)
	}
}
