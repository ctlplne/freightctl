//go:build integration

package store

import (
	"errors"
	"sync"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
)

func TestActivityReportScheduleClaimsExactDueAndFencesExpiredWorker(t *testing.T) {
	f := newBrowserFixture(t)
	ctx := f.ctx
	d, err := f.db.CreateActivityReportDefinition(ctx, f.scope, ActivityReportDefinitionInput{
		RequestKey: "claim-definition", Name: "Claimed activity", Kinds: []string{"FileAccepted"}, WindowSeconds: 3600,
	})
	if err != nil {
		t.Fatal(err)
	}
	first := time.Now().UTC().Truncate(time.Second).Add(-2 * time.Hour)
	schedule, err := f.db.CreateActivityReportSchedule(ctx, f.scope, ActivityReportScheduleInput{
		RequestKey: "claim-schedule", DefinitionID: d.ID, FirstDue: first.Format(time.RFC3339), EverySeconds: 3600, GraceSeconds: 300,
	})
	if err != nil {
		t.Fatal(err)
	}
	workerOne, workerTwo := secure.NewID(), secure.NewID()
	missed, err := f.db.ClaimActivityReportSchedule(ctx, f.scope, schedule.ID, workerOne, 4*time.Second)
	if err != nil || missed.Missed != 2 || missed.LeaseOwner != "" || !missed.NextDue.Equal(first.Add(2*time.Hour)) || missed.Fence != 1 {
		t.Fatalf("expired windows were not recorded: %+v %v", missed, err)
	}
	claim, err := f.db.ClaimActivityReportSchedule(ctx, f.scope, schedule.ID, workerOne, 4*time.Second)
	if err != nil || claim.Missed != 0 || claim.LeaseOwner != workerOne || !claim.Due.Equal(first.Add(2*time.Hour)) || claim.Fence != 2 {
		t.Fatalf("exact due was not leased: %+v %v", claim, err)
	}
	if _, err = f.db.ClaimActivityReportSchedule(ctx, f.scope, schedule.ID, workerTwo, 4*time.Second); !errors.Is(err, ErrState) {
		t.Fatalf("live lease was stolen: %v", err)
	}
	tx, err := f.db.Begin(ctx, f.scope)
	if err != nil {
		t.Fatal(err)
	}
	if err = tx.AssertActivityReportScheduleClaim(ctx, *claim); err != nil {
		t.Fatalf("current worker was refused: %v", err)
	}
	_ = tx.Tx.Rollback(ctx)
	time.Sleep(4200 * time.Millisecond)
	reclaimed, err := f.db.ClaimActivityReportSchedule(ctx, f.scope, schedule.ID, workerTwo, 4*time.Second)
	if err != nil || reclaimed.LeaseOwner != workerTwo || !reclaimed.Due.Equal(claim.Due) || reclaimed.Fence != claim.Fence+1 {
		t.Fatalf("expired worker was not fenced: %+v %v", reclaimed, err)
	}
	tx, err = f.db.Begin(ctx, f.scope)
	if err != nil {
		t.Fatal(err)
	}
	if err = tx.AssertActivityReportScheduleClaim(ctx, *claim); !errors.Is(err, ErrRevision) {
		t.Fatalf("old worker still held commit fence: %v", err)
	}
	_ = tx.Tx.Rollback(ctx)
	tx, err = f.db.Begin(ctx, f.scope)
	if err != nil {
		t.Fatal(err)
	}
	forged := *reclaimed
	if forged.DefinitionHash[0] == '0' {
		forged.DefinitionHash = "1" + forged.DefinitionHash[1:]
	} else {
		forged.DefinitionHash = "0" + forged.DefinitionHash[1:]
	}
	if err = tx.AssertActivityReportScheduleClaim(ctx, forged); !errors.Is(err, ErrRevision) {
		t.Fatalf("different definition passed claim fence: %v", err)
	}
	if err = tx.AssertActivityReportScheduleClaim(ctx, *reclaimed); err != nil {
		t.Fatalf("replacement worker was refused: %v", err)
	}
	_ = tx.Tx.Rollback(ctx)
	tx, err = f.db.Begin(ctx, f.scope)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Tx.Exec(ctx, `UPDATE activity_report_schedules SET fence=fence+1 WHERE schedule_id=$1`, schedule.ID); err == nil {
		t.Fatal("runtime invented a fence without an event")
	}
	_ = tx.Tx.Rollback(ctx)
	if _, err = f.db.SetActivityReportScheduleState(ctx, f.scope, schedule.ID, claim.Revision, false); !errors.Is(err, ErrRevision) {
		t.Fatalf("stale worker revision still changed schedule: %v", err)
	}
	paused, err := f.db.SetActivityReportScheduleState(ctx, f.scope, schedule.ID, reclaimed.Revision, false)
	if err != nil || paused.Fence != reclaimed.Fence+1 || paused.State != "paused" {
		t.Fatalf("pause did not fence worker: %+v %v", paused, err)
	}
	if _, err = f.db.ClaimActivityReportSchedule(ctx, f.scope, schedule.ID, workerOne, 4*time.Second); !errors.Is(err, ErrState) {
		t.Fatalf("paused schedule still claimed: %v", err)
	}
}

func TestActivityReportScheduleConcurrentClaimSerializes(t *testing.T) {
	f := newBrowserFixture(t)
	d, err := f.db.CreateActivityReportDefinition(f.ctx, f.scope, ActivityReportDefinitionInput{
		RequestKey: "concurrent-definition", Name: "Concurrent activity", Kinds: []string{"FileAccepted"}, WindowSeconds: 60,
	})
	if err != nil {
		t.Fatal(err)
	}
	due := time.Now().UTC().Truncate(time.Second).Add(-time.Second)
	schedule, err := f.db.CreateActivityReportSchedule(f.ctx, f.scope, ActivityReportScheduleInput{
		RequestKey: "concurrent-schedule", DefinitionID: d.ID, FirstDue: due.Format(time.RFC3339), EverySeconds: 3600, GraceSeconds: 300,
	})
	if err != nil {
		t.Fatal(err)
	}
	workers := []string{secure.NewID(), secure.NewID()}
	start := make(chan struct{})
	outcomes := make(chan error, 2)
	var wait sync.WaitGroup
	for _, worker := range workers {
		wait.Add(1)
		go func(worker string) {
			defer wait.Done()
			<-start
			_, err := f.db.ClaimActivityReportSchedule(f.ctx, f.scope, schedule.ID, worker, 30*time.Second)
			outcomes <- err
		}(worker)
	}
	close(start)
	wait.Wait()
	close(outcomes)
	success, refusal := 0, 0
	for err := range outcomes {
		switch {
		case err == nil:
			success++
		case errors.Is(err, ErrState):
			refusal++
		default:
			t.Fatalf("unexpected concurrent claim result: %v", err)
		}
	}
	if success != 1 || refusal != 1 {
		t.Fatalf("concurrent claims succeeded=%d refused=%d", success, refusal)
	}
}
