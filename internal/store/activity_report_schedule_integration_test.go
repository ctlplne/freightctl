//go:build integration

package store

import (
	"errors"
	"path/filepath"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
)

func TestActivityReportScheduleIsActorOwnedFencedAndJournaled(t *testing.T) {
	f := newBrowserFixture(t)
	ctx := f.ctx
	d, err := f.db.CreateActivityReportDefinition(ctx, f.scope, ActivityReportDefinitionInput{
		RequestKey: "scheduled-definition", Name: "Scheduled activity", Kinds: []string{"FileAccepted"}, WindowSeconds: 3600,
	})
	if err != nil {
		t.Fatal(err)
	}
	input := ActivityReportScheduleInput{RequestKey: "scheduled-once", DefinitionID: d.ID,
		FirstDue: "2026-12-01T09:00:00Z", EverySeconds: 3600, GraceSeconds: 300}
	schedule, err := f.db.CreateActivityReportSchedule(ctx, f.scope, input)
	if err != nil {
		t.Fatal(err)
	}
	if schedule.State != "active" || schedule.Revision != 1 || schedule.Fence != 0 || schedule.DefinitionHash != d.Hash {
		t.Fatalf("wrong first projection: %+v", schedule)
	}
	replay, err := f.db.CreateActivityReportSchedule(ctx, f.scope, input)
	if err != nil || replay.ID != schedule.ID || replay.EventID != schedule.EventID {
		t.Fatalf("idempotent create: %+v %v", replay, err)
	}
	changed := input
	changed.GraceSeconds = 301
	if _, err = f.db.CreateActivityReportSchedule(ctx, f.scope, changed); !errors.Is(err, ErrConflict) {
		t.Fatalf("changed meaning: %v", err)
	}
	read, err := f.db.ActivityReportSchedule(ctx, f.scope, schedule.ID)
	if err != nil || read.InputHash != schedule.InputHash {
		t.Fatalf("read: %+v %v", read, err)
	}
	page, err := f.db.ActivityReportSchedules(ctx, f.scope, "", 1)
	if err != nil || len(page.Schedules) != 1 || page.Schedules[0].ID != schedule.ID || page.Next != "" {
		t.Fatalf("page: %+v %v", page, err)
	}
	paused, err := f.db.SetActivityReportScheduleState(ctx, f.scope, schedule.ID, 1, false)
	if err != nil || paused.State != "paused" || paused.Revision != 2 || paused.Fence != 1 {
		t.Fatalf("pause: %+v %v", paused, err)
	}
	if _, err = f.db.SetActivityReportScheduleState(ctx, f.scope, schedule.ID, 1, true); !errors.Is(err, ErrRevision) {
		t.Fatalf("stale revision: %v", err)
	}
	resumed, err := f.db.SetActivityReportScheduleState(ctx, f.scope, schedule.ID, 2, true)
	if err != nil || resumed.State != "active" || resumed.Revision != 3 || resumed.Fence != 2 {
		t.Fatalf("resume: %+v %v", resumed, err)
	}
	if _, err = f.db.SetActivityReportScheduleState(ctx, f.scope, schedule.ID, 3, true); !errors.Is(err, ErrState) {
		t.Fatalf("same state: %v", err)
	}
	tx, err := f.db.Begin(ctx, f.scope)
	if err != nil {
		t.Fatal(err)
	}
	var count int
	err = tx.Tx.QueryRow(ctx, `SELECT count(*) FROM events WHERE resource_id=$1 AND kind LIKE 'ActivityReportSchedule%'`, schedule.ID).Scan(&count)
	if err != nil || count != 3 {
		t.Fatalf("events: %d %v", count, err)
	}
	if _, err = tx.Tx.Exec(ctx, `UPDATE activity_report_schedules SET next_due=$1 WHERE schedule_id=$2`, time.Now().UTC(), schedule.ID); err == nil {
		t.Fatal("runtime rewrote the next due time without a bound event")
	}
	_ = tx.Tx.Rollback(ctx)
	otherToken := filepath.Join(t.TempDir(), "other.token")
	if err = secure.WriteToken(otherToken); err != nil {
		t.Fatal(err)
	}
	if err = ProvisionPolicy(ctx, f.adminPath, f.scope.Tenant, f.scope.Partner, otherToken, []string{"audit_read"}, "/"); err != nil {
		t.Fatal(err)
	}
	secret, err := secure.ReadSecret(otherToken, 64)
	if err != nil {
		t.Fatal(err)
	}
	other := Scope{Tenant: f.scope.Tenant, Partner: f.scope.Partner, TokenHash: secure.Digest(secret.Bytes)}
	secret.Close()
	if _, err = f.db.ActivityReportSchedule(ctx, other, schedule.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("other actor read: %v", err)
	}
	if _, err = f.db.CreateActivityReportSchedule(ctx, other, input); !errors.Is(err, ErrNotFound) {
		t.Fatalf("other actor scheduled saved definition: %v", err)
	}
}
