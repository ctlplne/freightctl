//go:build integration

package store

import (
	"errors"
	"strings"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
)

// TestPausedAutomationStartsNoScheduledReportOrDigest extends migration
// 173's pause to the partner's other scheduled automation. While paused, a
// due activity report schedule is not listed as due and cannot be claimed,
// Attention names it partner_automation_paused rather than as having no
// worker, and a due attention digest queues no run. After the resume the
// report schedule counts the windows that passed as missed, as after any
// outage, and is then claimed, and the digest queues one run.
func TestPausedAutomationStartsNoScheduledReportOrDigest(t *testing.T) {
	f := newBrowserFixture(t)
	ctx := f.ctx
	definition, err := f.db.CreateActivityReportDefinition(ctx, f.scope, ActivityReportDefinitionInput{
		RequestKey: "paused-definition", Name: "Paused activity", Kinds: []string{"FileAccepted"}, WindowSeconds: 3600,
	})
	if err != nil {
		t.Fatal(err)
	}
	first := time.Now().UTC().Truncate(time.Second).Add(-2 * time.Hour)
	schedule, err := f.db.CreateActivityReportSchedule(ctx, f.scope, ActivityReportScheduleInput{
		RequestKey: "paused-schedule", DefinitionID: definition.ID, FirstDue: first.Format(time.RFC3339), EverySeconds: 3600, GraceSeconds: 300,
	})
	if err != nil {
		t.Fatal(err)
	}
	mail := &NotificationMail{Address: "127.0.0.1:2525", ServerName: "relay.freightctl.test", CAReference: "/etc/freightctl/relay-ca.pem", CASHA256: strings.Repeat("a", 64),
		From: "freightctl@corp.example", To: "ops@partner.example"}
	if _, err = f.db.CreateAttentionDigest(ctx, f.scope, AttentionDigestInput{ID: secure.NewID(), Mail: mail, HorizonSeconds: 86400, EverySeconds: 3600}); err != nil {
		t.Fatal(err)
	}
	overdue := func() string {
		t.Helper()
		a, err := f.db.Attention(ctx, f.scope, 24*time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range a.Sections {
			if s.Kind == "report_schedule_overdue" && len(s.Items) == 1 && s.Items[0].ResourceID == schedule.ID {
				return s.Items[0].Detail
			}
		}
		return ""
	}
	if got := overdue(); got != "no_worker_claimed" {
		t.Fatal("before the pause, Attention said", got)
	}

	pause, err := f.db.PausePartnerAutomation(ctx, f.scope, "pause-reports", "report cut-over")
	if err != nil {
		t.Fatal(err)
	}
	if due, err := f.db.DueActivityReportSchedules(ctx, f.scope, 10); err != nil || len(due) != 0 {
		t.Fatal("a paused partner listed a due report", due, err)
	}
	if _, err = f.db.ClaimActivityReportSchedule(ctx, f.scope, schedule.ID, secure.NewID(), 4*time.Second); !errors.Is(err, ErrState) {
		t.Fatal("a paused partner's report was claimed", err)
	}
	if got := overdue(); got != "partner_automation_paused" {
		t.Fatal("while paused, Attention said", got)
	}
	if n, err := f.db.TickAttentionDigests(ctx, f.scope); err != nil || n != 0 {
		t.Fatal("a paused partner queued a digest run", n, err)
	}

	if _, err = f.db.ResumePartnerAutomation(ctx, f.scope, pause.ID); err != nil {
		t.Fatal(err)
	}
	if due, err := f.db.DueActivityReportSchedules(ctx, f.scope, 10); err != nil || len(due) != 1 || due[0] != schedule.ID {
		t.Fatal("after the resume the report is not due", due, err)
	}
	worker := secure.NewID()
	missed, err := f.db.ClaimActivityReportSchedule(ctx, f.scope, schedule.ID, worker, 4*time.Second)
	if err != nil || missed.Missed != 2 || missed.LeaseOwner != "" {
		t.Fatalf("the windows that passed are not counted missed: %+v %v", missed, err)
	}
	if claim, err := f.db.ClaimActivityReportSchedule(ctx, f.scope, schedule.ID, worker, 4*time.Second); err != nil || claim.LeaseOwner != worker {
		t.Fatalf("after the resume the report is not claimed: %+v %v", claim, err)
	}
	if n, err := f.db.TickAttentionDigests(ctx, f.scope); err != nil || n != 1 {
		t.Fatal("after the resume the digest queued", n, err)
	}
}
