//go:build integration

package workflow

import (
	"testing"
)

// TestSchedulePausedPartnerStartsNothingUntilResumed: while the partner's
// automation is paused (migration 173) a due schedule is not ready and a
// tick starts no occurrence and no run, recording why; once resumed the
// same occurrence starts its run, and the manager's drain count sees it
// under way.
func TestSchedulePausedPartnerStartsNothingUntilResumed(t *testing.T) {
	f, x, due := scheduleFixture(t, 30, "all", true)
	s := saveSchedule(t, f, x, "", 0, "paused-schedule")
	pause, e := f.s.Custody.DB.PausePartnerAutomation(f.ctx, f.scope, "pause-for-cutover", "acme cut-over")
	if e != nil {
		t.Fatal(e)
	}
	waitSchedule(t, f, due)
	if ready, e := f.s.ScheduleReady(f.ctx, f.scope, s.ID, s.Version); e != nil || ready {
		t.Fatal("a due schedule was ready while paused", ready, e)
	}
	_, v := tickSchedule(t, f, s, "paused-tick")
	if v.Reason != "partner_automation_paused" || len(v.Occurrences) != 0 || len(v.RunIDs) != 0 {
		t.Fatal("a paused tick", v)
	}
	pausedReason := v.Reason
	var runs, occurrences int
	if e = f.admin.QueryRow(f.ctx, `SELECT (SELECT count(*) FROM workflow_runs),(SELECT count(*) FROM workflow_schedule_occurrences)`).Scan(&runs, &occurrences); e != nil || runs != 0 || occurrences != 0 {
		t.Fatal("a paused tick started work", runs, occurrences, e)
	}
	if _, e = f.s.Custody.DB.ResumePartnerAutomation(f.ctx, f.scope, pause.ID); e != nil {
		t.Fatal(e)
	}
	if ready, e := f.s.ScheduleReady(f.ctx, f.scope, s.ID, s.Version); e != nil || !ready {
		t.Fatal("the schedule was not ready after resuming", ready, e)
	}
	_, v = tickSchedule(t, f, s, "resumed-tick")
	if len(v.RunIDs) != 1 || len(v.Occurrences) != 1 {
		t.Fatal("the resumed tick", v)
	}
	status, e := f.s.Custody.DB.PartnerAutomationStatus(f.ctx, f.scope)
	if e != nil || status.Paused || status.Drain == nil || status.Drain.InFlight.WorkflowRuns != 1 || status.Drain.Drained {
		t.Fatalf("drain after resuming %+v %v", status, e)
	}
	t.Logf("a paused partner's due schedule was not ready and its tick started nothing (%s); after resuming the occurrence started its run, and the drain count saw it", pausedReason)
}
