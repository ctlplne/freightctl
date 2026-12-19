//go:build integration

package store

import (
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
)

// TestAgentJobSchedulesFireDrainPauseAndRelease runs recurring jobs against
// the database rules: a schedule fires only when its agent asks for work,
// once per due time and never while its previous run is open; a drain
// schedule fires again at once after a full run; pause, resume and cancel
// are the manager's; a schedule whose creator was revoked stays quiet;
// forged fires and forged scheduled jobs are refused; revoking the agent
// cancels its schedules.
func TestAgentJobSchedulesFireDrainPauseAndRelease(t *testing.T) {
	f := newBrowserFixture(t)
	tx, err := f.db.Begin(f.ctx, f.scope)
	if err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{"/branch", "/branch/in"} {
		if _, err = tx.ApplyPathCommand(f.ctx, "mkdir"+strings.ReplaceAll(dir, "/", "-"), PathCommand{Operation: "mkdir", Path: dir}, 1000); err != nil {
			t.Fatal(err)
		}
	}
	if err = tx.Tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	a, agent := enrollTestAgent(t, f, "/branch", 1)
	admin, err := connect(f.ctx, f.adminPath)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	// Time passes (aged by the owner with triggers off; the clock is what
	// is tested).
	makeDue := func(id string) {
		t.Helper()
		aging, err := admin.Begin(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer aging.Rollback(f.ctx)
		if _, err = aging.Exec(f.ctx, `SET LOCAL session_replication_role=replica`); err != nil {
			t.Fatal(err)
		}
		if _, err = aging.Exec(f.ctx, `UPDATE agent_job_schedules SET next_due_at=clock_timestamp()-interval '1 second' WHERE schedule_id=$1`, id); err != nil {
			t.Fatal(err)
		}
		if err = aging.Commit(f.ctx); err != nil {
			t.Fatal(err)
		}
	}
	reportOutcomes := func(j *AgentJob, outcomes ...string) {
		t.Helper()
		r := AgentJobReport{Fence: j.Fence, Files: []AgentJobFile{}}
		for i, outcome := range outcomes {
			name := "f" + string(rune('a'+i)) + "-" + j.ID[:8] + ".csv"
			r.Files = append(r.Files, AgentJobFile{Name: name, Size: 1, SHA256: secure.Digest([]byte(name)), Outcome: outcome})
		}
		if done, err := f.db.CompleteAgentJob(f.ctx, agent, j.ID, r); err != nil || done.State != "succeeded" {
			t.Fatalf("complete: %+v %v", done, err)
		}
	}
	report := func(j *AgentJob, files int) {
		t.Helper()
		var outcomes []string
		for i := 0; i < files; i++ {
			outcomes = append(outcomes, []string{"stored", "replayed"}[i%2])
		}
		reportOutcomes(j, outcomes...)
	}

	request := AgentJobScheduleRequest{AgentID: a.ID, Kind: "collect", Folder: "outbox", RemotePath: "/in", MaxFiles: 2, LeaseSeconds: 30, IntervalSeconds: 60, Drain: true}
	created, err := f.db.CreateAgentJobSchedule(f.ctx, f.scope, "schedule-outbox", request)
	if err != nil {
		t.Fatal(err)
	}
	sc := created.Schedule
	if sc.State != "active" || sc.Fires != 0 || sc.FiredJobID != nil || sc.MaxAttempts != 3 || sc.NextDueAt.After(sc.CreatedAt.Add(time.Second)) {
		t.Fatalf("created: %+v", sc)
	}
	if r, err := f.db.CreateAgentJobSchedule(f.ctx, f.scope, "schedule-outbox", request); err != nil || !r.Replayed || r.Schedule.ID != sc.ID {
		t.Fatal("lost schedule receipt", err)
	}
	for name, bad := range map[string]AgentJobScheduleRequest{
		"a short interval":   {AgentID: a.ID, Kind: "collect", Folder: "outbox", RemotePath: "/in", IntervalSeconds: 59},
		"a long interval":    {AgentID: a.ID, Kind: "collect", Folder: "outbox", RemotePath: "/in", IntervalSeconds: 86401},
		"a draining deliver": {AgentID: a.ID, Kind: "deliver", Folder: "inbox", RemotePath: "/in/x", IntervalSeconds: 60, Drain: true},
		"a recurring update": {AgentID: a.ID, Kind: "update", RemotePath: "/in/x", IntervalSeconds: 60},
		"a missing folder":   {AgentID: a.ID, Kind: "collect", Folder: "outbox", RemotePath: "/missing", IntervalSeconds: 60},
	} {
		if _, err = f.db.CreateAgentJobSchedule(f.ctx, f.scope, "bad-"+strings.ReplaceAll(name, " ", "-"), bad); err == nil {
			t.Fatal("kept a schedule with", name)
		}
	}
	if _, err = f.db.CreateAgentJobSchedule(f.ctx, agent, "agent-schedules", request); !errors.Is(err, ErrForbidden) {
		t.Fatal("an agent scheduled its own job", err)
	}

	// 0. While the partner's automation is paused (migration 173) the due
	// schedule fires nothing when the agent asks; it fires once resumed.
	pause, err := f.db.PausePartnerAutomation(f.ctx, f.scope, "agent-pause", "agent cut-over")
	if err != nil {
		t.Fatal(err)
	}
	if j, err := f.db.LeaseAgentJob(f.ctx, agent); err != nil || j != nil {
		t.Fatal("a paused partner's schedule fired", j, err)
	}
	if status, err := f.db.AgentJobScheduleStatus(f.ctx, f.scope, sc.ID); err != nil || status.Fires != 0 {
		t.Fatal("fired while paused", status, err)
	}
	if _, err = f.db.ResumePartnerAutomation(f.ctx, f.scope, pause.ID); err != nil {
		t.Fatal(err)
	}

	// 1. The first run is due at once and fires when the agent asks.
	first, err := f.db.LeaseAgentJob(f.ctx, agent)
	if err != nil || first == nil || first.ScheduleID == nil || *first.ScheduleID != sc.ID || first.Fence != 1 || first.MaxFiles != 2 || first.Folder != "outbox" {
		t.Fatalf("first run: %+v %v", first, err)
	}
	status, err := f.db.AgentJobScheduleStatus(f.ctx, f.scope, sc.ID)
	if err != nil || status.Fires != 1 || status.FiredJobID == nil || *status.FiredJobID != first.ID || status.Operation != "fire" ||
		status.NextDueAt.Sub(first.CreatedAt) < 59*time.Second {
		t.Fatalf("after the first fire: %+v %v", status, err)
	}
	// 2. Due again, but the first run is still open: no second run.
	makeDue(sc.ID)
	if j, err := f.db.LeaseAgentJob(f.ctx, agent); err != nil || j != nil {
		t.Fatal("leased past max_jobs or fired over an open run", j, err)
	}
	if status, _ = f.db.AgentJobScheduleStatus(f.ctx, f.scope, sc.ID); status.Fires != 1 {
		t.Fatal("fired while the previous run was open", status.Fires)
	}
	// 3. A full run (max_files files) drains: the next run fires at once,
	// even though the schedule is not due.
	report(first, 2)
	drained, err := f.db.LeaseAgentJob(f.ctx, agent)
	if err != nil || drained == nil || *drained.ScheduleID != sc.ID || drained.ID == first.ID {
		t.Fatalf("drain: %+v %v", drained, err)
	}
	// 4. A full run that moved at least one file drains even if another
	// stayed (a conflict stays where it is): the folder got smaller.
	reportOutcomes(drained, "conflict", "stored")
	again, err := f.db.LeaseAgentJob(f.ctx, agent)
	if err != nil || again == nil || *again.ScheduleID != sc.ID {
		t.Fatalf("drain after a partly moved run: %+v %v", again, err)
	}
	// A full run that moved nothing does not drain: the same files would
	// fill every immediate rerun and spin.
	reportOutcomes(again, "conflict", "changed")
	if j, err := f.db.LeaseAgentJob(f.ctx, agent); err != nil || j != nil {
		t.Fatal("drained after a run that moved nothing", j, err)
	}
	// A short run does not drain either, and the next due time is in the
	// future.
	makeDue(sc.ID)
	short, err := f.db.LeaseAgentJob(f.ctx, agent)
	if err != nil || short == nil || *short.ScheduleID != sc.ID {
		t.Fatalf("due run: %+v %v", short, err)
	}
	report(short, 1)
	if j, err := f.db.LeaseAgentJob(f.ctx, agent); err != nil || j != nil {
		t.Fatal("fired before it was due", j, err)
	}
	// 5. Paused, a due schedule stays quiet; resumed, it fires at once.
	makeDue(sc.ID)
	if _, err = f.db.ChangeAgentJobSchedule(f.ctx, f.scope, "pause-outbox", sc.ID, "pause"); err != nil {
		t.Fatal(err)
	}
	if _, err = f.db.ChangeAgentJobSchedule(f.ctx, f.scope, "pause-outbox-again", sc.ID, "pause"); !errors.Is(err, ErrState) {
		t.Fatal("paused twice", err)
	}
	if j, err := f.db.LeaseAgentJob(f.ctx, agent); err != nil || j != nil {
		t.Fatal("a paused schedule fired", j, err)
	}
	if _, err = f.db.ChangeAgentJobSchedule(f.ctx, agent, "agent-resumes", sc.ID, "resume"); !errors.Is(err, ErrForbidden) {
		t.Fatal("an agent resumed a schedule", err)
	}
	if _, err = f.db.ChangeAgentJobSchedule(f.ctx, f.scope, "resume-outbox", sc.ID, "resume"); err != nil {
		t.Fatal(err)
	}
	third, err := f.db.LeaseAgentJob(f.ctx, agent)
	if err != nil || third == nil || *third.ScheduleID != sc.ID {
		t.Fatalf("resumed run: %+v %v", third, err)
	}
	report(third, 0)

	// 6. Forgeries, inside the agent's own transactions: a scheduled job the
	// schedule did not fire, and a fire that is not due.
	forge := func(name, refusal string, act func(*Transaction) error) {
		t.Helper()
		tx, err := f.db.Begin(f.ctx, agent)
		if err != nil {
			t.Fatal(err)
		}
		err = act(tx)
		if err == nil {
			err = tx.Tx.Commit(f.ctx)
		}
		tx.Tx.Rollback(f.ctx)
		if err == nil || !strings.Contains(err.Error(), refusal) {
			t.Fatal("accepted", name, err)
		}
	}
	forge("a scheduled job its schedule did not fire", "the exact job its schedule fired", func(tx *Transaction) error {
		now, err := tx.DatabaseTime(f.ctx)
		if err != nil {
			return err
		}
		id := sc.ID
		return tx.transitionJob(f.ctx, &AgentJob{ID: secure.NewID(), AgentID: a.ID, Kind: "collect", Folder: "outbox", RemotePath: "/in", MaxFiles: 2,
			LeaseSeconds: 30, MaxAttempts: 3, CreatedBy: sc.CreatedBy, CreatedAt: now, State: "queued", Operation: "create", Revision: 1, ScheduleID: &id}, nil)
	})
	forge("a fire before the due time", "invalid agent job schedule fire", func(tx *Transaction) error {
		s, err := scanAgentSchedule(tx.Tx.QueryRow(f.ctx, `SELECT `+agentScheduleColumns+` FROM agent_job_schedules WHERE schedule_id=$1 FOR UPDATE`, sc.ID))
		if err != nil {
			return err
		}
		id := secure.NewID()
		s.Operation, s.FiredJobID, s.Fires, s.Revision = "fire", &id, s.Fires+1, s.Revision+1
		return tx.transitionAgentSchedule(f.ctx, s)
	})
	if tx, err := f.db.Begin(f.ctx, f.scope); err != nil {
		t.Fatal(err)
	} else {
		tag, err := tx.Tx.Exec(f.ctx, `UPDATE agent_job_schedules SET next_due_at=clock_timestamp() WHERE schedule_id=$1`, sc.ID)
		tx.Tx.Rollback(f.ctx)
		if err == nil && tag.RowsAffected() != 0 {
			t.Fatal("a manager moved the due time without an event")
		}
	}

	// 7. A schedule whose creator was revoked does not fire.
	other := Scope{Tenant: f.scope.Tenant, Partner: f.scope.Partner, TokenHash: secure.Digest([]byte("other-manager-" + secure.NewID()))}
	command := AccountCommand{Operation: "create", ID: secure.NewID(), CredentialHash: other.TokenHash,
		Policy: &AccountPolicy{Label: "second manager", Root: "/", Permissions: []string{"accounts_manage", "admin", "list", "read", "write"}}}
	if _, err = f.db.ChangeAccount(f.ctx, f.scope, "create-second-manager", command); err != nil {
		t.Fatal(err)
	}
	orphan, err := f.db.CreateAgentJobSchedule(f.ctx, other, "orphan-schedule", AgentJobScheduleRequest{AgentID: a.ID, Kind: "collect", Folder: "outbox", RemotePath: "/in", IntervalSeconds: 3600})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.db.ChangeAccount(f.ctx, f.scope, "revoke-second-manager", AccountCommand{Operation: "revoke", ID: command.ID, ExpectedRevision: 1}); err != nil {
		t.Fatal(err)
	}
	makeDue(sc.ID)
	j, err := f.db.LeaseAgentJob(f.ctx, agent)
	if err != nil || j == nil || *j.ScheduleID != sc.ID {
		t.Fatalf("live schedule: %+v %v", j, err)
	}
	if o, err := f.db.AgentJobScheduleStatus(f.ctx, f.scope, orphan.Schedule.ID); err != nil || o.Fires != 0 {
		t.Fatalf("a revoked manager's schedule fired: %+v %v", o, err)
	}

	// 8. Revoking the agent cancels its schedules and its open run.
	if _, err = f.db.RevokeAgent(f.ctx, f.scope, "revoke-scheduled-agent", a.ID); err != nil {
		t.Fatal(err)
	}
	page, err := f.db.AgentJobSchedules(f.ctx, f.scope, a.ID, "", 10)
	if err != nil || len(page.Schedules) != 2 {
		t.Fatalf("schedules: %+v %v", page, err)
	}
	for _, s := range page.Schedules {
		if s.State != "cancelled" || s.Reason != "agent_revoked" {
			t.Fatalf("not cancelled on revocation: %+v", s)
		}
	}
	if j, err = f.db.AgentJobStatus(f.ctx, f.scope, j.ID); err != nil || j.State != "cancelled" || j.Error != "agent_revoked" {
		t.Fatalf("open run after revocation: %+v %v", j, err)
	}
	if _, err = f.db.ChangeAgentJobSchedule(f.ctx, f.scope, "resume-cancelled", sc.ID, "resume"); !errors.Is(err, ErrState) {
		t.Fatal("resumed a cancelled schedule", err)
	}
	if jobs, err := f.db.AgentJobs(f.ctx, f.scope, a.ID, "", 100); err != nil || len(jobs.Jobs) != 6 {
		t.Fatalf("runs: %+v %v", jobs, err)
	}

	// 9. At most 32 open (not cancelled) schedules per agent; cancelling
	// one makes room.
	b, _ := enrollTestAgent(t, f, "/branch", 1)
	bounded := AgentJobScheduleRequest{AgentID: b.ID, Kind: "collect", Folder: "outbox", RemotePath: "/in", IntervalSeconds: 3600}
	var last string
	for i := 0; i < 32; i++ {
		r, err := f.db.CreateAgentJobSchedule(f.ctx, f.scope, "bounded-"+strconv.Itoa(i), bounded)
		if err != nil {
			t.Fatal(i, err)
		}
		last = r.Schedule.ID
	}
	if _, err = f.db.ChangeAgentJobSchedule(f.ctx, f.scope, "bounded-pause", last, "pause"); err != nil {
		t.Fatal(err)
	}
	if _, err = f.db.CreateAgentJobSchedule(f.ctx, f.scope, "bounded-32", bounded); !errors.Is(err, ErrState) {
		t.Fatal("kept a 33rd schedule (a paused one still counts)", err)
	}
	if _, err = f.db.ChangeAgentJobSchedule(f.ctx, f.scope, "bounded-cancel", last, "cancel"); err != nil {
		t.Fatal(err)
	}
	if _, err = f.db.CreateAgentJobSchedule(f.ctx, f.scope, "bounded-32-after-cancel", bounded); err != nil {
		t.Fatal("no room after a cancellation", err)
	}
}
