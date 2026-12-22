//go:build integration

package store

import (
	"errors"
	"strings"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
)

func agentRequest(code string) AgentEnrollmentRequest {
	return AgentEnrollmentRequest{Label: "Branch server", Root: "/", Permissions: []string{"write", "read", "list"}, MaxJobs: 2, LifetimeSeconds: 600, CodeHash: secure.Digest([]byte(code))}
}

func agentReport(next string) AgentReport {
	return AgentReport{Version: "0.1.0", Platform: "linux/arm64", IntervalSeconds: 5, NextCredentialHash: next, StartedAt: time.Now()}
}

func TestAgentEnrollmentClaimHeartbeatRotateRevoke(t *testing.T) {
	f := newBrowserFixture(t)
	code := "synthetic-enrollment-code-" + secure.NewID()
	request := agentRequest(code)
	issued, err := f.db.CreateAgentEnrollment(f.ctx, f.scope, "enroll-branch", request)
	if err != nil {
		t.Fatal(err)
	}
	e := issued.Enrollment
	if issued.Replayed || e.State != "pending" || e.ManagerID == "" || len(e.Permissions) != 3 || e.Permissions[0] != "list" || e.ExpiresAt.Sub(e.CreatedAt) != 10*time.Minute {
		t.Fatal("invalid enrollment", issued)
	}
	replay, err := f.db.CreateAgentEnrollment(f.ctx, f.scope, "enroll-branch", request)
	if err != nil || !replay.Replayed || replay.Enrollment.ID != e.ID {
		t.Fatal("lost enrollment receipt", err)
	}
	changed := request
	changed.Label = "Other"
	if _, err = f.db.CreateAgentEnrollment(f.ctx, f.scope, "enroll-branch", changed); !errors.Is(err, ErrConflict) {
		t.Fatal("changed enrollment replayed", err)
	}
	bad := agentRequest(code)
	bad.Permissions = []string{"read", "admin"}
	if _, err = f.db.CreateAgentEnrollment(f.ctx, f.scope, "enroll-admin", bad); !errors.Is(err, ErrAgentInput) {
		t.Fatal("agent got administrative permission", err)
	}
	bad = agentRequest(code)
	bad.Root = "/missing-" + secure.NewID()
	if _, err = f.db.CreateAgentEnrollment(f.ctx, f.scope, "enroll-missing", bad); !errors.Is(err, ErrNotFound) {
		t.Fatal("enrollment for absent root", err)
	}

	credential := secure.Digest([]byte("synthetic-agent-credential-one"))
	if _, err = f.db.ClaimAgentEnrollment(f.ctx, f.scope.Tenant, f.scope.Partner, e.ID, secure.Digest([]byte("wrong code")), credential); !errors.Is(err, ErrEnrollmentNotFound) {
		t.Fatal("wrong code claimed", err)
	}
	if _, err = f.db.ClaimAgentEnrollment(f.ctx, secure.NewID(), f.scope.Partner, e.ID, request.CodeHash, credential); !errors.Is(err, ErrEnrollmentNotFound) {
		t.Fatal("claimed across tenants", err)
	}
	a, err := f.db.ClaimAgentEnrollment(f.ctx, f.scope.Tenant, f.scope.Partner, e.ID, request.CodeHash, credential)
	if err != nil {
		t.Fatal(err)
	}
	if a.ID != e.AgentID || a.State != "active" || a.Health != "never_seen" || a.AccountRevision != 1 || a.MaxJobs != 2 {
		t.Fatal("invalid agent", a)
	}
	again, err := f.db.ClaimAgentEnrollment(f.ctx, f.scope.Tenant, f.scope.Partner, e.ID, request.CodeHash, credential)
	if err != nil || again.ID != a.ID {
		t.Fatal("lost claim retry", err)
	}
	if _, err = f.db.ClaimAgentEnrollment(f.ctx, f.scope.Tenant, f.scope.Partner, e.ID, request.CodeHash, secure.Digest([]byte("thief"))); !errors.Is(err, ErrEnrollmentUsed) {
		t.Fatal("code worked twice", err)
	}
	if _, err = f.db.WithdrawAgentEnrollment(f.ctx, f.scope, "withdraw-claimed", e.ID); !errors.Is(err, ErrEnrollmentUsed) {
		t.Fatal("claimed enrollment withdrawn", err)
	}

	agent := Scope{Tenant: f.scope.Tenant, Partner: f.scope.Partner, TokenHash: credential}
	id, err := f.db.Identity(f.ctx, agent)
	if err != nil || id.Actor != a.ID {
		t.Fatal("agent cannot authenticate", err)
	}
	if _, err = f.db.Agents(f.ctx, agent, "", 10); !errors.Is(err, ErrForbidden) {
		t.Fatal("agent listed agents", err)
	}
	if _, err = f.db.CreateAgentEnrollment(f.ctx, agent, "agent-enrolls", agentRequest("x")); !errors.Is(err, ErrForbidden) {
		t.Fatal("agent enrolled agents", err)
	}
	if _, err = f.db.AgentHeartbeat(f.ctx, f.scope, agentReport("")); !errors.Is(err, ErrForbidden) {
		t.Fatal("manager reported presence", err)
	}
	if _, err = f.db.AgentHeartbeat(f.ctx, agent, agentReport(credential)); !errors.Is(err, ErrAgentInput) {
		t.Fatal("proposed the current credential", err)
	}
	next := secure.Digest([]byte("synthetic-agent-credential-two"))
	// The host's clock may run ahead of the database's.
	ahead := agentReport(next)
	ahead.StartedAt = time.Now().Add(time.Hour)
	early, err := f.db.AgentHeartbeat(f.ctx, agent, ahead)
	if err != nil || early.Presence.StartedAt.After(time.Now().Add(time.Minute)) || early.Presence.StartedAt.After(early.Presence.ReportedAt) {
		t.Fatal("an agent whose clock is ahead", early, err)
	}
	for i := 2; i <= 3; i++ {
		seen, err := f.db.AgentHeartbeat(f.ctx, agent, agentReport(next))
		if err != nil {
			t.Fatal(err)
		}
		if seen.Health != "online" || seen.Presence.Sequence != int64(i) || seen.Presence.NextCredentialHash != next {
			t.Fatal("invalid presence", seen.Presence)
		}
	}
	self, err := f.db.AgentStatus(f.ctx, agent, "")
	if err != nil || self.ID != a.ID {
		t.Fatal("agent cannot read itself", err)
	}

	admin, err := connect(f.ctx, f.adminPath)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	// The manager can read presence but never write it, and nothing writes
	// an enrollment except the store's own evented path.
	for _, forged := range []string{`UPDATE agent_presence SET next_credential_hash='` + secure.Digest([]byte("manager-chosen")) + `'`, `UPDATE agent_enrollments SET state='pending'`} {
		tx, err := f.db.Begin(f.ctx, f.scope)
		if err != nil {
			t.Fatal(err)
		}
		tag, err := tx.Tx.Exec(f.ctx, forged)
		tx.Tx.Rollback(f.ctx)
		if err == nil && tag.RowsAffected() != 0 {
			t.Fatal("manager forged agent state", forged)
		}
	}
	// The agent may write only its own presence, one step at a time.
	for _, forged := range []string{`UPDATE agent_presence SET sequence=sequence+5`, `UPDATE agent_presence SET reported_at=reported_at+interval '1 day'`,
		`INSERT INTO agents(tenant_id,partner_id,agent_id,enrollment_id,label,max_jobs,enrolled_event_id) SELECT tenant_id,partner_id,gen_random_uuid(),enrollment_id,label,max_jobs,enrolled_event_id FROM agents`} {
		tx, err := f.db.Begin(f.ctx, agent)
		if err != nil {
			t.Fatal(err)
		}
		var sequence int64
		var reported time.Time
		_, err = tx.Tx.Exec(f.ctx, forged)
		if err == nil {
			err = tx.Tx.QueryRow(f.ctx, `SELECT sequence,reported_at FROM agent_presence`).Scan(&sequence, &reported)
			if err == nil && (sequence != 2 || reported.After(time.Now().Add(time.Hour))) {
				err = nil
			} else if err == nil {
				err = errors.New("unchanged")
			}
		}
		tx.Tx.Rollback(f.ctx)
		if err == nil {
			t.Fatal("agent forged its registry or presence", forged)
		}
	}
	if _, err = f.db.RotateAgent(f.ctx, f.scope, "rotate-guess", a.ID, secure.Digest([]byte("guess"))); !errors.Is(err, ErrAgentProposal) {
		t.Fatal("rotated to an unproposed credential", err)
	}
	if _, err = f.db.RotateAgent(f.ctx, agent, "rotate-self", a.ID, next); !errors.Is(err, ErrForbidden) {
		t.Fatal("agent rotated itself", err)
	}
	rotated, err := f.db.RotateAgent(f.ctx, f.scope, "rotate-branch", a.ID, next)
	if err != nil || rotated.Account.Revision != 2 {
		t.Fatal("rotation failed", err)
	}
	if r, err := f.db.RotateAgent(f.ctx, f.scope, "rotate-branch", a.ID, next); err != nil || !r.Replayed {
		t.Fatal("lost rotation receipt", err)
	}
	if _, err = f.db.Identity(f.ctx, agent); !errors.Is(err, ErrUnauthorized) {
		t.Fatal("old agent credential survived", err)
	}
	agent.TokenHash = next
	if _, err = f.db.Identity(f.ctx, agent); err != nil {
		t.Fatal("rotated credential refused", err)
	}
	if _, err = f.db.AgentHeartbeat(f.ctx, agent, agentReport("")); err != nil {
		t.Fatal(err)
	}

	page, err := f.db.Agents(f.ctx, f.scope, "", 10)
	if err != nil || len(page.Agents) != 1 || page.Agents[0].Health != "online" || page.Agents[0].Presence.NextCredentialHash != "" {
		t.Fatal("invalid agent list", page, err)
	}
	if _, err = f.db.RevokeAgent(f.ctx, f.scope, "revoke-branch", a.ID); err != nil {
		t.Fatal(err)
	}
	if _, err = f.db.Identity(f.ctx, agent); !errors.Is(err, ErrUnauthorized) {
		t.Fatal("revoked agent authenticated", err)
	}
	gone, err := f.db.AgentStatus(f.ctx, f.scope, a.ID)
	if err != nil || gone.State != "revoked" || gone.Health != "revoked" {
		t.Fatal("revocation not shown", gone, err)
	}
	if _, err = f.db.RevokeAgent(f.ctx, f.scope, "revoke-again", a.ID); !errors.Is(err, ErrState) {
		t.Fatal("revoked twice", err)
	}
	var events int
	if err = admin.QueryRow(f.ctx, `SELECT count(*) FROM events WHERE kind='AgentEnrollmentChanged' AND resource_id=$1`, e.ID).Scan(&events); err != nil || events != 2 {
		t.Fatal("enrollment history", events, err)
	}
}

func TestAgentEnrollmentRefusals(t *testing.T) {
	f := newBrowserFixture(t)
	// A second manager issues an enrollment, then loses that credential.
	managerHash := secure.Digest([]byte("synthetic-second-manager"))
	manager := AccountCommand{Operation: "create", ID: secure.NewID(), CredentialHash: managerHash,
		Policy: &AccountPolicy{Label: "Second manager", Root: "/", Permissions: []string{"accounts_manage", "admin", "list", "read", "write"}}}
	if _, err := f.db.ChangeAccount(f.ctx, f.scope, "second-manager", manager); err != nil {
		t.Fatal(err)
	}
	second := Scope{Tenant: f.scope.Tenant, Partner: f.scope.Partner, TokenHash: managerHash}
	stale := agentRequest("stale-code")
	issued, err := f.db.CreateAgentEnrollment(f.ctx, second, "stale-manager", stale)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.db.ChangeAccount(f.ctx, f.scope, "rotate-second", AccountCommand{Operation: "rotate", ID: manager.ID, ExpectedRevision: 1, CredentialHash: secure.Digest([]byte("second-new"))}); err != nil {
		t.Fatal(err)
	}
	if _, err = f.db.ClaimAgentEnrollment(f.ctx, f.scope.Tenant, f.scope.Partner, issued.Enrollment.ID, stale.CodeHash, secure.Digest([]byte("a"))); !errors.Is(err, ErrEnrollmentManager) {
		t.Fatal("claimed under a replaced manager credential", err)
	}

	withdrawn := agentRequest("withdrawn-code")
	issued, err = f.db.CreateAgentEnrollment(f.ctx, f.scope, "to-withdraw", withdrawn)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.db.WithdrawAgentEnrollment(f.ctx, f.scope, "withdraw", issued.Enrollment.ID); err != nil {
		t.Fatal(err)
	}
	if r, err := f.db.WithdrawAgentEnrollment(f.ctx, f.scope, "withdraw", issued.Enrollment.ID); err != nil || !r.Replayed {
		t.Fatal("lost withdrawal receipt", err)
	}
	if _, err = f.db.ClaimAgentEnrollment(f.ctx, f.scope.Tenant, f.scope.Partner, issued.Enrollment.ID, withdrawn.CodeHash, secure.Digest([]byte("b"))); !errors.Is(err, ErrEnrollmentUsed) {
		t.Fatal("withdrawn enrollment claimed", err)
	}

	expiring := agentRequest("expired-code")
	issued, err = f.db.CreateAgentEnrollment(f.ctx, f.scope, "to-expire", expiring)
	if err != nil {
		t.Fatal(err)
	}
	admin, err := connect(f.ctx, f.adminPath)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	// Age the row as the owner with triggers off: the clock is what is tested.
	aging, err := admin.Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = aging.Exec(f.ctx, `SET LOCAL session_replication_role=replica`); err != nil {
		t.Fatal(err)
	}
	if _, err = aging.Exec(f.ctx, `UPDATE agent_enrollments SET created_at=created_at-interval '1 hour',expires_at=clock_timestamp()-interval '1 second' WHERE enrollment_id=$1`, issued.Enrollment.ID); err != nil {
		t.Fatal(err)
	}
	if err = aging.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	if _, err = f.db.ClaimAgentEnrollment(f.ctx, f.scope.Tenant, f.scope.Partner, issued.Enrollment.ID, expiring.CodeHash, secure.Digest([]byte("c"))); !errors.Is(err, ErrEnrollmentExpired) {
		t.Fatal("expired enrollment claimed", err)
	}
	var accounts int
	if err = admin.QueryRow(f.ctx, `SELECT count(*) FROM agents`).Scan(&accounts); err != nil || accounts != 0 {
		t.Fatal("refused claims created agents", accounts, err)
	}
}

// enrollTestAgent issues and claims an enrollment and returns the agent and
// its scope.
func enrollTestAgent(t *testing.T, f *browserFixture, root string, maxJobs int) (*Agent, Scope) {
	t.Helper()
	code := "code-" + secure.NewID()
	request := agentRequest(code)
	request.Root, request.MaxJobs = root, maxJobs
	issued, err := f.db.CreateAgentEnrollment(f.ctx, f.scope, "enroll-"+secure.NewID(), request)
	if err != nil {
		t.Fatal(err)
	}
	credential := secure.Digest([]byte("credential-" + secure.NewID()))
	a, err := f.db.ClaimAgentEnrollment(f.ctx, f.scope.Tenant, f.scope.Partner, issued.Enrollment.ID, request.CodeHash, credential)
	if err != nil {
		t.Fatal(err)
	}
	return a, Scope{Tenant: f.scope.Tenant, Partner: f.scope.Partner, TokenHash: credential}
}

func TestAgentJobsLeaseFenceRenewCompleteAndRelease(t *testing.T) {
	f := newBrowserFixture(t)
	tx, err := f.db.Begin(f.ctx, f.scope)
	if err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{"/branch", "/branch/in", "/branch/out"} {
		if _, err = tx.ApplyPathCommand(f.ctx, "mkdir"+strings.ReplaceAll(dir, "/", "-"), PathCommand{Operation: "mkdir", Path: dir}, 1000); err != nil {
			t.Fatal(err)
		}
	}
	file := &File{ID: secure.NewID(), Size: 5, SHA256: secure.Digest([]byte("hello")), Policy: "integrity-only-v1"}
	if err = tx.Accept(f.ctx, secure.NewID(), Meaning(file.Size, file.SHA256), file); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.ApplyPathCommand(f.ctx, "publish-report", PathCommand{Operation: "publish", Path: "/branch/out/report.txt", FileID: file.ID}, 1000); err != nil {
		t.Fatal(err)
	}
	if err = tx.Tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	a, agent := enrollTestAgent(t, f, "/branch", 1)

	// Paths are as the agent sees them, inside its root.
	collect := AgentJobRequest{AgentID: a.ID, Kind: "collect", Folder: "outbox", RemotePath: "/in", LeaseSeconds: 30, MaxAttempts: 2}
	created, err := f.db.CreateAgentJob(f.ctx, f.scope, "job-collect", collect)
	if err != nil {
		t.Fatal(err)
	}
	if j := created.Job; j.State != "queued" || j.MaxFiles != 100 || j.Fence != 0 || j.LeaseExpiresAt != nil {
		t.Fatalf("queued job: %+v", j)
	}
	if r, err := f.db.CreateAgentJob(f.ctx, f.scope, "job-collect", collect); err != nil || !r.Replayed || r.Job.ID != created.Job.ID {
		t.Fatal("lost job receipt", err)
	}
	for name, bad := range map[string]AgentJobRequest{
		"outside the root":           {AgentID: a.ID, Kind: "collect", Folder: "outbox", RemotePath: "/branch/in"},
		"a missing file":             {AgentID: a.ID, Kind: "deliver", Folder: "inbox", RemotePath: "/out/missing.txt"},
		"a folder path name":         {AgentID: a.ID, Kind: "collect", Folder: "../etc", RemotePath: "/in"},
		"several deliveries":         {AgentID: a.ID, Kind: "deliver", Folder: "inbox", RemotePath: "/out/report.txt", MaxFiles: 2},
		"an update folder":           {AgentID: a.ID, Kind: "update", RemotePath: "/in"},
		"an update in a folder name": {AgentID: a.ID, Kind: "update", Folder: "outbox", RemotePath: "/out/report.txt"},
	} {
		if _, err = f.db.CreateAgentJob(f.ctx, f.scope, "bad-"+strings.ReplaceAll(name, " ", "-"), bad); err == nil {
			t.Fatal("queued a job with", name)
		}
	}
	if _, err = f.db.CreateAgentJob(f.ctx, agent, "agent-queues", collect); !errors.Is(err, ErrForbidden) {
		t.Fatal("an agent queued its own job", err)
	}
	// An update names one manifest file and no local folder; the database
	// only carries it (the agent host decides whether to trust the bytes).
	update, err := f.db.CreateAgentJob(f.ctx, f.scope, "job-update", AgentJobRequest{AgentID: a.ID, Kind: "update", RemotePath: "/out/report.txt"})
	if err != nil || update.Job.Folder != "self" || update.Job.MaxFiles != 1 {
		t.Fatal("update job", update, err)
	}
	if _, err = f.db.CancelAgentJob(f.ctx, f.scope, "job-update-cancel", update.Job.ID); err != nil {
		t.Fatal(err)
	}
	deliver, err := f.db.CreateAgentJob(f.ctx, f.scope, "job-deliver", AgentJobRequest{AgentID: a.ID, Kind: "deliver", Folder: "inbox", RemotePath: "/out/report.txt", LeaseSeconds: 30})
	if err != nil {
		t.Fatal(err)
	}

	// One job at a time (max_jobs 1), oldest first, with fence 1.
	if _, err = f.db.LeaseAgentJob(f.ctx, f.scope); !errors.Is(err, ErrForbidden) {
		t.Fatal("a manager leased a job", err)
	}
	first, err := f.db.LeaseAgentJob(f.ctx, agent)
	if err != nil || first == nil || first.ID != created.Job.ID || first.Fence != 1 || first.Attempt != 1 || first.LeaseExpiresAt == nil {
		t.Fatalf("lease: %+v %v", first, err)
	}
	if busy, err := f.db.LeaseAgentJob(f.ctx, agent); err != nil || busy != nil {
		t.Fatal("leased past max_jobs", busy, err)
	}
	renewed, err := f.db.RenewAgentJob(f.ctx, agent, first.ID, 1)
	if err != nil || !renewed.LeaseExpiresAt.After(*first.LeaseExpiresAt) {
		t.Fatal("renewal", err)
	}
	if _, err = f.db.RenewAgentJob(f.ctx, agent, first.ID, 2); !errors.Is(err, ErrAgentLease) {
		t.Fatal("renewed with a wrong fence", err)
	}

	// The lease lapses (aged by the owner with triggers off; the clock is
	// what is tested): the next lease of the same job has fence 2, and the
	// holder of fence 1 can neither renew nor report.
	admin, err := connect(f.ctx, f.adminPath)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	lapse := func(id string) {
		t.Helper()
		aging, err := admin.Begin(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer aging.Rollback(f.ctx)
		if _, err = aging.Exec(f.ctx, `SET LOCAL session_replication_role=replica`); err != nil {
			t.Fatal(err)
		}
		if _, err = aging.Exec(f.ctx, `UPDATE agent_jobs SET lease_expires_at=clock_timestamp()-interval '1 second' WHERE job_id=$1`, id); err != nil {
			t.Fatal(err)
		}
		if err = aging.Commit(f.ctx); err != nil {
			t.Fatal(err)
		}
	}
	lapse(first.ID)
	if _, err = f.db.RenewAgentJob(f.ctx, agent, first.ID, 1); !errors.Is(err, ErrAgentLease) {
		t.Fatal("renewed a lapsed lease", err)
	}
	second, err := f.db.LeaseAgentJob(f.ctx, agent)
	if err != nil || second == nil || second.ID != first.ID || second.Fence != 2 || second.Attempt != 2 {
		t.Fatalf("re-lease: %+v %v", second, err)
	}
	report := AgentJobReport{Fence: 1, Files: []AgentJobFile{{Name: "a.csv", Size: 1, SHA256: secure.Digest([]byte("a")), Outcome: "stored"}}}
	if _, err = f.db.CompleteAgentJob(f.ctx, agent, first.ID, report); !errors.Is(err, ErrAgentLease) {
		t.Fatal("a stale fence reported", err)
	}
	report.Fence = 2
	report.Files[0].Outcome = "written"
	if _, err = f.db.CompleteAgentJob(f.ctx, agent, first.ID, report); !errors.Is(err, ErrAgentJobInput) {
		t.Fatal("a deliver outcome on a collect job", err)
	}
	report.Files[0].Outcome = "stored"
	done, err := f.db.CompleteAgentJob(f.ctx, agent, first.ID, report)
	if err != nil || done.State != "succeeded" || done.LeaseExpiresAt != nil || !strings.Contains(string(done.Result), "a.csv") {
		t.Fatalf("complete: %+v %v", done, err)
	}
	if again, err := f.db.CompleteAgentJob(f.ctx, agent, first.ID, report); err != nil || again.Revision != done.Revision {
		t.Fatal("lost completion replay", err)
	}
	report.Error = "different"
	if _, err = f.db.CompleteAgentJob(f.ctx, agent, first.ID, report); !errors.Is(err, ErrAgentLease) {
		t.Fatal("a finished job took another report", err)
	}

	// The deliver job: leased, lapses on its last attempt, then failed as
	// exhausted at the next lease.
	d, err := f.db.LeaseAgentJob(f.ctx, agent)
	if err != nil || d == nil || d.ID != deliver.Job.ID {
		t.Fatal("deliver lease", d, err)
	}
	for i := 0; i < 2; i++ {
		lapse(d.ID)
		if d, err = f.db.LeaseAgentJob(f.ctx, agent); err != nil || d == nil {
			t.Fatal("deliver re-lease", err)
		}
	}
	lapse(d.ID)
	if none, err := f.db.LeaseAgentJob(f.ctx, agent); err != nil || none != nil {
		t.Fatal("leased an exhausted job", none, err)
	}
	if j, err := f.db.AgentJobStatus(f.ctx, f.scope, d.ID); err != nil || j.State != "failed" || j.Error != "attempts_exhausted" || j.Attempt != 3 {
		t.Fatalf("exhausted: %+v %v", j, err)
	}

	// Forged changes: the agent cannot rewrite or finish a job without its
	// event, and a manager cannot lease or complete.
	for scope, forged := range map[*Scope]string{&agent: `UPDATE agent_jobs SET state='succeeded'`, &f.scope: `UPDATE agent_jobs SET fence=fence+1`} {
		tx, err := f.db.Begin(f.ctx, *scope)
		if err != nil {
			t.Fatal(err)
		}
		tag, err := tx.Tx.Exec(f.ctx, forged)
		tx.Tx.Rollback(f.ctx)
		if err == nil && tag.RowsAffected() != 0 {
			t.Fatal("forged a job change", forged)
		}
	}

	// Cancel, and release on revocation.
	queued, err := f.db.CreateAgentJob(f.ctx, f.scope, "job-cancel", collect)
	if err != nil {
		t.Fatal(err)
	}
	if c, err := f.db.CancelAgentJob(f.ctx, f.scope, "cancel", queued.Job.ID); err != nil || c.Job.State != "cancelled" {
		t.Fatal("cancel", err)
	}
	if _, err = f.db.CancelAgentJob(f.ctx, f.scope, "cancel-again", queued.Job.ID); !errors.Is(err, ErrState) {
		t.Fatal("cancelled twice", err)
	}
	open, err := f.db.CreateAgentJob(f.ctx, f.scope, "job-open", collect)
	if err != nil {
		t.Fatal(err)
	}
	running, err := f.db.LeaseAgentJob(f.ctx, agent)
	if err != nil || running == nil || running.ID != open.Job.ID {
		t.Fatal("lease before revocation", err)
	}
	pending, err := f.db.CreateAgentJob(f.ctx, f.scope, "job-pending", collect)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.db.RevokeAgent(f.ctx, f.scope, "revoke-jobs", a.ID); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{running.ID, pending.Job.ID} {
		if j, err := f.db.AgentJobStatus(f.ctx, f.scope, id); err != nil || j.State != "cancelled" || j.Error != "agent_revoked" {
			t.Fatalf("not released on revocation: %+v %v", j, err)
		}
	}
	if _, err = f.db.CreateAgentJob(f.ctx, f.scope, "job-after", collect); !errors.Is(err, ErrState) {
		t.Fatal("queued a job for a revoked agent", err)
	}
	page, err := f.db.AgentJobs(f.ctx, f.scope, a.ID, "", 3)
	if err != nil || len(page.Jobs) != 3 || page.Next == "" || page.Jobs[0].ID != pending.Job.ID {
		t.Fatalf("list: %+v %v", page, err)
	}
	// Listed jobs answer in UTC, as the browser's decoders require.
	for _, j := range page.Jobs {
		if j.CreatedAt.Location() != time.UTC || j.LeaseExpiresAt != nil && j.LeaseExpiresAt.Location() != time.UTC {
			t.Fatalf("job %s times are not UTC: %v %v", j.ID, j.CreatedAt, j.LeaseExpiresAt)
		}
	}
	if rest, err := f.db.AgentJobs(f.ctx, f.scope, a.ID, page.Next, 3); err != nil || len(rest.Jobs) != 3 || rest.Next != "" {
		t.Fatalf("second page: %+v %v", rest, err)
	}
}
