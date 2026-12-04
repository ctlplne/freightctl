//go:build integration

package store

import (
	"errors"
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
	for i := 1; i <= 2; i++ {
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
