package store

// Remote agents (103_agents.sql): enrollment by one-time code, the agent's
// own account, presence and manager-performed rotation and revocation.

import (
	"context"
	"encoding/json"
	"errors"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/vpath"
	"github.com/jackc/pgx/v5"
	"golang.org/x/text/unicode/norm"
)

var (
	ErrAgentInput         = errors.New("invalid agent request")
	ErrEnrollmentNotFound = errors.New("agent enrollment not found")
	ErrEnrollmentUsed     = errors.New("agent enrollment already claimed with another credential, or withdrawn")
	ErrEnrollmentExpired  = errors.New("agent enrollment expired")
	ErrEnrollmentManager  = errors.New("the manager who issued this enrollment no longer holds that credential; issue a new enrollment")
	ErrAgentProposal      = errors.New("the agent has not proposed that credential; read its status again")
)

// AgentPermissions are the only grants an agent account can hold: moving
// files within its root. Nothing administrative.
var AgentPermissions = []string{"list", "manage_paths", "read", "write"}

var (
	agentVersion  = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z.+_-]{0,63}$`)
	agentPlatform = regexp.MustCompile(`^[a-z0-9]{1,16}/[a-z0-9]{1,16}$`)
	sha256Hex     = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

type AgentEnrollmentRequest struct {
	Label           string   `json:"label"`
	Root            string   `json:"namespace_root"`
	Permissions     []string `json:"permissions"`
	MaxJobs         int      `json:"max_jobs"`
	LifetimeSeconds int      `json:"lifetime_seconds"`
	// CodeHash is the SHA-256 of the one-time code. The code is made and
	// kept by the caller; freightctl never sees it until the agent claims.
	CodeHash string `json:"code_sha256"`
}

type AgentEnrollment struct {
	ID          string    `json:"id"`
	AgentID     string    `json:"agent_id"`
	ManagerID   string    `json:"manager_id"`
	Label       string    `json:"label"`
	Root        string    `json:"namespace_root"`
	Permissions []string  `json:"permissions"`
	MaxJobs     int       `json:"max_jobs"`
	CreatedAt   time.Time `json:"created_at"`
	ExpiresAt   time.Time `json:"expires_at"`
	State       string    `json:"state"`
	Revision    int64     `json:"revision"`
	EventID     string    `json:"changed_event_id"`
}

type AgentEnrollmentResult struct {
	Enrollment AgentEnrollment `json:"enrollment"`
	Replayed   bool            `json:"replayed"`
}

type AgentPresence struct {
	Sequence           int64     `json:"sequence"`
	Version            string    `json:"version"`
	Platform           string    `json:"platform"`
	IntervalSeconds    int       `json:"interval_seconds"`
	RunningJobs        int       `json:"running_jobs"`
	NextCredentialHash string    `json:"next_credential_sha256,omitempty"`
	LastError          string    `json:"last_error"`
	StartedAt          time.Time `json:"started_at"`
	ReportedAt         time.Time `json:"reported_at"`
}

type Agent struct {
	ID              string         `json:"id"`
	EnrollmentID    string         `json:"enrollment_id"`
	Label           string         `json:"label"`
	Root            string         `json:"namespace_root"`
	Permissions     []string       `json:"permissions"`
	MaxJobs         int            `json:"max_jobs"`
	AccountRevision int64          `json:"account_revision"`
	State           string         `json:"state"`
	Health          string         `json:"health"`
	Presence        *AgentPresence `json:"presence"`
	ObservedAt      time.Time      `json:"observed_at"`
}

type AgentPage struct {
	Agents []Agent `json:"agents"`
	Next   string  `json:"next,omitempty"`
}

// AgentReport is one check-in from the agent.
type AgentReport struct {
	Version            string    `json:"version"`
	Platform           string    `json:"platform"`
	IntervalSeconds    int       `json:"interval_seconds"`
	RunningJobs        int       `json:"running_jobs"`
	NextCredentialHash string    `json:"next_credential_sha256"`
	LastError          string    `json:"last_error"`
	StartedAt          time.Time `json:"started_at"`
}

func agentLabel(label string) bool {
	return label != "" && utf8.ValidString(label) && len(label) <= 128 && strings.TrimSpace(label) == label &&
		norm.NFC.IsNormalString(label) && strings.IndexFunc(label, unicode.IsControl) < 0
}

func normalizeAgentEnrollment(r AgentEnrollmentRequest) (AgentEnrollmentRequest, error) {
	if r.MaxJobs == 0 {
		r.MaxJobs = 4
	}
	if r.LifetimeSeconds == 0 {
		r.LifetimeSeconds = 3600
	}
	root, err := vpath.Canonical(r.Root)
	if !agentLabel(r.Label) || err != nil || root != r.Root || vpath.ControlPath(root) || r.MaxJobs < 1 || r.MaxJobs > 16 ||
		r.LifetimeSeconds < 300 || r.LifetimeSeconds > 86400 || !sha256Hex.MatchString(r.CodeHash) || len(r.Permissions) < 1 || len(r.Permissions) > len(AgentPermissions) {
		return r, ErrAgentInput
	}
	r.Permissions = slices.Clone(r.Permissions)
	slices.Sort(r.Permissions)
	for i, p := range r.Permissions {
		if !slices.Contains(AgentPermissions, p) || i > 0 && r.Permissions[i-1] == p {
			return r, ErrAgentInput
		}
	}
	return r, nil
}

func normalizeAgentReport(r AgentReport) (AgentReport, error) {
	if !agentVersion.MatchString(r.Version) || !agentPlatform.MatchString(r.Platform) || r.IntervalSeconds < 5 || r.IntervalSeconds > 300 ||
		r.RunningJobs < 0 || r.RunningJobs > 16 || r.NextCredentialHash != "" && !sha256Hex.MatchString(r.NextCredentialHash) ||
		len(r.LastError) > 256 || !utf8.ValidString(r.LastError) || strings.IndexFunc(r.LastError, unicode.IsControl) >= 0 || r.StartedAt.IsZero() {
		return r, ErrAgentInput
	}
	r.StartedAt = r.StartedAt.UTC().Truncate(time.Microsecond)
	return r, nil
}

func enrollmentPayload(e AgentEnrollment, codeHash string, agentCredential *string) map[string]any {
	return map[string]any{"enrollment_id": e.ID, "agent_id": e.AgentID, "manager_id": e.ManagerID, "label": e.Label,
		"namespace_root": e.Root, "permissions": e.Permissions, "max_jobs": e.MaxJobs, "expires_at": e.ExpiresAt,
		"code_sha256": codeHash, "state": e.State, "operation": map[string]string{"pending": "issue", "claimed": "claim", "withdrawn": "withdraw"}[e.State],
		"revision": e.Revision, "agent_credential_sha256": agentCredential}
}

const enrollmentColumns = `enrollment_id::text,agent_id::text,manager_id::text,label,namespace_root,permissions,max_jobs,created_at,expires_at,state,revision,changed_event_id::text`

func scanEnrollment(row pgx.Row, extra ...any) (AgentEnrollment, error) {
	var e AgentEnrollment
	err := row.Scan(append([]any{&e.ID, &e.AgentID, &e.ManagerID, &e.Label, &e.Root, &e.Permissions, &e.MaxJobs, &e.CreatedAt, &e.ExpiresAt, &e.State, &e.Revision, &e.EventID}, extra...)...)
	if errors.Is(err, pgx.ErrNoRows) {
		return e, ErrEnrollmentNotFound
	}
	return e, err
}

// agentCommand replays a manager's earlier command with the same key, or
// reports that none exists.
func (t *Transaction) agentCommand(ctx context.Context, key, meaning string, result any) (bool, error) {
	var prior string
	var receipt []byte
	err := t.Tx.QueryRow(ctx, `SELECT request_hash,result FROM agent_commands WHERE actor_id=$1 AND request_key=$2`, t.Actor, key).Scan(&prior, &receipt)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if prior != meaning {
		return false, ErrConflict
	}
	if json.Unmarshal(receipt, result) != nil {
		return false, ErrIsolation
	}
	return true, nil
}

// CreateAgentEnrollment issues a one-time enrollment under the manager's
// current credential. The caller keeps the code; only its digest is sent.
func (s *Store) CreateAgentEnrollment(ctx context.Context, scope Scope, key string, request AgentEnrollmentRequest) (*AgentEnrollmentResult, error) {
	r, err := normalizeAgentEnrollment(request)
	if err != nil || !ValidBrowserOperationKey(key) {
		return nil, ErrAgentInput
	}
	data, _ := json.Marshal(r)
	meaning := secure.Digest(data)
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	t, err := s.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	if err = t.requireAccountManager(); err != nil {
		return nil, err
	}
	result := &AgentEnrollmentResult{}
	if replayed, err := t.agentCommand(ctx, key, meaning, result); err != nil || replayed {
		if err != nil {
			return nil, err
		}
		result.Replayed = true
		return result, t.Tx.Commit(ctx)
	}
	for _, p := range r.Permissions {
		if !t.Has(p) {
			return nil, ErrForbidden
		}
	}
	if r.Root != "/" {
		var exists bool
		if err = t.Tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM namespace_entries WHERE path=$1 AND kind='dir' AND NOT deleted)`, r.Root).Scan(&exists); err != nil {
			return nil, err
		}
		if !exists {
			return nil, ErrNotFound
		}
	}
	now, err := t.DatabaseTime(ctx)
	if err != nil {
		return nil, err
	}
	e := AgentEnrollment{ID: secure.NewID(), AgentID: secure.NewID(), ManagerID: t.Actor, Label: r.Label, Root: r.Root, Permissions: r.Permissions,
		MaxJobs: r.MaxJobs, CreatedAt: now, ExpiresAt: now.Add(time.Duration(r.LifetimeSeconds) * time.Second), State: "pending", Revision: 1}
	e.EventID, err = t.Append(ctx, "AgentEnrollmentChanged", e.ID, enrollmentPayload(e, r.CodeHash, nil))
	if err != nil {
		return nil, err
	}
	if _, err = t.Tx.Exec(ctx, `INSERT INTO agent_enrollments(tenant_id,partner_id,enrollment_id,agent_id,manager_id,credential_hash,authority_revision,code_hash,label,namespace_root,permissions,max_jobs,created_at,expires_at,state,operation,revision,changed_event_id)
VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,'pending','issue',1,$15)`,
		t.Scope.Tenant, t.Scope.Partner, e.ID, e.AgentID, t.Actor, t.Scope.TokenHash, t.AuthorityRevision, r.CodeHash, e.Label, e.Root, e.Permissions, e.MaxJobs, e.CreatedAt, e.ExpiresAt, e.EventID); err != nil {
		return nil, err
	}
	result.Enrollment = e
	receipt, _ := json.Marshal(result)
	if _, err = t.Tx.Exec(ctx, `INSERT INTO agent_commands(tenant_id,partner_id,actor_id,request_key,request_hash,resource_id,event_id,result) VALUES($1,$2,$3,$4,$5,$6,$7,$8)`,
		t.Scope.Tenant, t.Scope.Partner, t.Actor, key, meaning, e.ID, e.EventID, receipt); err != nil {
		return nil, err
	}
	if err = t.Reauthorize(ctx); err != nil {
		return nil, err
	}
	return result, t.Tx.Commit(ctx)
}

// WithdrawAgentEnrollment cancels a pending enrollment.
func (s *Store) WithdrawAgentEnrollment(ctx context.Context, scope Scope, key, id string) (*AgentEnrollmentResult, error) {
	if !ValidID(id) || !ValidBrowserOperationKey(key) {
		return nil, ErrAgentInput
	}
	meaning := secure.Digest([]byte("withdraw:" + id))
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	t, err := s.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	if err = t.requireAccountManager(); err != nil {
		return nil, err
	}
	result := &AgentEnrollmentResult{}
	if replayed, err := t.agentCommand(ctx, key, meaning, result); err != nil || replayed {
		if err != nil {
			return nil, err
		}
		result.Replayed = true
		return result, t.Tx.Commit(ctx)
	}
	var codeHash string
	e, err := scanEnrollment(t.Tx.QueryRow(ctx, `SELECT `+enrollmentColumns+`,code_hash FROM agent_enrollments WHERE enrollment_id=$1 FOR UPDATE`, id), &codeHash)
	if err != nil {
		return nil, err
	}
	if e.State != "pending" {
		return nil, ErrEnrollmentUsed
	}
	e.State, e.Revision = "withdrawn", 2
	if e.EventID, err = t.Append(ctx, "AgentEnrollmentChanged", e.ID, enrollmentPayload(e, codeHash, nil)); err != nil {
		return nil, err
	}
	if _, err = t.Tx.Exec(ctx, `UPDATE agent_enrollments SET state='withdrawn',operation='withdraw',revision=2,changed_event_id=$2 WHERE enrollment_id=$1`, e.ID, e.EventID); err != nil {
		return nil, err
	}
	result.Enrollment = e
	receipt, _ := json.Marshal(result)
	if _, err = t.Tx.Exec(ctx, `INSERT INTO agent_commands(tenant_id,partner_id,actor_id,request_key,request_hash,resource_id,event_id,result) VALUES($1,$2,$3,$4,$5,$6,$7,$8)`,
		t.Scope.Tenant, t.Scope.Partner, t.Actor, key, meaning, e.ID, e.EventID, receipt); err != nil {
		return nil, err
	}
	if err = t.Reauthorize(ctx); err != nil {
		return nil, err
	}
	return result, t.Tx.Commit(ctx)
}

// ClaimAgentEnrollment turns a presented one-time code into the agent's
// account, under the issuing manager's still-current credential: the
// account gets the enrollment's root and permissions and the credential
// digest the agent made. Claiming again with the same credential digest
// returns the same agent; with another, it is refused.
func (s *Store) ClaimAgentEnrollment(ctx context.Context, tenant, partner, id, codeDigest, credentialHash string) (*Agent, error) {
	if !ValidID(tenant) || !ValidID(partner) || !ValidID(id) || !sha256Hex.MatchString(codeDigest) || !sha256Hex.MatchString(credentialHash) {
		return nil, ErrEnrollmentNotFound
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	scope := Scope{Tenant: tenant, Partner: partner, ShareSecretHash: codeDigest}
	tx, err := s.scopedTransaction(ctx, scope, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, err
	}
	err = tx.QueryRow(ctx, `SELECT credential_hash,authority_revision FROM agent_enrollments WHERE enrollment_id=$1 AND code_hash=$2`, id, codeDigest).Scan(&scope.TokenHash, &scope.AuthorityRevision)
	tx.Rollback(ctx)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrEnrollmentNotFound
	}
	if err != nil {
		return nil, err
	}
	scope.ShareSecretHash = ""
	t, err := s.Begin(ctx, scope)
	if errors.Is(err, ErrUnauthorized) {
		return nil, ErrEnrollmentManager
	}
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	if t.AuthorityRevision != scope.AuthorityRevision {
		return nil, ErrEnrollmentManager
	}
	var claimed *string
	var now time.Time
	e, err := scanEnrollment(t.Tx.QueryRow(ctx, `SELECT `+enrollmentColumns+`,agent_credential_hash,clock_timestamp() FROM agent_enrollments WHERE enrollment_id=$1 AND code_hash=$2 FOR UPDATE`, id, codeDigest), &claimed, &now)
	if err != nil {
		return nil, err
	}
	switch {
	case e.State == "claimed" && claimed != nil && *claimed == credentialHash:
		a, err := t.agent(ctx, e.AgentID, now)
		if err != nil {
			return nil, err
		}
		return a, t.Tx.Commit(ctx)
	case e.State != "pending":
		return nil, ErrEnrollmentUsed
	case !e.ExpiresAt.After(now):
		return nil, ErrEnrollmentExpired
	}
	account, err := normalizeAccount(AccountCommand{Operation: "create", ID: e.AgentID, CredentialHash: credentialHash,
		Policy: &AccountPolicy{Label: e.Label, Permissions: e.Permissions, Root: e.Root}})
	if err != nil {
		return nil, err
	}
	if _, err = t.changeAccount(ctx, "agent-enroll-"+e.ID, account); err != nil {
		return nil, err
	}
	e.State, e.Revision = "claimed", 2
	if e.EventID, err = t.Append(ctx, "AgentEnrollmentChanged", e.ID, enrollmentPayload(e, codeDigest, &credentialHash)); err != nil {
		return nil, err
	}
	if _, err = t.Tx.Exec(ctx, `UPDATE agent_enrollments SET agent_credential_hash=$2,state='claimed',operation='claim',revision=2,changed_event_id=$3 WHERE enrollment_id=$1`, e.ID, credentialHash, e.EventID); err != nil {
		return nil, err
	}
	if _, err = t.Tx.Exec(ctx, `INSERT INTO agents(tenant_id,partner_id,agent_id,enrollment_id,label,max_jobs,enrolled_event_id) VALUES($1,$2,$3,$4,$5,$6,$7)`,
		t.Scope.Tenant, t.Scope.Partner, e.AgentID, e.ID, e.Label, e.MaxJobs, e.EventID); err != nil {
		return nil, err
	}
	if err = t.Reauthorize(ctx); err != nil {
		return nil, err
	}
	a, err := t.agent(ctx, e.AgentID, now)
	if err != nil {
		return nil, err
	}
	return a, t.Tx.Commit(ctx)
}

const agentColumns = `a.agent_id::text,a.enrollment_id::text,a.label,a.max_jobs,c.namespace_root,c.permissions,c.account_revision,c.revoked_at IS NOT NULL,c.expires_at,
p.sequence,p.version,p.platform,p.interval_seconds,p.running_jobs,p.next_credential_hash,p.last_error,p.started_at,p.reported_at`

func scanAgent(row pgx.Row, now time.Time) (*Agent, error) {
	a := &Agent{ObservedAt: now}
	var revoked bool
	var expires *time.Time
	var sequence *int64
	var version, platform, lastError, next *string
	var interval, running *int
	var started, reported *time.Time
	err := row.Scan(&a.ID, &a.EnrollmentID, &a.Label, &a.MaxJobs, &a.Root, &a.Permissions, &a.AccountRevision, &revoked, &expires,
		&sequence, &version, &platform, &interval, &running, &next, &lastError, &started, &reported)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	slices.Sort(a.Permissions)
	a.State = "active"
	switch {
	case revoked:
		a.State = "revoked"
	case expires != nil && !expires.After(now):
		a.State = "expired"
	}
	a.Health = "never_seen"
	if sequence != nil {
		a.Presence = &AgentPresence{Sequence: *sequence, Version: *version, Platform: *platform, IntervalSeconds: *interval, RunningJobs: *running,
			LastError: *lastError, StartedAt: started.UTC(), ReportedAt: reported.UTC()}
		if next != nil {
			a.Presence.NextCredentialHash = *next
		}
		a.Health = "late"
		if now.Sub(*reported) <= 3*time.Duration(*interval)*time.Second {
			a.Health = "online"
		}
	}
	if a.State != "active" {
		a.Health = a.State
	}
	return a, nil
}

func (t *Transaction) agent(ctx context.Context, id string, now time.Time) (*Agent, error) {
	return scanAgent(t.Tx.QueryRow(ctx, `SELECT `+agentColumns+` FROM agents a JOIN credentials c USING(tenant_id,partner_id)
LEFT JOIN agent_presence p ON (p.tenant_id,p.partner_id,p.agent_id)=(a.tenant_id,a.partner_id,a.agent_id)
WHERE c.actor_id=a.agent_id AND a.agent_id=$1`, id), now)
}

// Agents lists enrolled agents with their account state and health.
func (s *Store) Agents(ctx context.Context, scope Scope, after string, limit int) (*AgentPage, error) {
	if after != "" && !ValidID(after) || limit < 1 || limit > 100 {
		return nil, ErrAgentInput
	}
	t, err := s.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	if err = t.requireAccountManager(); err != nil {
		return nil, err
	}
	now, err := t.DatabaseTime(ctx)
	if err != nil {
		return nil, err
	}
	rows, err := t.Tx.Query(ctx, `SELECT `+agentColumns+` FROM agents a JOIN credentials c USING(tenant_id,partner_id)
LEFT JOIN agent_presence p ON (p.tenant_id,p.partner_id,p.agent_id)=(a.tenant_id,a.partner_id,a.agent_id)
WHERE c.actor_id=a.agent_id AND ($1='' OR a.agent_id>nullif($1,'')::uuid) ORDER BY a.agent_id LIMIT $2`, after, limit+1)
	if err != nil {
		return nil, err
	}
	page := &AgentPage{Agents: []Agent{}}
	for rows.Next() {
		a, err := scanAgent(rows, now)
		if err != nil {
			rows.Close()
			return nil, err
		}
		page.Agents = append(page.Agents, *a)
	}
	rows.Close()
	if rows.Err() != nil {
		return nil, rows.Err()
	}
	if len(page.Agents) > limit {
		page.Agents = page.Agents[:limit]
		page.Next = page.Agents[limit-1].ID
	}
	return page, t.Tx.Commit(ctx)
}

// AgentStatus returns one agent to a manager, or to the agent itself.
func (s *Store) AgentStatus(ctx context.Context, scope Scope, id string) (*Agent, error) {
	t, err := s.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	if id == "" {
		id = t.Actor
	}
	if !ValidID(id) {
		return nil, ErrAgentInput
	}
	if id != t.Actor {
		if err = t.requireAccountManager(); err != nil {
			return nil, err
		}
	}
	now, err := t.DatabaseTime(ctx)
	if err != nil {
		return nil, err
	}
	a, err := t.agent(ctx, id, now)
	if err != nil {
		return nil, err
	}
	return a, t.Tx.Commit(ctx)
}

// AgentHeartbeat records the calling agent's check-in.
func (s *Store) AgentHeartbeat(ctx context.Context, scope Scope, report AgentReport) (*Agent, error) {
	r, err := normalizeAgentReport(report)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	t, err := s.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	var registered bool
	if err = t.Tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM agents WHERE agent_id=$1)`, t.Actor).Scan(&registered); err != nil {
		return nil, err
	}
	if !registered {
		return nil, ErrForbidden
	}
	if r.NextCredentialHash == t.Scope.TokenHash {
		return nil, ErrAgentInput
	}
	var next *string
	if r.NextCredentialHash != "" {
		next = &r.NextCredentialHash
	}
	// An agent that says it began in the future runs on a host whose clock is
	// ahead. That is no reason to call it absent, so the database's time stands.
	if _, err = t.Tx.Exec(ctx, `INSERT INTO agent_presence AS p(tenant_id,partner_id,agent_id,sequence,version,platform,interval_seconds,running_jobs,next_credential_hash,last_error,started_at,reported_at)
VALUES($1,$2,$3,1,$4,$5,$6,$7,$8,$9,LEAST($10::timestamptz,clock_timestamp()),clock_timestamp())
ON CONFLICT(tenant_id,partner_id,agent_id) DO UPDATE SET sequence=p.sequence+1,version=EXCLUDED.version,platform=EXCLUDED.platform,interval_seconds=EXCLUDED.interval_seconds,
running_jobs=EXCLUDED.running_jobs,next_credential_hash=EXCLUDED.next_credential_hash,last_error=EXCLUDED.last_error,started_at=EXCLUDED.started_at,reported_at=clock_timestamp()`,
		t.Scope.Tenant, t.Scope.Partner, t.Actor, r.Version, r.Platform, r.IntervalSeconds, r.RunningJobs, next, r.LastError, r.StartedAt); err != nil {
		return nil, err
	}
	now, err := t.DatabaseTime(ctx)
	if err != nil {
		return nil, err
	}
	a, err := t.agent(ctx, t.Actor, now)
	if err != nil {
		return nil, err
	}
	return a, t.Tx.Commit(ctx)
}

// RotateAgent rotates an agent's account to the credential digest the agent
// itself proposed in its latest check-in. The manager names that digest, so
// a proposal that changed in the meantime is not rotated to by accident.
func (s *Store) RotateAgent(ctx context.Context, scope Scope, key, id, next string) (*AccountResult, error) {
	if !ValidID(id) || !sha256Hex.MatchString(next) || !ValidBrowserOperationKey(key) {
		return nil, ErrAgentInput
	}
	return s.changeAgentAccount(ctx, scope, key, id, func(t *Transaction, a *Agent) (AccountCommand, error) {
		if a.Presence == nil || a.Presence.NextCredentialHash != next {
			return AccountCommand{}, ErrAgentProposal
		}
		return AccountCommand{Operation: "rotate", ID: id, ExpectedRevision: a.AccountRevision, CredentialHash: next}, nil
	})
}

// RevokeAgent revokes an agent's account: its next request is refused.
func (s *Store) RevokeAgent(ctx context.Context, scope Scope, key, id string) (*AccountResult, error) {
	if !ValidID(id) || !ValidBrowserOperationKey(key) {
		return nil, ErrAgentInput
	}
	return s.changeAgentAccount(ctx, scope, key, id, func(t *Transaction, a *Agent) (AccountCommand, error) {
		return AccountCommand{Operation: "revoke", ID: id, ExpectedRevision: a.AccountRevision}, nil
	})
}

func (s *Store) changeAgentAccount(ctx context.Context, scope Scope, key, id string, command func(*Transaction, *Agent) (AccountCommand, error)) (*AccountResult, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	t, err := s.beginAuthenticated(ctx, scope, pgx.TxOptions{}, accountsAlone)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	if err = t.requireAccountManager(); err != nil {
		return nil, err
	}
	var recorded []byte
	err = t.Tx.QueryRow(ctx, `SELECT result FROM account_commands WHERE actor_id=$1 AND request_key=$2 AND account_id=$3`, t.Actor, key, id).Scan(&recorded)
	if err == nil {
		r := &AccountResult{}
		if json.Unmarshal(recorded, r) != nil {
			return nil, ErrIsolation
		}
		r.Replayed = true
		return r, t.Tx.Commit(ctx)
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}
	now, err := t.DatabaseTime(ctx)
	if err != nil {
		return nil, err
	}
	a, err := t.agent(ctx, id, now)
	if err != nil {
		return nil, err
	}
	if a.State == "revoked" {
		return nil, ErrState
	}
	c, err := command(t, a)
	if err != nil {
		return nil, err
	}
	if c, err = normalizeAccount(c); err != nil {
		return nil, err
	}
	r, err := t.changeAccount(ctx, key, c)
	if err != nil {
		return nil, err
	}
	if err = t.Reauthorize(ctx); err != nil {
		return nil, err
	}
	return r, t.Tx.Commit(ctx)
}
