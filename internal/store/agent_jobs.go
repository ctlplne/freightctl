package store

// Remote agent jobs (104_agent_jobs.sql): queued by a manager, leased by the
// agent with a fencing token, renewed while running, completed only by the
// holder of the current token.

import (
	"context"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/vpath"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

var (
	ErrAgentJobInput = errors.New("invalid agent job")
	// ErrAgentLease means the caller no longer holds the job's current
	// lease: it lapsed and was taken again (a higher fence), or the job
	// finished or was cancelled. Stop working on it.
	ErrAgentLease = errors.New("agent job lease lost: stop this job")
)

var agentFolder = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)

type AgentJobRequest struct {
	AgentID      string `json:"agent_id"`
	Kind         string `json:"kind"`
	Folder       string `json:"folder"`
	RemotePath   string `json:"remote_path"`
	MaxFiles     int    `json:"max_files"`
	LeaseSeconds int    `json:"lease_seconds"`
	MaxAttempts  int    `json:"max_attempts"`
}

type AgentJob struct {
	ID             string          `json:"id"`
	AgentID        string          `json:"agent_id"`
	Kind           string          `json:"kind"`
	Folder         string          `json:"folder"`
	RemotePath     string          `json:"remote_path"`
	MaxFiles       int             `json:"max_files"`
	LeaseSeconds   int             `json:"lease_seconds"`
	MaxAttempts    int             `json:"max_attempts"`
	CreatedBy      string          `json:"created_by"`
	CreatedAt      time.Time       `json:"created_at"`
	State          string          `json:"state"`
	Operation      string          `json:"operation"`
	Fence          int64           `json:"fence"`
	Attempt        int             `json:"attempt"`
	LeaseExpiresAt *time.Time      `json:"lease_expires_at"`
	Result         json.RawMessage `json:"result"`
	Error          string          `json:"error"`
	Revision       int64           `json:"revision"`
	EventID        string          `json:"changed_event_id"`
	// ScheduleID names the recurring schedule that fired this job; manual
	// jobs carry null.
	ScheduleID *string `json:"schedule_id"`
}

type AgentJobCommandResult struct {
	Job      AgentJob `json:"job"`
	Replayed bool     `json:"replayed"`
}

type AgentJobPage struct {
	Jobs []AgentJob `json:"jobs"`
	Next string     `json:"next,omitempty"`
}

// AgentJobFile is one file the agent handled.
type AgentJobFile struct {
	Name    string `json:"name"`
	Size    int64  `json:"size"`
	SHA256  string `json:"sha256"`
	FileID  string `json:"file_id,omitempty"`
	Outcome string `json:"outcome"`
}

// AgentJobReport is what the agent reports when it finishes a job.
type AgentJobReport struct {
	Fence int64          `json:"fence"`
	Files []AgentJobFile `json:"files"`
	Error string         `json:"error"`
}

var jobOutcomes = map[string][]string{
	// stored/replayed: uploaded (or already uploaded) and moved aside;
	// conflict: a different file already has that name; changed: the file
	// changed while it was read and stays for the next run.
	// refused: the server refused the name or size.
	"collect": {"stored", "replayed", "conflict", "changed", "refused"},
	// written: published under its name; identical: the same bytes were
	// already there; conflict: different bytes are there and stay.
	"deliver": {"written", "identical", "conflict"},
	// installed: the signed release was verified, staged and made current
	// (the agent then exits for its supervisor to restart it); current:
	// this release is already the installed one.
	"update": {"installed", "current"},
}

func agentText(s string, max int) bool {
	return utf8.ValidString(s) && len(s) <= max && strings.IndexFunc(s, unicode.IsControl) < 0
}

func normalizeAgentJob(r AgentJobRequest) (AgentJobRequest, error) {
	if r.MaxFiles == 0 {
		r.MaxFiles = map[string]int{"collect": 100, "deliver": 1, "update": 1}[r.Kind]
	}
	if r.Kind == "update" && r.Folder == "" {
		r.Folder = "self"
	}
	if r.LeaseSeconds == 0 {
		r.LeaseSeconds = 120
	}
	if r.MaxAttempts == 0 {
		r.MaxAttempts = 3
	}
	p, err := vpath.Canonical(r.RemotePath)
	if !ValidID(r.AgentID) || jobOutcomes[r.Kind] == nil || !agentFolder.MatchString(r.Folder) || err != nil || p != r.RemotePath || vpath.ControlPath(p) ||
		r.Kind != "collect" && (p == "/" || r.MaxFiles != 1) || r.Kind == "update" && r.Folder != "self" || r.MaxFiles < 1 || r.MaxFiles > 100 ||
		r.LeaseSeconds < 30 || r.LeaseSeconds > 900 || r.MaxAttempts < 1 || r.MaxAttempts > 10 {
		return r, ErrAgentJobInput
	}
	return r, nil
}

func normalizeJobReport(kind string, r AgentJobReport) (json.RawMessage, string, error) {
	if r.Fence < 1 || len(r.Files) > 100 || !agentText(r.Error, 256) {
		return nil, "", ErrAgentJobInput
	}
	if r.Files == nil {
		r.Files = []AgentJobFile{}
	}
	seen := map[string]bool{}
	for _, f := range r.Files {
		if f.Name == "" || f.Name == "." || f.Name == ".." || strings.ContainsAny(f.Name, `/\`) || !agentText(f.Name, 255) || seen[f.Name] ||
			f.Size < 0 || !sha256Hex.MatchString(f.SHA256) || f.FileID != "" && !ValidID(f.FileID) || !containsString(jobOutcomes[kind], f.Outcome) {
			return nil, "", ErrAgentJobInput
		}
		seen[f.Name] = true
	}
	data, err := json.Marshal(map[string]any{"files": r.Files, "error": r.Error})
	if err != nil || len(data) > 60000 {
		return nil, "", ErrAgentJobInput
	}
	return data, r.Error, nil
}

func isCheckViolation(err error) bool {
	var pe *pgconn.PgError
	return errors.As(err, &pe) && pe.Code == "23514"
}

func containsString(list []string, v string) bool {
	for _, s := range list {
		if s == v {
			return true
		}
	}
	return false
}

func jobPayload(j AgentJob, resultHash *string) map[string]any {
	return map[string]any{"job_id": j.ID, "agent_id": j.AgentID, "kind": j.Kind, "folder": j.Folder, "remote_path": j.RemotePath,
		"max_files": j.MaxFiles, "lease_seconds": j.LeaseSeconds, "max_attempts": j.MaxAttempts, "state": j.State, "operation": j.Operation,
		"fence": j.Fence, "attempt": j.Attempt, "revision": j.Revision, "result_sha256": resultHash, "error": j.Error, "schedule_id": j.ScheduleID}
}

const jobColumns = `job_id::text,agent_id::text,kind,folder,remote_path,max_files,lease_seconds,max_attempts,created_by::text,created_at,state,operation,fence,attempt,lease_expires_at,result,error,revision,changed_event_id::text,schedule_id::text`

func scanJob(row pgx.Row) (*AgentJob, error) {
	j := &AgentJob{}
	var result []byte
	err := row.Scan(&j.ID, &j.AgentID, &j.Kind, &j.Folder, &j.RemotePath, &j.MaxFiles, &j.LeaseSeconds, &j.MaxAttempts, &j.CreatedBy, &j.CreatedAt,
		&j.State, &j.Operation, &j.Fence, &j.Attempt, &j.LeaseExpiresAt, &result, &j.Error, &j.Revision, &j.EventID, &j.ScheduleID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if result != nil {
		j.Result = result
	}
	// Answers carry UTC instants like every other API timestamp, whatever
	// the database session's time zone.
	j.CreatedAt = j.CreatedAt.UTC()
	if j.LeaseExpiresAt != nil {
		utc := j.LeaseExpiresAt.UTC()
		j.LeaseExpiresAt = &utc
	}
	return j, err
}

// transition appends the job's event and writes its new state.
func (t *Transaction) transitionJob(ctx context.Context, j *AgentJob, result json.RawMessage) error {
	// The digest covers the report exactly as PostgreSQL stores it (jsonb
	// orders keys and drops spacing), so the guard can recompute it.
	var hash *string
	if result != nil {
		var text, h string
		if err := t.Tx.QueryRow(ctx, `SELECT $1::jsonb::text,encode(sha256(convert_to($1::jsonb::text,'UTF8')),'hex')`, string(result)).Scan(&text, &h); err != nil {
			return err
		}
		result, hash = json.RawMessage(text), &h
		j.Result = result
	}
	var err error
	if j.EventID, err = t.Append(ctx, "AgentJobChanged", j.ID, jobPayload(*j, hash)); err != nil {
		return err
	}
	var resultArg any
	if result != nil {
		resultArg = string(result)
	}
	if j.Revision == 1 {
		_, err = t.Tx.Exec(ctx, `INSERT INTO agent_jobs(tenant_id,partner_id,job_id,agent_id,kind,folder,remote_path,max_files,lease_seconds,max_attempts,created_by,created_at,state,operation,fence,attempt,revision,changed_event_id,schedule_id)
VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,0,0,1,$15,$16)`, t.Scope.Tenant, t.Scope.Partner, j.ID, j.AgentID, j.Kind, j.Folder, j.RemotePath,
			j.MaxFiles, j.LeaseSeconds, j.MaxAttempts, j.CreatedBy, j.CreatedAt, j.State, j.Operation, j.EventID, j.ScheduleID)
		return err
	}
	tag, err := t.Tx.Exec(ctx, `UPDATE agent_jobs SET state=$2,operation=$3,fence=$4,attempt=$5,result=$6::jsonb,result_sha256=$7,error=$8,revision=$9,changed_event_id=$10
WHERE job_id=$1 AND revision=$9-1`, j.ID, j.State, j.Operation, j.Fence, j.Attempt, resultArg, hash, j.Error, j.Revision, j.EventID)
	if err == nil && tag.RowsAffected() != 1 {
		err = ErrRevision
	}
	if err != nil {
		return err
	}
	if err = t.Tx.QueryRow(ctx, `SELECT lease_expires_at FROM agent_jobs WHERE job_id=$1`, j.ID).Scan(&j.LeaseExpiresAt); err == nil && j.LeaseExpiresAt != nil {
		utc := j.LeaseExpiresAt.UTC()
		j.LeaseExpiresAt = &utc
	}
	return err
}

func (t *Transaction) jobReceipt(ctx context.Context, key, meaning string, j *AgentJob) (*AgentJobCommandResult, error) {
	result := &AgentJobCommandResult{Job: *j}
	receipt, _ := json.Marshal(result)
	_, err := t.Tx.Exec(ctx, `INSERT INTO agent_commands(tenant_id,partner_id,actor_id,request_key,request_hash,resource_id,event_id,result) VALUES($1,$2,$3,$4,$5,$6,$7,$8)`,
		t.Scope.Tenant, t.Scope.Partner, t.Actor, key, meaning, j.ID, j.EventID, receipt)
	return result, err
}

// CreateAgentJob queues a job for one live agent. The remote path is as the
// agent sees it and must exist inside the agent's root: a folder to collect
// into, or a file to deliver.
func (s *Store) CreateAgentJob(ctx context.Context, scope Scope, key string, request AgentJobRequest) (*AgentJobCommandResult, error) {
	r, err := normalizeAgentJob(request)
	if err != nil || !ValidBrowserOperationKey(key) {
		return nil, ErrAgentJobInput
	}
	data, _ := json.Marshal(r)
	meaning := secure.Digest(append([]byte("agent-job:"), data...))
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
	prior := &AgentJobCommandResult{}
	if replayed, err := t.agentCommand(ctx, key, meaning, prior); err != nil || replayed {
		if err != nil {
			return nil, err
		}
		prior.Replayed = true
		return prior, t.Tx.Commit(ctx)
	}
	now, err := t.DatabaseTime(ctx)
	if err != nil {
		return nil, err
	}
	a, err := t.agent(ctx, r.AgentID, now)
	if err != nil {
		return nil, err
	}
	if a.State != "active" {
		return nil, ErrState
	}
	actual, err := vpath.Resolve(a.Root, r.RemotePath)
	if err != nil {
		return nil, ErrAgentJobInput
	}
	kind := map[string]string{"collect": "dir", "deliver": "file", "update": "file"}[r.Kind]
	if actual != "/" || kind != "dir" {
		var exists bool
		if err = t.Tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM namespace_entries WHERE path=$1 AND kind=$2 AND NOT deleted)`, actual, kind).Scan(&exists); err != nil {
			return nil, err
		}
		if !exists {
			return nil, ErrNotFound
		}
	}
	j := &AgentJob{ID: secure.NewID(), AgentID: r.AgentID, Kind: r.Kind, Folder: r.Folder, RemotePath: r.RemotePath, MaxFiles: r.MaxFiles,
		LeaseSeconds: r.LeaseSeconds, MaxAttempts: r.MaxAttempts, CreatedBy: t.Actor, CreatedAt: now, State: "queued", Operation: "create", Revision: 1}
	if err = t.transitionJob(ctx, j, nil); err != nil {
		return nil, err
	}
	result, err := t.jobReceipt(ctx, key, meaning, j)
	if err != nil {
		return nil, err
	}
	if err = t.Reauthorize(ctx); err != nil {
		return nil, err
	}
	return result, t.Tx.Commit(ctx)
}

// CancelAgentJob cancels a queued or running job. A running agent learns
// it at its next renewal or report.
func (s *Store) CancelAgentJob(ctx context.Context, scope Scope, key, id string) (*AgentJobCommandResult, error) {
	if !ValidID(id) || !ValidBrowserOperationKey(key) {
		return nil, ErrAgentJobInput
	}
	meaning := secure.Digest([]byte("agent-job-cancel:" + id))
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
	prior := &AgentJobCommandResult{}
	if replayed, err := t.agentCommand(ctx, key, meaning, prior); err != nil || replayed {
		if err != nil {
			return nil, err
		}
		prior.Replayed = true
		return prior, t.Tx.Commit(ctx)
	}
	j, err := scanJob(t.Tx.QueryRow(ctx, `SELECT `+jobColumns+` FROM agent_jobs WHERE job_id=$1 FOR UPDATE`, id))
	if err != nil {
		return nil, err
	}
	if j.State != "queued" && j.State != "leased" {
		return nil, ErrState
	}
	j.State, j.Operation, j.Error, j.Revision = "cancelled", "cancel", "cancelled", j.Revision+1
	if err = t.transitionJob(ctx, j, nil); err != nil {
		return nil, err
	}
	result, err := t.jobReceipt(ctx, key, meaning, j)
	if err != nil {
		return nil, err
	}
	if err = t.Reauthorize(ctx); err != nil {
		return nil, err
	}
	return result, t.Tx.Commit(ctx)
}

// cancelAgentJobs releases every open job of a revoked agent, inside the
// revocation's transaction.
func (t *Transaction) cancelAgentJobs(ctx context.Context, agentID string) error {
	rows, err := t.Tx.Query(ctx, `SELECT `+jobColumns+` FROM agent_jobs WHERE agent_id=$1 AND state IN ('queued','leased') ORDER BY job_id FOR UPDATE`, agentID)
	if err != nil {
		return err
	}
	var open []*AgentJob
	for rows.Next() {
		j, err := scanJob(rows)
		if err != nil {
			rows.Close()
			return err
		}
		open = append(open, j)
	}
	rows.Close()
	if rows.Err() != nil {
		return rows.Err()
	}
	for _, j := range open {
		j.State, j.Operation, j.Error, j.Revision = "cancelled", "cancel", "agent_revoked", j.Revision+1
		if err = t.transitionJob(ctx, j, nil); err != nil {
			return err
		}
	}
	return nil
}

// AgentJobs lists jobs: all, or one agent's, for a manager; its own for an
// agent. Newest first.
func (s *Store) AgentJobs(ctx context.Context, scope Scope, agentID, after string, limit int) (*AgentJobPage, error) {
	if agentID != "" && !ValidID(agentID) || after != "" && !ValidID(after) || limit < 1 || limit > 100 {
		return nil, ErrAgentJobInput
	}
	t, err := s.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	if t.requireAccountManager() != nil {
		if agentID != "" && agentID != t.Actor {
			return nil, ErrForbidden
		}
		agentID = t.Actor
	}
	rows, err := t.Tx.Query(ctx, `SELECT `+jobColumns+` FROM agent_jobs WHERE ($1='' OR agent_id=nullif($1,'')::uuid)
AND ($2='' OR (created_at,job_id)<(SELECT created_at,job_id FROM agent_jobs WHERE job_id=nullif($2,'')::uuid)) ORDER BY created_at DESC,job_id DESC LIMIT $3`, agentID, after, limit+1)
	if err != nil {
		return nil, err
	}
	page := &AgentJobPage{Jobs: []AgentJob{}}
	for rows.Next() {
		j, err := scanJob(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		page.Jobs = append(page.Jobs, *j)
	}
	rows.Close()
	if rows.Err() != nil {
		return nil, rows.Err()
	}
	if len(page.Jobs) > limit {
		page.Jobs = page.Jobs[:limit]
		page.Next = page.Jobs[limit-1].ID
	}
	return page, t.Tx.Commit(ctx)
}

// AgentJobStatus returns one job to a manager or to its agent.
func (s *Store) AgentJobStatus(ctx context.Context, scope Scope, id string) (*AgentJob, error) {
	if !ValidID(id) {
		return nil, ErrAgentJobInput
	}
	t, err := s.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	j, err := scanJob(t.Tx.QueryRow(ctx, `SELECT `+jobColumns+` FROM agent_jobs WHERE job_id=$1`, id))
	if err != nil {
		return nil, err
	}
	return j, t.Tx.Commit(ctx)
}

// LeaseAgentJob gives the calling agent its oldest job that is queued or
// whose lease lapsed, with the next fence, or nil when there is none or the
// agent already runs max_jobs. Lapsed jobs that used every attempt are
// marked failed first.
func (s *Store) LeaseAgentJob(ctx context.Context, scope Scope) (*AgentJob, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	// Due schedules first become ordinary queued jobs in their own
	// transaction (every event must still match its row at commit, so a job
	// is not created and leased at once); they then take their turn with
	// the rest of the queue.
	if err := s.fireAgentSchedules(ctx, scope); err != nil {
		return nil, err
	}
	t, err := s.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	var maxJobs int
	if err = t.Tx.QueryRow(ctx, `SELECT max_jobs FROM agents WHERE agent_id=$1`, t.Actor).Scan(&maxJobs); errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrForbidden
	} else if err != nil {
		return nil, err
	}
	// Serialize this agent's leases so the concurrency count is exact.
	if _, err = t.Tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('freightctl-agent-lease:'||$1,0))`, t.Actor); err != nil {
		return nil, err
	}
	rows, err := t.Tx.Query(ctx, `SELECT `+jobColumns+` FROM agent_jobs WHERE agent_id=$1 AND state='leased' AND lease_expires_at<=clock_timestamp() AND attempt>=max_attempts FOR UPDATE`, t.Actor)
	if err != nil {
		return nil, err
	}
	var exhausted []*AgentJob
	for rows.Next() {
		j, err := scanJob(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		exhausted = append(exhausted, j)
	}
	rows.Close()
	if rows.Err() != nil {
		return nil, rows.Err()
	}
	for _, j := range exhausted {
		j.State, j.Operation, j.Error, j.Revision = "failed", "exhaust", "attempts_exhausted", j.Revision+1
		if err = t.transitionJob(ctx, j, nil); err != nil {
			return nil, err
		}
	}
	var running int
	if err = t.Tx.QueryRow(ctx, `SELECT count(*) FROM agent_jobs WHERE agent_id=$1 AND state='leased' AND lease_expires_at>clock_timestamp()`, t.Actor).Scan(&running); err != nil {
		return nil, err
	}
	var j *AgentJob
	if running < maxJobs {
		j, err = scanJob(t.Tx.QueryRow(ctx, `SELECT `+jobColumns+` FROM agent_jobs WHERE agent_id=$1 AND (state='queued' OR state='leased' AND lease_expires_at<=clock_timestamp())
ORDER BY created_at,job_id LIMIT 1 FOR UPDATE`, t.Actor))
		if errors.Is(err, ErrNotFound) {
			j, err = nil, nil
		}
		if err != nil {
			return nil, err
		}
	}
	if j != nil {
		j.State, j.Operation, j.Fence, j.Attempt, j.Error, j.Revision = "leased", "lease", j.Fence+1, j.Attempt+1, "", j.Revision+1
		if err = t.transitionJob(ctx, j, nil); err != nil {
			return nil, err
		}
	}
	if err = t.Reauthorize(ctx); err != nil {
		return nil, err
	}
	return j, t.Tx.Commit(ctx)
}

// RenewAgentJob moves the lease deadline of a job the caller holds with
// that fence.
func (s *Store) RenewAgentJob(ctx context.Context, scope Scope, id string, fence int64) (*AgentJob, error) {
	if !ValidID(id) || fence < 1 {
		return nil, ErrAgentJobInput
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	t, err := s.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	j, err := scanJob(t.Tx.QueryRow(ctx, `SELECT `+jobColumns+` FROM agent_jobs WHERE job_id=$1 AND agent_id=$2 FOR UPDATE`, id, t.Actor))
	if err != nil {
		return nil, err
	}
	if j.State != "leased" || j.Fence != fence {
		return nil, ErrAgentLease
	}
	// The guard sets the new deadline from the database clock; an already
	// lapsed lease is refused there.
	if err = t.Tx.QueryRow(ctx, `UPDATE agent_jobs SET lease_expires_at=clock_timestamp() WHERE job_id=$1 AND fence=$2 RETURNING lease_expires_at`, id, fence).Scan(&j.LeaseExpiresAt); err != nil {
		if isCheckViolation(err) {
			return nil, ErrAgentLease
		}
		return nil, err
	}
	utc := j.LeaseExpiresAt.UTC()
	j.LeaseExpiresAt = &utc
	return j, t.Tx.Commit(ctx)
}

// CompleteAgentJob records the agent's report for the fence it holds. The
// same report again returns the finished job; a report for an older fence
// is refused with ErrAgentLease.
func (s *Store) CompleteAgentJob(ctx context.Context, scope Scope, id string, report AgentJobReport) (*AgentJob, error) {
	if !ValidID(id) {
		return nil, ErrAgentJobInput
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	t, err := s.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	j, err := scanJob(t.Tx.QueryRow(ctx, `SELECT `+jobColumns+` FROM agent_jobs WHERE job_id=$1 AND agent_id=$2 FOR UPDATE`, id, t.Actor))
	if err != nil {
		return nil, err
	}
	result, errText, err := normalizeJobReport(j.Kind, report)
	if err != nil {
		return nil, err
	}
	if j.Fence != report.Fence {
		return nil, ErrAgentLease
	}
	if j.State == "succeeded" || j.State == "failed" {
		var same bool
		if err = t.Tx.QueryRow(ctx, `SELECT $1::jsonb=result FROM agent_jobs WHERE job_id=$2`, string(result), id).Scan(&same); err != nil {
			return nil, err
		}
		if same {
			return j, t.Tx.Commit(ctx)
		}
		return nil, ErrAgentLease
	}
	if j.State != "leased" {
		return nil, ErrAgentLease
	}
	j.State, j.Operation, j.Error, j.Revision = "succeeded", "complete", errText, j.Revision+1
	if errText != "" {
		j.State = "failed"
	}
	if err = t.transitionJob(ctx, j, result); err != nil {
		return nil, err
	}
	if err = t.Reauthorize(ctx); err != nil {
		return nil, err
	}
	return j, t.Tx.Commit(ctx)
}
