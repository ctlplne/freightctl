package store

// Recurring agent jobs (106_agent_job_schedules.sql): a manager keeps a job
// template with an interval; when the agent asks for work and the template
// is due, LeaseAgentJob turns it into one ordinary job inside the agent's
// own transaction. See docs/agents.md.

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/vpath"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

type AgentJobScheduleRequest struct {
	AgentID         string `json:"agent_id"`
	Kind            string `json:"kind"`
	Folder          string `json:"folder"`
	RemotePath      string `json:"remote_path"`
	MaxFiles        int    `json:"max_files"`
	LeaseSeconds    int    `json:"lease_seconds"`
	MaxAttempts     int    `json:"max_attempts"`
	IntervalSeconds int    `json:"interval_seconds"`
	Drain           bool   `json:"drain"`
}

type AgentJobSchedule struct {
	ID              string    `json:"id"`
	AgentID         string    `json:"agent_id"`
	Kind            string    `json:"kind"`
	Folder          string    `json:"folder"`
	RemotePath      string    `json:"remote_path"`
	MaxFiles        int       `json:"max_files"`
	LeaseSeconds    int       `json:"lease_seconds"`
	MaxAttempts     int       `json:"max_attempts"`
	IntervalSeconds int       `json:"interval_seconds"`
	Drain           bool      `json:"drain"`
	CreatedBy       string    `json:"created_by"`
	CreatedAt       time.Time `json:"created_at"`
	State           string    `json:"state"`
	Operation       string    `json:"operation"`
	NextDueAt       time.Time `json:"next_due_at"`
	FiredJobID      *string   `json:"fired_job_id"`
	Fires           int64     `json:"fires"`
	Reason          string    `json:"reason"`
	Revision        int64     `json:"revision"`
	EventID         string    `json:"changed_event_id"`
}

type AgentJobScheduleResult struct {
	Schedule AgentJobSchedule `json:"schedule"`
	Replayed bool             `json:"replayed"`
}

type AgentJobSchedulePage struct {
	Schedules []AgentJobSchedule `json:"schedules"`
	Next      string             `json:"next,omitempty"`
}

func normalizeAgentJobSchedule(r AgentJobScheduleRequest) (AgentJobScheduleRequest, error) {
	job, err := normalizeAgentJob(AgentJobRequest{AgentID: r.AgentID, Kind: r.Kind, Folder: r.Folder, RemotePath: r.RemotePath,
		MaxFiles: r.MaxFiles, LeaseSeconds: r.LeaseSeconds, MaxAttempts: r.MaxAttempts})
	if err != nil || job.Kind == "update" || r.IntervalSeconds < 60 || r.IntervalSeconds > 86400 || r.Drain && job.Kind != "collect" {
		return r, ErrAgentJobInput
	}
	r.MaxFiles, r.LeaseSeconds, r.MaxAttempts = job.MaxFiles, job.LeaseSeconds, job.MaxAttempts
	return r, nil
}

func agentSchedulePayload(s AgentJobSchedule) map[string]any {
	return map[string]any{"schedule_id": s.ID, "agent_id": s.AgentID, "kind": s.Kind, "folder": s.Folder, "remote_path": s.RemotePath,
		"max_files": s.MaxFiles, "lease_seconds": s.LeaseSeconds, "max_attempts": s.MaxAttempts, "interval_seconds": s.IntervalSeconds,
		"drain": s.Drain, "state": s.State, "operation": s.Operation, "fired_job_id": s.FiredJobID, "fires": s.Fires, "reason": s.Reason,
		"revision": s.Revision}
}

const agentScheduleColumns = `schedule_id::text,agent_id::text,kind,folder,remote_path,max_files,lease_seconds,max_attempts,interval_seconds,drain,created_by::text,created_at,
state,operation,next_due_at,fired_job_id::text,fires,reason,revision,changed_event_id::text`

func scanAgentSchedule(row pgx.Row) (*AgentJobSchedule, error) {
	s := &AgentJobSchedule{}
	err := row.Scan(&s.ID, &s.AgentID, &s.Kind, &s.Folder, &s.RemotePath, &s.MaxFiles, &s.LeaseSeconds, &s.MaxAttempts, &s.IntervalSeconds, &s.Drain,
		&s.CreatedBy, &s.CreatedAt, &s.State, &s.Operation, &s.NextDueAt, &s.FiredJobID, &s.Fires, &s.Reason, &s.Revision, &s.EventID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	s.CreatedAt, s.NextDueAt = s.CreatedAt.UTC(), s.NextDueAt.UTC()
	return s, err
}

// isRefusal reports a guard's insufficient_privilege refusal, such as a
// full set of schedules for one agent.
func isRefusal(err error) bool {
	var pe *pgconn.PgError
	return errors.As(err, &pe) && pe.Code == "42501"
}

// transitionAgentSchedule appends the schedule's event and writes its new state;
// the guard sets next_due_at from the database clock.
func (t *Transaction) transitionAgentSchedule(ctx context.Context, s *AgentJobSchedule) error {
	var err error
	if s.EventID, err = t.Append(ctx, "AgentJobScheduleChanged", s.ID, agentSchedulePayload(*s)); err != nil {
		return err
	}
	if s.Revision == 1 {
		err = t.Tx.QueryRow(ctx, `INSERT INTO agent_job_schedules(tenant_id,partner_id,schedule_id,agent_id,kind,folder,remote_path,max_files,lease_seconds,max_attempts,
interval_seconds,drain,created_by,created_at,state,operation,next_due_at,fired_job_id,fires,reason,revision,changed_event_id)
VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$14,NULL,0,'',1,$17) RETURNING next_due_at`, t.Scope.Tenant, t.Scope.Partner, s.ID, s.AgentID, s.Kind,
			s.Folder, s.RemotePath, s.MaxFiles, s.LeaseSeconds, s.MaxAttempts, s.IntervalSeconds, s.Drain, s.CreatedBy, s.CreatedAt, s.State, s.Operation, s.EventID).Scan(&s.NextDueAt)
	} else {
		err = t.Tx.QueryRow(ctx, `UPDATE agent_job_schedules SET state=$2,operation=$3,fired_job_id=$4,fires=$5,reason=$6,revision=$7,changed_event_id=$8
WHERE schedule_id=$1 AND revision=$7-1 RETURNING next_due_at`, s.ID, s.State, s.Operation, s.FiredJobID, s.Fires, s.Reason, s.Revision, s.EventID).Scan(&s.NextDueAt)
		if errors.Is(err, pgx.ErrNoRows) {
			err = ErrRevision
		}
	}
	s.NextDueAt = s.NextDueAt.UTC()
	return err
}

func (t *Transaction) agentScheduleReceipt(ctx context.Context, key, meaning string, s *AgentJobSchedule) (*AgentJobScheduleResult, error) {
	result := &AgentJobScheduleResult{Schedule: *s}
	receipt, _ := json.Marshal(result)
	_, err := t.Tx.Exec(ctx, `INSERT INTO agent_commands(tenant_id,partner_id,actor_id,request_key,request_hash,resource_id,event_id,result) VALUES($1,$2,$3,$4,$5,$6,$7,$8)`,
		t.Scope.Tenant, t.Scope.Partner, t.Actor, key, meaning, s.ID, s.EventID, receipt)
	return result, err
}

// CreateAgentJobSchedule keeps a recurring job for one live agent. Its
// first run is due at once. The remote path must exist now, as for a job.
func (s *Store) CreateAgentJobSchedule(ctx context.Context, scope Scope, key string, request AgentJobScheduleRequest) (*AgentJobScheduleResult, error) {
	r, err := normalizeAgentJobSchedule(request)
	if err != nil || !ValidBrowserOperationKey(key) {
		return nil, ErrAgentJobInput
	}
	data, _ := json.Marshal(r)
	meaning := secure.Digest(append([]byte("agent-job-schedule:"), data...))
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
	prior := &AgentJobScheduleResult{}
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
	kind := map[string]string{"collect": "dir", "deliver": "file"}[r.Kind]
	if actual != "/" || kind != "dir" {
		var exists bool
		if err = t.Tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM namespace_entries WHERE path=$1 AND kind=$2 AND NOT deleted)`, actual, kind).Scan(&exists); err != nil {
			return nil, err
		}
		if !exists {
			return nil, ErrNotFound
		}
	}
	sc := &AgentJobSchedule{ID: secure.NewID(), AgentID: r.AgentID, Kind: r.Kind, Folder: r.Folder, RemotePath: r.RemotePath, MaxFiles: r.MaxFiles,
		LeaseSeconds: r.LeaseSeconds, MaxAttempts: r.MaxAttempts, IntervalSeconds: r.IntervalSeconds, Drain: r.Drain, CreatedBy: t.Actor, CreatedAt: now,
		State: "active", Operation: "create", Revision: 1}
	if err = t.transitionAgentSchedule(ctx, sc); err != nil {
		if isRefusal(err) {
			return nil, ErrState
		}
		return nil, err
	}
	result, err := t.agentScheduleReceipt(ctx, key, meaning, sc)
	if err != nil {
		return nil, err
	}
	if err = t.Reauthorize(ctx); err != nil {
		return nil, err
	}
	return result, t.Tx.Commit(ctx)
}

// ChangeAgentJobSchedule pauses, resumes or cancels a schedule. Pausing or
// cancelling leaves a run already handed out alone; cancel that job
// separately if it must stop.
func (s *Store) ChangeAgentJobSchedule(ctx context.Context, scope Scope, key, id, action string) (*AgentJobScheduleResult, error) {
	from := map[string]string{"pause": "active", "resume": "paused", "cancel": ""}
	if _, ok := from[action]; !ok || !ValidID(id) || !ValidBrowserOperationKey(key) {
		return nil, ErrAgentJobInput
	}
	meaning := secure.Digest([]byte("agent-job-schedule-" + action + ":" + id))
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
	prior := &AgentJobScheduleResult{}
	if replayed, err := t.agentCommand(ctx, key, meaning, prior); err != nil || replayed {
		if err != nil {
			return nil, err
		}
		prior.Replayed = true
		return prior, t.Tx.Commit(ctx)
	}
	sc, err := scanAgentSchedule(t.Tx.QueryRow(ctx, `SELECT `+agentScheduleColumns+` FROM agent_job_schedules WHERE schedule_id=$1 FOR UPDATE`, id))
	if err != nil {
		return nil, err
	}
	if sc.State == "cancelled" || from[action] != "" && sc.State != from[action] {
		return nil, ErrState
	}
	sc.Operation, sc.Revision = action, sc.Revision+1
	sc.State = map[string]string{"pause": "paused", "resume": "active", "cancel": "cancelled"}[action]
	if action == "cancel" {
		sc.Reason = "cancelled"
	}
	if err = t.transitionAgentSchedule(ctx, sc); err != nil {
		return nil, err
	}
	result, err := t.agentScheduleReceipt(ctx, key, meaning, sc)
	if err != nil {
		return nil, err
	}
	if err = t.Reauthorize(ctx); err != nil {
		return nil, err
	}
	return result, t.Tx.Commit(ctx)
}

// cancelAgentSchedules ends every schedule of a revoked agent, inside the
// revocation's transaction.
func (t *Transaction) cancelAgentSchedules(ctx context.Context, agentID string) error {
	rows, err := t.Tx.Query(ctx, `SELECT `+agentScheduleColumns+` FROM agent_job_schedules WHERE agent_id=$1 AND state<>'cancelled' ORDER BY schedule_id FOR UPDATE`, agentID)
	if err != nil {
		return err
	}
	var open []*AgentJobSchedule
	for rows.Next() {
		sc, err := scanAgentSchedule(rows)
		if err != nil {
			rows.Close()
			return err
		}
		open = append(open, sc)
	}
	rows.Close()
	if rows.Err() != nil {
		return rows.Err()
	}
	for _, sc := range open {
		sc.State, sc.Operation, sc.Reason, sc.Revision = "cancelled", "cancel", "agent_revoked", sc.Revision+1
		if err = t.transitionAgentSchedule(ctx, sc); err != nil {
			return err
		}
	}
	return nil
}

// fireAgentSchedules runs when the calling agent asks for work, under the
// agent's lease lock: each active schedule that is due, or that drains a
// full run that moved at least one file out of the folder, whose creator is still live and whose
// previous run is finished, names a new job and queues it.
func (s *Store) fireAgentSchedules(ctx context.Context, scope Scope) error {
	t, err := s.Begin(ctx, scope)
	if err != nil {
		return err
	}
	defer t.Tx.Rollback(ctx)
	if _, err = t.Tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('freightctl-agent-lease:'||$1,0))`, t.Actor); err != nil {
		return err
	}
	fired, err := t.fireSchedules(ctx)
	if err != nil || fired == 0 {
		return err
	}
	if err = t.Reauthorize(ctx); err != nil {
		return err
	}
	return t.Tx.Commit(ctx)
}

func (t *Transaction) fireSchedules(ctx context.Context) (int, error) {
	// A paused partner (migration 173) queues nothing new; schedules stay
	// due and fire once automation resumes.
	rows, err := t.Tx.Query(ctx, `SELECT `+agentScheduleColumns+` FROM agent_job_schedules s WHERE s.agent_id=$1 AND s.state='active'
AND NOT freightctl_partner_automation_paused(s.tenant_id,s.partner_id)
AND EXISTS(SELECT 1 FROM credentials c WHERE c.actor_id=s.created_by AND c.revoked_at IS NULL AND (c.expires_at IS NULL OR c.expires_at>clock_timestamp()))
AND NOT EXISTS(SELECT 1 FROM agent_jobs j WHERE j.job_id=s.fired_job_id AND j.state IN ('queued','leased'))
AND (s.next_due_at<=clock_timestamp() OR s.drain AND EXISTS(SELECT 1 FROM agent_jobs j WHERE j.job_id=s.fired_job_id AND j.state='succeeded'
 AND jsonb_array_length(j.result->'files')=j.max_files
 AND EXISTS(SELECT 1 FROM jsonb_array_elements(j.result->'files') f WHERE f->>'outcome' IN ('stored','replayed'))))
ORDER BY s.next_due_at,s.schedule_id LIMIT 32 FOR UPDATE OF s`, t.Actor)
	if err != nil {
		return 0, err
	}
	var due []*AgentJobSchedule
	for rows.Next() {
		sc, err := scanAgentSchedule(rows)
		if err != nil {
			rows.Close()
			return 0, err
		}
		due = append(due, sc)
	}
	rows.Close()
	if rows.Err() != nil {
		return 0, rows.Err()
	}
	var queued, fired int
	if err = t.Tx.QueryRow(ctx, `SELECT count(*) FROM agent_jobs WHERE agent_id=$1 AND state IN ('queued','leased')`, t.Actor).Scan(&queued); err != nil {
		return 0, err
	}
	for _, sc := range due {
		if queued >= 256 {
			break // A full queue waits; the schedule stays due.
		}
		now, err := t.DatabaseTime(ctx)
		if err != nil {
			return 0, err
		}
		id := secure.NewID()
		sc.Operation, sc.FiredJobID, sc.Fires, sc.Revision = "fire", &id, sc.Fires+1, sc.Revision+1
		if err = t.transitionAgentSchedule(ctx, sc); err != nil {
			return 0, err
		}
		scheduleID := sc.ID
		j := &AgentJob{ID: id, AgentID: sc.AgentID, Kind: sc.Kind, Folder: sc.Folder, RemotePath: sc.RemotePath, MaxFiles: sc.MaxFiles,
			LeaseSeconds: sc.LeaseSeconds, MaxAttempts: sc.MaxAttempts, CreatedBy: sc.CreatedBy, CreatedAt: now, State: "queued", Operation: "create",
			Revision: 1, ScheduleID: &scheduleID}
		if err = t.transitionJob(ctx, j, nil); err != nil {
			return 0, err
		}
		queued++
		fired++
	}
	return fired, nil
}

// AgentJobSchedules lists schedules, newest first, optionally of one agent.
func (s *Store) AgentJobSchedules(ctx context.Context, scope Scope, agentID, after string, limit int) (*AgentJobSchedulePage, error) {
	if agentID != "" && !ValidID(agentID) || after != "" && !ValidID(after) || limit < 1 || limit > 100 {
		return nil, ErrAgentJobInput
	}
	t, err := s.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	if err = t.requireAccountManager(); err != nil {
		return nil, err
	}
	rows, err := t.Tx.Query(ctx, `SELECT `+agentScheduleColumns+` FROM agent_job_schedules WHERE ($1='' OR agent_id=nullif($1,'')::uuid)
AND ($2='' OR (created_at,schedule_id)<(SELECT created_at,schedule_id FROM agent_job_schedules WHERE schedule_id=nullif($2,'')::uuid)) ORDER BY created_at DESC,schedule_id DESC LIMIT $3`,
		agentID, after, limit+1)
	if err != nil {
		return nil, err
	}
	page := &AgentJobSchedulePage{Schedules: []AgentJobSchedule{}}
	for rows.Next() {
		sc, err := scanAgentSchedule(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		page.Schedules = append(page.Schedules, *sc)
	}
	rows.Close()
	if rows.Err() != nil {
		return nil, rows.Err()
	}
	if len(page.Schedules) > limit {
		page.Schedules = page.Schedules[:limit]
		page.Next = page.Schedules[limit-1].ID
	}
	return page, t.Tx.Commit(ctx)
}

// AgentJobScheduleStatus returns one schedule to a manager or its agent.
func (s *Store) AgentJobScheduleStatus(ctx context.Context, scope Scope, id string) (*AgentJobSchedule, error) {
	if !ValidID(id) {
		return nil, ErrAgentJobInput
	}
	t, err := s.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	sc, err := scanAgentSchedule(t.Tx.QueryRow(ctx, `SELECT `+agentScheduleColumns+` FROM agent_job_schedules WHERE schedule_id=$1`, id))
	if err != nil {
		return nil, err
	}
	return sc, t.Tx.Commit(ctx)
}
