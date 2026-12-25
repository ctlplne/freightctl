package workflow

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/delivery"
	"github.com/ctlplne/freightctl/internal/store"
)

func approved(ctx context.Context, t *store.Transaction, ref Reference) (*store.Configuration, *Definition, error) {
	if !store.ValidID(ref.ID) || ref.Version < 1 || !hashPattern.MatchString(ref.Hash) {
		return nil, nil, ErrInput
	}
	c, err := t.Configuration(ctx, false, ref.ID, ref.Version, false)
	if err != nil {
		return nil, nil, err
	}
	if c.Hash != ref.Hash {
		return nil, nil, store.ErrRevision
	}
	if c.State != "approved" || c.ApprovalAuthority != t.AuthorityRevision {
		return nil, nil, store.ErrState
	}
	var d Definition
	if err = Decode(c.Definition, &d); err != nil {
		return nil, nil, err
	}
	d, err = Normalize(d)
	if err != nil {
		return nil, nil, err
	}
	_, hash, err := digest(d)
	if err != nil || hash != c.Hash {
		return nil, nil, store.ErrState
	}
	if _, err = connections(ctx, t, d); err != nil {
		return nil, nil, err
	}
	if d.Schema == 3 {
		if err = t.CheckProcessingReview(ctx, c.ID, c.Version, c.Hash); err != nil {
			return nil, nil, err
		}
	}
	return c, &d, nil
}
func (s *Service) checkStorage(id string) error {
	if s.Custody.Disk == nil || s.Custody.Disk.Identity() != id {
		return custody.ErrStorageIdentity
	}
	return s.Custody.Disk.CheckIdentity()
}
func (s *Service) Run(ctx context.Context, scope store.Scope, key string, r RunRequest) (*Result, error) {
	if !keyPattern.MatchString(key) || !store.ValidID(r.FileID) {
		return nil, ErrInput
	}
	t, err := s.beginWorkflow(ctx, scope, "workflow_execute", "read")
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	cfg, err := t.Configuration(ctx, false, r.Workflow.ID, r.Workflow.Version, false)
	if err != nil {
		return nil, err
	}
	if err = workflowConfigurationScope(t, cfg); err != nil {
		return nil, err
	}
	var declared Definition
	if Decode(cfg.Definition, &declared) != nil {
		return nil, store.ErrState
	}
	if declared.Schema == 3 {
		return s.runProcessing(ctx, t, key, r)
	}
	_, definition, err := approved(ctx, t, r.Workflow)
	if err != nil {
		return nil, err
	}
	// A schema-2 definition with no recipient catalog can only record an
	// explicit local outcome. Sending definitions retain their existing grant.
	if definition.Schema == 1 || len(definition.Steps) > 0 {
		if err = t.Require("deliver"); err != nil {
			return nil, err
		}
	}
	if definition.Source != nil {
		return nil, ErrInput
	}
	if err = t.FileAccessible(ctx, r.FileID); err != nil {
		return nil, err
	}
	source, err := t.File(ctx, r.FileID)
	if err != nil {
		return nil, err
	}
	if source.Size > s.Custody.MaxFile {
		return nil, store.ErrLimit
	}
	if s.Custody.Disk == nil {
		return nil, custody.ErrStorageIdentity
	}
	storageID := s.Custody.Disk.Identity()
	if err = s.checkStorage(storageID); err != nil {
		return nil, err
	}
	_, meaning, _ := digest(struct {
		Kind      string
		Request   RunRequest
		Authority int64
		Storage   string
	}{"create_run", r, t.AuthorityRevision, storageID})
	if prior, err := replay(t, ctx, key, meaning); err != nil || prior != nil {
		return prior, err
	}
	run, err := s.stageRun(ctx, t, r, definition, source, storageID)
	if err != nil {
		return nil, err
	}
	return result(t, ctx, key, meaning, run.ID, run)
}

// derivedID gives one logical effect the same UUID-shaped identifier
// wherever it is recorded again, including in a database restored from a
// backup taken before it happened; different effects get different
// identifiers (SHA-256 of a fixed purpose and the identifying parts). A
// receiver-visible name built from that identifier is therefore the same on
// every attempt, so the receiver's existing copy is recognised instead of
// being sent again.
func derivedID(purpose string, parts ...string) string {
	h := secure.Digest([]byte("freightctl." + purpose + ".v1\x00" + strings.Join(parts, "\x00")))
	return h[:8] + "-" + h[8:12] + "-4" + h[13:16] + "-" + string("89ab"[h[16]%4]) + h[17:20] + "-" + h[20:32]
}

// scheduledRunID names the one run a schedule family can ever make for one
// file revision: the family claims each revision once, across versions.
func scheduledRunID(tenant, partner, schedule, file string) string {
	return derivedID("scheduled-workflow-run", tenant, partner, schedule, file)
}

// stageRun writes the ordinary run and delivery intents in its caller's
// transaction. It makes no network contact and never commits that transaction.
func (s *Service) stageRun(ctx context.Context, t *store.Transaction, r RunRequest, definition *Definition, source *store.File, storageID string) (*store.WorkflowRun, error) {
	return s.stageRunWithRouting(ctx, t, r, definition, source, storageID, "")
}

func (s *Service) stageRunWithRouting(ctx context.Context, t *store.Transaction, r RunRequest, definition *Definition, source *store.File, storageID, routingID string) (*store.WorkflowRun, error) {
	return s.stageRunBound(ctx, t, r, definition, source, storageID, routingID, "")
}

func (s *Service) stageRunBound(ctx context.Context, t *store.Transaction, r RunRequest, definition *Definition, source *store.File, storageID, routingID, plannedID string) (*store.WorkflowRun, error) {
	if plannedID != "" && !store.ValidID(plannedID) {
		return nil, store.ErrState
	}
	if routingID != "" && (!store.ValidID(routingID) || definition.Schema != 2 || definition.Source == nil) {
		return nil, store.ErrState
	}
	steps := definition.Steps
	var plan *ExecutionPlan
	if definition.Schema == 2 {
		var err error
		plan, steps, err = s.planRun(ctx, t, r, definition, source)
		if err != nil {
			return nil, err
		}
	} else if definition.Schema != 1 {
		return nil, store.ErrState
	}
	if len(steps) > 0 {
		if err := t.Require("deliver"); err != nil {
			return nil, err
		}
		if err := t.DeliveryAdmission(ctx, len(steps)); err != nil {
			return nil, err
		}
	} else if plan == nil {
		return nil, store.ErrState
	}
	run := &store.WorkflowRun{ID: secure.NewID(), WorkflowID: r.Workflow.ID, WorkflowVersion: r.Workflow.Version, WorkflowHash: r.Workflow.Hash, FileID: source.ID, Source: *source, StorageID: storageID, Root: t.Root, Authority: t.AuthorityRevision, State: "queued", Reason: "awaiting_worker", Revision: 1, RoutingID: routingID}
	if plannedID != "" {
		run.ID = plannedID
	}
	if plan != nil {
		var err error
		run.Plan, run.PlanHash, err = digest(plan)
		if err != nil {
			return nil, err
		}
		if plan.LocalReason != "" {
			run.State = "kept_local"
			run.Reason = "kept_local"
		}
	}
	if err := t.SaveWorkflowRun(ctx, run, 0); err != nil {
		return nil, err
	}
	now, err := t.DatabaseTime(ctx)
	if err != nil {
		return nil, err
	}
	for index, step := range steps {
		c, err := t.Configuration(ctx, true, step.Connection.ID, step.Connection.Version, false)
		if err != nil {
			return nil, err
		}
		conn, err := connectionDefinition(c)
		if err != nil {
			return nil, store.ErrState
		}
		if step.Kind != conn.stepKind() {
			return nil, store.ErrState
		}
		if most := conn.Send.MaxFile(); most > 0 && source.Size > most {
			return nil, store.ErrLimit
		}
		binding := &store.ExecutionBinding{WorkflowID: run.WorkflowID, WorkflowVersion: run.WorkflowVersion, WorkflowHash: run.WorkflowHash, RunID: run.ID, StepID: step.ID, ConnectionID: c.ID, ConnectionVersion: c.Version, ConnectionHash: c.Hash}
		spec := delivery.Definition{Schema: 1, Source: *source, Destination: conn.Destination, Directory: conn.Directory, Filename: step.Filename, StorageID: storageID, Root: t.Root, Authority: t.AuthorityRevision, Binding: binding, Encryption: step.Encryption}
		if conn.FTPS != nil {
			spec.Schema = 2
			spec.FTPS = conn.FTPS
		}
		if conn.Send != nil {
			conn.Send.Bind(&spec)
		}
		if err = delivery.BindDispatchPolicy(ctx, t, &spec); err != nil {
			return nil, err
		}
		data, hash, err := digest(spec)
		if err != nil {
			return nil, err
		}
		// Each step's intent is named by its run and step, so a run recorded
		// again under the same ID (a scheduled run after a restore, a planned
		// handoff run) reserves the same receiver name and cannot send twice.
		intent := &store.Delivery{ID: derivedID("workflow-step-delivery", t.Scope.Tenant, t.Scope.Partner, run.ID, step.ID), FileID: source.ID, Definition: data, DefinitionHash: hash, State: "draft", Revision: 1, NextAt: now, Observation: json.RawMessage(`{}`)}
		if err = t.SaveDelivery(ctx, intent, 0); err != nil {
			return nil, err
		}
		intent.State = "queued"
		intent.Revision++
		if err = t.SaveDelivery(ctx, intent, 1); err != nil {
			return nil, err
		}
		if err = t.BindWorkflowStep(ctx, &store.WorkflowStep{RunID: run.ID, ID: step.ID, Ordinal: index + 1, ConnectionID: c.ID, ConnectionVersion: c.Version, ConnectionHash: c.Hash, DeliveryID: intent.ID}); err != nil {
			return nil, err
		}
	}
	return run, nil
}
func snapshot(ctx context.Context, t *store.Transaction, r *store.WorkflowRun) (*RunView, string, string, error) {
	steps, err := t.WorkflowSteps(ctx, r.ID)
	if err != nil {
		return nil, "", "", err
	}
	plan, err := storedExecutionPlan(r)
	if err != nil {
		return nil, "", "", err
	}
	if !planStepsMatch(plan, steps) {
		return nil, "", "", store.ErrState
	}
	view := &RunView{Run: r, Steps: []RunStepView{}}
	if r.State == "kept_local" {
		view.ObservedState = "kept_local"
		view.ObservedReason = r.Reason
		return view, "kept_local", r.Reason, nil
	}
	succeeded := 0
	reason := "awaiting_worker"
	state := "queued"
	if r.State == "running" {
		reason = r.Reason
	}
	if r.State != "queued" {
		// A run that has begun never goes back to the queue, not even when a
		// step that had given up is tried again.
		state = "running"
	}
	for _, step := range steps {
		d, err := t.Delivery(ctx, step.DeliveryID, false)
		if err != nil {
			return nil, "", "", err
		}
		item := RunStepView{ID: step.ID, Ordinal: step.Ordinal, DeliveryID: d.ID, State: d.State, Attempts: d.Attempts, Observation: d.Observation}
		item.Ciphertext, err = t.DeliveryCiphertext(ctx, d.ID)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return nil, "", "", err
		}
		view.Steps = append(view.Steps, item)
		switch d.State {
		case "succeeded":
			succeeded++
			if state != "attention" {
				state = "running"
				reason = "awaiting_worker"
			}
		case "ambiguous":
			state = "attention"
			reason = "delivery_ambiguous"
		case "blocked", "cancelled":
			if reason != "delivery_ambiguous" {
				state = "attention"
				reason = "delivery_blocked"
			}
		case "staging", "publishing", "retry":
			if state != "attention" {
				state = "running"
				reason = "delivery_in_progress"
			}
		}
	}
	if succeeded == len(steps) {
		state = "succeeded"
		reason = "all_integrity_receipts_observed"
	}
	if r.State == "cancelled" {
		state = "cancelled"
		reason = "operator_cancelled"
	}
	// Configuration revocation remains visible if a worker stopped before it could
	// update the projection. Observation alone is never a delivery receipt.
	if state != "succeeded" && state != "cancelled" {
		wf, err := t.Configuration(ctx, false, r.WorkflowID, r.WorkflowVersion, false)
		if err != nil {
			return nil, "", "", err
		}
		if wf.State != "approved" {
			state = "attention"
			reason = "workflow_not_approved"
		}
		for _, step := range steps {
			c, err := t.Configuration(ctx, true, step.ConnectionID, step.ConnectionVersion, false)
			if err != nil {
				return nil, "", "", err
			}
			if c.State != "active" {
				state = "attention"
				reason = "connection_revoked"
			}
		}
		var definition Definition
		if json.Unmarshal(wf.Definition, &definition) != nil {
			return nil, "", "", store.ErrState
		}
		for _, step := range definition.Steps {
			if step.Encryption != nil {
				if _, err = t.EncryptionKey(ctx, *step.Encryption); err != nil {
					if err != store.ErrState && err != store.ErrNotFound {
						return nil, "", "", err
					}
					state = "attention"
					reason = "encryption_recipient_unavailable"
				}
			}
		}
	}
	if state != "succeeded" && state != "cancelled" {
		current, err := t.OnboardingRunCurrent(ctx, r.ID)
		if err != nil {
			return nil, "", "", err
		}
		if !current {
			state = "attention"
			reason = "onboarding_binding_changed"
		}
	}
	if state != "succeeded" && state != "cancelled" {
		if e := t.ScheduleBindingStatus(ctx, r.ID); e != nil {
			if !errors.Is(e, store.ErrSchedule) {
				return nil, "", "", e
			}
			state = "attention"
			reason = "schedule_authority_or_deadline_changed"
		}
	}
	if state != "succeeded" && state != "cancelled" {
		if e := t.CollectionBindingStatus(ctx, r.ID); e != nil {
			if !errors.Is(e, store.ErrCollection) {
				return nil, "", "", e
			}
			state = "attention"
			reason = "collection_authority_or_deadline_changed"
		}
	}
	view.ObservedState = state
	view.ObservedReason = reason
	return view, state, reason, nil
}
func (s *Service) Status(ctx context.Context, scope store.Scope, id string) (*RunView, error) {
	t, err := s.beginWorkflow(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	view, err := s.readRunStatus(ctx, t, id)
	if err != nil {
		return nil, err
	}
	return view, t.Tx.Commit(ctx)
}

// RunListItem is one of the caller's own workflow runs as recorded: which
// workflow revision ran over which file, the run's recorded state, reason
// and revision, and when that revision was made. workflow-run-status gives
// the live observation of its steps.
type RunListItem struct {
	ID        string    `json:"id"`
	Workflow  Reference `json:"workflow"`
	FileID    string    `json:"file_id"`
	State     string    `json:"state"`
	Reason    string    `json:"reason"`
	Revision  int64     `json:"revision"`
	ChangedAt time.Time `json:"changed_at"`
}

// RunPage is one page of RunListItem in run ID order. Next, when set, is
// the after value for the following page. BlockedByAccessChange says an
// unfinished run started under an earlier grant is left out: the current
// grant can neither read nor work it.
type RunPage struct {
	Runs                  []RunListItem `json:"runs"`
	Next                  string        `json:"next,omitempty"`
	BlockedByAccessChange bool          `json:"blocked_by_access_change"`
}

// Runs lists the workflow runs the caller started under its current grant,
// like the job tickets in one's own tray. It needs what reading one run
// needs: read, and one of workflow_manage, workflow_approve or
// workflow_execute.
func (s *Service) Runs(ctx context.Context, scope store.Scope, after string, limit int) (*RunPage, error) {
	return s.RunsInState(ctx, scope, after, "", limit)
}

// RunsInState is Runs limited to one state (store.WorkflowRunStates), or
// every state when state is empty, such as the runs that need attention.
// Pages and next work the same way, over the runs in that state.
func (s *Service) RunsInState(ctx context.Context, scope store.Scope, after, state string, limit int) (*RunPage, error) {
	if (after != "" && !store.ValidID(after)) || limit < 1 || limit > 100 || (state != "" && !slices.Contains(store.WorkflowRunStates, state)) {
		return nil, ErrInput
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	t, err := s.beginWorkflow(ctx, scope, "read")
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	if !t.Has("workflow_manage") && !t.Has("workflow_approve") && !t.Has("workflow_execute") {
		return nil, store.ErrForbidden
	}
	rows, blocked, err := t.OwnedWorkflowRunsInState(ctx, after, state, limit+1)
	if err != nil {
		return nil, err
	}
	page := &RunPage{Runs: make([]RunListItem, 0, min(limit, len(rows))), BlockedByAccessChange: blocked}
	if len(rows) > limit {
		page.Next = rows[limit-1].ID
		rows = rows[:limit]
	}
	for _, r := range rows {
		page.Runs = append(page.Runs, RunListItem{ID: r.ID, Workflow: Reference{ID: r.WorkflowID, Version: r.WorkflowVersion, Hash: r.WorkflowHash},
			FileID: r.FileID, State: r.State, Reason: r.Reason, Revision: r.Revision, ChangedAt: r.ChangedAt.UTC()})
	}
	if err = t.Reauthorize(ctx); err != nil {
		return nil, err
	}
	return page, t.Tx.Commit(ctx)
}

func (s *Service) readRunStatus(ctx context.Context, t *store.Transaction, id string) (*RunView, error) {
	if !t.Has("workflow_manage") && !t.Has("workflow_approve") && !t.Has("workflow_execute") {
		return nil, store.ErrForbidden
	}
	r, err := t.WorkflowRun(ctx, id, false)
	if err != nil {
		return nil, err
	}
	if err = t.Require("read"); err != nil {
		return nil, err
	}
	view, _, _, err := s.runSnapshot(ctx, t, r)
	return view, err
}
func setProjection(ctx context.Context, t *store.Transaction, r *store.WorkflowRun, state, reason string) error {
	if r.State == state && r.Reason == reason {
		return nil
	}
	if r.State == "succeeded" || r.State == "cancelled" || r.State == "kept_local" {
		return nil
	}
	previous := r.Revision
	r.State = state
	r.Reason = reason
	r.Revision++
	return t.SaveWorkflowRun(ctx, r, previous)
}

type Dispatch struct {
	RunID              string `json:"run_id"`
	DeliveryID         string `json:"delivery_id"`
	StepID             string `json:"step_id"`
	ProjectionID       string `json:"projection_id,omitempty"`
	ProjectionHash     string `json:"projection_hash,omitempty"`
	ProjectionRevision int64  `json:"projection_revision,omitempty"`
	ObserveOnly        bool   `json:"observe_only,omitempty"`
}
type WorkResult struct {
	Dispatch   Dispatch                `json:"dispatch"`
	Replayed   bool                    `json:"replayed"`
	Status     *RunView                `json:"status"`
	Processing *store.RecordProjection `json:"processing_attempt,omitempty"`
}

func (s *Service) prepare(ctx context.Context, scope store.Scope, id, key string) (*Dispatch, bool, error) {
	if !keyPattern.MatchString(key) {
		return nil, false, ErrInput
	}
	t, err := s.beginWorkflow(ctx, scope, "workflow_execute", "read")
	if err != nil {
		return nil, false, err
	}
	defer t.Tx.Rollback(ctx)
	_, meaning, _ := digest(struct{ Kind, ID string }{"dispatch_run_step", id})
	data, err := t.WorkflowReplay(ctx, key, meaning)
	if err != nil {
		return nil, false, err
	}
	r, err := t.WorkflowRun(ctx, id, true)
	if err != nil {
		return nil, false, err
	}
	if r.Authority != t.AuthorityRevision || r.Root != t.Root {
		return nil, false, store.ErrUnauthorized
	}
	if err = s.checkStorage(r.StorageID); err != nil {
		return nil, false, err
	}
	binding, err := s.processingBinding(ctx, t, r)
	if err != nil {
		return nil, false, err
	}
	if binding != nil {
		return s.prepareProcessing(ctx, t, r, *binding, key, meaning, data)
	}
	if err = t.Require("deliver"); err != nil {
		return nil, false, err
	}
	if err = t.FileAccessible(ctx, r.FileID); err != nil {
		return nil, false, err
	}
	if _, _, err = approved(ctx, t, Reference{ID: r.WorkflowID, Version: r.WorkflowVersion, Hash: r.WorkflowHash}); err != nil {
		return nil, false, err
	}
	current, err := t.OnboardingRunCurrent(ctx, r.ID)
	if err != nil {
		return nil, false, err
	}
	if !current {
		return nil, false, store.ErrState
	}
	if data != nil {
		var dispatch Dispatch
		if err = json.Unmarshal(data, &dispatch); err != nil {
			return nil, false, err
		}
		if dispatch.RunID != id || !store.ValidID(dispatch.DeliveryID) || !stepPattern.MatchString(dispatch.StepID) || dispatch.ProjectionID != "" || dispatch.ProjectionHash != "" || dispatch.ProjectionRevision != 0 || dispatch.ObserveOnly {
			return nil, false, store.ErrConflict
		}
		return &dispatch, true, t.Tx.Commit(ctx)
	}
	if r.State == "succeeded" || r.State == "cancelled" || r.State == "kept_local" {
		return nil, false, store.ErrState
	}
	view, state, reason, err := snapshot(ctx, t, r)
	if err != nil {
		return nil, false, err
	}
	if state == "succeeded" || reason == "connection_revoked" || reason == "workflow_not_approved" {
		return nil, false, store.ErrState
	}
	var dispatch *Dispatch
	for _, step := range view.Steps {
		if step.State == "succeeded" {
			continue
		}
		if step.State == "blocked" || step.State == "ambiguous" || step.State == "cancelled" {
			return nil, false, store.ErrState
		}
		dispatch = &Dispatch{RunID: id, DeliveryID: step.DeliveryID, StepID: step.ID}
		break
	}
	if dispatch == nil {
		return nil, false, store.ErrState
	}
	if err = setProjection(ctx, t, r, "running", "dispatch_prepared"); err != nil {
		return nil, false, err
	}
	if err = t.WorkflowReceipt(ctx, key, meaning, id, dispatch); err != nil {
		return nil, false, err
	}
	if err = t.Reauthorize(ctx); err != nil {
		return nil, false, err
	}
	return dispatch, false, t.Tx.Commit(ctx)
}
func (s *Service) refresh(ctx context.Context, scope store.Scope, id string) (*RunView, error) {
	t, err := s.beginWorkflow(ctx, scope, "workflow_execute", "read")
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	r, err := t.WorkflowRun(ctx, id, true)
	if err != nil {
		return nil, err
	}
	if r.Authority != t.AuthorityRevision || r.Root != t.Root {
		return nil, store.ErrUnauthorized
	}
	view, state, reason, err := s.runSnapshot(ctx, t, r)
	if err != nil {
		return nil, err
	}
	if err = setProjection(ctx, t, r, state, reason); err != nil {
		return nil, err
	}
	return view, t.Tx.Commit(ctx)
}

// Work's stable request key fixes one selected intent before any external call.
// Replaying that key cannot accidentally advance to the next workflow step.
func (s *Service) Work(ctx context.Context, scope store.Scope, id, key string) (*WorkResult, error) {
	dispatch, replayed, err := s.prepare(ctx, scope, id, key)
	if err != nil {
		return nil, err
	}
	if dispatch.ProjectionID != "" {
		var processing *store.RecordProjection
		if !dispatch.ObserveOnly {
			_, command, _ := digest(struct{ Kind, Run, Key string }{"processing_work", id, key})
			processing, err = s.Processor.WorkProcessing(ctx, scope, store.WorkflowProcessing{RunID: id, ProjectionID: dispatch.ProjectionID, Hash: dispatch.ProjectionHash}, dispatch.ProjectionRevision, command)
			if err != nil {
				return nil, err
			}
		}
		view, err := s.refresh(ctx, scope, id)
		if err != nil {
			return nil, err
		}
		return &WorkResult{Dispatch: *dispatch, Replayed: replayed, Status: view, Processing: processing}, nil
	}
	sender := &delivery.Service{Custody: s.Custody, Limit: s.Limit}
	d, err := sender.Status(ctx, scope, dispatch.DeliveryID)
	if err != nil {
		return nil, err
	}
	if d.State != "succeeded" {
		if _, err = sender.Work(ctx, scope, dispatch.DeliveryID); err != nil {
			return nil, err
		}
	}
	view, err := s.refresh(ctx, scope, id)
	if err != nil {
		return nil, err
	}
	return &WorkResult{Dispatch: *dispatch, Replayed: replayed, Status: view}, nil
}

// RefreshRun records the current projection from ordinary immutable receipts.
// It performs no transfer and can close a worker-crash gap after every intent
// succeeded, including when a scheduled sending window has since closed.
func (s *Service) RefreshRun(ctx context.Context, scope store.Scope, id, key string) (*Result, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if !store.ValidID(id) || !keyPattern.MatchString(key) {
		return nil, ErrInput
	}
	t, e := s.beginWorkflow(ctx, scope, "workflow_execute", "read")
	if e != nil {
		return nil, e
	}
	defer t.Tx.Rollback(ctx)
	_, meaning, e := digest(struct{ Kind, ID string }{"refresh_run", id})
	if e != nil {
		return nil, e
	}
	boundRun, e := t.WorkflowRun(ctx, id, false)
	if e != nil {
		return nil, e
	}
	binding, e := s.processingBinding(ctx, t, boundRun)
	if e != nil {
		return nil, e
	}
	if binding != nil {
		if _, e = s.Processor.ObserveProcessing(ctx, t, boundRun, *binding); e != nil {
			return nil, e
		}
	}
	if prior, e := replay(t, ctx, key, meaning); e != nil || prior != nil {
		return prior, e
	}
	r, e := t.WorkflowRun(ctx, id, true)
	if e != nil {
		return nil, e
	}
	if r.Authority != t.AuthorityRevision || r.Root != t.Root {
		return nil, store.ErrUnauthorized
	}
	view, state, reason, e := s.runSnapshot(ctx, t, r)
	if e != nil {
		return nil, e
	}
	if e = setProjection(ctx, t, r, state, reason); e != nil {
		return nil, e
	}
	return scheduleResult(t, ctx, key, meaning, id, struct {
		Kind   string   `json:"kind"`
		Status *RunView `json:"status"`
	}{"workflow_run_refresh", view})
}
