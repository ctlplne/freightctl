package workflow

import (
	"context"
	"io"
	"time"

	"github.com/ctlplne/freightctl/internal/calendar"
	"github.com/ctlplne/freightctl/internal/portability"
	"github.com/ctlplne/freightctl/internal/store"
)

const PortableWorkflowProfile = "freightctl-portable-workflow-v1"
const PortableScheduleProfile = "freightctl-portable-schedule-v1"

type PortableWorkflowDependency struct {
	Kind    string `json:"kind"`
	ID      string `json:"id,omitempty"`
	Version int    `json:"version,omitempty"`
	Hash    string `json:"hash"`
}

type PortableWorkflow struct {
	SchemaVersion int                          `json:"schema_version"`
	Profile       string                       `json:"profile"`
	SourceTenant  string                       `json:"source_tenant_id"`
	SourcePartner string                       `json:"source_partner_id"`
	Source        Reference                    `json:"source"`
	ObservedState string                       `json:"observed_state"`
	Draft         DraftRequest                 `json:"draft"`
	Dependencies  []PortableWorkflowDependency `json:"dependencies"`
}

type PortableSchedule struct {
	SchemaVersion  int                 `json:"schema_version"`
	Profile        string              `json:"profile"`
	SourceTenant   string              `json:"source_tenant_id"`
	SourcePartner  string              `json:"source_partner_id"`
	Source         Reference           `json:"source"`
	ObservedState  string              `json:"observed_state"`
	FrozenCalendar calendar.Definition `json:"source_frozen_calendar"`
	Selection      ScheduleSelection   `json:"destination_preview_selection"`
}

type PortableExportReceipt = portability.JSONExportReceipt[Reference]

func portableDependencies(d Definition) []PortableWorkflowDependency {
	dependencies := make([]PortableWorkflowDependency, 0)
	seen := map[PortableWorkflowDependency]bool{}
	add := func(kind string, ref Reference) {
		item := PortableWorkflowDependency{Kind: kind, ID: ref.ID, Version: ref.Version, Hash: ref.Hash}
		if !seen[item] {
			seen[item] = true
			dependencies = append(dependencies, item)
		}
	}
	if d.Source != nil {
		add("connection", d.Source.Connection)
	}
	for _, step := range d.Steps {
		add("connection", step.Connection)
		if step.Encryption != nil {
			add("public_encryption_key", Reference(step.Encryption.Key))
		}
	}
	if d.Processing != nil {
		add("source_intake_policy", Reference{Hash: d.Processing.Definition.SourcePolicyHash})
		add("processing_output_policy", d.Processing.OutputPolicy)
	}
	return dependencies
}

// PreparePortableWorkflow writes an inert draft and exact dependency references
// to private staging. Source approval and execution authority stay in the
// original workspace.
func (s *Service) PreparePortableWorkflow(ctx context.Context, scope store.Scope, ref Reference, output io.Writer) (*PortableExportReceipt, error) {
	if !store.ValidID(ref.ID) || ref.Version < 1 || !hashPattern.MatchString(ref.Hash) {
		return nil, ErrInput
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	tx, err := s.beginWorkflow(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer tx.Tx.Rollback(ctx)
	if !tx.Has("workflow_manage") && !tx.Has("workflow_approve") && !tx.Has("workflow_execute") {
		return nil, store.ErrForbidden
	}
	stored, err := tx.Configuration(ctx, false, ref.ID, ref.Version, false)
	if err != nil {
		return nil, err
	}
	if stored.Hash != ref.Hash {
		return nil, store.ErrRevision
	}
	var definition Definition
	if Decode(stored.Definition, &definition) != nil {
		return nil, store.ErrState
	}
	if err = workflowDefinitionScope(tx, definition); err != nil {
		return nil, err
	}
	normalized, err := Normalize(definition)
	if err != nil {
		return nil, store.ErrState
	}
	if _, hash, err := digest(normalized); err != nil || hash != stored.Hash {
		return nil, store.ErrIsolation
	}
	manifest := PortableWorkflow{
		SchemaVersion: 1, Profile: PortableWorkflowProfile,
		SourceTenant: scope.Tenant, SourcePartner: scope.Partner,
		Source: ref, ObservedState: stored.State, Draft: DraftRequest{Definition: normalized},
		Dependencies: portableDependencies(normalized),
	}
	return WritePortableExport(ctx, tx, "PortableWorkflowExportPrepared", ref, manifest, output)
}

func (s *Service) PreparePortableSchedule(ctx context.Context, scope store.Scope, ref Reference, output io.Writer) (*PortableExportReceipt, error) {
	if !store.ValidID(ref.ID) || ref.Version < 1 || !hashPattern.MatchString(ref.Hash) {
		return nil, ErrInput
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	tx, err := s.scheduleRead(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer tx.Tx.Rollback(ctx)
	if err = tx.ScheduleLock(ctx, false); err != nil {
		return nil, err
	}
	stored, err := tx.Schedule(ctx, ref.ID, ref.Version, false)
	if err != nil {
		return nil, err
	}
	if stored.Hash != ref.Hash {
		return nil, store.ErrRevision
	}
	definition, _, err := scheduleDefinition(stored)
	if err != nil {
		return nil, err
	}
	selection := definition.selection()
	selection.ExpectedAuthority = 0
	manifest := PortableSchedule{
		SchemaVersion: 1, Profile: PortableScheduleProfile,
		SourceTenant: scope.Tenant, SourcePartner: scope.Partner,
		Source: ref, ObservedState: stored.State, FrozenCalendar: definition.Calendar, Selection: selection,
	}
	return WritePortableExport(ctx, tx, "PortableScheduleExportPrepared", ref, manifest, output)
}

// WritePortableExport writes a bounded protected staging artifact, then checks
// current authority and commits its exact checksum as a preparation event.
func WritePortableExport(ctx context.Context, tx *store.Transaction, event string, ref Reference, manifest any, output io.Writer) (*PortableExportReceipt, error) {
	return portability.WritePreparedJSON(ctx, tx, event, ref.ID, ref, manifest, output)
}

// PortableWorkflowListing names one workflow revision an estate export
// carries.
type PortableWorkflowListing struct {
	Reference
	Name string `json:"name"`
}

type PortableWorkflowPage struct {
	Workflows []PortableWorkflowListing `json:"workflows"`
	Next      string                    `json:"next,omitempty"`
}

// PortableWorkflows lists the newest approved revision of every workflow
// the account owns: the configuration in use, whatever its source and
// whichever authority revision approved it. Drafts and revoked revisions
// are left out. It needs the same permission as a single workflow export.
func (s *Service) PortableWorkflows(ctx context.Context, scope store.Scope, after string, limit int) (*PortableWorkflowPage, error) {
	if (after != "" && !store.ValidID(after)) || limit < 1 || limit > 100 {
		return nil, ErrInput
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	t, err := s.beginWorkflow(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	if !t.Has("workflow_manage") && !t.Has("workflow_approve") && !t.Has("workflow_execute") {
		return nil, store.ErrForbidden
	}
	rows, err := t.Tx.Query(ctx, `SELECT w.workflow_id::text,w.version,w.definition_hash,coalesce(w.definition->>'name','') FROM workflow_revisions w
		WHERE w.actor_id=$1 AND w.state='approved' AND ($2='' OR w.workflow_id>nullif($2,'')::uuid)
		AND w.version=(SELECT max(v.version) FROM workflow_revisions v WHERE v.actor_id=$1 AND v.workflow_id=w.workflow_id AND v.state='approved')
		ORDER BY w.workflow_id LIMIT $3`, t.Actor, after, limit+1)
	if err != nil {
		return nil, err
	}
	page := &PortableWorkflowPage{Workflows: []PortableWorkflowListing{}}
	for rows.Next() {
		var w PortableWorkflowListing
		if err = rows.Scan(&w.ID, &w.Version, &w.Hash, &w.Name); err != nil {
			rows.Close()
			return nil, err
		}
		page.Workflows = append(page.Workflows, w)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return nil, err
	}
	if len(page.Workflows) > limit {
		page.Next = page.Workflows[limit-1].ID
		page.Workflows = page.Workflows[:limit]
	}
	if err = t.Reauthorize(ctx); err != nil {
		return nil, err
	}
	return page, t.Tx.Commit(ctx)
}
