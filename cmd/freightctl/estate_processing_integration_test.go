//go:build integration

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ctlplne/freightctl/internal/checks"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/portability"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/ctlplne/freightctl/internal/workflow"
)

// estateProcessing is a source and a destination workspace on the shared
// test database and one custody root, with the services the operator's
// commands use, for moving a records-processing setup with the estate.
type estateProcessing struct {
	t                             *testing.T
	ctx                           context.Context
	runtimeRef, storage, dir      string
	db                            *store.Store
	service                       *custody.Service
	control                       *checks.Service
	flows                         *workflow.Service
	source, destination           store.Scope
	sourceToken, destinationToken string
	policy                        checks.Policy
}

// The CSV every journey processes: two account rows.
const estateProcessingBody = "account\n0001\n0002\n"

func newEstateProcessing(t *testing.T, name string) *estateProcessing {
	t.Helper()
	ctx := context.Background()
	adminRef, runtimeRef := os.Getenv("FREIGHTCTL_TEST_ADMIN_FILE"), os.Getenv("FREIGHTCTL_TEST_RUNTIME_FILE")
	if adminRef == "" || runtimeRef == "" {
		t.Fatal("real PostgreSQL references are required")
	}
	f := &estateProcessing{t: t, ctx: ctx, runtimeRef: runtimeRef, storage: filepath.Join(t.TempDir(), "custody"), dir: privateCLIDirectory(t)}
	disk, err := custody.Open(f.storage)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { disk.Close() })
	tenant := func(label string) (store.Scope, string) {
		scope := store.Scope{Tenant: secure.NewID(), Partner: secure.NewID()}
		token := filepath.Join(t.TempDir(), label+".token")
		if err := secure.WriteToken(token); err != nil {
			t.Fatal(err)
		}
		if err := store.Provision(ctx, adminRef, scope.Tenant, scope.Partner, token); err != nil {
			t.Fatal(err)
		}
		s, err := secure.ReadSecret(token, 64)
		if err != nil {
			t.Fatal(err)
		}
		scope.TokenHash = secure.Digest(s.Bytes)
		s.Close()
		return scope, token
	}
	f.source, f.sourceToken = tenant(name + "-source")
	f.destination, f.destinationToken = tenant(name + "-destination")
	if f.db, err = store.Open(ctx, runtimeRef); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(f.db.Pool.Close)
	f.service = &custody.Service{DB: f.db, Disk: disk, MaxFile: 1 << 20, MaxStored: 64 << 20}
	f.control = &checks.Service{Custody: f.service}
	f.flows = &workflow.Service{Custody: f.service, Processor: f.control}
	if f.policy, err = checks.Normalize(checks.Policy{Schema: 1, Kind: "csv", Columns: []checks.Column{{Name: "account", Type: "text", Required: true, MaxBytes: 32}},
		MaxBytes: 8192, MaxRows: 4, MaxRecordBytes: 1024, TimeoutSeconds: 2}); err != nil {
		t.Fatal(err)
	}
	return f
}

// records is the JSON-records shape of the CSV policy, which the
// processing output is checked against.
func (f *estateProcessing) records() checks.Policy {
	output := f.policy
	output.Schema, output.Kind = 2, "json_records"
	return output
}

func (f *estateProcessing) configuration(r *checks.Result, err error) store.Configuration {
	f.t.Helper()
	var c store.Configuration
	if err != nil || json.Unmarshal(r.Resource, &c) != nil {
		f.t.Fatal("configuration", err)
	}
	return c
}

// draft drafts a records.project workflow from the CSV policy's hash to the
// given output check and approves it.
func (f *estateProcessing) draft(scope store.Scope, key string, input store.Configuration, output workflow.Reference) workflow.Reference {
	f.t.Helper()
	rules, err := checks.NormalizeRecordProjection(f.policy, checks.RecordProjection{Schema: 1, Kind: "record_projection", SourcePolicyHash: input.Hash, OutputKind: "json_records",
		Columns: []checks.ProjectionColumn{{Source: "account", Target: "account"}}})
	if err != nil {
		f.t.Fatal(err)
	}
	r, err := f.flows.Draft(f.ctx, scope, key+"-draft", workflow.DraftRequest{Definition: workflow.Definition{Schema: 3, Name: "Accounts to records",
		Processing: &workflow.ProcessingTask{ID: "project", Kind: "records.project", Definition: rules, OutputPolicy: output, Reason: "Hold records for a separate release"}}})
	var c store.Configuration
	if err != nil || json.Unmarshal(r.Resource, &c) != nil {
		f.t.Fatal("draft", err)
	}
	f.approve(scope, key+"-approve", c)
	return workflow.Reference{ID: c.ID, Version: c.Version, Hash: c.Hash}
}

func (f *estateProcessing) approve(scope store.Scope, key string, c store.Configuration) {
	f.t.Helper()
	if _, err := f.flows.Decide(f.ctx, scope, c.ID, c.Version, key, "approve", workflow.Decision{Hash: c.Hash, Revision: c.Revision}); err != nil {
		f.t.Fatal("approve", err)
	}
}

// upload accepts the CSV and runs its intake check, which passes.
func (f *estateProcessing) upload(scope store.Scope, key string) *store.File {
	f.t.Helper()
	input, _, err := f.service.Accept(f.ctx, scope, key, int64(len(estateProcessingBody)), secure.Digest([]byte(estateProcessingBody)), strings.NewReader(estateProcessingBody))
	if err != nil {
		f.t.Fatal(err)
	}
	if _, err = f.control.Run(f.ctx, scope, input.ID, key+"-check"); err != nil {
		f.t.Fatal(err)
	}
	return input
}

// process runs the approved workflow on a checked upload, then checks and
// releases its held output, as an operator would. It returns the output's
// bytes and the policy its check named.
func (f *estateProcessing) process(scope store.Scope, flow workflow.Reference, input *store.File, key string) ([]byte, string) {
	f.t.Helper()
	ctx := f.ctx
	started, err := f.flows.Run(ctx, scope, key+"-run", workflow.RunRequest{Workflow: flow, FileID: input.ID})
	var run store.WorkflowRun
	if err != nil || json.Unmarshal(started.Resource, &run) != nil {
		f.t.Fatal("run", err)
	}
	work, err := f.flows.Work(ctx, scope, run.ID, key+"-work")
	if err != nil || work.Processing == nil || work.Status == nil || work.Status.ObservedReason != "output_held" {
		f.t.Fatalf("work: %v %+v", err, work)
	}
	out := work.Processing.FileID
	if _, _, err = f.service.Download(ctx, scope, out); !errors.Is(err, store.ErrState) {
		f.t.Fatal("output readable before its release", err)
	}
	if _, err = f.control.Run(ctx, scope, out, key+"-output-check"); err != nil {
		f.t.Fatal(err)
	}
	view, err := f.control.Get(ctx, scope, out)
	var binding store.CheckBinding
	if err != nil || view.Check == nil || view.Check.State != "passed" || json.Unmarshal(view.Check.Binding, &binding) != nil {
		f.t.Fatal("output check", err)
	}
	if _, err = f.control.Release(ctx, scope, out, key+"-release", checks.ReleaseDecision{SHA256: binding.File.SHA256, PolicyHash: view.Check.PolicyHash,
		ReportHash: view.Check.ReportHash, Revision: view.Check.Revision}); err != nil {
		f.t.Fatal("release", err)
	}
	_, reader, err := f.service.Download(ctx, scope, out)
	if err != nil {
		f.t.Fatal(err)
	}
	defer reader.Close()
	data, err := io.ReadAll(io.LimitReader(reader, 4096))
	if err != nil || len(data) == 0 {
		f.t.Fatal("released output", err)
	}
	return data, view.Check.PolicyID
}

// export writes the source's estate and names its single member of each
// kind asked for, read from the manifest with stock tar.
func (f *estateProcessing) export(kinds ...string) (string, estateExportReceipt, map[string]portability.EstateMember) {
	f.t.Helper()
	archive := filepath.Join(f.dir, "estate.tar")
	var buf bytes.Buffer
	if err := runEstateExport(f.ctx, f.runtimeRef, f.sourceToken, f.source.Tenant, f.source.Partner, archive, &buf); err != nil {
		f.t.Fatal("estate-export", err)
	}
	var exported estateExportReceipt
	if err := json.Unmarshal(buf.Bytes(), &exported); err != nil {
		f.t.Fatal(err)
	}
	listed, err := exec.Command("tar", "-xOf", archive, "manifest.json").Output()
	var manifest portability.EstateManifest
	if err != nil || json.Unmarshal(listed, &manifest) != nil {
		f.t.Fatal("stock tar", err)
	}
	members := map[string]portability.EstateMember{}
	for _, m := range manifest.Members {
		if _, seen := members[m.Kind]; seen && strings.Contains(strings.Join(kinds, ","), m.Kind) {
			f.t.Fatalf("more than one %s in the estate", m.Kind)
		}
		members[m.Kind] = m
	}
	for _, kind := range kinds {
		if members[kind].Name == "" {
			f.t.Fatalf("the estate lacks a %s: %s", kind, listed)
		}
	}
	return archive, exported, members
}

// restore runs estate-restore into the destination with bindings for the
// named members and no references, and returns each member's outcome.
func (f *estateProcessing) restore(archive string, exported estateExportReceipt, members map[string]map[string]any) map[string]estateRestoreOutcome {
	f.t.Helper()
	bound := map[string]map[string]json.RawMessage{}
	for name, fields := range members {
		bound[name] = map[string]json.RawMessage{}
		for k, v := range fields {
			raw, err := json.Marshal(v)
			if err != nil {
				f.t.Fatal(err)
			}
			bound[name][k] = raw
		}
	}
	bindings, err := json.Marshal(estateBindings{Schema: 1, Estate: exported.SHA256, References: map[string]workflow.Reference{}, Members: bound})
	if err != nil {
		f.t.Fatal(err)
	}
	bindingsFile := filepath.Join(f.dir, "bindings.json")
	if err = os.WriteFile(bindingsFile, bindings, 0o600); err != nil {
		f.t.Fatal(err)
	}
	var buf bytes.Buffer
	if err = runEstateRestore([]string{"-tenant", f.destination.Tenant, "-partner", f.destination.Partner, "-token-file", f.destinationToken, "-dsn-file", f.runtimeRef,
		"-storage", f.storage, "-input", archive, "-bindings-file", bindingsFile}, &buf); err != nil {
		f.t.Fatalf("estate-restore: %v %s", err, buf.Bytes())
	}
	var report estateRestoreReport
	if err = json.Unmarshal(buf.Bytes(), &report); err != nil {
		f.t.Fatal(err)
	}
	got := map[string]estateRestoreOutcome{}
	for _, o := range report.Members {
		got[o.Name] = o
	}
	return got
}

// restoredDraft checks that the restored workflow is a draft whose output
// check names exactly want, and approves it in the destination.
func (f *estateProcessing) restoredDraft(restored estateRestoreOutcome, want workflow.Reference) workflow.Reference {
	f.t.Helper()
	if restored.Outcome != "restored" || restored.Destination == nil {
		f.t.Fatalf("workflow outcome %+v", restored)
	}
	c, err := f.flows.Configuration(f.ctx, f.destination, restored.Destination.ID, restored.Destination.Version)
	var definition workflow.Definition
	if err != nil || c.State != "draft" || json.Unmarshal(c.Definition, &definition) != nil || definition.Processing == nil || definition.Processing.OutputPolicy != want {
		f.t.Fatal("the restored workflow does not point at the policy the restore registered", err, definition.Processing)
	}
	f.approve(f.destination, "estate-processing-destination-approve", *c)
	return *restored.Destination
}

// TestEstateRestorePointsAProcessingWorkflowAtItsEstateOutputPolicy moves a
// working records-processing setup with the exit commands alone. The source
// has an intake policy, a producer-bound output policy and an approved
// processing workflow that turns a checked CSV into held JSON records. The
// estate carries all three. estate-restore registers the intake policy and
// the output policy (bound to a destination producer) and drafts the
// workflow pointing at that new output policy by itself, with no reference
// in the bindings file, the way a moving company re-labels each box for
// the new address. After the destination approves it, the workflow runs on
// a destination upload: its output is held, checked against the restored
// output policy, released separately, and byte-equal to the source's.
func TestEstateRestorePointsAProcessingWorkflowAtItsEstateOutputPolicy(t *testing.T) {
	f := newEstateProcessing(t, "estate-output")
	ctx := f.ctx
	intake := f.configuration(f.control.Register(ctx, f.source, "estate-processing-intake", checks.PolicyRequest{Definition: f.policy}))
	sourceAdmin, err := f.db.Identity(ctx, f.source)
	if err != nil {
		t.Fatal(err)
	}
	registered, err := f.control.RegisterOutputPolicy(ctx, f.source, "estate-processing-output", checks.OutputPolicyRequest{Producer: sourceAdmin.Actor, Definition: f.records()})
	var record checks.OutputPolicyRecord
	if err != nil || json.Unmarshal(registered.Resource, &record) != nil || record.Policy.State != "output_active" {
		t.Fatal("source output policy", err)
	}
	sourceOutput := workflow.Reference{ID: record.Policy.ID, Version: record.Policy.Version, Hash: record.Policy.Hash}
	sourceFlow := f.draft(f.source, "estate-processing", intake, sourceOutput)
	sourceBytes, checkedBy := f.process(f.source, sourceFlow, f.upload(f.source, "estate-processing-source-input"), "estate-processing-source")
	if checkedBy != sourceOutput.ID {
		t.Fatal("the source output was not checked against its output policy")
	}

	// The estate carries the intake policy, the output policy and the
	// workflow. The destination binds only what is its own to decide: the
	// intake version it replaces (none yet) and the account that produces
	// output. No reference names the output policy.
	archive, exported, members := f.export("intake_policy", "output_policy", "workflow")
	destinationAdmin, err := f.db.Identity(ctx, f.destination)
	if err != nil {
		t.Fatal(err)
	}
	bindings := map[string]map[string]any{
		members["intake_policy"].Name: {"expected_version": 0},
		members["output_policy"].Name: {"producer_id": destinationAdmin.Actor},
	}
	first := f.restore(archive, exported, bindings)
	registeredOutput := first[members["output_policy"].Name]
	if first[members["intake_policy"].Name].Outcome != "restored" || registeredOutput.Outcome != "restored" || registeredOutput.Destination == nil ||
		registeredOutput.Destination.ID == sourceOutput.ID || first[members["workflow"].Name].Outcome != "restored" {
		t.Fatalf("first restore: %+v", first)
	}
	estateOutput := *registeredOutput.Destination
	view, err := f.control.OutputPolicy(ctx, f.destination, estateOutput.ID, estateOutput.Version)
	if err != nil || view.Binding == nil || view.Policy == nil || view.Binding.Producer.Actor != destinationAdmin.Actor || view.Policy.Hash != sourceOutput.Hash || view.Policy.State != "output_active" {
		t.Fatal("the restored output policy's producer or rules", err)
	}
	again := f.restore(archive, exported, bindings)
	workflowName := members["workflow"].Name
	if again[members["output_policy"].Name].Outcome != "replayed" || *again[members["output_policy"].Name].Destination != estateOutput ||
		again[workflowName].Outcome != "replayed" || *again[workflowName].Destination != *first[workflowName].Destination {
		t.Fatalf("a second restore did not replay: %+v", again)
	}

	// Approved in the destination, it works there.
	restoredFlow := f.restoredDraft(first[workflowName], estateOutput)
	destinationBytes, checkedBy := f.process(f.destination, restoredFlow, f.upload(f.destination, "estate-processing-destination-input"), "estate-processing-destination")
	if checkedBy != estateOutput.ID {
		t.Fatal("the restored workflow's output was not checked against the estate-registered output policy", checkedBy)
	}
	if !bytes.Equal(sourceBytes, destinationBytes) {
		t.Fatalf("the restored workflow released different bytes: %q, want %q", destinationBytes, sourceBytes)
	}
	t.Logf("estate-restore registered output policy %s (producer %s) and pointed the restored workflow at it with no reference; approved, it held, checked and released %d bytes equal to the source's",
		estateOutput.ID, destinationAdmin.Actor, len(destinationBytes))
}

// TestEstateRestorePointsAProcessingWorkflowAtItsEstateIntakeRevision moves
// a records workflow whose output is checked against a revision of the
// partner's own intake policy rather than a producer-bound output policy.
// In the source, CSV uploads are checked under intake revision 1, and
// revision 2 (the JSON-records shape) is both the current intake policy
// and the workflow's output check. The destination keeps the same order:
// it checks its CSV upload under its own revision 1, and estate-restore
// then registers the estate's revision 2 in its place (expected_version 1)
// and points the workflow at exactly that restored revision, with no
// reference. Approved, the workflow processes the checked upload; its
// output is checked against the restored revision and released, byte-equal
// to the source's.
func TestEstateRestorePointsAProcessingWorkflowAtItsEstateIntakeRevision(t *testing.T) {
	f := newEstateProcessing(t, "estate-intake")
	ctx := f.ctx
	csv := f.configuration(f.control.Register(ctx, f.source, "estate-intake-v1", checks.PolicyRequest{Definition: f.policy}))
	sourceInput := f.upload(f.source, "estate-intake-source-input")
	records := f.configuration(f.control.Register(ctx, f.source, "estate-intake-v2", checks.PolicyRequest{ExpectedVersion: 1, Definition: f.records()}))
	sourceCheck := workflow.Reference{ID: records.ID, Version: records.Version, Hash: records.Hash}
	sourceFlow := f.draft(f.source, "estate-intake", csv, sourceCheck)
	sourceBytes, checkedBy := f.process(f.source, sourceFlow, sourceInput, "estate-intake-source")
	if checkedBy != records.ID {
		t.Fatal("the source output was not checked against intake revision 2")
	}

	archive, exported, members := f.export("intake_policy", "workflow")
	var carried workflow.Reference
	if err := json.Unmarshal(members["intake_policy"].Source, &carried); err != nil || carried != sourceCheck {
		t.Fatalf("the estate carries intake %+v, want the current revision %+v (%v)", carried, sourceCheck, err)
	}
	if _, extra := members["output_policy"]; extra {
		t.Fatal("this source has no output policy to carry")
	}
	// The destination's own CSV rules check its upload first.
	own := f.configuration(f.control.Register(ctx, f.destination, "estate-intake-destination-v1", checks.PolicyRequest{Definition: f.policy}))
	destinationInput := f.upload(f.destination, "estate-intake-destination-input")
	if own.Hash != csv.Hash {
		t.Fatal("the destination's CSV rules differ from the source's")
	}
	bindings := map[string]map[string]any{members["intake_policy"].Name: {"expected_version": 1}}
	first := f.restore(archive, exported, bindings)
	restoredIntake := first[members["intake_policy"].Name]
	if restoredIntake.Outcome != "restored" || restoredIntake.Destination == nil || restoredIntake.Destination.ID != own.ID || restoredIntake.Destination.Version != 2 ||
		restoredIntake.Destination.Hash != records.Hash || first[members["workflow"].Name].Outcome != "restored" {
		t.Fatalf("first restore: intake %+v, workflow %+v", restoredIntake, first[members["workflow"].Name])
	}
	again := f.restore(archive, exported, bindings)
	workflowName := members["workflow"].Name
	if again[members["intake_policy"].Name].Outcome != "replayed" || again[workflowName].Outcome != "replayed" || *again[workflowName].Destination != *first[workflowName].Destination {
		t.Fatalf("a second restore did not replay: %+v", again)
	}
	restoredFlow := f.restoredDraft(first[workflowName], *restoredIntake.Destination)
	destinationBytes, checkedBy := f.process(f.destination, restoredFlow, destinationInput, "estate-intake-destination")
	if checkedBy != own.ID {
		t.Fatal("the restored workflow's output was not checked against the restored intake revision", checkedBy)
	}
	if !bytes.Equal(sourceBytes, destinationBytes) {
		t.Fatalf("the restored workflow released different bytes: %q, want %q", destinationBytes, sourceBytes)
	}
	t.Logf("estate-restore registered intake revision %s v%d in place of the destination's own and pointed the restored workflow's output check at it with no reference; approved, it released %d bytes equal to the source's",
		restoredIntake.Destination.ID, restoredIntake.Destination.Version, len(destinationBytes))
}
