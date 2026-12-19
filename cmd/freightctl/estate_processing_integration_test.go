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
	ctx := context.Background()
	adminRef, runtimeRef := os.Getenv("FREIGHTCTL_TEST_ADMIN_FILE"), os.Getenv("FREIGHTCTL_TEST_RUNTIME_FILE")
	if adminRef == "" || runtimeRef == "" {
		t.Fatal("real PostgreSQL references are required")
	}
	storage := filepath.Join(t.TempDir(), "custody")
	disk, err := custody.Open(storage)
	if err != nil {
		t.Fatal(err)
	}
	defer disk.Close()
	tenant := func(name string) (store.Scope, string) {
		t.Helper()
		scope := store.Scope{Tenant: secure.NewID(), Partner: secure.NewID()}
		token := filepath.Join(t.TempDir(), name+".token")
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
	source, sourceToken := tenant("estate-processing-source")
	destination, destinationToken := tenant("estate-processing-destination")
	db, err := store.Open(ctx, runtimeRef)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Pool.Close()
	service := &custody.Service{DB: db, Disk: disk, MaxFile: 1 << 20, MaxStored: 64 << 20}
	control := &checks.Service{Custody: service}
	flows := &workflow.Service{Custody: service, Processor: control}
	configuration := func(r *checks.Result, err error) store.Configuration {
		t.Helper()
		var c store.Configuration
		if err != nil || json.Unmarshal(r.Resource, &c) != nil {
			t.Fatal("configuration", err)
		}
		return c
	}

	// The source: CSV intake, JSON records out, bound to the source's own
	// administrator as producer, and an approved workflow between them.
	policy, err := checks.Normalize(checks.Policy{Schema: 1, Kind: "csv", Columns: []checks.Column{{Name: "account", Type: "text", Required: true, MaxBytes: 32}}, MaxBytes: 8192, MaxRows: 4, MaxRecordBytes: 1024, TimeoutSeconds: 2})
	if err != nil {
		t.Fatal(err)
	}
	intake := configuration(control.Register(ctx, source, "estate-processing-intake", checks.PolicyRequest{Definition: policy}))
	sourceAdmin, err := db.Identity(ctx, source)
	if err != nil {
		t.Fatal(err)
	}
	output := policy
	output.Schema, output.Kind = 2, "json_records"
	registered, err := control.RegisterOutputPolicy(ctx, source, "estate-processing-output", checks.OutputPolicyRequest{Producer: sourceAdmin.Actor, Definition: output})
	var record checks.OutputPolicyRecord
	if err != nil || json.Unmarshal(registered.Resource, &record) != nil || record.Policy.State != "output_active" {
		t.Fatal("source output policy", err)
	}
	sourceOutput := workflow.Reference{ID: record.Policy.ID, Version: record.Policy.Version, Hash: record.Policy.Hash}
	rules, err := checks.NormalizeRecordProjection(policy, checks.RecordProjection{Schema: 1, Kind: "record_projection", SourcePolicyHash: intake.Hash, OutputKind: "json_records",
		Columns: []checks.ProjectionColumn{{Source: "account", Target: "account"}}})
	if err != nil {
		t.Fatal(err)
	}
	approve := func(scope store.Scope, key string, r *workflow.Result, err error) workflow.Reference {
		t.Helper()
		var c store.Configuration
		if err != nil || json.Unmarshal(r.Resource, &c) != nil {
			t.Fatal("draft", err)
		}
		if _, err = flows.Decide(ctx, scope, c.ID, c.Version, key, "approve", workflow.Decision{Hash: c.Hash, Revision: c.Revision}); err != nil {
			t.Fatal("approve", err)
		}
		return workflow.Reference{ID: c.ID, Version: c.Version, Hash: c.Hash}
	}
	drafted, err := flows.Draft(ctx, source, "estate-processing-draft", workflow.DraftRequest{Definition: workflow.Definition{Schema: 3, Name: "Accounts to records",
		Processing: &workflow.ProcessingTask{ID: "project", Kind: "records.project", Definition: rules, OutputPolicy: sourceOutput, Reason: "Hold records for a separate release"}}})
	sourceFlow := approve(source, "estate-processing-approve", drafted, err)
	body := "account\n0001\n0002\n"
	// process runs the approved workflow on a checked upload, then checks
	// and releases its held output, as an operator would; it returns the
	// output's bytes and the policy its check named.
	process := func(scope store.Scope, flow workflow.Reference, prefix string) ([]byte, string) {
		t.Helper()
		input, _, err := service.Accept(ctx, scope, prefix+"-input", int64(len(body)), secure.Digest([]byte(body)), strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		if _, err = control.Run(ctx, scope, input.ID, prefix+"-input-check"); err != nil {
			t.Fatal(err)
		}
		started, err := flows.Run(ctx, scope, prefix+"-run", workflow.RunRequest{Workflow: flow, FileID: input.ID})
		var run store.WorkflowRun
		if err != nil || json.Unmarshal(started.Resource, &run) != nil {
			t.Fatal("run", err)
		}
		work, err := flows.Work(ctx, scope, run.ID, prefix+"-work")
		if err != nil || work.Processing == nil || work.Status == nil || work.Status.ObservedReason != "output_held" {
			t.Fatalf("work: %v %+v", err, work)
		}
		out := work.Processing.FileID
		if _, _, err = service.Download(ctx, scope, out); !errors.Is(err, store.ErrState) {
			t.Fatal("output readable before its release", err)
		}
		if _, err = control.Run(ctx, scope, out, prefix+"-output-check"); err != nil {
			t.Fatal(err)
		}
		view, err := control.Get(ctx, scope, out)
		var binding store.CheckBinding
		if err != nil || view.Check == nil || view.Check.State != "passed" || json.Unmarshal(view.Check.Binding, &binding) != nil {
			t.Fatal("output check", err)
		}
		if _, err = control.Release(ctx, scope, out, prefix+"-release", checks.ReleaseDecision{SHA256: binding.File.SHA256, PolicyHash: view.Check.PolicyHash,
			ReportHash: view.Check.ReportHash, Revision: view.Check.Revision}); err != nil {
			t.Fatal("release", err)
		}
		_, reader, err := service.Download(ctx, scope, out)
		if err != nil {
			t.Fatal(err)
		}
		defer reader.Close()
		data, err := io.ReadAll(io.LimitReader(reader, 4096))
		if err != nil || len(data) == 0 {
			t.Fatal("released output", err)
		}
		return data, view.Check.PolicyID
	}
	sourceBytes, checkedBy := process(source, sourceFlow, "estate-processing-source")
	if checkedBy != sourceOutput.ID {
		t.Fatal("the source output was not checked against its output policy")
	}

	// The estate carries the intake policy, the output policy and the
	// workflow.
	dir := privateCLIDirectory(t)
	archive := filepath.Join(dir, "estate.tar")
	var buf bytes.Buffer
	if err = runEstateExport(ctx, runtimeRef, sourceToken, source.Tenant, source.Partner, archive, &buf); err != nil {
		t.Fatal("estate-export", err)
	}
	var exported estateExportReceipt
	if err = json.Unmarshal(buf.Bytes(), &exported); err != nil {
		t.Fatal(err)
	}
	listed, err := exec.Command("tar", "-xOf", archive, "manifest.json").Output()
	var manifest portability.EstateManifest
	if err != nil || json.Unmarshal(listed, &manifest) != nil {
		t.Fatal("stock tar", err)
	}
	names := map[string]string{}
	for _, m := range manifest.Members {
		if m.Kind == "intake_policy" || m.Kind == "output_policy" || m.Kind == "workflow" {
			if names[m.Kind] != "" {
				t.Fatalf("more than one %s in the estate", m.Kind)
			}
			names[m.Kind] = m.Name
		}
	}
	if names["intake_policy"] == "" || names["output_policy"] == "" || names["workflow"] == "" {
		t.Fatalf("the estate lacks a policy or the workflow: %s", listed)
	}

	// The destination binds only what is its own to decide: the intake
	// version it replaces (none yet) and the account that produces output.
	// No reference names the output policy.
	destinationAdmin, err := db.Identity(ctx, destination)
	if err != nil {
		t.Fatal(err)
	}
	value := func(v any) json.RawMessage {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	bindings, err := json.Marshal(estateBindings{Schema: 1, Estate: exported.SHA256, References: map[string]workflow.Reference{}, Members: map[string]map[string]json.RawMessage{
		names["intake_policy"]: {"expected_version": value(0)},
		names["output_policy"]: {"producer_id": value(destinationAdmin.Actor)},
	}})
	if err != nil {
		t.Fatal(err)
	}
	bindingsFile := filepath.Join(dir, "bindings.json")
	if err = os.WriteFile(bindingsFile, bindings, 0o600); err != nil {
		t.Fatal(err)
	}
	restore := func() map[string]estateRestoreOutcome {
		t.Helper()
		var buf bytes.Buffer
		if err := runEstateRestore([]string{"-tenant", destination.Tenant, "-partner", destination.Partner, "-token-file", destinationToken, "-dsn-file", runtimeRef,
			"-storage", storage, "-input", archive, "-bindings-file", bindingsFile}, &buf); err != nil {
			t.Fatalf("estate-restore: %v %s", err, buf.Bytes())
		}
		var report estateRestoreReport
		if err := json.Unmarshal(buf.Bytes(), &report); err != nil {
			t.Fatal(err)
		}
		got := map[string]estateRestoreOutcome{}
		for _, o := range report.Members {
			got[o.Name] = o
		}
		return got
	}
	first := restore()
	registeredOutput, restoredFlow := first[names["output_policy"]], first[names["workflow"]]
	if first[names["intake_policy"]].Outcome != "restored" || registeredOutput.Outcome != "restored" || registeredOutput.Destination == nil ||
		registeredOutput.Destination.ID == sourceOutput.ID || restoredFlow.Outcome != "restored" || restoredFlow.Destination == nil {
		t.Fatalf("first restore: %+v", first)
	}
	estateOutput := *registeredOutput.Destination
	cfg, err := flows.Configuration(ctx, destination, restoredFlow.Destination.ID, restoredFlow.Destination.Version)
	var definition workflow.Definition
	if err != nil || cfg.State != "draft" || json.Unmarshal(cfg.Definition, &definition) != nil || definition.Processing == nil || definition.Processing.OutputPolicy != estateOutput {
		t.Fatal("the restored workflow does not point at the output policy the restore registered", err, definition.Processing)
	}
	view, err := control.OutputPolicy(ctx, destination, estateOutput.ID, estateOutput.Version)
	if err != nil || view.Binding == nil || view.Policy == nil || view.Binding.Producer.Actor != destinationAdmin.Actor || view.Policy.Hash != sourceOutput.Hash || view.Policy.State != "output_active" {
		t.Fatal("the restored output policy's producer or rules", err)
	}
	again := restore()
	if again[names["output_policy"]].Outcome != "replayed" || *again[names["output_policy"]].Destination != estateOutput ||
		again[names["workflow"]].Outcome != "replayed" || *again[names["workflow"]].Destination != *restoredFlow.Destination {
		t.Fatalf("a second restore did not replay: %+v", again)
	}

	// Approved in the destination, it works there.
	if _, err = flows.Decide(ctx, destination, cfg.ID, cfg.Version, "estate-processing-destination-approve", "approve", workflow.Decision{Hash: cfg.Hash, Revision: cfg.Revision}); err != nil {
		t.Fatal("destination approval", err)
	}
	destinationBytes, checkedBy := process(destination, *restoredFlow.Destination, "estate-processing-destination")
	if checkedBy != estateOutput.ID {
		t.Fatal("the restored workflow's output was not checked against the estate-registered output policy", checkedBy)
	}
	if !bytes.Equal(sourceBytes, destinationBytes) {
		t.Fatalf("the restored workflow released different bytes: %q, want %q", destinationBytes, sourceBytes)
	}
	t.Logf("estate-restore registered output policy %s (producer %s) and pointed the restored workflow at it with no reference; approved, it held, checked and released %d bytes equal to the source's",
		estateOutput.ID, destinationAdmin.Actor, len(destinationBytes))
}
