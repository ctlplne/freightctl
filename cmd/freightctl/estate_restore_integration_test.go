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
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/ctlplne/freightctl/internal/checks"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/portability"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/ctlplne/freightctl/internal/workflow"
)

// qualifyEstateRestore moves the source account's whole estate into the
// destination workspace with estate-restore, the restore exercise for an
// estate export. Bindings are written from the archive with stock tar,
// as an operator would. Wrong bindings or a changed archive are refused
// before anything is made. The first run makes a new account and a
// rebound processing workflow draft and leaves the schedules waiting for
// its approval; a rerun replays; once approved, the restored workflow
// processes a destination input end to end (output held, checked against
// the destination's active output policy, released separately) to the
// source's exact output bytes; after approval the schedules come back as
// drafts on the restored workflow; a last run makes nothing new.
func qualifyEstateRestore(t *testing.T, ctx context.Context, service *custody.Service, source, destination store.Scope, destinationOutput workflow.Reference,
	inputFile, originalOutput string, destinationFlags []string, command func(string, ...string) ([]byte, error), requestFile func(any) string) {
	t.Helper()
	dir := privateCLIDirectory(t)
	archive := filepath.Join(dir, "estate.tar")
	raw, err := command("estate-export", "--output", archive)
	var exported estateExportReceipt
	if err != nil || json.Unmarshal(raw, &exported) != nil {
		t.Fatal("source estate export", err)
	}
	extract := func(name string) []byte {
		t.Helper()
		out, err := exec.Command("tar", "-xOf", archive, name).Output()
		if err != nil {
			t.Fatal(name, err)
		}
		return out
	}
	var manifest portability.EstateManifest
	if err = json.Unmarshal(extract("manifest.json"), &manifest); err != nil {
		t.Fatal(err)
	}
	var account string
	workflows := map[workflow.Reference]string{}
	portable := map[string]workflow.PortableWorkflow{}
	schedules := map[string]workflow.PortableSchedule{}
	var firstSchedule string
	for _, m := range manifest.Members {
		switch m.Kind {
		case "account":
			if account == "" {
				account = m.Name
			}
		case "workflow":
			var w workflow.PortableWorkflow
			if err = json.Unmarshal(extract(m.Name), &w); err != nil {
				t.Fatal(err)
			}
			workflows[w.Source], portable[m.Name] = m.Name, w
		case "schedule":
			var s workflow.PortableSchedule
			if err = json.Unmarshal(extract(m.Name), &s); err != nil {
				t.Fatal(err)
			}
			schedules[m.Name] = s
			if firstSchedule == "" {
				firstSchedule = m.Name
			}
		}
	}
	// The processing workflow the source's schedules run, and every
	// schedule of it.
	processingName := workflows[schedules[firstSchedule].Selection.Workflow]
	processing := portable[processingName]
	scheduled := []string{}
	for name, s := range schedules {
		if s.Selection.Workflow == processing.Source {
			scheduled = append(scheduled, name)
		}
	}
	if processing.Draft.Definition.Processing == nil {
		t.Fatal("the scheduled source workflow is not a processing workflow")
	}
	if account == "" || processingName == "" || len(scheduled) == 0 {
		t.Fatal("the source estate lacks an account, a processing workflow or a schedule of it")
	}
	newToken := filepath.Join(dir, "restored.token")
	if err = secure.WriteToken(newToken); err != nil {
		t.Fatal(err)
	}
	newAccount := secure.NewID()
	value := func(v any) json.RawMessage {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	bindingsFor := func(estate string, extra map[string]json.RawMessage) string {
		t.Helper()
		member := map[string]json.RawMessage{"account_id": value(newAccount), "policy.namespace_root": value("/"),
			"policy.permissions": value([]string{"list", "read"}), "--new-token-file": value(newToken)}
		for k, v := range extra {
			member[k] = v
		}
		b := estateBindings{Schema: 1, Estate: estate, Members: map[string]map[string]json.RawMessage{account: member},
			References: map[string]workflow.Reference{processing.Draft.Definition.Processing.OutputPolicy.ID: destinationOutput}}
		data, err := json.Marshal(b)
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, "bindings-"+secure.NewID()+".json")
		if err = os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	good := bindingsFor(exported.SHA256, nil)
	restore := func(bindings, input string) (map[string]estateRestoreOutcome, estateRestoreReport, error) {
		raw, err := command("estate-restore", append(append([]string{}, destinationFlags...), "-input", input, "-bindings-file", bindings)...)
		var report estateRestoreReport
		outcomes := map[string]estateRestoreOutcome{}
		if err == nil {
			err = json.Unmarshal(raw, &report)
		}
		for _, o := range report.Members {
			outcomes[o.Name] = o
		}
		return outcomes, report, err
	}

	// Refused before anything is made: bindings for another archive, a
	// binding the export did not ask for, and a changed archive.
	if _, _, err = restore(bindingsFor(strings.Repeat("0", 64), nil), archive); err == nil || !strings.Contains(err.Error(), "another estate archive") {
		t.Fatal("bindings for another archive were used", err)
	}
	if _, _, err = restore(bindingsFor(exported.SHA256, map[string]json.RawMessage{"policy.label": value("Administrator")}), archive); err == nil ||
		!strings.Contains(err.Error(), "not a binding") {
		t.Fatal("a binding the export did not ask for was used", err)
	}
	data, err := os.ReadFile(archive)
	if err != nil {
		t.Fatal(err)
	}
	member := extract(processingName)
	changed := bytes.Clone(data)
	changed[bytes.Index(changed, member)+len(member)/2] ^= 1
	tampered := filepath.Join(dir, "tampered.tar")
	if err = os.WriteFile(tampered, changed, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err = restore(good, tampered); err == nil {
		t.Fatal("a changed estate archive was restored")
	}

	// The first run makes the account and the rebound workflow draft. Had
	// a refused attempt made anything, these would be replays.
	first, report, err := restore(good, archive)
	if err != nil || report.Counts["refused"] != 0 || report.Estate != exported.SHA256 {
		t.Fatalf("first restore: %v %+v", err, report.Counts)
	}
	firstCounts := report.Counts
	if o := first[account]; o.Outcome != "restored" || o.AccountID != newAccount {
		t.Fatalf("account outcome %+v", o)
	}
	restored := first[processingName]
	if restored.Outcome != "restored" || restored.Destination == nil || restored.Destination.ID == processing.Source.ID {
		t.Fatalf("workflow outcome %+v", restored)
	}
	for _, name := range scheduled {
		if o := first[name]; o.Outcome != "waiting" || !strings.Contains(o.Detail, "approve workflow "+restored.Destination.ID) {
			t.Fatalf("schedule %s before approval: %+v", name, o)
		}
	}
	for name, o := range first {
		if name != account && o.Kind == "account" && o.Outcome != "unbound" {
			t.Fatalf("an account without bindings was restored: %+v", o)
		}
	}
	flows := workflow.Service{Custody: service}
	cfg, err := flows.Configuration(ctx, destination, restored.Destination.ID, restored.Destination.Version)
	var definition workflow.Definition
	if err != nil || cfg.State != "draft" || cfg.ApprovalAuthority != 0 || cfg.Hash != restored.Destination.Hash ||
		json.Unmarshal(cfg.Definition, &definition) != nil || definition.Processing == nil || definition.Processing.OutputPolicy != destinationOutput ||
		definition.Processing.Definition.SourcePolicyHash != processing.Draft.Definition.Processing.Definition.SourcePolicyHash {
		t.Fatal("the restored workflow is not a draft bound to the destination output policy", err)
	}
	secret, err := secure.ReadSecret(newToken, 64)
	if err != nil {
		t.Fatal(err)
	}
	newScope := store.Scope{Tenant: destination.Tenant, Partner: destination.Partner, TokenHash: secure.Digest(secret.Bytes)}
	secret.Close()
	who, err := service.DB.Identity(ctx, newScope)
	if err != nil || who.Actor != newAccount {
		t.Fatal("the restored account cannot sign in with its new token", err)
	}
	permissions := slices.Clone(who.Permissions)
	slices.Sort(permissions)
	if !slices.Equal(permissions, []string{"list", "read"}) {
		t.Fatalf("restored account permissions %v", permissions)
	}

	// Again with the same inputs: what was made is replayed, nothing new.
	second, _, err := restore(good, archive)
	if err != nil || second[account].Outcome != "replayed" || second[processingName].Outcome != "replayed" || *second[processingName].Destination != *restored.Destination {
		t.Fatal("a second run did not replay the first", err)
	}

	run := func(name string, args ...string) ([]byte, error) {
		return command(name, append(append([]string{}, destinationFlags...), args...)...)
	}
	if _, err = run("workflow-approve", "--workflow-id", restored.Destination.ID, "--version", strconv.Itoa(restored.Destination.Version),
		"--definition-hash", restored.Destination.Hash, "--expected-revision", "1", "--idempotency-key", "estate-restored-approval"); err != nil {
		t.Fatal("destination approval of the restored workflow", err)
	}
	// The restored workflow has to work: run on a destination input that
	// the destination's intake rules passed, its output is held, checked
	// against the destination's own active output policy and released
	// separately, and the released bytes equal the source's output.
	request := requestFile(workflow.RunRequest{Workflow: *restored.Destination, FileID: inputFile})
	raw, err = run("workflow-run", "--request-file", request, "--idempotency-key", "estate-restored-run")
	var started workflow.Result
	var restoredRun store.WorkflowRun
	if err != nil || json.Unmarshal(raw, &started) != nil || json.Unmarshal(started.Resource, &restoredRun) != nil {
		t.Fatal("run the estate-restored workflow", err)
	}
	raw, err = run("workflow-work", "--run-id", restoredRun.ID, "--idempotency-key", "estate-restored-work")
	var work workflow.WorkResult
	if err != nil || json.Unmarshal(raw, &work) != nil || work.Processing == nil || work.Status == nil || work.Status.ObservedReason != "output_held" ||
		work.Processing.FileID == originalOutput {
		t.Fatalf("the estate-restored workflow did not hold a new output: %v %s", err, raw)
	}
	if _, _, err = service.Download(ctx, destination, work.Processing.FileID); !errors.Is(err, store.ErrState) {
		t.Fatal("the restored workflow's output was readable before its release", err)
	}
	control := &checks.Service{Custody: service}
	if _, err = control.Run(ctx, destination, work.Processing.FileID, "estate-restored-output-check"); err != nil {
		t.Fatal("output checks of the restored workflow", err)
	}
	view, err := control.Get(ctx, destination, work.Processing.FileID)
	var binding store.CheckBinding
	if err != nil || view.Check == nil || view.Check.PolicyID != destinationOutput.ID || view.Check.PolicyHash != destinationOutput.Hash || view.Check.State != "passed" ||
		json.Unmarshal(view.Check.Binding, &binding) != nil {
		t.Fatal("the restored workflow's output was not checked against the destination's output policy", err)
	}
	if _, err = control.Release(ctx, destination, work.Processing.FileID, "estate-restored-output-release",
		checks.ReleaseDecision{SHA256: binding.File.SHA256, PolicyHash: view.Check.PolicyHash, ReportHash: view.Check.ReportHash, Revision: view.Check.Revision}); err != nil {
		t.Fatal("separate release of the restored workflow's output", err)
	}
	read := func(scope store.Scope, file string) []byte {
		t.Helper()
		_, reader, err := service.Download(ctx, scope, file)
		if err != nil {
			t.Fatal(err)
		}
		defer reader.Close()
		content, err := io.ReadAll(io.LimitReader(reader, 1024))
		if err != nil || len(content) == 0 || len(content) >= 1024 {
			t.Fatal("unexpected output size", err)
		}
		return content
	}
	if expected, actual := read(source, originalOutput), read(destination, work.Processing.FileID); !bytes.Equal(expected, actual) {
		t.Fatal("the estate-restored workflow released different bytes from the source's output")
	}
	if _, err = run("workflow-refresh", "--run-id", restoredRun.ID, "--idempotency-key", "estate-restored-refresh"); err != nil {
		t.Fatal(err)
	}
	raw, err = run("workflow-run-status", "--run-id", restoredRun.ID)
	var finished workflow.RunView
	if err != nil || json.Unmarshal(raw, &finished) != nil || finished.ObservedState != "succeeded" || finished.ObservedReason != "transformed_output_released" {
		t.Fatalf("the estate-restored run did not finish released: %v %s", err, raw)
	}
	t.Logf("the estate-restored processing workflow held, checked (destination output policy %s) and released output %s, byte-equal to the source's",
		destinationOutput.ID, binding.File.SHA256)
	// Each schedule keeps its recorded directory; one the destination lacks
	// waits until it is made.
	missing := map[string]bool{}
	for _, name := range scheduled {
		directory := schedules[name].Selection.Source.Directory
		if _, err := service.StatPath(ctx, destination, directory); err != nil {
			missing[directory] = true
		}
	}
	third, _, err := restore(good, archive)
	if err != nil {
		t.Fatal(err)
	}
	if len(missing) > 0 {
		for _, name := range scheduled {
			directory := schedules[name].Selection.Source.Directory
			if o := third[name]; missing[directory] && (o.Outcome != "waiting" || !strings.Contains(o.Detail, "create directory "+directory)) {
				t.Fatalf("schedule %s with no destination directory: %+v", name, o)
			}
		}
		for directory := range missing {
			if _, err = run("namespace", "--request-file", requestFile(store.PathCommand{Operation: "mkdir", Path: directory}),
				"--idempotency-key", "estate-directory-"+secure.NewID()); err != nil {
				t.Fatal(err)
			}
		}
		if third, _, err = restore(good, archive); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range scheduled {
		o := third[name]
		if o.Outcome != "restored" || o.Destination == nil || o.Destination.ID == schedules[name].Source.ID {
			t.Fatalf("schedule %s after approval: %+v", name, o)
		}
		view, err := flows.ScheduleStatus(ctx, destination, o.Destination.ID, o.Destination.Version)
		var stored workflow.ScheduleDefinition
		if err != nil || view.Schedule.State != "draft" || view.Schedule.ApprovalAuthority != 0 || json.Unmarshal(view.Schedule.Definition, &stored) != nil ||
			stored.Workflow != *restored.Destination || stored.Source.Directory != schedules[name].Selection.Source.Directory {
			t.Fatalf("restored schedule %s is not a draft of the restored workflow: %v", name, err)
		}
	}
	last, report, err := restore(good, archive)
	if err != nil || report.Counts["restored"] != 0 || last[account].Outcome != "replayed" {
		t.Fatalf("a last run made something new: %v %+v", err, report.Counts)
	}
	for _, name := range scheduled {
		if last[name].Outcome != "replayed" || *last[name].Destination != *third[name].Destination {
			t.Fatalf("schedule %s was not replayed: %+v", name, last[name])
		}
	}
	t.Logf("estate restore: %d members; first run %v; schedules restored after approval: %d (%d recorded directories made first); last run %v",
		len(report.Members), firstCounts, len(scheduled), len(missing), report.Counts)
}
