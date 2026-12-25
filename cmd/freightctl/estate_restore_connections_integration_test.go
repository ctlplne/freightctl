//go:build integration

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/ctlplne/freightctl/internal/checks"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/delivery"
	"github.com/ctlplne/freightctl/internal/portability"
	"github.com/ctlplne/freightctl/internal/protectedfs"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/ctlplne/freightctl/internal/workflow"
)

// qualifyEstateRestoreConnections restores the administrator's estate,
// which holds an SFTP connection, a local-folder connection, one that sends to
// S3 and the workflows that use them, into a new tenant. The destination binds
// its own credentials: the same SFTP host key with a fresh client key, a local
// folder profiled in the destination, and its own files for S3. Each restored workflow draft
// must name the restored connection in place of the source one, with no
// references in the bindings file, and a second run replays everything.
// Once the destination approves the restored collection workflow, it
// collects a file from the destination's own folder through the restored
// connection. The source's intake policy and an output policy come back
// too, with the same rules, once the destination binds the intake version
// it replaces and the output policy's producer.
func qualifyEstateRestoreConnections(t *testing.T, ctx context.Context, service *custody.Service, source store.Scope, ownerDSN, runtimeDSN, storage, administrator, hostPub string,
	command func(string, string, ...string) ([]byte, error), requestFile func(any) string) {
	t.Helper()
	dir := privateCLIDirectory(t)
	// An output policy in the source, so the estate carries one.
	sourceIdentity, err := service.DB.Identity(ctx, source)
	if err != nil {
		t.Fatal(err)
	}
	csv, err := checks.Normalize(checks.Policy{Schema: 1, Kind: "csv", Columns: []checks.Column{{Name: "account", Type: "text", Required: true, MaxBytes: 32}},
		MaxBytes: 8192, MaxRows: 4, MaxRecordBytes: 1024, TimeoutSeconds: 2})
	if err != nil {
		t.Fatal(err)
	}
	policies := &checks.Service{Custody: service}
	if _, err = policies.RegisterOutputPolicy(ctx, source, "estate-source-output-policy", checks.OutputPolicyRequest{Producer: sourceIdentity.Actor, Definition: csv}); err != nil {
		t.Fatal("source output policy", err)
	}
	// A connection that sends over another protocol than SFTP and FTPS, and a
	// workflow over it.
	flows := workflow.Service{Custody: service}
	pin := strings.Repeat("a", 64)
	bucket := secure.S3Destination{Address: "s3.partner.example:443", ServerName: "s3.partner.example", CAFile: "/source/ca.pem", CASHA256: pin, Region: "eu-central-1", Bucket: "partner-inbound", AccessKeyID: "AKIAEXAMPLE", SecretFile: "/source/s3.secret", SecretSHA256: strings.Repeat("b", 64)}
	registered, err := flows.RegisterConnection(ctx, source, "estate-source-s3", workflow.ConnectionRequest{Send: &delivery.Receiver{S3: &delivery.S3Definition{Prefix: "acme/invoices", Destination: bucket,
		ReceiverContract: store.S3ReceiverContract{Schema: 1, DocumentSHA256: pin, Visibility: "complete-multipart-upload", Overwrite: "if-none-match", Duplicates: "key-names-delivery-id", Receipt: "metadata-and-full-readback"}}}})
	if err != nil {
		t.Fatal("source S3 connection", err)
	}
	var sending workflow.ConnectionView
	if err = json.Unmarshal(registered.Resource, &sending); err != nil {
		t.Fatal(err)
	}
	if _, err = flows.Draft(ctx, source, "estate-source-s3-workflow", workflow.DraftRequest{Definition: workflow.Definition{Schema: 1, Name: "Estate to S3", Steps: []workflow.Step{
		{ID: "send", Kind: "s3.deliver", Connection: workflow.Reference{ID: sending.ID, Version: sending.Version, Hash: sending.Hash}, Filename: "invoices.csv"}}}}); err != nil {
		t.Fatal("source workflow over S3", err)
	}
	archive := filepath.Join(dir, "estate.tar")
	raw, err := command(administrator, "estate-export", "--output", archive)
	var exported estateExportReceipt
	if err != nil || json.Unmarshal(raw, &exported) != nil || exported.Kinds["connection"] < 3 || exported.Kinds["workflow"] < 3 ||
		exported.Kinds["intake_policy"] != 1 || exported.Kinds["output_policy"] != 1 {
		t.Fatalf("source estate export: %v %s", err, raw)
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

	destination := store.Scope{Tenant: secure.NewID(), Partner: secure.NewID()}
	destinationToken := filepath.Join(t.TempDir(), "destination.token")
	if err = secure.WriteToken(destinationToken); err != nil {
		t.Fatal(err)
	}
	if err = store.Provision(ctx, ownerDSN, destination.Tenant, destination.Partner, destinationToken); err != nil {
		t.Fatal(err)
	}
	secret, err := secure.ReadSecret(destinationToken, 64)
	if err != nil {
		t.Fatal(err)
	}
	destination.TokenHash = secure.Digest(secret.Bytes)
	secret.Close()
	inDestination := []string{"-tenant", destination.Tenant, "-partner", destination.Partner}

	value := func(v any) json.RawMessage {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	bindings := estateBindings{Schema: 1, Estate: exported.SHA256, Members: map[string]map[string]json.RawMessage{}, References: map[string]workflow.Reference{}}
	var localFolder string
	sources := map[string]workflow.PortableConnection{}
	for i, m := range manifest.Members {
		if m.Kind != "connection" {
			continue
		}
		var c workflow.PortableConnection
		if err = json.Unmarshal(extract(m.Name), &c); err != nil {
			t.Fatal(err)
		}
		sources[m.Name] = c
		switch c.Protocol {
		case "sftp":
			// The same receiver, so the same host key; a fresh client key
			// that belongs to the destination alone.
			key, keyPub := filepath.Join(dir, "client-"+strconv.Itoa(i)), filepath.Join(dir, "client-"+strconv.Itoa(i)+".pub")
			if err = secure.GenerateSSHHostIdentity(key, keyPub); err != nil {
				t.Fatal(err)
			}
			bindings.Members[m.Name] = map[string]json.RawMessage{"host_public_file": value(hostPub), "key_file": value(key), "key_public_file": value(keyPub)}
		case "local":
			folder := filepath.Join(t.TempDir(), "DESTINATION_PRODUCER")
			localFolder = folder
			configuration := filepath.Join(t.TempDir(), "configuration")
			for _, p := range []string{folder, configuration} {
				if err = protectedfs.EnsureDirectory(p); err != nil {
					t.Fatal(err)
				}
			}
			output := filepath.Join(configuration, "source.json")
			raw, err := command(destinationToken, "connection-local-profile", append(inDestination, "--local-source-directory", folder, "--output", output)...)
			var profile localSourceProfileReceipt
			if err != nil || json.Unmarshal(raw, &profile) != nil {
				t.Fatal("destination local profile", err)
			}
			bindings.Members[m.Name] = map[string]json.RawMessage{"local.root_reference": value(output),
				"local.configuration_sha256": value(profile.ConfigurationHash), "local.root_fingerprint": value(profile.RootFingerprint)}
		case "s3":
			body := extract(m.Name)
			if bytes.Contains(body, []byte("/source/")) || bytes.Contains(body, []byte(bucket.SecretSHA256)) {
				t.Fatalf("the estate gives the source's credentials away: %s", body)
			}
			bindings.Members[m.Name] = map[string]json.RawMessage{"send.s3.destination.ca_reference": value("/destination/ca.pem"),
				"send.s3.destination.secret_key_reference": value("/destination/s3.secret"), "send.s3.destination.secret_key_sha256": value(strings.Repeat("c", 64))}
		default:
			t.Fatalf("unexpected connection protocol %q", c.Protocol)
		}
	}
	// The destination has no intake policy yet (version 0), and its own
	// administrator produces the output policy's records.
	destinationIdentity, err := service.DB.Identity(ctx, destination)
	if err != nil {
		t.Fatal(err)
	}
	var intakeSource, outputSource workflow.Reference
	var intakeName, outputName string
	for _, m := range manifest.Members {
		switch m.Kind {
		case "intake_policy":
			var p checks.PortableIntakePolicy
			if err = json.Unmarshal(extract(m.Name), &p); err != nil {
				t.Fatal(err)
			}
			intakeSource, intakeName = p.Source, m.Name
			bindings.Members[m.Name] = map[string]json.RawMessage{"expected_version": value(0)}
		case "output_policy":
			var p checks.PortableOutputPolicy
			if err = json.Unmarshal(extract(m.Name), &p); err != nil {
				t.Fatal(err)
			}
			outputSource, outputName = p.Source, m.Name
			bindings.Members[m.Name] = map[string]json.RawMessage{"producer_id": value(destinationIdentity.Actor)}
		}
	}
	data, err := json.Marshal(bindings)
	if err != nil {
		t.Fatal(err)
	}
	bindingsFile := filepath.Join(dir, "bindings.json")
	if err = os.WriteFile(bindingsFile, data, 0o600); err != nil {
		t.Fatal(err)
	}
	restore := func() (map[string]estateRestoreOutcome, estateRestoreReport) {
		t.Helper()
		var out bytes.Buffer
		err := runEstateRestore([]string{"-dsn-file", runtimeDSN, "-token-file", destinationToken, "-tenant", destination.Tenant, "-partner", destination.Partner,
			"-storage", storage, "-max-file-bytes", "1048576", "-input", archive, "-bindings-file", bindingsFile}, &out)
		var report estateRestoreReport
		if err != nil || json.Unmarshal(out.Bytes(), &report) != nil {
			t.Fatalf("estate restore: %v %s", err, out.Bytes())
		}
		outcomes := map[string]estateRestoreOutcome{}
		for _, o := range report.Members {
			outcomes[o.Name] = o
		}
		return outcomes, report
	}
	first, report := restore()
	restored := map[workflow.Reference]workflow.Reference{}
	for name, source := range sources {
		o := first[name]
		if o.Outcome != "restored" || o.Destination == nil || o.Destination.ID == source.Source.ID {
			t.Fatalf("connection %s: %+v", name, o)
		}
		restored[source.Source] = *o.Destination
		page, err := flows.CollectionConnections(ctx, destination, "", 100)
		if err != nil {
			t.Fatal(err)
		}
		var view *workflow.ConnectionView
		for i := range page.Connections {
			if page.Connections[i].ID == o.Destination.ID {
				view = &page.Connections[i]
			}
		}
		if view == nil || view.Hash != o.Destination.Hash {
			t.Fatalf("restored connection %s is not active in the destination", name)
		}
		if source.Protocol == "sftp" && (view.HostFingerprint != source.SourceSSHHostPin || view.KeyFingerprint == source.SourceSSHClientPin || view.Address != source.Registration.Address) {
			t.Fatalf("restored SFTP connection trusts %s with client %s, source pinned %s with %s", view.HostFingerprint, view.KeyFingerprint, source.SourceSSHHostPin, source.SourceSSHClientPin)
		}
		if source.Protocol == "s3" && (view.Send == nil || view.Send.S3 == nil || view.Send.S3.Bucket != bucket.Bucket || view.Send.S3.SecretReferenceHash != secure.Digest([]byte("/destination/s3.secret")) || view.Address != bucket.Address) {
			t.Fatalf("restored S3 connection %+v", view.Send)
		}
		if source.Protocol == "local" && (view.Local == nil || !view.Local.ReadOnly) {
			t.Fatalf("restored local connection %+v", view.Local)
		}
	}
	workflows := 0
	var collector *workflow.Reference
	var collectorSource *workflow.CollectionSource
	for _, m := range manifest.Members {
		if m.Kind != "workflow" {
			continue
		}
		var source workflow.PortableWorkflow
		if err = json.Unmarshal(extract(m.Name), &source); err != nil {
			t.Fatal(err)
		}
		o := first[m.Name]
		if o.Outcome != "restored" || o.Destination == nil {
			t.Fatalf("workflow %s: %+v", m.Name, o)
		}
		cfg, err := flows.Configuration(ctx, destination, o.Destination.ID, o.Destination.Version)
		var definition workflow.Definition
		if err != nil || cfg.State != "draft" || cfg.ApprovalAuthority != 0 || json.Unmarshal(cfg.Definition, &definition) != nil {
			t.Fatal("restored workflow is not a destination draft", err)
		}
		want := source.Draft.Definition
		if want.Source != nil && (definition.Source == nil || definition.Source.Connection != restored[want.Source.Connection]) {
			t.Fatalf("workflow %s collects from %+v, want the restored connection", m.Name, definition.Source)
		}
		for i, step := range want.Steps {
			if step.Connection.ID != "" && definition.Steps[i].Connection != restored[step.Connection] {
				t.Fatalf("workflow %s step %s delivers to %+v, want the restored connection", m.Name, step.ID, definition.Steps[i].Connection)
			}
		}
		if want.Source != nil && want.Source.Kind == "local.collect" {
			collector, collectorSource = o.Destination, definition.Source
		}
		workflows++
	}
	if report.Counts["refused"] != 0 || report.Counts["restored"] != len(sources)+workflows+2 || workflows < 3 {
		t.Fatalf("first run counts %v", report.Counts)
	}
	// The policies came back with the source's exact rules: the same
	// definition hash, the intake policy now current in the destination and
	// the output policy bound to the destination's producer.
	if o := first[intakeName]; o.Outcome != "restored" || o.Destination == nil || o.Destination.Hash != intakeSource.Hash {
		t.Fatalf("intake policy: %+v", o)
	}
	current, err := policies.Policy(ctx, destination)
	if err != nil || current.Hash != intakeSource.Hash || current.State != "active" {
		t.Fatal("the destination's current intake policy is not the restored one", err)
	}
	o := first[outputName]
	if o.Outcome != "restored" || o.Destination == nil || o.Destination.Hash != outputSource.Hash || o.Destination.ID == outputSource.ID {
		t.Fatalf("output policy: %+v", o)
	}
	policyView, err := policies.OutputPolicy(ctx, destination, o.Destination.ID, o.Destination.Version)
	if err != nil || policyView.Policy.State != "output_active" || policyView.Binding == nil || policyView.Binding.Producer.Actor != destinationIdentity.Actor {
		t.Fatal("the restored output policy is not bound to the destination's producer", err)
	}
	again, report := restore()
	for name, o := range first {
		if o.Outcome == "restored" && (again[name].Outcome != "replayed" || *again[name].Destination != *o.Destination) {
			t.Fatalf("%s was not replayed: %+v", name, again[name])
		}
	}
	if report.Counts["restored"] != 0 {
		t.Fatalf("a second run made something new: %v", report.Counts)
	}
	if collector == nil || localFolder == "" {
		t.Fatal("the estate held no local collection workflow and connection")
	}
	// The restored pair works: approved in the destination, the workflow
	// collects one file from the destination's own folder.
	run := func(name string, args ...string) ([]byte, error) {
		return command(destinationToken, name, append(append([]string{}, inDestination...), args...)...)
	}
	if _, err = run("workflow-approve", "--workflow-id", collector.ID, "--version", strconv.Itoa(collector.Version), "--definition-hash", collector.Hash,
		"--expected-revision", "1", "--idempotency-key", "estate-restored-collector"); err != nil {
		t.Fatal("destination approval of the restored collection workflow", err)
	}
	body, err := os.ReadFile(filepath.Join(os.Getenv("FREIGHTCTL_TEST_XLSX_DIR"), "shared.xlsx"))
	if err != nil || int64(len(body)) != collectorSource.MaxFile {
		t.Fatal("the stock XLSX the source workflow was sized for", err)
	}
	manifestBytes, err := json.Marshal(workflow.CollectionManifest{Schema: 1, Batch: secure.NewID(), Files: []workflow.CollectionFile{{Name: "one.xlsx", Size: int64(len(body)), SHA256: secure.Digest(body)}}})
	if err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string][]byte{"one.xlsx": body, collectorSource.Manifest: manifestBytes} {
		f, err := protectedfs.CreateExclusive(filepath.Join(localFolder, name))
		if err != nil {
			t.Fatal(err)
		}
		if _, err = f.Write(content); err == nil {
			err = f.Sync()
		}
		if e := f.Close(); err == nil {
			err = e
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	identity, err := service.DB.Identity(ctx, destination)
	if err != nil {
		t.Fatal(err)
	}
	selection := workflow.CollectionSelection{Workflow: *collector, Timeout: 120, Authority: identity.AuthorityRevision}
	raw, err = run("workflow-collection-preview", "--request-file", requestFile(selection))
	var preview workflow.CollectionPreview
	if err != nil || json.Unmarshal(raw, &preview) != nil || preview.Definition.Connection.Local == nil {
		t.Fatal("collection preview through the restored connection", err)
	}
	raw, err = run("workflow-collection-start", "--request-file", requestFile(workflow.CollectionStartRequest{Selection: selection, Hash: preview.Hash}), "--idempotency-key", "estate-restored-collect")
	var result workflow.Result
	var action workflow.CollectionAction
	if err != nil || json.Unmarshal(raw, &result) != nil || json.Unmarshal(result.Resource, &action) != nil {
		t.Fatal("collection start", err)
	}
	if _, err = run("workflow-collection-work", "--collection-id", action.ID, "--request-file", requestFile(workflow.CollectionWorkRequest{Hash: preview.Hash}),
		"--idempotency-key", "estate-restored-collect-work"); err != nil {
		t.Fatal("collection work", err)
	}
	raw, err = run("workflow-collection-status", "--collection-id", action.ID)
	var view workflow.CollectionView
	if err != nil || json.Unmarshal(raw, &view) != nil || !view.Job.Captured || len(view.Inputs) != 1 || view.Inputs[0].FileID == nil ||
		view.Inputs[0].SHA256 != secure.Digest(body) || view.Inputs[0].Size != int64(len(body)) {
		t.Fatal("the restored connection did not collect the destination's file", err)
	}
	t.Logf("estate restore with connections: %d connections and %d workflows rebound in a new tenant; second run %v; restored collector captured %d bytes", len(sources), workflows, report.Counts, len(body))
}
