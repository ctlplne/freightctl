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
	"testing"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/portability"
	"github.com/ctlplne/freightctl/internal/protectedfs"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/ctlplne/freightctl/internal/workflow"
)

// qualifyEstateRestoreConnections restores the administrator's estate,
// which holds an SFTP connection, a local-folder connection and the
// workflows that use them, into a new tenant. The destination binds its
// own credentials: the same SFTP host key with a fresh client key, and a
// local folder profiled in the destination. Each restored workflow draft
// must name the restored connection in place of the source one, with no
// references in the bindings file, and a second run replays everything.
// Once the destination approves the restored collection workflow, it
// collects a file from the destination's own folder through the restored
// connection.
func qualifyEstateRestoreConnections(t *testing.T, ctx context.Context, service *custody.Service, ownerDSN, runtimeDSN, storage, administrator, hostPub string,
	command func(string, string, ...string) ([]byte, error), requestFile func(any) string) {
	t.Helper()
	dir := privateCLIDirectory(t)
	archive := filepath.Join(dir, "estate.tar")
	raw, err := command(administrator, "estate-export", "--output", archive)
	var exported estateExportReceipt
	if err != nil || json.Unmarshal(raw, &exported) != nil || exported.Kinds["connection"] < 2 || exported.Kinds["workflow"] < 2 {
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
		default:
			t.Fatalf("unexpected connection protocol %q", c.Protocol)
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
	flows := workflow.Service{Custody: service}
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
	if report.Counts["refused"] != 0 || report.Counts["restored"] != len(sources)+workflows || workflows < 2 {
		t.Fatalf("first run counts %v", report.Counts)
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
