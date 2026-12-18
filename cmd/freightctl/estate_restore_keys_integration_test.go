//go:build integration

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/ctlplne/freightctl/internal/checks"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/portability"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/ctlplne/freightctl/internal/workflow"
)

// A source workflow encrypts to a partner's OpenPGP key (from the
// independent GnuPG fixture) before delivering over SFTP. Its estate,
// restored into a fresh tenant with the destination's own SFTP client key
// and expected_version 0 for the key, comes back as a draft whose step names
// the restored connection and the restored key, with no references in the
// bindings file. The restored key holds the same public packets, and a
// second run replays everything. The source's intake policy was revoked, so
// the estate carries none: a restore never revives a stopped policy.
func TestEstateRestoreRebindsEncryptionKeys(t *testing.T) {
	ctx := context.Background()
	adminRef, runtimeRef, pgpDir := os.Getenv("FREIGHTCTL_TEST_ADMIN_FILE"), os.Getenv("FREIGHTCTL_TEST_RUNTIME_FILE"), os.Getenv("FREIGHTCTL_TEST_PGP_DIR")
	if adminRef == "" || runtimeRef == "" || pgpDir == "" {
		t.Fatal("real PostgreSQL references and the independent GnuPG fixture are required")
	}
	raw, err := os.ReadFile(filepath.Join(pgpDir, "manifest.json"))
	var fixture struct {
		Fingerprints map[string]string `json:"fingerprints"`
	}
	if err != nil || json.Unmarshal(raw, &fixture) != nil || fixture.Fingerprints["recipient"] == "" {
		t.Fatal("GnuPG fixture manifest", err)
	}
	public, err := os.ReadFile(filepath.Join(pgpDir, "recipient-public.gpg"))
	if err != nil {
		t.Fatal(err)
	}
	dir := privateCLIDirectory(t)
	storage := filepath.Join(t.TempDir(), "custody")
	disk, err := custody.Open(storage)
	if err != nil {
		t.Fatal(err)
	}
	disk.Close()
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
	source, sourceToken := tenant("source")
	destination, destinationToken := tenant("destination")
	db, err := store.Open(ctx, runtimeRef)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Pool.Close()
	service := &custody.Service{DB: db}
	flows := &workflow.Service{Custody: service}
	policies := &checks.Service{Custody: service}

	// The source: the partner's encryption key, an SFTP connection and an
	// approved workflow that encrypts to the key before delivering.
	registered, err := policies.RegisterPGPKey(ctx, source, "estate-source-key", checks.PGPKeyRequest{Purpose: "encrypt", Fingerprint: fixture.Fingerprints["recipient"], PublicKey: public})
	var sourceKey checks.PGPKeyView
	if err != nil || json.Unmarshal(registered.Resource, &sourceKey) != nil {
		t.Fatal("source key", err)
	}
	host, hostPub, client, clientPub := filepath.Join(dir, "host"), filepath.Join(dir, "host.pub"), filepath.Join(dir, "client"), filepath.Join(dir, "client.pub")
	for _, pair := range [][2]string{{host, hostPub}, {client, clientPub}} {
		if err = secure.GenerateSSHHostIdentity(pair[0], pair[1]); err != nil {
			t.Fatal(err)
		}
	}
	connected, err := flows.RegisterConnection(ctx, source, "estate-source-connection", workflow.ConnectionRequest{Address: "127.0.0.1:9", User: "receiver", Directory: "/inbox",
		HostPublicFile: hostPub, KeyFile: client, KeyPublicFile: clientPub})
	var connection workflow.ConnectionView
	if err != nil || json.Unmarshal(connected.Resource, &connection) != nil {
		t.Fatal("source connection", err)
	}
	connectionRef := workflow.Reference{ID: connection.ID, Version: connection.Version, Hash: connection.Hash}
	keyRef := workflow.Reference{ID: sourceKey.ID, Version: sourceKey.Version, Hash: sourceKey.Hash}
	definition := workflow.Definition{Schema: 1, Name: "Encrypted settlement", Steps: []workflow.Step{{ID: "send", Kind: "sftp.deliver", Connection: connectionRef,
		Filename: "settlement.pgp", Encryption: &store.EncryptionPolicy{Key: store.PGPReference(keyRef), Profile: secure.PGPEncryptMDC}}}}
	drafted, err := flows.Draft(ctx, source, "estate-source-draft", workflow.DraftRequest{Definition: definition})
	var cfg store.Configuration
	if err != nil || json.Unmarshal(drafted.Resource, &cfg) != nil {
		t.Fatal("source draft", err)
	}
	if _, err = flows.Decide(ctx, source, cfg.ID, cfg.Version, "estate-source-approve", "approve", workflow.Decision{Hash: cfg.Hash, Revision: 1}); err != nil {
		t.Fatal("source approval", err)
	}

	csv, err := checks.Normalize(checks.Policy{Schema: 1, Kind: "csv", Columns: []checks.Column{{Name: "account", Type: "text", Required: true, MaxBytes: 32}},
		MaxBytes: 8192, MaxRows: 4, MaxRecordBytes: 1024, TimeoutSeconds: 2})
	if err != nil {
		t.Fatal(err)
	}
	intake, err := policies.Register(ctx, source, "estate-source-intake", checks.PolicyRequest{Definition: csv})
	var stopped store.Configuration
	if err != nil || json.Unmarshal(intake.Resource, &stopped) != nil {
		t.Fatal("source intake policy", err)
	}
	if _, err = policies.Revoke(ctx, source, "estate-source-intake-revoke", checks.PolicyDecision{Hash: stopped.Hash, Version: stopped.Version, Revision: stopped.Revision}); err != nil {
		t.Fatal("source intake revocation", err)
	}

	archive := filepath.Join(dir, "estate.tar")
	var out bytes.Buffer
	if err = runEstateExport(ctx, runtimeRef, sourceToken, source.Tenant, source.Partner, archive, &out); err != nil {
		t.Fatal("estate export", err)
	}
	var exported estateExportReceipt
	if json.Unmarshal(out.Bytes(), &exported) != nil || exported.Kinds["pgp_key"] != 1 || exported.Kinds["connection"] != 1 || exported.Kinds["workflow"] != 1 ||
		exported.Kinds["intake_policy"] != 0 {
		t.Fatalf("estate export %s", out.Bytes())
	}
	listing, err := exec.Command("tar", "-xOf", archive, "manifest.json").Output()
	var manifest portability.EstateManifest
	if err != nil || json.Unmarshal(listing, &manifest) != nil {
		t.Fatal(err)
	}
	// A workspace that never had an intake policy exports cleanly too: the
	// still-empty destination holds only its administrator.
	var empty bytes.Buffer
	if err = runEstateExport(ctx, runtimeRef, destinationToken, destination.Tenant, destination.Partner, filepath.Join(dir, "empty.tar"), &empty); err != nil {
		t.Fatal("an empty workspace's estate export", err)
	}
	var emptyReceipt estateExportReceipt
	if json.Unmarshal(empty.Bytes(), &emptyReceipt) != nil || emptyReceipt.Members != 1 || emptyReceipt.Kinds["account"] != 1 {
		t.Fatalf("empty estate %s", empty.Bytes())
	}
	newClient, newClientPub := filepath.Join(dir, "destination-client"), filepath.Join(dir, "destination-client.pub")
	if err = secure.GenerateSSHHostIdentity(newClient, newClientPub); err != nil {
		t.Fatal(err)
	}
	value := func(v any) json.RawMessage {
		b, _ := json.Marshal(v)
		return b
	}
	bindings := estateBindings{Schema: 1, Estate: exported.SHA256, Members: map[string]map[string]json.RawMessage{}}
	var keyName, connectionName, workflowName string
	for _, m := range manifest.Members {
		switch m.Kind {
		case "pgp_key":
			keyName = m.Name
			bindings.Members[m.Name] = map[string]json.RawMessage{"expected_version": value(0)}
		case "connection":
			connectionName = m.Name
			bindings.Members[m.Name] = map[string]json.RawMessage{"host_public_file": value(hostPub), "key_file": value(newClient), "key_public_file": value(newClientPub)}
		case "workflow":
			workflowName = m.Name
		}
	}
	data, _ := json.Marshal(bindings)
	bindingsFile := filepath.Join(dir, "bindings.json")
	if err = os.WriteFile(bindingsFile, data, 0o600); err != nil {
		t.Fatal(err)
	}
	restore := func() map[string]estateRestoreOutcome {
		t.Helper()
		var buf bytes.Buffer
		err := runEstateRestore([]string{"-dsn-file", runtimeRef, "-token-file", destinationToken, "-tenant", destination.Tenant, "-partner", destination.Partner,
			"-storage", storage, "-input", archive, "-bindings-file", bindingsFile}, &buf)
		var report estateRestoreReport
		if err != nil || json.Unmarshal(buf.Bytes(), &report) != nil {
			t.Fatalf("estate restore: %v %s", err, buf.Bytes())
		}
		outcomes := map[string]estateRestoreOutcome{}
		for _, o := range report.Members {
			outcomes[o.Name] = o
		}
		return outcomes
	}
	first := restore()
	key, conn, flow := first[keyName], first[connectionName], first[workflowName]
	if key.Outcome != "restored" || conn.Outcome != "restored" || flow.Outcome != "restored" || key.Destination == nil || conn.Destination == nil || flow.Destination == nil ||
		key.Destination.ID == keyRef.ID {
		t.Fatalf("first run: key %+v, connection %+v, workflow %+v", key, conn, flow)
	}
	restoredKey, err := policies.PGPKey(ctx, destination, key.Destination.ID, key.Destination.Version)
	if err != nil || restoredKey.Fingerprint != sourceKey.Fingerprint || restoredKey.Purpose != "encrypt" || restoredKey.State != "active" {
		t.Fatal("the restored key is not the partner's key", err)
	}
	stored, err := flows.Configuration(ctx, destination, flow.Destination.ID, flow.Destination.Version)
	var rebound workflow.Definition
	if err != nil || stored.State != "draft" || stored.ApprovalAuthority != 0 || json.Unmarshal(stored.Definition, &rebound) != nil || len(rebound.Steps) != 1 {
		t.Fatal("the restored workflow is not a destination draft", err)
	}
	step := rebound.Steps[0]
	if step.Connection != *conn.Destination || step.Encryption == nil || workflow.Reference(step.Encryption.Key) != *key.Destination || step.Encryption.Profile != secure.PGPEncryptMDC {
		t.Fatalf("the restored step delivers through %+v encrypting to %+v", step.Connection, step.Encryption)
	}
	again := restore()
	for name, o := range first {
		if o.Outcome != "restored" {
			continue
		}
		if again[name].Outcome != "replayed" || *again[name].Destination != *o.Destination {
			t.Fatalf("%s was not replayed: %+v", name, again[name])
		}
	}
	t.Logf("estate restore rebound an encrypted SFTP workflow to the restored connection and OpenPGP key %s with no references; second run replayed %d members", restoredKey.Fingerprint, len(again))
}
