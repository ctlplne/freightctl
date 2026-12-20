//go:build integration

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/partnerconfig"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/ctlplne/freightctl/internal/workflow"
)

// Workflow definitions kept in the partner file (in Git, say) reach the
// workflow through config-plan and config-apply against PostgreSQL: a
// definition that differs from the newest version is planned as a draft
// and applied as exactly that new draft version, which stays unapproved
// until an ordinary approval; afterwards nothing is pending. A reader
// cannot plan a file that names workflows, and a workflow the partner does
// not have is refused rather than created.
func TestPartnerConfigCLIDraftsWorkflowDefinitionsForApproval(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	adminRef, runtimeRef := os.Getenv("FREIGHTCTL_TEST_ADMIN_FILE"), os.Getenv("FREIGHTCTL_TEST_RUNTIME_FILE")
	if adminRef == "" || runtimeRef == "" {
		t.Fatal("real PostgreSQL references required")
	}
	dir := t.TempDir()
	scope := store.Scope{Tenant: secure.NewID(), Partner: secure.NewID()}
	adminToken, readerToken := filepath.Join(dir, "admin"), filepath.Join(dir, "reader")
	for _, p := range []string{adminToken, readerToken} {
		if err := secure.WriteToken(p); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.Provision(ctx, adminRef, scope.Tenant, scope.Partner, adminToken); err != nil {
		t.Fatal(err)
	}
	digest := func(p string) string {
		s, err := secure.ReadSecret(p, 64)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		return secure.Digest(s.Bytes)
	}
	scope.TokenHash = digest(adminToken)
	db, err := store.Open(ctx, runtimeRef)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Pool.Close)
	if _, err = db.ChangeAccount(ctx, scope, "config-workflow-reader", store.AccountCommand{Operation: "create", ID: secure.NewID(), CredentialHash: digest(readerToken),
		Policy: &store.AccountPolicy{Label: "reader", Root: "/", Permissions: []string{"read", "list"}}}); err != nil {
		t.Fatal(err)
	}
	flows := &workflow.Service{Custody: &custody.Service{DB: db, NamespaceMaxEntries: 1000}}
	host, client := filepath.Join(dir, "host"), filepath.Join(dir, "client")
	if err = secure.GenerateSSHHostIdentity(host, host+".pub"); err != nil {
		t.Fatal(err)
	}
	if err = secure.GenerateSSHHostIdentity(client, client+".pub"); err != nil {
		t.Fatal(err)
	}
	registered, err := flows.RegisterConnection(ctx, scope, "config-workflow-connection", workflow.ConnectionRequest{Address: "127.0.0.1:9", User: "receiver", Directory: "/inbox",
		HostPublicFile: host + ".pub", KeyFile: client, KeyPublicFile: client + ".pub"})
	var connection workflow.ConnectionView
	if err != nil || json.Unmarshal(registered.Resource, &connection) != nil {
		t.Fatal("register the receiver connection", err)
	}
	definition := func(filename string) workflow.Definition {
		return workflow.Definition{Schema: 1, Name: "settlement", Steps: []workflow.Step{{ID: "send", Kind: "sftp.deliver",
			Connection: workflow.Reference{ID: connection.ID, Version: connection.Version, Hash: connection.Hash}, Filename: filename}}}
	}
	// The workflow is created once with an ordinary draft and approval.
	drafted, err := flows.Draft(ctx, scope, "config-workflow-v1", workflow.DraftRequest{Definition: definition("first.csv")})
	var v1 store.Configuration
	if err != nil || json.Unmarshal(drafted.Resource, &v1) != nil {
		t.Fatal(err)
	}
	if _, err = flows.Decide(ctx, scope, v1.ID, 1, "config-workflow-v1-approve", "approve", workflow.Decision{Hash: v1.Hash, Revision: v1.Revision}); err != nil {
		t.Fatal(err)
	}
	file := func(name, id string, d workflow.Definition) string {
		t.Helper()
		raw, err := json.Marshal(map[string]any{"schema": partnerconfig.Schema, "workflows": []map[string]any{{"id": id, "definition": d}}})
		if err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(dir, name)
		if err = os.WriteFile(p, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	run := func(token, command, request, reviewed string) (map[string]any, error) {
		t.Helper()
		args := []string{"-tenant", scope.Tenant, "-partner", scope.Partner, "-dsn-file", runtimeRef, "-token-file", token, "-request-file", request}
		if reviewed != "" {
			args = append(args, "-plan-sha256", reviewed)
		}
		var stdout bytes.Buffer
		err := runPartnerConfig(command, args, &stdout, &bytes.Buffer{})
		var out map[string]any
		json.Unmarshal(stdout.Bytes(), &out)
		return out, err
	}
	changed := file("changed.json", v1.ID, definition("changed.csv"))
	_, changedHash, _ := workflow.DefinitionHash(definition("changed.csv"))
	if _, err = run(readerToken, "config-plan", changed, ""); !errors.Is(err, store.ErrForbidden) {
		t.Fatal("a reader planned a file naming workflows", err)
	}
	if _, err = run(adminToken, "config-plan", file("unknown.json", secure.NewID(), definition("first.csv")), ""); !errors.Is(err, partnerconfig.ErrConfig) {
		t.Fatal("a workflow the partner does not have", err)
	}
	plan, err := run(adminToken, "config-plan", changed, "")
	if err != nil || plan["pending"] != float64(1) {
		t.Fatal("plan", err, plan)
	}
	change := plan["changes"].([]any)[0].(map[string]any)
	if change["resource"] != "workflow" || change["key"] != v1.ID || change["action"] != "draft" || change["expected_revision"] != float64(1) ||
		change["to"].(map[string]any)["definition_hash"] != changedHash || change["from"].(map[string]any)["state"] != "approved" {
		t.Fatalf("the workflow change: %v", change)
	}
	applied, err := run(adminToken, "config-apply", changed, plan["plan_sha256"].(string))
	if err != nil || applied["pending_after"] != float64(0) {
		t.Fatal("apply", err, applied)
	}
	v2, err := flows.Newest(ctx, scope, v1.ID)
	if err != nil || v2.Version != 2 || v2.State != "draft" || v2.Hash != changedHash {
		t.Fatalf("the drafted version: %+v %v", v2, err)
	}
	if first, err := flows.Configuration(ctx, scope, v1.ID, 1); err != nil || first.State != "approved" {
		t.Fatalf("version 1 changed: %+v %v", first, err)
	}
	if again, err := run(adminToken, "config-plan", changed, ""); err != nil || again["pending"] != float64(0) {
		t.Fatal("a second plan", err, again)
	}
	// Approving the draft is the ordinary, separate decision.
	if _, err = flows.Decide(ctx, scope, v1.ID, 2, "config-workflow-v2-approve", "approve", workflow.Decision{Hash: v2.Hash, Revision: v2.Revision}); err != nil {
		t.Fatal(err)
	}
}
