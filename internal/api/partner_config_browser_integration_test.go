//go:build integration && sharebrowser && (linux || darwin)

package api

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/audit"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/ctlplne/freightctl/internal/workflow"
)

// TestPartnerConfigurationNativeBrowserPlansRefusesStaleAndApplies serves
// the embedded UI from the real HTTPS API on real PostgreSQL and drives it
// with a real sandboxed Chromium-family browser: a bad file is refused with
// its reason, a plan made stale by another session is refused, the new
// plan is applied and the partner then matches the file. The file also
// carries an approved workflow with a changed definition, whose plan row
// drafts a new version for approval. PostgreSQL must agree on the folders,
// template, branding and the drafted workflow version.
func TestPartnerConfigurationNativeBrowserPlansRefusesStaleAndApplies(t *testing.T) {
	service, scope, _, _ := browserAPI(t, 10*time.Minute)
	ctx, cancel := context.WithTimeout(t.Context(), 150*time.Second)
	defer cancel()
	private, err := os.MkdirTemp("../../.private", "freightctl-browser-config-")
	if err != nil {
		t.Fatal(err)
	}
	if private, err = filepath.Abs(private); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if !t.Failed() {
			if err := os.RemoveAll(private); err != nil {
				t.Error(err)
			}
		}
	})
	certFile, keyFile := filepath.Join(private, "tls.crt"), filepath.Join(private, "tls.key")
	if err = secure.DevCertificate(certFile, keyFile); err != nil {
		t.Fatal(err)
	}
	_, tlsConfig, err := secure.NativeProofTLS(certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(NewWithOptions(service, &audit.Service{DB: service.DB}, Options{BrowserSessionLifetime: 10 * time.Minute}))
	server.TLS = tlsConfig
	server.Config.ReadHeaderTimeout = 5 * time.Second
	server.StartTLS()
	defer server.Close()
	credential := filepath.Join(private, "manager.credential")
	if err = secure.WriteToken(credential); err != nil {
		t.Fatal(err)
	}
	token, err := secure.ReadSecret(credential, 64)
	if err != nil {
		t.Fatal(err)
	}
	manager := store.Scope{Tenant: scope.Tenant, Partner: scope.Partner, TokenHash: secure.Digest(token.Bytes)}
	if _, err = service.DB.ChangeAccount(ctx, scope, "config-manager", store.AccountCommand{Operation: "create", ID: secure.NewID(), CredentialHash: manager.TokenHash,
		Policy: &store.AccountPolicy{Label: "configuration manager", Root: "/", Permissions: []string{"admin", "accounts_manage", "read", "write", "list", "manage_paths",
			"deliver", "connections_manage", "workflow_manage", "workflow_approve", "workflow_execute"}}}); err != nil {
		t.Fatal(err)
	}
	token.Close()
	templateID, groupID := secure.NewID(), secure.NewID()
	// An approved workflow the file then changes: its plan row drafts a new
	// version for approval rather than changing what runs.
	host, client := filepath.Join(private, "host"), filepath.Join(private, "client")
	for _, key := range []string{host, client} {
		if err = secure.GenerateSSHHostIdentity(key, key+".pub"); err != nil {
			t.Fatal(err)
		}
	}
	flows := &workflow.Service{Custody: service}
	registered, err := flows.RegisterConnection(ctx, manager, "config-browser-connection", workflow.ConnectionRequest{Address: "127.0.0.1:9", User: "receiver", Directory: "/inbox",
		HostPublicFile: host + ".pub", KeyFile: client, KeyPublicFile: client + ".pub"})
	var connection workflow.ConnectionView
	if err != nil || json.Unmarshal(registered.Resource, &connection) != nil {
		t.Fatal("register the receiver connection", err)
	}
	definition := func(filename string) workflow.Definition {
		return workflow.Definition{Schema: 1, Name: "settlement", Steps: []workflow.Step{{ID: "send", Kind: "sftp.deliver",
			Connection: workflow.Reference{ID: connection.ID, Version: connection.Version, Hash: connection.Hash}, Filename: filename}}}
	}
	drafted, err := flows.Draft(ctx, manager, "config-browser-v1", workflow.DraftRequest{Definition: definition("first.csv")})
	var v1 store.Configuration
	if err != nil || json.Unmarshal(drafted.Resource, &v1) != nil {
		t.Fatal("draft the workflow", err)
	}
	if _, err = flows.Decide(ctx, manager, v1.ID, 1, "config-browser-v1-approve", "approve", workflow.Decision{Hash: v1.Hash, Revision: v1.Revision}); err != nil {
		t.Fatal("approve the workflow", err)
	}
	_, changedHash, err := workflow.DefinitionHash(definition("changed.csv"))
	if err != nil {
		t.Fatal(err)
	}
	config, result := filepath.Join(private, "config.json"), filepath.Join(private, "result.json")
	wire, _ := json.Marshal(map[string]any{"origin": server.URL, "certificate_der": base64.StdEncoding.EncodeToString(server.Certificate().Raw),
		"tenant": scope.Tenant, "partner": scope.Partner, "credential": credential, "template_id": templateID, "group_id": groupID, "result": result,
		"workflow_id": v1.ID, "workflow_definition": definition("changed.csv")})
	if err = os.WriteFile(config, wire, 0o600); err != nil {
		t.Fatal(err)
	}
	log, err := os.OpenFile(filepath.Join(private, "browser.log"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	child := exec.CommandContext(ctx, "node", "../../scripts/partner-config-browser.mjs", config)
	child.Cancel = func() error { return child.Process.Signal(os.Interrupt) }
	child.WaitDelay = 5 * time.Second
	child.Stdout, child.Stderr = log, log
	runErr := child.Run()
	var observed struct {
		Phase    string `json:"phase"`
		Browser  string `json:"browser"`
		Node     string `json:"node"`
		Invalid  bool   `json:"invalid_refused"`
		Stale    bool   `json:"stale_refused"`
		Applied  int    `json:"applied"`
		Matched  bool   `json:"matched"`
		Axe      int    `json:"accessibility"`
		External int    `json:"external_requests"`
	}
	raw, _ := os.ReadFile(result)
	if json.Unmarshal(raw, &observed) != nil || runErr != nil || observed.Phase != "complete" || !observed.Invalid || !observed.Stale || observed.Applied != 7 || !observed.Matched ||
		observed.Axe != 2 || observed.External != 0 {
		t.Fatalf("native partner configuration proof failed at %q (%v), protected log %s", observed.Phase, runErr, filepath.Base(private))
	}
	for path, mode := range map[string]uint32{"/config-demo": 0o750, "/config-demo/inbox": 0o770} {
		if e, err := service.StatPath(ctx, manager, path); err != nil || e.Kind != "dir" || e.Mode != mode {
			t.Fatal(path, err, e)
		}
	}
	templates, err := service.DB.AccountTemplates(ctx, manager)
	if err != nil || len(templates) != 1 || templates[0].ID != templateID || templates[0].Root != "/config-demo/inbox" || templates[0].Revision != 1 {
		t.Fatal("template", err, templates)
	}
	if rule, _, err := service.DB.AccountInactivity(ctx, manager, 0); err != nil || rule.InactiveDays == nil || *rule.InactiveDays != 90 || rule.Revision != 1 {
		t.Fatal("unused-accounts rule", err, rule)
	}
	if b, err := service.DB.Branding(ctx, manager); err != nil || b.DisplayName != "Demo Partner" || b.Revision != 1 {
		t.Fatal("branding", err, b)
	}
	if rule, _, err := service.DB.AccountGroupInactivity(ctx, manager, groupID, 0); err != nil || rule.InactiveDays == nil || *rule.InactiveDays != 30 || rule.Revision != 1 {
		t.Fatal("the group's unused-accounts rule", err, rule)
	}
	// The changed definition is a new draft awaiting approval; version 1
	// stays the approved one.
	if newest, err := flows.Newest(ctx, manager, v1.ID); err != nil || newest.Version != 2 || newest.Hash != changedHash || newest.State != "draft" {
		t.Fatal("the drafted workflow version", err, newest)
	}
	t.Logf("sandboxed %s, Node %s: a bad mode was refused with its reason; a plan made stale by another session was refused; the new plan's 7 changes (a group and its own unused-accounts rule, folders, template, unused-accounts rule, branding, and a workflow drafted as version 2 for approval) were applied and the partner then matched the file; %d axe checks",
		observed.Browser, observed.Node, observed.Axe)
}
