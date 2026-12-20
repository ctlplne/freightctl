//go:build integration

package api

import (
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/ctlplne/freightctl/internal/workflow"
)

// Over HTTPS, POST .../workflows/{workflow}/{version}/rollback drafts that
// version's exact definition again as the newest version, for an ordinary
// approval, with the same idempotency and refusals as every workflow
// command: a retry replays, a stale view is a revision conflict and a
// rollback to the newest version is invalid.
func TestWorkflowRollbackHTTPSDraftsTheEarlierDefinitionForApproval(t *testing.T) {
	service, manager, admin, server := browserAPI(t, 2*time.Minute)
	cookie, csrf := loginBrowser(t, server, manager, admin)
	prefix := "/v1/tenants/" + manager.Tenant + "/partners/" + manager.Partner
	token, participant := exchangeAPIParticipant(t, server, prefix, cookie, csrf, []string{"read", "admin", "connections_manage", "workflow_manage", "workflow_approve"})
	actor := store.Scope{Tenant: participant.Tenant, Partner: participant.Partner, TokenHash: secure.Digest(token.Bytes)}
	// A receiver connection, registered by the same account through the
	// ordinary service (connections belong to the account that registers
	// them).
	dir := t.TempDir()
	host, client := filepath.Join(dir, "host"), filepath.Join(dir, "client")
	if err := secure.GenerateSSHHostIdentity(host, host+".pub"); err != nil {
		t.Fatal(err)
	}
	if err := secure.GenerateSSHHostIdentity(client, client+".pub"); err != nil {
		t.Fatal(err)
	}
	flows := &workflow.Service{Custody: service}
	registered, err := flows.RegisterConnection(t.Context(), actor, "rollback-connection", workflow.ConnectionRequest{Address: "127.0.0.1:9", User: "receiver", Directory: "/inbox",
		HostPublicFile: host + ".pub", KeyFile: client, KeyPublicFile: client + ".pub"})
	var connection workflow.ConnectionView
	if err != nil || json.Unmarshal(registered.Resource, &connection) != nil {
		t.Fatal("register the receiver connection", err)
	}
	call := func(method, path, key string, body any, status int) []byte {
		t.Helper()
		headers := map[string]string{"Authorization": "Bearer " + string(token.Bytes)}
		if key != "" {
			headers["Idempotency-Key"] = key
		}
		var raw []byte
		if body != nil {
			raw = exchangeAPIJSON(t, body)
		}
		_, response := exchangeAPIRequest(t, server, method, prefix+path, nil, headers, raw, status)
		return response
	}
	configuration := func(raw []byte) (store.Configuration, bool) {
		t.Helper()
		var r workflow.Result
		var c store.Configuration
		if json.Unmarshal(raw, &r) != nil || json.Unmarshal(r.Resource, &c) != nil {
			t.Fatalf("workflow result %s", raw)
		}
		return c, r.Replayed
	}
	definition := workflow.Definition{Schema: 1, Name: "settlement", Steps: []workflow.Step{{ID: "first", Kind: "sftp.deliver",
		Connection: workflow.Reference{ID: connection.ID, Version: connection.Version, Hash: connection.Hash}, Filename: "first.csv"}}}
	v1, _ := configuration(call("POST", "/workflows/drafts", "https-rollback-v1", workflow.DraftRequest{Definition: definition}, 200))
	call("POST", "/workflows/"+v1.ID+"/1/approve", "https-rollback-v1-approve", workflow.Decision{Hash: v1.Hash, Revision: v1.Revision}, 200)
	definition.Steps[0].Filename = "changed.csv"
	v2, _ := configuration(call("POST", "/workflows/drafts", "https-rollback-v2", workflow.DraftRequest{ID: v1.ID, ExpectedVersion: 1, Definition: definition}, 200))
	call("POST", "/workflows/"+v1.ID+"/2/approve", "https-rollback-v2-approve", workflow.Decision{Hash: v2.Hash, Revision: v2.Revision}, 200)

	request := workflow.RollbackRequest{Hash: v1.Hash, ExpectedVersion: 2}
	first := call("POST", "/workflows/"+v1.ID+"/1/rollback", "https-rollback", request, 200)
	v3, replayed := configuration(first)
	if replayed || v3.Version != 3 || v3.State != "draft" || v3.Hash != v1.Hash {
		t.Fatalf("rollback over HTTPS: %+v", v3)
	}
	if again, replayed := configuration(call("POST", "/workflows/"+v1.ID+"/1/rollback", "https-rollback", request, 200)); !replayed || again.Version != 3 {
		t.Fatalf("a retry with the same key: %+v", again)
	}
	refusal := func(raw []byte, code string) {
		t.Helper()
		var e struct {
			Code string `json:"error"`
		}
		if json.Unmarshal(raw, &e) != nil || e.Code != code {
			t.Fatalf("refusal %s, want %s", raw, code)
		}
	}
	refusal(call("POST", "/workflows/"+v1.ID+"/1/rollback", "https-rollback-stale", request, 409), "revision_conflict")
	refusal(call("POST", "/workflows/"+v1.ID+"/3/rollback", "https-rollback-newest", workflow.RollbackRequest{Hash: v1.Hash, ExpectedVersion: 3}, 400), "invalid_typed_workflow")
	if c := func() store.Configuration {
		var c store.Configuration
		if json.Unmarshal(call("GET", "/workflows/"+v1.ID+"/3", "", nil, 200), &c) != nil {
			t.Fatal("read version 3")
		}
		return c
	}(); c.State != "draft" || c.Hash != v1.Hash {
		t.Fatalf("version 3 read back: %+v", c)
	}
}
