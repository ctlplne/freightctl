//go:build integration

package api

import (
	"context"
	"encoding/json"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/ctlplne/freightctl/internal/workflow"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// An agent proposes rolling a workflow back through a stock MCP client:
// propose_workflow_rollback drafts version 1's exact definition as version
// 3, a retry with the same key replays, a stale expected version is a tool
// error, and the draft stays unapproved, because no tool approves.
func TestMCPStockClientProposesAWorkflowRollbackAndLeavesApprovalOutsideTools(t *testing.T) {
	service, manager, admin, server := browserAPI(t, 2*time.Minute)
	cookie, csrf := loginBrowser(t, server, manager, admin)
	prefix := "/v1/tenants/" + manager.Tenant + "/partners/" + manager.Partner
	token, participant := exchangeAPIParticipant(t, server, prefix, cookie, csrf, []string{"read", "admin", "connections_manage", "workflow_manage", "workflow_approve"})
	actor := store.Scope{Tenant: participant.Tenant, Partner: participant.Partner, TokenHash: secure.Digest(token.Bytes)}
	dir := t.TempDir()
	host, client := filepath.Join(dir, "host"), filepath.Join(dir, "client")
	if err := secure.GenerateSSHHostIdentity(host, host+".pub"); err != nil {
		t.Fatal(err)
	}
	if err := secure.GenerateSSHHostIdentity(client, client+".pub"); err != nil {
		t.Fatal(err)
	}
	flows := &workflow.Service{Custody: service}
	registered, err := flows.RegisterConnection(t.Context(), actor, "mcp-rollback-connection", workflow.ConnectionRequest{Address: "127.0.0.1:9", User: "receiver", Directory: "/inbox",
		HostPublicFile: host + ".pub", KeyFile: client, KeyPublicFile: client + ".pub"})
	var connection workflow.ConnectionView
	if err != nil || json.Unmarshal(registered.Resource, &connection) != nil {
		t.Fatal("register the receiver connection", err)
	}
	// version drafts and approves the next version of workflow id ("" for a
	// new workflow) after version expected.
	version := func(id string, expected int, filename, key string) store.Configuration {
		t.Helper()
		d := workflow.Definition{Schema: 1, Name: "settlement", Steps: []workflow.Step{{ID: "send", Kind: "sftp.deliver",
			Connection: workflow.Reference{ID: connection.ID, Version: connection.Version, Hash: connection.Hash}, Filename: filename}}}
		drafted, err := flows.Draft(t.Context(), actor, key, workflow.DraftRequest{ID: id, ExpectedVersion: expected, Definition: d})
		var c store.Configuration
		if err != nil || json.Unmarshal(drafted.Resource, &c) != nil {
			t.Fatal(err)
		}
		if _, err = flows.Decide(t.Context(), actor, c.ID, c.Version, key+"-approve", "approve", workflow.Decision{Hash: c.Hash, Revision: c.Revision}); err != nil {
			t.Fatal(err)
		}
		return c
	}
	v1 := version("", 0, "first.csv", "mcp-rollback-v1")
	version(v1.ID, 1, "changed.csv", "mcp-rollback-v2")

	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	httpClient := *server.Client()
	httpClient.Transport = mcpCredentialTransport{next: httpClient.Transport, token: token, origin: server.URL}
	httpClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	stock := mcp.NewClient(&mcp.Implementation{Name: "freightctl-rollback-stock-client", Version: "1"}, &mcp.ClientOptions{Capabilities: &mcp.ClientCapabilities{}})
	session, err := stock.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: server.URL + prefix + "/mcp", HTTPClient: &httpClient, MaxRetries: -1}, &mcp.ClientSessionOptions{ProtocolVersion: mcpProtocolVersion})
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	propose := func(key string, expected int) (*mcp.CallToolResult, error) {
		return session.CallTool(ctx, &mcp.CallToolParams{Name: "freightctl.propose_workflow_rollback", Arguments: map[string]any{
			"request":     map[string]any{"workflow_id": v1.ID, "version": 1, "definition_hash": v1.Hash, "expected_version": expected},
			"request_key": key}})
	}
	first, err := propose("agent-rollback", 2)
	if err != nil || first.IsError {
		t.Fatal("the agent's rollback proposal", err, first)
	}
	newest, err := flows.Newest(t.Context(), actor, v1.ID)
	if err != nil || newest.Version != 3 || newest.State != "draft" || newest.Hash != v1.Hash {
		t.Fatalf("the proposed rollback: %+v %v", newest, err)
	}
	again, err := propose("agent-rollback", 2)
	if err != nil || again.IsError {
		t.Fatal("a retry with the same key", err, again)
	}
	if stale, err := propose("agent-rollback-stale", 2); err != nil || !stale.IsError {
		t.Fatal("a stale expected version was not refused", err)
	}
	if newest, err = flows.Newest(t.Context(), actor, v1.ID); err != nil || newest.Version != 3 || newest.State != "draft" {
		t.Fatalf("after the retries: %+v %v", newest, err)
	}
	tools, err := session.ListTools(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tool := range tools.Tools {
		if tool.Name == "freightctl.approve_workflow" || tool.Name == "freightctl.workflow_approve" {
			t.Fatal("a tool approves workflows", tool.Name)
		}
	}
}
