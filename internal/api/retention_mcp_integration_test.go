//go:build integration

package api

import (
	"bytes"
	"net/http"
	"strings"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// TestMCPRetentionToolsUseTheAgentsOwnAuthority drives the retention tools
// through the stock MCP client over HTTPS and PostgreSQL: the agent's own
// credential decides, a deletion must name the exact SHA-256, a hold blocks
// it, and the result replays.
func TestMCPRetentionToolsUseTheAgentsOwnAuthority(t *testing.T) {
	service, scope, admin, server := browserAPI(t, time.Minute)
	cookie, csrf := loginBrowser(t, server, scope, admin)
	prefix := "/v1/tenants/" + scope.Tenant + "/partners/" + scope.Partner
	reader, _ := exchangeAPIParticipant(t, server, prefix, cookie, csrf, []string{"read", "list", "inspect"})
	data := []byte("agent retention bytes")
	file, _, err := service.Accept(t.Context(), scope, "mcp-retention-file", int64(len(data)), secure.Digest(data), bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	connect := func(token *secure.Secret) *mcp.ClientSession {
		t.Helper()
		client := mcp.NewClient(&mcp.Implementation{Name: "freightctl-retention-agent", Version: "1"}, &mcp.ClientOptions{Capabilities: &mcp.ClientCapabilities{}})
		httpClient := *server.Client()
		httpClient.Timeout = 15 * time.Second
		httpClient.Transport = mcpCredentialTransport{next: httpClient.Transport, token: token, origin: server.URL}
		httpClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		session, err := client.Connect(t.Context(), &mcp.StreamableClientTransport{Endpoint: server.URL + prefix + "/mcp", HTTPClient: &httpClient, MaxRetries: -1}, &mcp.ClientSessionOptions{ProtocolVersion: mcpProtocolVersion})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { session.Close() })
		return session
	}
	agent, inspector := connect(admin), connect(reader)
	call := func(session *mcp.ClientSession, name string, args map[string]any) *mcp.CallToolResult {
		t.Helper()
		result, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: name, Arguments: args})
		if err != nil || result == nil {
			t.Fatal(name, err)
		}
		return result
	}
	refused := func(result *mcp.CallToolResult, code string) {
		t.Helper()
		if !result.IsError || len(result.Content) != 1 || result.Content[0].(*mcp.TextContent).Text != code {
			t.Fatalf("want refusal %s, got %+v", code, result.Content)
		}
	}

	var policy struct {
		Policy *store.RetentionPolicy `json:"policy"`
	}
	mcpDecodeResult(t, call(agent, "freightctl.retention_policy", map[string]any{}), &policy)
	if policy.Policy != nil {
		t.Fatal("unset policy reported as set")
	}
	var r store.RetentionResult
	mcpDecodeResult(t, call(agent, "freightctl.set_retention_policy", map[string]any{"request": map[string]any{"expected_revision": 0, "minimum_seconds": 0}, "request_key": "agent-policy"}), &r)
	if r.Policy == nil || r.Policy.Revision != 1 || r.Policy.ExpireAfterSeconds != nil {
		t.Fatalf("policy: %+v", r)
	}
	refused(call(inspector, "freightctl.set_retention_policy", map[string]any{"request": map[string]any{"expected_revision": 1, "minimum_seconds": 0}, "request_key": "reader-policy"}), "permission_denied")

	var view store.FileRetention
	mcpDecodeResult(t, call(inspector, "freightctl.file_retention", map[string]any{"file_id": file.ID}), &view)
	if view.State != "deletable" || view.SHA256 != file.SHA256 {
		t.Fatalf("inspector view: %+v", view)
	}
	mcpDecodeResult(t, call(agent, "freightctl.place_legal_hold", map[string]any{"file_id": file.ID, "case_reference": "AGENT-1", "request_key": "agent-hold"}), &r)
	hold := r.Hold.ID
	refused(call(agent, "freightctl.delete_file_bytes", map[string]any{"file_id": file.ID, "sha256": file.SHA256, "request_key": "agent-delete-held"}), "legal_hold_active")
	mcpDecodeResult(t, call(agent, "freightctl.release_legal_hold", map[string]any{"hold_id": hold, "request_key": "agent-release"}), &r)

	// A deletion naming another revision's digest is refused before anything starts.
	refused(call(agent, "freightctl.delete_file_bytes", map[string]any{"file_id": file.ID, "sha256": strings.Repeat("0", 64), "request_key": "agent-delete-wrong"}), "revision_conflict")
	refused(call(inspector, "freightctl.delete_file_bytes", map[string]any{"file_id": file.ID, "sha256": file.SHA256, "request_key": "reader-delete"}), "permission_denied")
	mcpDecodeResult(t, call(agent, "freightctl.file_retention", map[string]any{"file_id": file.ID}), &view)
	if view.State != "deletable" {
		t.Fatalf("refused deletions changed state: %+v", view)
	}
	mcpDecodeResult(t, call(agent, "freightctl.delete_file_bytes", map[string]any{"file_id": file.ID, "sha256": file.SHA256, "request_key": "agent-delete"}), &r)
	if r.Deletion == nil || r.Deletion.State != "deleted" || r.Replayed {
		t.Fatalf("deletion: %+v", r)
	}
	mcpDecodeResult(t, call(agent, "freightctl.delete_file_bytes", map[string]any{"file_id": file.ID, "sha256": file.SHA256, "request_key": "agent-delete"}), &r)
	if !r.Replayed || r.Deletion.State != "deleted" {
		t.Fatalf("replay: %+v", r)
	}
	if _, stream, err := service.Download(t.Context(), scope, file.ID); err == nil {
		stream.Close()
		t.Fatal("bytes still downloadable after agent deletion")
	}
	// Ambient authority in arguments is refused by the tool schema.
	refused(call(agent, "freightctl.file_retention", map[string]any{"file_id": file.ID, "tenant_id": scope.Tenant}), "invalid_artifact_exchange_contract")
}
