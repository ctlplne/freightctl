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

	// Deletion ledger: an inspector reads the tombstone; after a restore the
	// agent re-applies a batch and only the exact bytes named are deleted.
	var page store.DeletionLedgerPage
	mcpDecodeResult(t, call(inspector, "freightctl.deletion_ledger", map[string]any{"limit": 100}), &page)
	if len(page.Entries) != 1 || page.Next != "" || page.Entries[0].FileID != file.ID || page.Entries[0].SHA256 != file.SHA256 || page.Entries[0].Size != file.Size || page.Entries[0].State != "deleted" {
		t.Fatalf("ledger page: %+v", page)
	}
	accept := func(body string) *store.File {
		t.Helper()
		data := []byte(body)
		f, _, err := service.Accept(t.Context(), scope, "mcp-ledger-"+secure.Digest(data)[:12], int64(len(data)), secure.Digest(data), bytes.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	restored, kept := accept("bytes a restore brought back"), accept("bytes the inspector cannot delete")
	entry := func(f *store.File) map[string]any {
		return map[string]any{"file_id": f.ID, "size_bytes": f.Size, "sha256": f.SHA256}
	}
	refused(call(inspector, "freightctl.reapply_deletion_ledger", map[string]any{"entries": []any{entry(kept)}, "request_key": "reader-ledger"}), "permission_denied")
	var many []any
	for range maxLedgerReapplyBatch + 1 {
		many = append(many, map[string]any{"file_id": secure.NewID(), "size_bytes": 1, "sha256": file.SHA256})
	}
	refused(call(agent, "freightctl.reapply_deletion_ledger", map[string]any{"entries": many, "request_key": "agent-ledger-big"}), "invalid_artifact_exchange_contract")
	refused(call(agent, "freightctl.reapply_deletion_ledger", map[string]any{"entries": []any{entry(kept)}, "request_key": strings.Repeat("k", 65)}), "invalid_artifact_exchange_contract")
	var reapplied struct {
		Outcomes map[string]string `json:"outcomes"`
		Deleted  int               `json:"deleted"`
	}
	mcpDecodeResult(t, call(agent, "freightctl.reapply_deletion_ledger", map[string]any{"entries": []any{entry(file), entry(restored)}, "request_key": "agent-ledger"}), &reapplied)
	if reapplied.Deleted != 1 || len(reapplied.Outcomes) != 2 || reapplied.Outcomes[file.ID] != "already_deleted" || reapplied.Outcomes[restored.ID] != "deleted" {
		t.Fatalf("reapply: %+v", reapplied)
	}
	mcpDecodeResult(t, call(inspector, "freightctl.file_retention", map[string]any{"file_id": kept.ID}), &view)
	if view.State != "deletable" {
		t.Fatalf("refused reapply touched a file: %+v", view)
	}
	// Each entry deletes under request_key:file_id. Spending that exact key on
	// another command first makes the re-apply conflict, proving the agent's
	// own key, not a fixed one, names each deletion.
	spent := accept("bytes whose per-file key was already spent")
	mcpDecodeResult(t, call(agent, "freightctl.place_legal_hold", map[string]any{"file_id": kept.ID, "case_reference": "AGENT-2", "request_key": "agent-ledger-2:" + spent.ID}), &r)
	refused(call(agent, "freightctl.reapply_deletion_ledger", map[string]any{"entries": []any{entry(spent)}, "request_key": "agent-ledger-2"}), "idempotency_conflict")
	mcpDecodeResult(t, call(inspector, "freightctl.file_retention", map[string]any{"file_id": spent.ID}), &view)
	if view.State != "deletable" {
		t.Fatalf("conflicting reapply touched a file: %+v", view)
	}
	mcpDecodeResult(t, call(inspector, "freightctl.deletion_ledger", map[string]any{"limit": 1}), &page)
	if len(page.Entries) != 1 || page.Next == "" {
		t.Fatalf("ledger paging: %+v", page)
	}
	var last store.DeletionLedgerPage
	mcpDecodeResult(t, call(inspector, "freightctl.deletion_ledger", map[string]any{"after": page.Next}), &last)
	if len(last.Entries) != 1 || last.Next != "" || last.Entries[0].FileID == page.Entries[0].FileID {
		t.Fatalf("ledger second page: %+v", last)
	}
}
