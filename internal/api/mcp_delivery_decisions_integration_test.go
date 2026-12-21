//go:build integration

package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/audit"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/delivery"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// A stock MCP client makes the same exact delivery decisions as HTTPS and
// CLI. Approval only queues; this test never starts a worker or contacts a
// receiver. Release is possible only for an actual restore-held delivery.
func TestMCPOutboundDeliveryDecisionsUseOrdinaryAuthorityAndReceipts(t *testing.T) {
	service, scope, admin, _, refs := browserAPIWithReferences(t, time.Minute)
	ctx := t.Context()
	server := httptest.NewTLSServer(New(service, &audit.Service{DB: service.DB}))
	t.Cleanup(server.Close)
	private := t.TempDir()
	hostPub, key, keyPub := filepath.Join(private, "host.pub"), filepath.Join(private, "key"), filepath.Join(private, "key.pub")
	if err := secure.GenerateSSHHostIdentity(filepath.Join(private, "host"), hostPub); err != nil {
		t.Fatal(err)
	}
	if err := secure.GenerateSSHHostIdentity(key, keyPub); err != nil {
		t.Fatal(err)
	}
	data := []byte("account;amount\n0001;10\n")
	file, _, err := service.Accept(ctx, scope, "mcp-delivery-source", int64(len(data)), secure.Digest(data), bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	engine := &delivery.Service{Custody: service}
	create := func(name string) *store.Delivery {
		t.Helper()
		made, err := engine.Create(ctx, scope, "mcp-delivery-create-"+name, delivery.Request{FileID: file.ID, Address: "127.0.0.1:9", User: "receiver", Directory: "/inbox",
			Filename: name, HostPublicFile: hostPub, KeyFile: key, KeyPublicFile: keyPub})
		if err != nil {
			t.Fatal(err)
		}
		return made.Delivery
	}
	held := create("held.csv")
	if _, err := engine.Command(ctx, scope, held.ID, "mcp-delivery-hold-queue", "approve", held.DefinitionHash, held.Revision); err != nil {
		t.Fatal(err)
	}
	if heldCount, err := store.HoldAfterRestore(ctx, refs.Admin); err != nil || heldCount.Held != 1 {
		t.Fatalf("restore hold: %+v %v", heldCount, err)
	}
	held, err = engine.Status(ctx, scope, held.ID)
	if err != nil || held.State != "blocked" {
		t.Fatalf("held delivery: %+v %v", held, err)
	}
	draft := create("draft.csv")
	limited := []byte(secure.Digest([]byte("mcp delivery limited " + secure.NewID())))
	if _, err := service.DB.ChangeAccount(ctx, scope, "mcp-delivery-limited", store.AccountCommand{Operation: "create", ID: secure.NewID(), CredentialHash: secure.Digest(limited),
		Policy: &store.AccountPolicy{Label: "limited sender", Root: "/", Permissions: []string{"read", "deliver"}}}); err != nil {
		t.Fatal(err)
	}
	prefix := "/v1/tenants/" + scope.Tenant + "/partners/" + scope.Partner
	connect := func(token []byte) *mcp.ClientSession {
		t.Helper()
		httpClient := *server.Client()
		httpClient.Timeout = 15 * time.Second
		httpClient.Transport = mcpCredentialTransport{next: httpClient.Transport, token: &secure.Secret{Bytes: token}, origin: server.URL}
		httpClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		client := mcp.NewClient(&mcp.Implementation{Name: "freightctl-delivery-decision-agent", Version: "1"}, &mcp.ClientOptions{Capabilities: &mcp.ClientCapabilities{}})
		session, err := client.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: server.URL + prefix + "/mcp", HTTPClient: &httpClient, MaxRetries: -1}, &mcp.ClientSessionOptions{ProtocolVersion: mcpProtocolVersion})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { session.Close() })
		return session
	}
	operator, reader := connect(admin.Bytes), connect(limited)
	call := func(session *mcp.ClientSession, name string, args map[string]any) *mcp.CallToolResult {
		t.Helper()
		result, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "freightctl." + name + "_outbound_delivery", Arguments: args})
		if err != nil || result == nil {
			t.Fatalf("%s tool: %v", name, err)
		}
		return result
	}
	args := func(d *store.Delivery, key string) map[string]any {
		return map[string]any{"delivery_id": d.ID, "definition_hash": d.DefinitionHash, "expected_revision": d.Revision, "request_key": key}
	}
	refused := func(result *mcp.CallToolResult, code string) {
		t.Helper()
		if !result.IsError || len(result.Content) != 1 {
			t.Fatalf("tool refusal %+v, want %s", result.Content, code)
		}
		actual, ok := result.Content[0].(*mcp.TextContent)
		if !ok || actual.Text != code {
			t.Fatalf("tool refusal %v, want %s", result.Content, code)
		}
	}
	decode := func(result *mcp.CallToolResult, wantID, wantState string, wantRevision int64) {
		t.Helper()
		wire, err := json.Marshal(result.StructuredContent)
		var changed deliveryChanged
		if result.IsError || err != nil || json.Unmarshal(wire, &changed) != nil || changed.ID != wantID || changed.State != wantState || changed.Revision != wantRevision || changed.Replayed ||
			bytes.Contains(wire, []byte(private)) || bytes.Contains(wire, []byte(key)) || bytes.Contains(wire, []byte(`"definition"`)) {
			t.Fatalf("tool disclosed or changed the wrong delivery: %s", wire)
		}
	}
	httpsReplay := func(action string, d *store.Delivery, key string, wantState string, wantRevision int64) {
		t.Helper()
		body, _ := json.Marshal(delivery.DispatchDecision{Hash: d.DefinitionHash, Revision: d.Revision})
		_, raw := exchangeAPIRequest(t, server, "POST", prefix+"/outbound-deliveries/"+d.ID+"/"+action, nil,
			map[string]string{"Authorization": "Bearer " + string(admin.Bytes), "Idempotency-Key": key}, body, 200)
		var replay deliveryChanged
		if json.Unmarshal(raw, &replay) != nil || replay.ID != d.ID || replay.State != wantState || replay.Revision != wantRevision || !replay.Replayed {
			t.Fatalf("the HTTPS face did not recover the MCP command: %s", raw)
		}
	}
	approveKey := "mcp-delivery-approve"
	refused(call(reader, "approve", args(draft, "mcp-delivery-limited")), "permission_denied")
	decode(call(operator, "approve", args(draft, approveKey)), draft.ID, "queued", draft.Revision+1)
	httpsReplay("approve", draft, approveKey, "queued", draft.Revision+1)
	queued, err := engine.Status(ctx, scope, draft.ID)
	if err != nil {
		t.Fatal(err)
	}
	refused(call(operator, "cancel", args(queued, approveKey)), "idempotency_conflict")
	refused(call(operator, "release", args(queued, "mcp-delivery-release-unheld")), "operation_state_conflict")
	refused(call(operator, "cancel", args(draft, "mcp-delivery-stale")), "revision_conflict")
	cancelKey := "mcp-delivery-cancel"
	decode(call(operator, "cancel", args(queued, cancelKey)), draft.ID, "cancelled", queued.Revision+1)
	httpsReplay("cancel", queued, cancelKey, "cancelled", queued.Revision+1)
	releaseKey := "mcp-delivery-release"
	refused(call(reader, "release", args(held, "mcp-delivery-limited-release")), "permission_denied")
	decode(call(operator, "release", args(held, releaseKey)), held.ID, "queued", held.Revision+1)
	httpsReplay("release", held, releaseKey, "queued", held.Revision+1)
	for _, bad := range []map[string]any{
		{"delivery_id": draft.ID, "definition_hash": draft.DefinitionHash, "expected_revision": "one", "request_key": "bad"},
		{"delivery_id": draft.ID, "definition_hash": draft.DefinitionHash, "expected_revision": draft.Revision},
		{"delivery_id": draft.ID, "definition_hash": draft.DefinitionHash, "expected_revision": draft.Revision, "request_key": "bad", "tenant_id": scope.Tenant},
	} {
		refused(call(operator, "cancel", bad), "invalid_artifact_exchange_contract")
	}
	for _, check := range []struct{ id, state string }{{draft.ID, "cancelled"}, {held.ID, "queued"}} {
		if now, err := engine.Status(ctx, scope, check.id); err != nil || now.State != check.state || now.Attempts != 0 {
			t.Fatalf("delivery state after agent decision: %+v %v", now, err)
		}
	}
}
