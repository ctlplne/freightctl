//go:build integration

package api

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// TestNotificationSubscriptionsOverHTTPSUseTheSameAuthority drives the
// notification routes over real HTTPS and PostgreSQL: creation is
// repeatable by subscription id, a changed definition is refused, an account
// without connections_manage is refused, another account cannot see or
// revoke it, and revocation is final.
func TestNotificationSubscriptionsOverHTTPSUseTheSameAuthority(t *testing.T) {
	_, scope, admin, server := browserAPI(t, time.Minute)
	cookie, csrf := loginBrowser(t, server, scope, admin)
	base := "/v1/tenants/" + scope.Tenant + "/partners/" + scope.Partner
	bearer := map[string]string{"Authorization": "Bearer " + string(admin.Bytes)}
	reader, _ := exchangeAPIParticipant(t, server, base, cookie, csrf, []string{"read", "list"})
	readerBearer := map[string]string{"Authorization": "Bearer " + string(reader.Bytes)}

	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "ca.pem"), []byte("-----BEGIN CERTIFICATE-----\n"), 0o644)
	sub := store.NotificationSubscription{ID: secure.NewID(), Folder: "/", Recursive: true, FilenameRegex: `\.csv$`,
		Endpoint: &secure.NotificationEndpoint{Address: "127.0.0.1:8443", ServerName: "notify.test", Path: "/hooks/files",
			CAReference: filepath.Join(dir, "ca.pem"), CASHA256: secure.Digest([]byte("ca")), SecretReference: filepath.Join(dir, "hook.secret"), SecretSHA256: secure.Digest([]byte("s"))}}
	body := func(s store.NotificationSubscription) []byte {
		b, _ := json.Marshal(s)
		return b
	}
	_, raw := exchangeAPIRequest(t, server, "POST", base+"/notification-subscriptions", nil, bearer, body(sub), 200)
	var created store.NotificationSubscription
	if json.Unmarshal(raw, &created) != nil || created.State != "active" || created.EndpointSHA256 != sub.Endpoint.Digest() {
		t.Fatalf("create: %s", raw)
	}
	exchangeAPIRequest(t, server, "POST", base+"/notification-subscriptions", nil, bearer, body(sub), 200)
	changed := sub
	changed.FilenameRegex = `.*`
	exchangeAPIRequest(t, server, "POST", base+"/notification-subscriptions", nil, bearer, body(changed), 409)
	noID := sub
	noID.ID = ""
	if _, raw = exchangeAPIRequest(t, server, "POST", base+"/notification-subscriptions", nil, bearer, body(noID), 400); string(raw) != `{"error":"invalid_notification_subscription"}`+"\n" {
		t.Fatalf("missing id: %s", raw)
	}
	other := sub
	other.ID = secure.NewID()
	exchangeAPIRequest(t, server, "POST", base+"/notification-subscriptions", nil, readerBearer, body(other), 403)
	exchangeAPIRequest(t, server, "GET", base+"/notification-subscriptions/"+sub.ID, nil, readerBearer, nil, 404)
	exchangeAPIRequest(t, server, "POST", base+"/notification-subscriptions/"+sub.ID+"/revoke", nil, readerBearer, nil, 404)
	// The list shows an account its own subscriptions only.
	var listed struct {
		Subscriptions []store.NotificationSubscription `json:"subscriptions"`
	}
	if _, raw = exchangeAPIRequest(t, server, "GET", base+"/notification-subscriptions", nil, bearer, nil, 200); json.Unmarshal(raw, &listed) != nil ||
		len(listed.Subscriptions) != 1 || listed.Subscriptions[0].ID != sub.ID || listed.Subscriptions[0].EndpointSHA256 != sub.Endpoint.Digest() {
		t.Fatalf("list: %s", raw)
	}
	if _, raw = exchangeAPIRequest(t, server, "GET", base+"/notification-subscriptions", nil, readerBearer, nil, 200); string(raw) != `{"subscriptions":[]}`+"\n" {
		t.Fatalf("another account's list: %s", raw)
	}
	_, raw = exchangeAPIRequest(t, server, "GET", base+"/notification-subscriptions/"+sub.ID, nil, bearer, nil, 200)
	var status store.NotificationStatus
	if json.Unmarshal(raw, &status) != nil || status.Subscription.State != "active" || status.Subscription.Folder != "/" {
		t.Fatalf("status: %s", raw)
	}
	// Agents use the stock MCP client under their own credential: they can
	// read and revoke their own subscription, never another account's, and
	// there is no tool to create one.
	connect := func(token *secure.Secret) *mcp.ClientSession {
		t.Helper()
		client := mcp.NewClient(&mcp.Implementation{Name: "freightctl-notification-agent", Version: "1"}, &mcp.ClientOptions{Capabilities: &mcp.ClientCapabilities{}})
		httpClient := *server.Client()
		httpClient.Timeout = 15 * time.Second
		httpClient.Transport = mcpCredentialTransport{next: httpClient.Transport, token: token, origin: server.URL}
		httpClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		session, err := client.Connect(t.Context(), &mcp.StreamableClientTransport{Endpoint: server.URL + base + "/mcp", HTTPClient: &httpClient, MaxRetries: -1}, &mcp.ClientSessionOptions{ProtocolVersion: mcpProtocolVersion})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { session.Close() })
		return session
	}
	agent, stranger := connect(admin), connect(reader)
	tools, err := agent.ListTools(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tool := range tools.Tools {
		if tool.Name == "freightctl.create_notification_subscription" || tool.Name == "freightctl.notification_subscribe" {
			t.Fatal("agents must not be able to add a destination")
		}
	}
	call := func(session *mcp.ClientSession, name string) *mcp.CallToolResult {
		t.Helper()
		result, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: name, Arguments: map[string]any{"subscription_id": sub.ID}})
		if err != nil || result == nil {
			t.Fatal(name, err)
		}
		return result
	}
	if r := call(stranger, "freightctl.notification_subscription"); !r.IsError || r.Content[0].(*mcp.TextContent).Text != "not_found" {
		t.Fatalf("another account read the subscription: %+v", r.Content)
	}
	if r := call(stranger, "freightctl.revoke_notification_subscription"); !r.IsError {
		t.Fatalf("another account revoked the subscription: %+v", r.Content)
	}
	if r, err := agent.CallTool(t.Context(), &mcp.CallToolParams{Name: "freightctl.notification_subscriptions", Arguments: map[string]any{}}); err != nil || r.IsError ||
		!strings.Contains(r.Content[0].(*mcp.TextContent).Text, sub.ID) {
		t.Fatalf("agent list: %v %+v", err, r)
	}
	if r, err := stranger.CallTool(t.Context(), &mcp.CallToolParams{Name: "freightctl.notification_subscriptions", Arguments: map[string]any{}}); err != nil || r.IsError ||
		strings.Contains(r.Content[0].(*mcp.TextContent).Text, sub.ID) {
		t.Fatalf("another account's list: %v %+v", err, r)
	}
	if r := call(agent, "freightctl.notification_subscription"); r.IsError || !strings.Contains(r.Content[0].(*mcp.TextContent).Text, `"state":"active"`) {
		t.Fatalf("agent status: %+v", r.Content)
	}
	if r := call(agent, "freightctl.revoke_notification_subscription"); r.IsError || !strings.Contains(r.Content[0].(*mcp.TextContent).Text, `"state":"revoked"`) {
		t.Fatalf("agent revoke: %+v", r.Content)
	}
	exchangeAPIRequest(t, server, "POST", base+"/notification-subscriptions/"+sub.ID+"/revoke", nil, bearer, nil, 200)
	_, raw = exchangeAPIRequest(t, server, "GET", base+"/notification-subscriptions/"+sub.ID, nil, bearer, nil, 200)
	if json.Unmarshal(raw, &status) != nil || status.Subscription.State != "revoked" {
		t.Fatalf("after revoke: %s", raw)
	}
}
