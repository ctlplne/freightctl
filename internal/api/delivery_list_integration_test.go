//go:build integration

package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/audit"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/delivery"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// TestOutboundDeliveriesListOverHTTPS lists an operator's own direct
// deliveries through GET outbound-deliveries, the HTTPS face of
// delivery-list. Pages come in ID order with after and limit; each row
// carries the delivery's state, revision, latest change, exact source file
// and effect (protocol and final path), never the stored definition or the
// server's key files. Queuing one shows its new state and revision.
// Another sender sees none of them, an account without delivery
// permission is refused, and a malformed page request is refused. When an
// administrator changes the operator's grant, the deliveries made under
// the old grant leave the list and blocked_by_access_change says that
// unfinished work is waiting on them. An agent using the stock MCP client
// under the same credentials gets the same pages from
// freightctl.list_outbound_deliveries, the same empty list for another
// sender and the same refusal without delivery permission, and the tool's
// schema refuses a malformed page.
func TestOutboundDeliveriesListOverHTTPS(t *testing.T) {
	service, scope, _, _ := browserAPI(t, time.Minute)
	ctx := t.Context()
	server := httptest.NewTLSServer(New(service, &audit.Service{DB: service.DB}))
	t.Cleanup(server.Close)
	server.Client().Timeout = 10 * time.Second
	prefix := "/v1/tenants/" + scope.Tenant + "/partners/" + scope.Partner
	private := t.TempDir()
	host, hostPub := filepath.Join(private, "host"), filepath.Join(private, "host.pub")
	key, keyPub := filepath.Join(private, "key"), filepath.Join(private, "key.pub")
	for _, pair := range [][2]string{{host, hostPub}, {key, keyPub}} {
		if err := secure.GenerateSSHHostIdentity(pair[0], pair[1]); err != nil {
			t.Fatal(err)
		}
	}
	account := func(label string, permissions ...string) (string, []byte, store.Scope) {
		t.Helper()
		token := []byte(secure.Digest([]byte("delivery list " + label + " " + secure.NewID())))
		id := secure.NewID()
		if _, err := service.DB.ChangeAccount(ctx, scope, "delivery-list-"+label, store.AccountCommand{Operation: "create", ID: id, CredentialHash: secure.Digest(token),
			Policy: &store.AccountPolicy{Label: label, Root: "/", Permissions: permissions}}); err != nil {
			t.Fatal(label, err)
		}
		return id, token, store.Scope{Tenant: scope.Tenant, Partner: scope.Partner, TokenHash: secure.Digest(token)}
	}
	operatorID, operator, operatorScope := account("operator", "read", "write", "list", "deliver", "admin", "connections_manage")
	_, sender, _ := account("sender", "read", "deliver")
	_, reader, _ := account("reader", "read", "list")

	data := []byte("account;amount\n0001;10\n")
	file, _, err := service.Accept(ctx, operatorScope, "delivery-list-source", int64(len(data)), secure.Digest(data), bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	engine := &delivery.Service{Custody: service}
	made := map[string]*store.Delivery{}
	for _, name := range []string{"one.csv", "two.csv", "three.csv"} {
		// Nothing listens at the address, and nothing is sent.
		r, err := engine.Create(ctx, operatorScope, "delivery-list-create-"+name, delivery.Request{FileID: file.ID, Address: "127.0.0.1:9", User: "receiver", Directory: "/inbox",
			Filename: name, HostPublicFile: hostPub, KeyFile: key, KeyPublicFile: keyPub})
		if err != nil {
			t.Fatal(err)
		}
		made[r.Delivery.ID] = r.Delivery
	}
	ids := make([]string, 0, len(made))
	for id := range made {
		ids = append(ids, id)
	}
	slices.Sort(ids)

	list := func(token []byte, query string, want int) ([]byte, delivery.DeliveryPage) {
		t.Helper()
		_, raw := exchangeAPIRequest(t, server, "GET", prefix+"/outbound-deliveries"+query, nil, map[string]string{"Authorization": "Bearer " + string(token)}, nil, want)
		var page delivery.DeliveryPage
		if want == 200 {
			d := json.NewDecoder(bytes.NewReader(raw))
			d.DisallowUnknownFields()
			if err := d.Decode(&page); err != nil {
				t.Fatalf("page %s: %v", raw, err)
			}
		}
		return raw, page
	}
	refused := func(raw []byte, code string) {
		t.Helper()
		var e map[string]string
		if json.Unmarshal(raw, &e) != nil || e["error"] != code {
			t.Fatalf("refusal %s, want %s", raw, code)
		}
	}
	started := time.Now().Add(-time.Minute)
	raw, first := list(operator, "?limit=2", 200)
	if len(first.Deliveries) != 2 || first.Next != ids[1] || first.BlockedByAccessChange || first.Deliveries[0].ID != ids[0] || first.Deliveries[1].ID != ids[1] {
		t.Fatalf("first page %s", raw)
	}
	if bytes.Contains(raw, []byte(key)) || bytes.Contains(raw, []byte(private)) || bytes.Contains(raw, []byte(`"definition"`)) {
		t.Fatalf("the list names the server's key files or the stored definition: %s", raw)
	}
	_, second := list(operator, "?limit=2&after="+first.Next, 200)
	if len(second.Deliveries) != 1 || second.Next != "" || second.Deliveries[0].ID != ids[2] {
		t.Fatalf("second page %+v", second)
	}
	for _, row := range append(first.Deliveries, second.Deliveries...) {
		d := made[row.ID]
		if row.State != "draft" || row.Revision != d.Revision || row.Hash != d.DefinitionHash || row.Attempts != 0 || row.Source.ID != file.ID ||
			row.Source.SHA256 != file.SHA256 || row.Effect.Protocol != "sftp" || row.Effect.FinalPath != "/inbox/"+row.ID+"-"+row.Effect.Filename ||
			row.ChangedAt.Before(started) || row.ChangedAt.After(time.Now().Add(time.Minute)) {
			t.Fatalf("row %+v for %+v", row, d)
		}
	}
	// Queuing one shows its new state, revision and change time.
	queued := made[ids[0]]
	if _, err = engine.Command(ctx, operatorScope, ids[0], "delivery-list-queue", "approve", queued.DefinitionHash, queued.Revision); err != nil {
		t.Fatal(err)
	}
	_, after := list(operator, "?limit=1", 200)
	if len(after.Deliveries) != 1 || after.Deliveries[0].State != "queued" || after.Deliveries[0].Revision != queued.Revision+1 ||
		after.Deliveries[0].ChangedAt.Before(first.Deliveries[0].ChangedAt) {
		t.Fatalf("after queuing %+v", after)
	}
	// Filtered by state: only the queued one, then only the drafts; an
	// unknown state is refused.
	if _, queuedOnly := list(operator, "?state=queued", 200); len(queuedOnly.Deliveries) != 1 || queuedOnly.Deliveries[0].ID != ids[0] || queuedOnly.Next != "" {
		t.Fatalf("queued deliveries %+v", queuedOnly)
	}
	if _, drafts := list(operator, "?state=draft&limit=1", 200); len(drafts.Deliveries) != 1 || drafts.Deliveries[0].ID != ids[1] || drafts.Next != ids[1] {
		t.Fatalf("first draft page %+v", drafts)
	} else if _, rest := list(operator, "?state=draft&limit=1&after="+drafts.Next, 200); len(rest.Deliveries) != 1 || rest.Deliveries[0].ID != ids[2] || rest.Next != "" {
		t.Fatalf("second draft page %+v", rest)
	}
	raw, _ = list(operator, "?state=held", 400)
	refused(raw, "invalid_outbound_dispatch_approval")
	// Agents get the same pages over MCP, under their own credential.
	agentList := func(token []byte, args map[string]any) *mcp.CallToolResult {
		t.Helper()
		httpClient := *server.Client()
		httpClient.Timeout = 15 * time.Second
		httpClient.Transport = mcpCredentialTransport{next: httpClient.Transport, token: &secure.Secret{Bytes: token}, origin: server.URL}
		httpClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		client := mcp.NewClient(&mcp.Implementation{Name: "freightctl-delivery-list-agent", Version: "1"}, &mcp.ClientOptions{Capabilities: &mcp.ClientCapabilities{}})
		session, err := client.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: server.URL + prefix + "/mcp", HTTPClient: &httpClient, MaxRetries: -1}, &mcp.ClientSessionOptions{ProtocolVersion: mcpProtocolVersion})
		if err != nil {
			t.Fatal(err)
		}
		defer session.Close()
		r, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "freightctl.list_outbound_deliveries", Arguments: args})
		if err != nil || r == nil {
			t.Fatal("list_outbound_deliveries", err)
		}
		return r
	}
	same := func(r *mcp.CallToolResult, served []byte) {
		t.Helper()
		var agent, https any
		wire, err := json.Marshal(r.StructuredContent)
		if r.IsError || err != nil || json.Unmarshal(wire, &agent) != nil || json.Unmarshal(served, &https) != nil || !reflect.DeepEqual(agent, https) {
			t.Fatalf("the agent's page %s differs from the served page %s", wire, served)
		}
	}
	servedFirst, pageOne := list(operator, "?limit=2", 200)
	same(agentList(operator, map[string]any{"limit": 2}), servedFirst)
	servedSecond, _ := list(operator, "?limit=2&after="+pageOne.Next, 200)
	same(agentList(operator, map[string]any{"limit": 2, "after": pageOne.Next}), servedSecond)
	servedQueued, _ := list(operator, "?state=queued", 200)
	same(agentList(operator, map[string]any{"state": "queued"}), servedQueued)
	servedOther, _ := list(sender, "", 200)
	same(agentList(sender, map[string]any{}), servedOther)
	if r := agentList(reader, map[string]any{}); !r.IsError || r.Content[0].(*mcp.TextContent).Text != "permission_denied" {
		t.Fatalf("an account without delivery permission listed over MCP: %+v", r.Content)
	}
	_, malformed := errorStatus(store.ErrExchangeInput)
	for _, args := range []map[string]any{{"limit": 0}, {"limit": 101}, {"limit": "x"}, {"after": "not-a-uuid"}, {"cursor": ids[0]}, {"state": "held"}} {
		if r := agentList(operator, args); !r.IsError || r.Content[0].(*mcp.TextContent).Text != malformed {
			t.Fatalf("a malformed page %v over MCP: %+v", args, r.Content)
		}
	}
	// Each sender sees only its own deliveries; reading needs read and
	// deliver at the root, as delivery-status does.
	if _, own := list(sender, "", 200); len(own.Deliveries) != 0 || own.Next != "" || own.BlockedByAccessChange {
		t.Fatalf("another sender listed %+v", own)
	}
	raw, _ = list(reader, "", 403)
	refused(raw, "permission_denied")
	for _, query := range []string{"?limit=0", "?limit=101", "?limit=x", "?after=not-a-uuid"} {
		raw, _ = list(operator, query, 400)
		refused(raw, "invalid_outbound_dispatch_approval")
	}
	// A new grant leaves the old grant's deliveries out and says that
	// unfinished work waits on them.
	if _, err = service.DB.ChangeAccount(ctx, scope, "delivery-list-regrant", store.AccountCommand{Operation: "update", ID: operatorID, ExpectedRevision: 1,
		Policy: &store.AccountPolicy{Label: "operator", Root: "/", Permissions: []string{"read", "write", "list", "deliver", "admin", "connections_manage", "inspect"}}}); err != nil {
		t.Fatal(err)
	}
	servedRegranted, regranted := list(operator, "", 200)
	if len(regranted.Deliveries) != 0 || !regranted.BlockedByAccessChange {
		t.Fatalf("after a new grant %+v", regranted)
	}
	same(agentList(operator, map[string]any{}), servedRegranted)
}
