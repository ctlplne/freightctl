//go:build integration

package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/checks"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestStockMCPHeldArtifactRequiresExactCheckAndRelease(t *testing.T) {
	settings := custody.ExchangeSettings{MaxLifetime: time.Hour, MaxSenders: 16, MaxOpenViews: 128, MaxEndpoints: 16}
	service, scope, admin, server := browserAPI(t, 2*time.Minute, settings)
	cookie, csrf := loginBrowser(t, server, scope, admin)
	prefix := "/v1/tenants/" + scope.Tenant + "/partners/" + scope.Partner
	aToken, actorA := exchangeAPIParticipant(t, server, prefix, cookie, csrf,
		[]string{"read", "write", "list", "deliver", "check_run", "check_release"})
	bToken, actorB := exchangeAPIParticipant(t, server, prefix, cookie, csrf, []string{"read", "list"})
	policy := checks.Policy{Schema: 1, Kind: "csv", Columns: []checks.Column{{Name: "record", Type: "text", Required: true}}}
	_, raw := exchangeAPIRequest(t, server, "POST", prefix+"/intake-policy", nil,
		map[string]string{"Authorization": "Bearer " + string(admin.Bytes), "Idempotency-Key": "mcp-held-policy"},
		exchangeAPIJSON(t, checks.PolicyRequest{Definition: policy}), 200)
	var configured checks.Result
	var version store.Configuration
	if json.Unmarshal(raw, &configured) != nil || json.Unmarshal(configured.Resource, &version) != nil || version.Hash == "" {
		t.Fatal("operator policy receipt did not bind the current CSV definition")
	}
	ctx := t.Context()
	limits, _, err := service.ExchangeLimits()
	if err != nil {
		t.Fatal(err)
	}
	endpoint, err := service.DB.RegisterExchangeEndpoint(ctx, scope, "mcp-held-endpoint", store.ExchangeEndpointCommand{
		Operation: "create", ID: secure.NewID(), Definition: &store.ExchangeEndpointDefinition{
			Schema: 1, Profile: "custody-https-poll-v1", Recipient: actorB, Senders: []store.ExchangeParticipant{actorA},
		},
	}, limits, 16)
	if err != nil {
		t.Fatal("operator endpoint registration", err)
	}
	connect := func(token *secure.Secret) *mcp.ClientSession {
		t.Helper()
		client := mcp.NewClient(&mcp.Implementation{Name: "freightctl-held-exchange-proof", Version: "1"},
			&mcp.ClientOptions{Capabilities: &mcp.ClientCapabilities{}})
		httpClient := *server.Client()
		httpClient.Timeout = 15 * time.Second
		httpClient.Transport = mcpCredentialTransport{next: httpClient.Transport, token: token, origin: server.URL}
		httpClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		session, err := client.Connect(ctx, &mcp.StreamableClientTransport{
			Endpoint: server.URL + prefix + "/mcp", HTTPClient: &httpClient, MaxRetries: -1,
		}, &mcp.ClientSessionOptions{ProtocolVersion: mcpProtocolVersion})
		if err != nil {
			t.Fatal("stock MCP could not connect with its own credential", err)
		}
		return session
	}
	a, b := connect(aToken), connect(bToken)
	defer a.Close()
	defer b.Close()
	payload := []byte("record\nvalue\n")
	upload := func(key string) store.File {
		t.Helper()
		_, body := exchangeAPIRequest(t, server, "POST", prefix+"/files", nil,
			map[string]string{"Authorization": "Bearer " + string(aToken.Bytes), "Idempotency-Key": key,
				"X-File-Size": strconv.Itoa(len(payload)), "X-Content-SHA256": secure.Digest(payload)}, payload, 201)
		var result struct {
			File       store.File `json:"file"`
			Acceptance string     `json:"acceptance"`
		}
		if json.Unmarshal(body, &result) != nil || result.Acceptance != "durable-held-pending-checks-and-release" ||
			result.File.Size != int64(len(payload)) || result.File.SHA256 != secure.Digest(payload) ||
			!strings.HasPrefix(result.File.Policy, "intake-csv-v1:"+version.Hash) {
			t.Fatal("HTTPS accepted the wrong held revision or policy")
		}
		return result.File
	}
	file := upload("mcp-held-source")
	requestFor := func(file store.File) store.ExchangeRequest {
		return store.ExchangeRequest{Schema: 1,
			Artifact:  store.ExchangeArtifact{ID: file.ID, Size: file.Size, SHA256: file.SHA256, Policy: file.Policy},
			Endpoint:  store.ExchangeEndpointReference{ID: endpoint.Endpoint.ID, Revision: endpoint.Endpoint.Revision, Hash: endpoint.Endpoint.Hash},
			ExpiresAt: time.Now().UTC().Add(10 * time.Minute).Truncate(time.Microsecond), Receipt: "availability-only-v1"}
	}
	request := requestFor(file)
	_, requestHash, err := store.CanonicalExchangeRequest(request, limits)
	if err != nil {
		t.Fatal("held exchange request is not canonical", err)
	}
	args := map[string]any{"request": request, "request_hash": requestHash, "request_key": "mcp-held-offer"}
	refused := func(arguments map[string]any) {
		t.Helper()
		result, err := a.CallTool(ctx, &mcp.CallToolParams{Name: "freightctl.offer_exchange", Arguments: arguments})
		if err != nil || result == nil || !result.IsError {
			t.Fatal("stock MCP did not refuse the held revision", err)
		}
		wire, _ := json.Marshal(result)
		if bytes.Contains(wire, payload) || bytes.Contains(wire, aToken.Bytes) || bytes.Contains(wire, []byte(file.ID)) {
			t.Fatal("held offer refusal disclosed bytes, credential or file ID")
		}
	}
	refused(args)
	exchangeAPIRequest(t, server, "GET", prefix+"/files/"+file.ID, nil,
		map[string]string{"Authorization": "Bearer " + string(aToken.Bytes)}, nil, 409)
	var incoming store.ArtifactExchangePage
	result, err := b.CallTool(ctx, &mcp.CallToolParams{Name: "freightctl.incoming_exchanges",
		Arguments: map[string]any{"endpoint_id": endpoint.Endpoint.ID}})
	if err != nil {
		t.Fatal("recipient polling failed", err)
	}
	mcpDecodeResult(t, result, &incoming)
	if len(incoming.Exchanges) != 0 {
		t.Fatal("held bytes were advertised as an incoming offer")
	}
	checkPath := prefix + "/checks/" + file.ID
	_, raw = exchangeAPIRequest(t, server, "POST", checkPath+"/run", nil,
		map[string]string{"Authorization": "Bearer " + string(aToken.Bytes), "Idempotency-Key": "mcp-held-run"}, nil, 200)
	var run checks.Result
	if json.Unmarshal(raw, &run) != nil || run.Replayed {
		t.Fatal("actual CSV check did not run once")
	}
	refused(args)
	_, raw = exchangeAPIRequest(t, server, "GET", checkPath, nil,
		map[string]string{"Authorization": "Bearer " + string(aToken.Bytes)}, nil, 200)
	var view checks.View
	if json.Unmarshal(raw, &view) != nil || !view.Current || view.Check == nil || view.Check.State != "passed" ||
		view.Check.ReportHash == "" || view.Check.PolicyHash != version.Hash {
		t.Fatal("passed check did not bind the exact held file and policy")
	}
	decision := checks.ReleaseDecision{SHA256: file.SHA256, PolicyHash: view.Check.PolicyHash,
		ReportHash: view.Check.ReportHash, Revision: view.Check.Revision}
	wrong := decision
	wrong.SHA256 = secure.Digest([]byte("different bytes"))
	exchangeAPIRequest(t, server, "POST", checkPath+"/release", nil,
		map[string]string{"Authorization": "Bearer " + string(aToken.Bytes), "Idempotency-Key": "mcp-wrong-release"},
		exchangeAPIJSON(t, wrong), 409)
	refused(args)
	_, raw = exchangeAPIRequest(t, server, "POST", checkPath+"/release", nil,
		map[string]string{"Authorization": "Bearer " + string(aToken.Bytes), "Idempotency-Key": "mcp-exact-release"},
		exchangeAPIJSON(t, decision), 200)
	var released checks.Result
	if json.Unmarshal(raw, &released) != nil || released.Replayed {
		t.Fatal("exact release did not create its own durable receipt")
	}
	var offer store.ArtifactExchangeResult
	result, err = a.CallTool(ctx, &mcp.CallToolParams{Name: "freightctl.offer_exchange", Arguments: args})
	if err != nil {
		t.Fatal("released revision could not be offered", err)
	}
	mcpDecodeResult(t, result, &offer)
	if offer.Replayed || offer.Exchange.Request.Artifact != request.Artifact || offer.Exchange.Recipient != actorB.Actor {
		t.Fatal("release published a different revision or recipient")
	}
	second := upload("mcp-second-held-source")
	if second.ID == file.ID {
		t.Fatal("second acceptance reused the approved revision")
	}
	secondRequest := requestFor(second)
	_, secondHash, err := store.CanonicalExchangeRequest(secondRequest, limits)
	if err != nil {
		t.Fatal(err)
	}
	refused(map[string]any{"request": secondRequest, "request_hash": secondHash, "request_key": "mcp-second-held-offer"})
	result, err = b.CallTool(ctx, &mcp.CallToolParams{Name: "freightctl.incoming_exchanges",
		Arguments: map[string]any{"endpoint_id": endpoint.Endpoint.ID}})
	if err != nil {
		t.Fatal("recipient polling after release failed", err)
	}
	mcpDecodeResult(t, result, &incoming)
	if len(incoming.Exchanges) != 1 || incoming.Exchanges[0].ID != offer.Exchange.ID {
		t.Fatal("recipient saw a held second revision or missed the released first")
	}
	_, received := exchangeAPIRequest(t, server, "GET", prefix+"/exchanges/"+offer.Exchange.ID+"/file", nil,
		map[string]string{"Authorization": "Bearer " + string(bToken.Bytes)}, nil, 200)
	if !bytes.Equal(received, payload) || secure.Digest(received) != file.SHA256 {
		t.Fatal("independent HTTPS observer received different released bytes")
	}
}
