//go:build integration && (darwin || linux)

package api

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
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

func TestNativeHeldAgentExchangeSurvivesCheckAndReleaseRestarts(t *testing.T) {
	settings := custody.ExchangeSettings{MaxLifetime: time.Hour, MaxSenders: 16, MaxOpenViews: 128, MaxEndpoints: 16}
	service, scope, admin, fixture, refs := browserAPIWithReferences(t, 2*time.Minute, settings)
	cookie, csrf := loginBrowser(t, fixture, scope, admin)
	prefix := "/v1/tenants/" + scope.Tenant + "/partners/" + scope.Partner
	aToken, actorA := exchangeAPIParticipant(t, fixture, prefix, cookie, csrf,
		[]string{"read", "write", "list", "deliver", "check_run", "check_release"})
	bToken, actorB := exchangeAPIParticipant(t, fixture, prefix, cookie, csrf, []string{"read", "list"})
	policy := checks.Policy{Schema: 1, Kind: "csv", Columns: []checks.Column{{Name: "record", Type: "text", Required: true}}}
	_, raw := exchangeAPIRequest(t, fixture, "POST", prefix+"/intake-policy", nil,
		map[string]string{"Authorization": "Bearer " + string(admin.Bytes), "Idempotency-Key": "native-held-policy"},
		exchangeAPIJSON(t, checks.PolicyRequest{Definition: policy}), 200)
	var configured checks.Result
	var version store.Configuration
	if json.Unmarshal(raw, &configured) != nil || json.Unmarshal(configured.Resource, &version) != nil || version.Hash == "" {
		t.Fatal("native held fixture did not install the exact CSV policy")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	limits, _, err := service.ExchangeLimits()
	if err != nil {
		t.Fatal(err)
	}
	endpoint, err := service.DB.RegisterExchangeEndpoint(ctx, scope, "native-held-endpoint", store.ExchangeEndpointCommand{
		Operation: "create", ID: secure.NewID(), Definition: &store.ExchangeEndpointDefinition{
			Schema: 1, Profile: "custody-https-poll-v1", Recipient: actorB, Senders: []store.ExchangeParticipant{actorA},
		},
	}, limits, 16)
	if err != nil {
		t.Fatal("operator endpoint registration", err)
	}
	work := t.TempDir()
	binary, cert, key := filepath.Join(work, "freightctl"), filepath.Join(work, "localhost.crt"), filepath.Join(work, "localhost.key")
	build := exec.CommandContext(ctx, "sh", "scripts/go.sh", "build", "-trimpath", "-buildvcs=false", "-o", binary, "./cmd/freightctl")
	build.Dir = "../.."
	buildLog, err := os.OpenFile(filepath.Join(work, "build.log"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	build.Stdout, build.Stderr = buildLog, buildLog
	buildErr := build.Run()
	closeErr := buildLog.Close()
	if buildErr != nil || closeErr != nil {
		t.Fatal("native build failed; protected fixture log retained for this run", buildErr, closeErr)
	}
	if err = secure.DevCertificate(cert, key); err != nil {
		t.Fatal(err)
	}
	clientTLS, _, err := secure.NativeProofTLS(cert, key)
	if err != nil {
		t.Fatal("native TLS verification setup", err)
	}
	client := &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{TLSClientConfig: clientTLS, DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	defer client.CloseIdleConnections()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	listener.Close()
	origin := "https://" + address
	var child *exec.Cmd
	var childLog *os.File
	starts, kills := 0, 0
	t.Cleanup(func() {
		if child != nil && child.Process != nil {
			child.Process.Kill()
			child.Wait()
		}
		if childLog != nil {
			childLog.Close()
		}
	})
	start := func() {
		t.Helper()
		if child != nil {
			t.Fatal("refusing to replace a live native process")
		}
		childLog, err = os.OpenFile(filepath.Join(work, "daemon-"+strconv.Itoa(starts)+".log"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			t.Fatal(err)
		}
		child = exec.CommandContext(ctx, binary, "serve", "--dsn-file", refs.Runtime, "--storage", refs.Storage,
			"--listen", address, "--cert", cert, "--key", key, "--max-file-bytes", "1048576",
			"--max-stored-bytes", "16777216", "--exchange-max-lifetime", "1h", "--exchange-max-endpoints", "16")
		child.Stdout, child.Stderr = childLog, childLog
		if err = child.Start(); err != nil {
			t.Fatal("native held daemon start", err)
		}
		starts++
		deadline := time.Now().Add(15 * time.Second)
		for {
			request, _ := http.NewRequestWithContext(ctx, "GET", origin+prefix+"/identity", nil)
			request.Header.Set("Authorization", "Bearer "+string(aToken.Bytes))
			response, probeErr := client.Do(request)
			if probeErr == nil {
				response.Body.Close()
				if response.StatusCode == 200 {
					return
				}
			}
			if time.Now().After(deadline) || ctx.Err() != nil {
				t.Fatal("native held daemon unavailable; protected fixture log retained")
			}
			time.Sleep(25 * time.Millisecond)
		}
	}
	stop := func() {
		t.Helper()
		if child == nil || child.Process.Kill() != nil {
			t.Fatal("exact native held daemon kill failed")
		}
		if err := child.Wait(); err == nil {
			t.Fatal("native held daemon did not die")
		}
		child = nil
		kills++
		if err := childLog.Close(); err != nil {
			t.Fatal(err)
		}
		childLog = nil
	}
	call := func(method, route, requestKey string, token *secure.Secret, body []byte, headers map[string]string, expected int) []byte {
		t.Helper()
		request, err := http.NewRequestWithContext(ctx, method, origin+prefix+route, bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Authorization", "Bearer "+string(token.Bytes))
		if requestKey != "" {
			request.Header.Set("Idempotency-Key", requestKey)
		}
		for name, value := range headers {
			request.Header.Set(name, value)
		}
		response, err := client.Do(request)
		if err != nil {
			t.Fatal("native HTTPS control failed", err)
		}
		defer response.Body.Close()
		wire, err := io.ReadAll(io.LimitReader(response.Body, (32<<10)+1))
		if err != nil || len(wire) > 32<<10 || response.StatusCode != expected {
			t.Fatal("native HTTPS status or bound changed", method, route, response.StatusCode, expected, err)
		}
		return wire
	}
	encode := func(v any) []byte {
		t.Helper()
		wire, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return wire
	}
	connect := func(token *secure.Secret) *mcp.ClientSession {
		t.Helper()
		stock := mcp.NewClient(&mcp.Implementation{Name: "freightctl-native-held-proof", Version: "1"},
			&mcp.ClientOptions{Capabilities: &mcp.ClientCapabilities{}})
		httpClient := *client
		httpClient.Transport = mcpCredentialTransport{next: client.Transport, token: token, origin: origin}
		session, err := stock.Connect(ctx, &mcp.StreamableClientTransport{
			Endpoint: origin + prefix + "/mcp", HTTPClient: &httpClient, MaxRetries: -1, DisableStandaloneSSE: true,
		}, &mcp.ClientSessionOptions{ProtocolVersion: mcpProtocolVersion})
		if err != nil {
			t.Fatal("stock MCP could not connect to native held process", err)
		}
		return session
	}
	payload := []byte("record\nvalue\n")
	start()
	raw = call("POST", "/files", "native-held-upload", aToken, payload,
		map[string]string{"Content-Type": "application/octet-stream", "X-File-Size": strconv.Itoa(len(payload)),
			"X-Content-SHA256": secure.Digest(payload)}, 201)
	var accepted struct {
		File       store.File `json:"file"`
		Acceptance string     `json:"acceptance"`
	}
	if json.Unmarshal(raw, &accepted) != nil || accepted.Acceptance != "durable-held-pending-checks-and-release" ||
		accepted.File.SHA256 != secure.Digest(payload) || accepted.File.Size != int64(len(payload)) ||
		!strings.HasPrefix(accepted.File.Policy, "intake-csv-v1:"+version.Hash) {
		t.Fatal("native daemon accepted a different held revision")
	}
	request := store.ExchangeRequest{Schema: 1,
		Artifact:  store.ExchangeArtifact{ID: accepted.File.ID, Size: accepted.File.Size, SHA256: accepted.File.SHA256, Policy: accepted.File.Policy},
		Endpoint:  store.ExchangeEndpointReference{ID: endpoint.Endpoint.ID, Revision: endpoint.Endpoint.Revision, Hash: endpoint.Endpoint.Hash},
		ExpiresAt: time.Now().UTC().Add(10 * time.Minute).Truncate(time.Microsecond), Receipt: "availability-only-v1"}
	_, requestHash, err := store.CanonicalExchangeRequest(request, limits)
	if err != nil {
		t.Fatal(err)
	}
	offerArgs := map[string]any{"request": request, "request_hash": requestHash, "request_key": "native-held-offer"}
	refuseOffer := func() {
		t.Helper()
		sender := connect(aToken)
		defer sender.Close()
		result, err := sender.CallTool(ctx, &mcp.CallToolParams{Name: "freightctl.offer_exchange", Arguments: offerArgs})
		if err != nil || result == nil || !result.IsError {
			t.Fatal("native stock MCP offered a held revision", err)
		}
		wire, _ := json.Marshal(result)
		if bytes.Contains(wire, payload) || bytes.Contains(wire, aToken.Bytes) || bytes.Contains(wire, []byte(accepted.File.ID)) {
			t.Fatal("native held refusal disclosed private bytes or identity")
		}
	}
	stop()
	start()
	call("GET", "/files/"+accepted.File.ID, "", aToken, nil, nil, 409)
	refuseOffer()
	receiver := connect(bToken)
	var incoming store.ArtifactExchangePage
	result, err := receiver.CallTool(ctx, &mcp.CallToolParams{Name: "freightctl.incoming_exchanges",
		Arguments: map[string]any{"endpoint_id": endpoint.Endpoint.ID}})
	if err != nil {
		t.Fatal(err)
	}
	mcpDecodeResult(t, result, &incoming)
	receiver.Close()
	if len(incoming.Exchanges) != 0 {
		t.Fatal("native held revision was advertised to B")
	}
	checkPath := "/checks/" + accepted.File.ID
	raw = call("POST", checkPath+"/run", "native-held-check", aToken, nil, nil, 200)
	var run checks.Result
	if json.Unmarshal(raw, &run) != nil || run.Replayed {
		t.Fatal("native CSV check did not run once")
	}
	stop()
	start()
	refuseOffer()
	raw = call("GET", checkPath, "", aToken, nil, nil, 200)
	var view checks.View
	if json.Unmarshal(raw, &view) != nil || !view.Current || view.Check == nil || view.Check.State != "passed" ||
		view.Check.ReportHash == "" || view.Check.PolicyHash != version.Hash {
		t.Fatal("native restart lost the exact passed check")
	}
	decision := checks.ReleaseDecision{SHA256: accepted.File.SHA256, PolicyHash: view.Check.PolicyHash,
		ReportHash: view.Check.ReportHash, Revision: view.Check.Revision}
	wrong := decision
	wrong.SHA256 = secure.Digest([]byte("different bytes"))
	call("POST", checkPath+"/release", "native-wrong-release", aToken, encode(wrong),
		map[string]string{"Content-Type": "application/json"}, 409)
	refuseOffer()
	raw = call("POST", checkPath+"/release", "native-exact-release", aToken, encode(decision),
		map[string]string{"Content-Type": "application/json"}, 200)
	var released checks.Result
	if json.Unmarshal(raw, &released) != nil || released.Replayed {
		t.Fatal("native exact release lacked its own durable receipt")
	}
	stop()
	start()
	sender := connect(aToken)
	result, err = sender.CallTool(ctx, &mcp.CallToolParams{Name: "freightctl.offer_exchange", Arguments: offerArgs})
	if err != nil {
		t.Fatal("native released offer failed", err)
	}
	var offer store.ArtifactExchangeResult
	mcpDecodeResult(t, result, &offer)
	sender.Close()
	if offer.Replayed || offer.Exchange.Request.Artifact != request.Artifact || offer.Exchange.Recipient != actorB.Actor {
		t.Fatal("native release offered a different revision or recipient")
	}
	receiver = connect(bToken)
	result, err = receiver.CallTool(ctx, &mcp.CallToolParams{Name: "freightctl.incoming_exchanges",
		Arguments: map[string]any{"endpoint_id": endpoint.Endpoint.ID}})
	if err != nil {
		t.Fatal(err)
	}
	mcpDecodeResult(t, result, &incoming)
	receiver.Close()
	if len(incoming.Exchanges) != 1 || incoming.Exchanges[0].ID != offer.Exchange.ID {
		t.Fatal("B did not discover exactly the released native offer")
	}
	header := filepath.Join(work, "receiver.headers")
	if err := os.WriteFile(header, append(append([]byte("Authorization: Bearer "), bToken.Bytes...), '\n'), 0600); err != nil {
		t.Fatal(err)
	}
	output := filepath.Join(work, "received.bin")
	curl := exec.CommandContext(ctx, "curl", "--silent", "--show-error", "--noproxy", "*", "--cacert", cert,
		"--max-time", "15", "--header", "@"+header, "--output", output, "--write-out", "%{http_code}",
		origin+prefix+"/exchanges/"+offer.Exchange.ID+"/file")
	status, err := curl.Output()
	if err != nil || string(status) != "200" {
		t.Fatal("stock curl did not retrieve released native bytes", err)
	}
	actual, err := os.ReadFile(output)
	if err != nil || !bytes.Equal(actual, payload) || secure.Digest(actual) != accepted.File.SHA256 || starts != 4 || kills != 3 {
		t.Fatal("native held acceptance, restarts or independent bytes differed", err, starts, kills)
	}
	// A second notice for the released revision must use live recipient
	// authority at retrieval time. The first stock curl copy cannot be recalled.
	lateEndpoint, err := service.DB.RegisterExchangeEndpoint(ctx, scope, "native-held-late-endpoint", store.ExchangeEndpointCommand{
		Operation: "create", ID: secure.NewID(), Definition: &store.ExchangeEndpointDefinition{
			Schema: 1, Profile: "custody-https-poll-v1", Recipient: actorB, Senders: []store.ExchangeParticipant{actorA},
		},
	}, limits, 16)
	if err != nil {
		t.Fatal("native late endpoint registration", err)
	}
	lateRequest := request
	lateRequest.Endpoint = store.ExchangeEndpointReference{ID: lateEndpoint.Endpoint.ID, Revision: lateEndpoint.Endpoint.Revision, Hash: lateEndpoint.Endpoint.Hash}
	lateRequest.ExpiresAt = time.Now().UTC().Add(10 * time.Minute).Truncate(time.Microsecond)
	_, lateHash, err := store.CanonicalExchangeRequest(lateRequest, limits)
	if err != nil {
		t.Fatal(err)
	}
	sender = connect(aToken)
	result, err = sender.CallTool(ctx, &mcp.CallToolParams{Name: "freightctl.offer_exchange", Arguments: map[string]any{
		"request": lateRequest, "request_hash": lateHash, "request_key": "native-held-before-revocation",
	}})
	if err != nil {
		t.Fatal("native second offer failed", err)
	}
	var lateOffer store.ArtifactExchangeResult
	mcpDecodeResult(t, result, &lateOffer)
	sender.Close()
	if lateOffer.Replayed || lateOffer.Exchange.Request.Artifact != request.Artifact || lateOffer.Exchange.Recipient != actorB.Actor {
		t.Fatal("native second notice changed the released revision or recipient")
	}
	receiver = connect(bToken)
	result, err = receiver.CallTool(ctx, &mcp.CallToolParams{Name: "freightctl.incoming_exchanges",
		Arguments: map[string]any{"endpoint_id": lateEndpoint.Endpoint.ID}})
	if err != nil {
		t.Fatal(err)
	}
	mcpDecodeResult(t, result, &incoming)
	if len(incoming.Exchanges) != 1 || incoming.Exchanges[0].ID != lateOffer.Exchange.ID {
		t.Fatal("B did not see the released second notice before revocation")
	}
	var descriptor struct {
		Path     string                 `json:"relative_download_path"`
		Artifact store.ExchangeArtifact `json:"artifact"`
	}
	result, err = receiver.CallTool(ctx, &mcp.CallToolParams{Name: "freightctl.retrieval_descriptor",
		Arguments: map[string]any{"exchange_id": lateOffer.Exchange.ID}})
	if err != nil {
		t.Fatal(err)
	}
	mcpDecodeResult(t, result, &descriptor)
	if descriptor.Path != prefix+"/exchanges/"+lateOffer.Exchange.ID+"/file" || descriptor.Artifact != request.Artifact {
		t.Fatal("B's second notice changed exact bytes or retrieval route")
	}
	account, err := service.DB.Account(ctx, scope, actorB.Actor)
	if err != nil {
		t.Fatal(err)
	}
	accountPolicy := account.AccountPolicy
	accountPolicy.Permissions = []string{"list"}
	call("POST", "/accounts/commands", "native-held-revoke-read", admin, encode(store.AccountCommand{
		Operation: "update", ID: actorB.Actor, ExpectedRevision: account.Revision, Policy: &accountPolicy,
	}), map[string]string{"Content-Type": "application/json"}, 200)
	for _, operation := range []struct {
		name string
		args map[string]any
	}{
		{"retrieval_descriptor", map[string]any{"exchange_id": lateOffer.Exchange.ID}},
		{"incoming_exchanges", map[string]any{"endpoint_id": lateEndpoint.Endpoint.ID}},
	} {
		denied, callErr := receiver.CallTool(ctx, &mcp.CallToolParams{Name: "freightctl." + operation.name, Arguments: operation.args})
		if callErr == nil && (denied == nil || !denied.IsError) {
			t.Fatal("revoked B reused its live MCP session", operation.name)
		}
		wire, _ := json.Marshal(denied)
		if callErr != nil {
			wire = append(wire, callErr.Error()...)
		}
		if bytes.Contains(wire, payload) || bytes.Contains(wire, bToken.Bytes) ||
			bytes.Contains(wire, []byte(accepted.File.ID)) || bytes.Contains(wire, []byte(lateOffer.Exchange.ID)) {
			t.Fatal("revoked MCP session disclosed released artifact metadata", operation.name)
		}
	}
	receiver.Close()
	call("GET", "/exchanges/"+lateOffer.Exchange.ID+"/file", "", bToken, nil, nil, 403)
	sender = connect(aToken)
	result, err = sender.CallTool(ctx, &mcp.CallToolParams{Name: "freightctl.exchange_receipt",
		Arguments: map[string]any{"exchange_id": lateOffer.Exchange.ID}})
	if err != nil {
		t.Fatal(err)
	}
	var lateReceipt store.OutgoingExchange
	mcpDecodeResult(t, result, &lateReceipt)
	sender.Close()
	if lateReceipt.State != "unavailable" || lateReceipt.Retrieval != "unknown" || lateReceipt.ReceiverPersistence != "unknown" {
		t.Fatal("sender receipt overstated B's revoked pending delivery")
	}
	stop()
	start()
	call("GET", "/exchanges/"+lateOffer.Exchange.ID+"/file", "", bToken, nil, nil, 403)
	if starts != 5 || kills != 4 {
		t.Fatal("native revocation was not checked after a distinct process restart", starts, kills)
	}
	t.Logf("native held release and recipient revocation survived %d process kills and %d starts; stock MCP and curl received only the authorized exact revision", kills, starts)
}
