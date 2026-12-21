//go:build integration

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type exchangeProcessFixture struct {
	DB             *store.Store
	Administrator  store.Scope
	DSN            string
	Storage        string
	SenderToken    string
	RecipientToken string
	OtherToken     string
	AdminToken     string
	SenderActor    string
	Recipient      string
	Request        store.ExchangeRequest
	Payload        []byte
}

// Native CI only: real executable,PG,storage,TLS and stock curl. The one-purpose
// proxy drops a real committed response;it cannot manufacture an app receipt.
func qualifyExchangeProcessRecovery(t *testing.T, ctx context.Context, f exchangeProcessFixture) {
	t.Helper()
	work := filepath.Join(t.TempDir(), "freightctl-exchange-recovery")
	if err := os.Mkdir(work, 0700); err != nil {
		t.Fatal(err)
	}
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	binary := filepath.Join(work, "freightctl")
	loggedCommand := func(name string, args ...string) {
		t.Helper()
		log, err := os.OpenFile(filepath.Join(work, name+".log"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.CommandContext(ctx, args[0], args[1:]...)
		cmd.Dir = root
		cmd.Stdout = log
		cmd.Stderr = log
		err = cmd.Run()
		closeErr := log.Close()
		if err != nil || closeErr != nil {
			t.Fatal("native command failed;protected log retained", name, err, closeErr)
		}
	}
	loggedCommand("build", "sh", "scripts/go.sh", "build", "-trimpath", "-buildvcs=false", "-o", binary, "./cmd/freightctl")
	binaryBytes, err := os.ReadFile(binary)
	if err != nil {
		t.Fatal(err)
	}
	binaryHash := secure.Digest(binaryBytes)
	binaryBytes = nil
	git := exec.CommandContext(ctx, "git", "rev-parse", "HEAD")
	git.Dir = root
	commitBytes, err := git.Output()
	sourceCommit := strings.TrimSpace(string(commitBytes))
	if err != nil || len(sourceCommit) != 40 {
		t.Fatal("native source commit identity missing", err)
	}
	cert, key := filepath.Join(work, "localhost.crt"), filepath.Join(work, "localhost.key")
	loggedCommand("certificate", binary, "dev-cert", "--cert", cert, "--key", key)
	clientTLS, serverTLS, err := secure.NativeProofTLS(cert, key)
	if err != nil {
		t.Fatal("native TLS proof configuration", err)
	}
	client := &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{TLSClientConfig: clientTLS, DisableKeepAlives: true}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	defer client.CloseIdleConnections()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	listener.Close()
	origin := "https://" + address
	prefix := "/v1/tenants/" + f.Administrator.Tenant + "/partners/" + f.Administrator.Partner
	credential := func(ref string) *secure.Secret {
		t.Helper()
		s, err := secure.ReadSecret(ref, 64)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(s.Close)
		return s
	}
	sender, receiver, unrelated, owner := credential(f.SenderToken), credential(f.RecipientToken), credential(f.OtherToken), credential(f.AdminToken)
	call := func(method, base, route, key string, token *secure.Secret, body []byte, headers map[string]string) (*http.Response, error) {
		r, err := http.NewRequestWithContext(ctx, method, base+prefix+route, bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		r.Header.Set("Authorization", "Bearer "+string(token.Bytes))
		if key != "" {
			r.Header.Set("Idempotency-Key", key)
		}
		if len(body) > 0 {
			r.Header.Set("Content-Type", "application/json")
		}
		for k, v := range headers {
			r.Header.Set(k, v)
		}
		return client.Do(r)
	}
	read := func(r *http.Response, err error, expected int) []byte {
		t.Helper()
		if err != nil {
			t.Fatal("actual HTTPS control failed", err)
		}
		defer r.Body.Close()
		b, err := io.ReadAll(io.LimitReader(r.Body, (32<<10)+1))
		if err != nil || len(b) > 32<<10 || r.StatusCode != expected {
			t.Fatal("actual HTTPS status/bound failed", r.Request.Method, r.Request.URL.Path, r.StatusCode, expected, err)
		}
		return b
	}
	control := func(method, route, key string, token *secure.Secret, body []byte, expected int) []byte {
		t.Helper()
		r, err := call(method, origin, route, key, token, body, nil)
		return read(r, err, expected)
	}
	encode := func(v any) []byte {
		t.Helper()
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	var child *exec.Cmd
	var childLog *os.File
	var pids []int
	kills := 0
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
			t.Fatal("refusing to replace live task-owned daemon")
		}
		var err error
		childLog, err = os.OpenFile(filepath.Join(work, "daemon-"+strconv.Itoa(len(pids))+".log"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			t.Fatal(err)
		}
		child = exec.CommandContext(ctx, binary, "serve", "--dsn-file", f.DSN, "--storage", f.Storage, "--listen", address, "--cert", cert, "--key", key, "--max-file-bytes", "1048576", "--max-stored-bytes", "16777216", "--exchange-max-lifetime", "1h", "--exchange-max-endpoints", "16")
		child.Stdout = childLog
		child.Stderr = childLog
		if err = child.Start(); err != nil {
			t.Fatal("native daemon start", err)
		}
		pids = append(pids, child.Process.Pid)
		deadline := time.Now().Add(15 * time.Second)
		for {
			r, err := call("GET", origin, "/identity", "", sender, nil, nil)
			if err == nil {
				read(r, nil, 200)
				return
			}
			if time.Now().After(deadline) || ctx.Err() != nil {
				t.Fatal("actual daemon unavailable;protected log retained")
			}
			time.Sleep(25 * time.Millisecond)
		}
	}
	kill := func() {
		t.Helper()
		if child == nil || child.Process.Kill() != nil {
			t.Fatal("exact task-owned daemon kill failed")
		}
		if err := child.Wait(); err == nil {
			t.Fatal("kill did not terminate process")
		}
		child = nil
		kills++
		if err := childLog.Close(); err != nil {
			t.Fatal(err)
		}
		childLog = nil
	}
	countIntents := func() int {
		t.Helper()
		tx, err := f.DB.Begin(ctx, f.Administrator)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Tx.Rollback(ctx)
		var n int
		if err = tx.Tx.QueryRow(ctx, `SELECT count(*) FROM delivery_intents`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	intentsBefore := countIntents()
	start()
	r, err := call("POST", origin, "/files", "process-source", sender, f.Payload, map[string]string{"Content-Type": "application/octet-stream", "X-File-Size": strconv.Itoa(len(f.Payload)), "X-Content-SHA256": secure.Digest(f.Payload)})
	var accepted struct {
		File       store.File `json:"file"`
		Acceptance string     `json:"acceptance"`
	}
	if json.Unmarshal(read(r, err, 201), &accepted) != nil || !store.ValidID(accepted.File.ID) || accepted.File.Size != int64(len(f.Payload)) || accepted.File.SHA256 != secure.Digest(f.Payload) || accepted.Acceptance != "durable-local-integrity-only" {
		t.Fatal("actual durable acceptance changed bytes")
	}
	storeIdentity, err := os.ReadFile(filepath.Join(f.Storage, ".freightctl-storage-id"))
	if err != nil {
		t.Fatal(err)
	}
	kill()
	start()
	var source store.ExchangeArtifact
	if json.Unmarshal(control("GET", "/exchange-sources/"+accepted.File.ID, "", sender, nil, 200), &source) != nil || source.ID != accepted.File.ID || source.SHA256 != accepted.File.SHA256 {
		t.Fatal("acknowledged source lost after process death")
	}
	request := f.Request
	request.Artifact = store.ExchangeArtifact{ID: accepted.File.ID, Size: accepted.File.Size, SHA256: accepted.File.SHA256, Policy: accepted.File.Policy}
	request.ExpiresAt = time.Now().UTC().Add(10 * time.Minute).Truncate(time.Microsecond)
	limits := store.ExchangeLimits{MaxArtifactBytes: 1 << 20, MaxLifetime: time.Hour, MaxSenders: 16}
	_, expectedHash, err := store.CanonicalExchangeRequest(request, limits)
	if err != nil {
		t.Fatal("invalid frozen process recovery request", err)
	}
	target, _ := url.Parse(origin)
	proxy := httputil.NewSingleHostReverseProxy(target)
	proxy.Transport = &http.Transport{TLSClientConfig: clientTLS, DisableKeepAlives: true}
	type upstreamReceipt struct {
		Result store.ArtifactExchangeResult
		Err    error
	}
	observed := make(chan upstreamReceipt, 1)
	drop := errors.New("task-owned committed-response fault")
	proxy.ModifyResponse = func(response *http.Response) error {
		defer response.Body.Close()
		body, err := io.ReadAll(io.LimitReader(response.Body, (32<<10)+1))
		var receipt store.ArtifactExchangeResult
		if err != nil || response.StatusCode != 201 || len(body) > 32<<10 || json.Unmarshal(body, &receipt) != nil || receipt.Replayed || !store.ValidID(receipt.Exchange.ID) {
			observed <- upstreamReceipt{Err: errors.New("no confirmed new upstream offer")}
		} else {
			observed <- upstreamReceipt{Result: receipt}
		}
		return drop
	}
	proxy.ErrorHandler = func(w http.ResponseWriter, _ *http.Request, err error) {
		if errors.Is(err, drop) {
			if h, ok := w.(http.Hijacker); ok {
				if conn, _, err := h.Hijack(); err == nil {
					conn.Close()
					return
				}
			}
		}
		http.Error(w, "task-owned transport failure", 502)
	}
	fault := httptest.NewUnstartedServer(proxy)
	fault.TLS = serverTLS
	fault.StartTLS()
	defer fault.Close()
	r, err = call("POST", fault.URL, "/exchanges", "process-original-offer", sender, encode(request), nil)
	if r != nil {
		r.Body.Close()
	}
	if err == nil {
		t.Fatal("committed response reached client despite transport fault")
	}
	var original store.ArtifactExchangeResult
	select {
	case upstream := <-observed:
		if upstream.Err != nil {
			t.Fatal(upstream.Err)
		}
		original = upstream.Result
	case <-ctx.Done():
		t.Fatal("no upstream receipt at response-loss boundary")
	}
	_, observedHash, err := store.CanonicalExchangeRequest(original.Exchange.Request, limits)
	if err != nil || original.Exchange.RequestHash != expectedHash || observedHash != expectedHash || original.Exchange.Sender != f.SenderActor || original.Exchange.Recipient != f.Recipient {
		t.Fatal("upstream changed artifact,request or participants")
	}
	kill()
	start()
	mcpStarted := time.Now()
	connectStockMCP := func(token *secure.Secret) *mcp.ClientSession {
		t.Helper()
		stock := mcp.NewClient(&mcp.Implementation{Name: "freightctl-native-exchange-proof", Version: "1"}, &mcp.ClientOptions{Capabilities: &mcp.ClientCapabilities{}})
		httpClient := *client
		httpClient.Transport = nativeExchangeMCPTransport{next: client.Transport, token: token, origin: origin}
		session, err := stock.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: origin + prefix + "/mcp", HTTPClient: &httpClient, MaxRetries: -1, DisableStandaloneSSE: true},
			&mcp.ClientSessionOptions{ProtocolVersion: "2026-07-28"})
		if err != nil {
			t.Fatal("stock MCP could not connect to the restarted native service", err)
		}
		return session
	}
	callStockMCP := func(session *mcp.ClientSession, name string, args map[string]any, value any) {
		t.Helper()
		result, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "freightctl." + name, Arguments: args})
		if err != nil || result == nil || result.IsError {
			t.Fatal("stock MCP could not recover the durable exchange", name, err)
		}
		raw, err := json.Marshal(result.StructuredContent)
		if err != nil || len(raw) > 32<<10 || bytes.Contains(raw, sender.Bytes) || bytes.Contains(raw, receiver.Bytes) || bytes.Contains(raw, f.Payload) || json.Unmarshal(raw, value) != nil {
			t.Fatal("stock MCP result did not match the ordinary exchange receipt", name, err)
		}
	}
	stockSender := connectStockMCP(sender)
	var mcpRecovered store.ArtifactExchangeResult
	callStockMCP(stockSender, "offer_exchange", map[string]any{"request": request, "request_hash": expectedHash, "request_key": "process-original-offer"}, &mcpRecovered)
	_ = stockSender.Close()
	if !mcpRecovered.Replayed || mcpRecovered.Exchange.ID != original.Exchange.ID || mcpRecovered.Exchange.EventID != original.Exchange.EventID || mcpRecovered.Exchange.RequestHash != original.Exchange.RequestHash {
		t.Fatal("stock MCP did not recover the original offer after process death")
	}
	stockRecipient := connectStockMCP(receiver)
	var mcpIncoming store.ArtifactExchangePage
	callStockMCP(stockRecipient, "incoming_exchanges", map[string]any{"endpoint_id": request.Endpoint.ID}, &mcpIncoming)
	_ = stockRecipient.Close()
	if len(mcpIncoming.Exchanges) != 1 || mcpIncoming.Exchanges[0].ID != original.Exchange.ID {
		t.Fatal("stock MCP recipient did not discover the original offer after restart")
	}
	var recovered store.ArtifactExchangeResult
	if json.Unmarshal(control("POST", "/exchanges", "process-original-offer", sender, encode(request), 200), &recovered) != nil || !recovered.Replayed || recovered.Exchange.ID != original.Exchange.ID || recovered.Exchange.EventID != original.Exchange.EventID || recovered.Exchange.RequestHash != original.Exchange.RequestHash {
		t.Fatal("restart changed original offer receipt")
	}
	t.Logf("stock MCP sender and recipient recovered the same committed offer after a lost response and native process death in %s", time.Since(mcpStarted))
	changed := request
	changed.Artifact.Size++
	control("POST", "/exchanges", "process-original-offer", sender, encode(changed), 409)
	var page store.ArtifactExchangePage
	if json.Unmarshal(control("GET", "/exchange-endpoints/"+request.Endpoint.ID+"/incoming", "", receiver, nil, 200), &page) != nil || len(page.Exchanges) != 1 || page.Exchanges[0].ID != original.Exchange.ID {
		t.Fatal("restart discovery changed identity")
	}
	control("GET", "/exchanges/"+original.Exchange.ID, "", unrelated, nil, 404)
	header := filepath.Join(work, "receiver.headers")
	if err = os.WriteFile(header, append(append([]byte("Authorization: Bearer "), receiver.Bytes...), '\n'), 0600); err != nil {
		t.Fatal(err)
	}
	output := filepath.Join(work, "received.bin")
	curl := exec.CommandContext(ctx, "curl", "--silent", "--show-error", "--noproxy", "*", "--cacert", cert, "--max-time", "15", "--header", "@"+header, "--output", output, "--write-out", "%{http_code}", origin+prefix+"/exchanges/"+original.Exchange.ID+"/file")
	status, err := curl.Output()
	if err != nil || string(status) != "200" {
		t.Fatal("stock curl retrieval failed", err)
	}
	actual, err := os.ReadFile(output)
	if err != nil || !bytes.Equal(actual, f.Payload) || secure.Digest(actual) != accepted.File.SHA256 {
		t.Fatal("independent stock receiver bytes differ", err)
	}
	integrity := qualifyNativeExchangeIntegritySurfaces(t, ctx, f, binary, work, origin, client, original.Exchange)
	control("POST", "/exchanges", "receive-is-not-forwarding", receiver, encode(request), 403)
	account, err := f.DB.Account(ctx, f.Administrator, f.Recipient)
	if err != nil {
		t.Fatal(err)
	}
	policy := account.AccountPolicy
	policy.Permissions = []string{"list"}
	control("POST", "/accounts/commands", "process-revoke-read", owner, encode(store.AccountCommand{Operation: "update", ID: f.Recipient, ExpectedRevision: account.Revision, Policy: &policy}), 200)
	kill()
	start()
	control("GET", "/exchanges/"+original.Exchange.ID, "", receiver, nil, 403)
	control("GET", "/exchanges/"+original.Exchange.ID+"/file", "", receiver, nil, 403)
	var afterRevocation store.ExchangeIntegrityReport
	if json.Unmarshal(control("GET", "/exchanges/"+original.Exchange.ID+"/integrity-report?direction=outgoing", "", sender, nil, 200), &afterRevocation) != nil || afterRevocation != integrity {
		t.Fatal("reader revocation changed the sender's original integrity report")
	}
	if json.Unmarshal(control("POST", "/exchanges", "process-original-offer", sender, encode(request), 200), &recovered) != nil || !recovered.Replayed || recovered.Exchange.ID != original.Exchange.ID {
		t.Fatal("revocation erased sender original receipt")
	}
	currentStoreIdentity, err := os.ReadFile(filepath.Join(f.Storage, ".freightctl-storage-id"))
	if err != nil || !bytes.Equal(currentStoreIdentity, storeIdentity) || countIntents() != intentsBefore {
		t.Fatal("restart changed custody identity or created onward work")
	}
	tx, err := f.DB.Begin(ctx, f.Administrator)
	if err != nil {
		t.Fatal(err)
	}
	var offers, commands, files int
	const cardinality = `SELECT (SELECT count(*) FROM artifact_exchanges WHERE request_hash=$1),(SELECT count(*) FROM artifact_exchange_commands WHERE request_key='process-original-offer' AND exchange_id=$2),(SELECT count(*) FROM files WHERE file_id=$3)`
	err = tx.Tx.QueryRow(ctx, cardinality, original.Exchange.RequestHash, original.Exchange.ID, accepted.File.ID).Scan(&offers, &commands, &files)
	tx.Tx.Rollback(ctx)
	if err != nil || offers != 0 || commands != 0 || files != 1 {
		t.Fatal("administrator bypassed actor-private exchange journals", err)
	}
	// Count private offers/commands as the actual sender. Root metadata access
	// does not supply another actor's exchange-journal authority.
	senderCredential, err := secure.ReadSecret(f.SenderToken, 64)
	if err != nil {
		t.Fatal("restart sender observation credential unavailable")
	}
	senderScope := store.Scope{Tenant: f.Administrator.Tenant, Partner: f.Administrator.Partner, TokenHash: secure.Digest(senderCredential.Bytes)}
	senderCredential.Close()
	tx, err = f.DB.Begin(ctx, senderScope)
	if err != nil {
		t.Fatal(err)
	}
	if tx.Actor != f.SenderActor {
		tx.Tx.Rollback(ctx)
		t.Fatal("restart observer changed the actual sender")
	}
	err = tx.Tx.QueryRow(ctx, cardinality, original.Exchange.RequestHash, original.Exchange.ID, accepted.File.ID).Scan(&offers, &commands, &files)
	tx.Tx.Rollback(ctx)
	if err != nil || offers != 1 || commands != 1 || files != 1 || kills != 3 || len(pids) != 4 {
		t.Fatal("native restart acceptance/offer/receipt cardinality", err, offers, commands, files, kills, len(pids))
	}
	for i := 1; i < len(pids); i++ {
		if pids[i] == pids[i-1] {
			t.Fatal("daemon process instance did not change")
		}
	}
	// The incoming view cannot become B's source. An operator must first
	// grant independent send authority, and B must accept its own new bytes.
	account, err = f.DB.Account(ctx, f.Administrator, f.Recipient)
	if err != nil {
		t.Fatal(err)
	}
	policy = account.AccountPolicy
	policy.Permissions = []string{"read", "write", "list", "deliver"}
	control("POST", "/accounts/commands", "process-authorize-reply", owner,
		encode(store.AccountCommand{Operation: "update", ID: f.Recipient, ExpectedRevision: account.Revision, Policy: &policy}), 200)
	participant := func(token *secure.Secret) store.ExchangeParticipant {
		t.Helper()
		var identity store.Identity
		if json.Unmarshal(control("GET", "/identity", "", token, nil, 200), &identity) != nil || !store.ValidID(identity.Actor) {
			t.Fatal("new reply authority lacked an authenticated identity")
		}
		return store.ExchangeParticipant{Tenant: identity.Tenant, Partner: identity.Partner, Actor: identity.Actor,
			AuthorityRevision: identity.AuthorityRevision, RootPolicyDigest: identity.RootPolicyDigest}
	}
	actorA, actorB := participant(sender), participant(receiver)
	replyEndpointCommand := store.ExchangeEndpointCommand{Operation: "create", ID: secure.NewID(), Definition: &store.ExchangeEndpointDefinition{
		Schema: 1, Profile: "custody-https-poll-v1", Recipient: actorA, Senders: []store.ExchangeParticipant{actorB},
	}}
	var replyEndpoint store.ExchangeEndpointResult
	if json.Unmarshal(control("POST", "/exchange-endpoints/commands", "process-reply-endpoint", owner,
		encode(replyEndpointCommand), 200), &replyEndpoint) != nil || replyEndpoint.Endpoint.ID != replyEndpointCommand.ID {
		t.Fatal("operator did not register the reverse endpoint")
	}
	replyRequest := request
	replyRequest.Endpoint = store.ExchangeEndpointReference{ID: replyEndpoint.Endpoint.ID, Revision: replyEndpoint.Endpoint.Revision, Hash: replyEndpoint.Endpoint.Hash}
	replyRequest.ReplyTo = original.Exchange.ID
	replyRequest.ExpiresAt = time.Now().UTC().Add(10 * time.Minute).Truncate(time.Microsecond)
	control("POST", "/exchanges", "process-reply-cannot-forward", receiver, encode(replyRequest), 404)
	replyBytes := []byte("agent B's separately authorized response\n")
	r, err = call("POST", origin, "/files", "process-reply-source", receiver, replyBytes,
		map[string]string{"Content-Type": "application/octet-stream", "X-File-Size": strconv.Itoa(len(replyBytes)), "X-Content-SHA256": secure.Digest(replyBytes)})
	var replyFile struct {
		File store.File `json:"file"`
	}
	if json.Unmarshal(read(r, err, 201), &replyFile) != nil || !store.ValidID(replyFile.File.ID) ||
		replyFile.File.ID == accepted.File.ID || replyFile.File.SHA256 != secure.Digest(replyBytes) {
		t.Fatal("B's newly owned reply bytes were not durably accepted")
	}
	replyRequest.Artifact = store.ExchangeArtifact{ID: replyFile.File.ID, Size: replyFile.File.Size,
		SHA256: replyFile.File.SHA256, Policy: replyFile.File.Policy}
	_, replyHash, err := store.CanonicalExchangeRequest(replyRequest, limits)
	if err != nil {
		t.Fatal("new reply request is not canonical", err)
	}
	stockRecipient = connectStockMCP(receiver)
	var reply store.ArtifactExchangeResult
	callStockMCP(stockRecipient, "offer_exchange", map[string]any{"request": replyRequest, "request_hash": replyHash,
		"request_key": "process-separate-reply"}, &reply)
	_ = stockRecipient.Close()
	if reply.Replayed || reply.Exchange.Request.ReplyTo != original.Exchange.ID || reply.Exchange.ID == original.Exchange.ID ||
		reply.Exchange.Request.Artifact != replyRequest.Artifact || reply.Exchange.Sender != f.Recipient || reply.Exchange.Recipient != f.SenderActor {
		t.Fatal("B's new MCP offer reused the source or original authority")
	}
	stockSender = connectStockMCP(sender)
	callStockMCP(stockSender, "incoming_exchanges", map[string]any{"endpoint_id": replyEndpoint.Endpoint.ID}, &mcpIncoming)
	_ = stockSender.Close()
	if len(mcpIncoming.Exchanges) != 1 || mcpIncoming.Exchanges[0].ID != reply.Exchange.ID {
		t.Fatal("A did not discover B's separate reply")
	}
	if !bytes.Equal(control("GET", "/exchanges/"+reply.Exchange.ID+"/file", "", sender, nil, 200), replyBytes) {
		t.Fatal("A received different reply bytes")
	}
	senderHeader := filepath.Join(work, "sender.headers")
	if err = os.WriteFile(senderHeader, append(append([]byte("Authorization: Bearer "), sender.Bytes...), '\n'), 0600); err != nil {
		t.Fatal(err)
	}
	replyOutput := filepath.Join(work, "reply-received.bin")
	curl = exec.CommandContext(ctx, "curl", "--silent", "--show-error", "--noproxy", "*", "--cacert", cert,
		"--max-time", "15", "--header", "@"+senderHeader, "--output", replyOutput, "--write-out", "%{http_code}",
		origin+prefix+"/exchanges/"+reply.Exchange.ID+"/file")
	status, err = curl.Output()
	if err != nil || string(status) != "200" {
		t.Fatal("stock curl could not retrieve B's reply", err)
	}
	actual, err = os.ReadFile(replyOutput)
	if err != nil || !bytes.Equal(actual, replyBytes) || secure.Digest(actual) != replyFile.File.SHA256 {
		t.Fatal("independent stock reply bytes differ", err)
	}
	var replyReplay store.ArtifactExchangeResult
	if json.Unmarshal(control("POST", "/exchanges", "process-separate-reply", receiver, encode(replyRequest), 200), &replyReplay) != nil ||
		!replyReplay.Replayed || replyReplay.Exchange.ID != reply.Exchange.ID || replyReplay.Exchange.EventID != reply.Exchange.EventID ||
		countIntents() != intentsBefore {
		t.Fatal("HTTPS did not recover B's original MCP reply receipt")
	}
	lateEndpointCommand := store.ExchangeEndpointCommand{Operation: "create", ID: secure.NewID(), Definition: &store.ExchangeEndpointDefinition{
		Schema: 1, Profile: "custody-https-poll-v1", Recipient: actorB, Senders: []store.ExchangeParticipant{actorA},
	}}
	var lateEndpoint store.ExchangeEndpointResult
	if json.Unmarshal(control("POST", "/exchange-endpoints/commands", "process-late-endpoint", owner,
		encode(lateEndpointCommand), 200), &lateEndpoint) != nil || lateEndpoint.Endpoint.ID != lateEndpointCommand.ID {
		t.Fatal("operator did not register the pre-revocation receive endpoint")
	}
	lateRequest := request
	lateRequest.Endpoint = store.ExchangeEndpointReference{ID: lateEndpoint.Endpoint.ID, Revision: lateEndpoint.Endpoint.Revision, Hash: lateEndpoint.Endpoint.Hash}
	lateRequest.ExpiresAt = time.Now().UTC().Add(10 * time.Minute).Truncate(time.Microsecond)
	_, lateHash, err := store.CanonicalExchangeRequest(lateRequest, limits)
	if err != nil {
		t.Fatal("pre-revocation offer is not canonical", err)
	}
	stockSender = connectStockMCP(sender)
	var lateOffer store.ArtifactExchangeResult
	callStockMCP(stockSender, "offer_exchange", map[string]any{"request": lateRequest, "request_hash": lateHash,
		"request_key": "process-offer-before-read-revocation"}, &lateOffer)
	_ = stockSender.Close()
	if lateOffer.Replayed || lateOffer.Exchange.Recipient != f.Recipient || lateOffer.Exchange.Request.Artifact != request.Artifact {
		t.Fatal("pre-revocation offer changed recipient or immutable bytes")
	}
	stockRecipient = connectStockMCP(receiver)
	callStockMCP(stockRecipient, "incoming_exchanges", map[string]any{"endpoint_id": lateEndpoint.Endpoint.ID}, &mcpIncoming)
	if len(mcpIncoming.Exchanges) != 1 || mcpIncoming.Exchanges[0].ID != lateOffer.Exchange.ID {
		t.Fatal("B did not see the pending offer before read authority was removed")
	}
	var lateDescriptor struct {
		Path     string                 `json:"relative_download_path"`
		Artifact store.ExchangeArtifact `json:"artifact"`
	}
	callStockMCP(stockRecipient, "retrieval_descriptor", map[string]any{"exchange_id": lateOffer.Exchange.ID}, &lateDescriptor)
	if lateDescriptor.Path != prefix+"/exchanges/"+lateOffer.Exchange.ID+"/file" || lateDescriptor.Artifact != lateRequest.Artifact {
		t.Fatal("B's notice changed the exact bytes or download route")
	}
	account, err = f.DB.Account(ctx, f.Administrator, f.Recipient)
	if err != nil {
		t.Fatal(err)
	}
	policy = account.AccountPolicy
	policy.Permissions = []string{"list"}
	control("POST", "/accounts/commands", "process-revoke-before-retrieval", owner,
		encode(store.AccountCommand{Operation: "update", ID: f.Recipient, ExpectedRevision: account.Revision, Policy: &policy}), 200)
	for _, tool := range []struct {
		name string
		args map[string]any
	}{
		{"retrieval_descriptor", map[string]any{"exchange_id": lateOffer.Exchange.ID}},
		{"incoming_exchanges", map[string]any{"endpoint_id": lateEndpoint.Endpoint.ID}},
	} {
		result, callErr := stockRecipient.CallTool(ctx, &mcp.CallToolParams{Name: "freightctl." + tool.name, Arguments: tool.args})
		if callErr == nil && (result == nil || !result.IsError) {
			t.Fatal("revoked B reused its live stock MCP session", tool.name)
		}
		wire, _ := json.Marshal(result)
		if callErr != nil {
			wire = append(wire, callErr.Error()...)
		}
		if bytes.Contains(wire, f.Payload) || bytes.Contains(wire, receiver.Bytes) || bytes.Contains(wire, []byte(lateOffer.Exchange.ID)) {
			t.Fatal("revoked MCP response disclosed artifact or exchange metadata", tool.name)
		}
	}
	_ = stockRecipient.Close()
	control("GET", "/exchanges/"+lateOffer.Exchange.ID+"/file", "", receiver, nil, 403)
	stockSender = connectStockMCP(sender)
	var lateReceipt store.OutgoingExchange
	callStockMCP(stockSender, "exchange_receipt", map[string]any{"exchange_id": lateOffer.Exchange.ID}, &lateReceipt)
	_ = stockSender.Close()
	if lateReceipt.State != "unavailable" || lateReceipt.Retrieval != "unknown" || lateReceipt.ReceiverPersistence != "unknown" {
		t.Fatal("A's receipt upgraded a revoked pending notice into a retrieval or durable receiver claim")
	}
	countFiles := func() int {
		t.Helper()
		tx, err := f.DB.Begin(ctx, f.Administrator)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Tx.Rollback(ctx)
		var n int
		if err := tx.Tx.QueryRow(ctx, `SELECT count(*) FROM files`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	filesBeforeInterrupt := countFiles()
	if len(f.Payload) < 2 {
		t.Fatal("interrupted upload fixture needs at least two bytes")
	}
	partial, err := secure.NativeProofDialTLS(ctx, address, cert)
	if err != nil {
		t.Fatal("interrupted upload could not authenticate the actual daemon", err)
	}
	defer partial.Close()
	_, err = fmt.Fprintf(partial, "POST %s/files HTTP/1.1\r\nHost: %s\r\nAuthorization: Bearer %s\r\nIdempotency-Key: process-interrupted-upload\r\nContent-Type: application/octet-stream\r\nX-File-Size: %d\r\nX-Content-SHA256: %s\r\nContent-Length: %d\r\nConnection: close\r\n\r\n",
		prefix, address, sender.Bytes, len(f.Payload), secure.Digest(f.Payload), len(f.Payload))
	if err != nil {
		t.Fatal("interrupted upload headers did not reach the daemon", err)
	}
	if _, err = partial.Write(f.Payload[:len(f.Payload)/2]); err != nil {
		t.Fatal("interrupted upload prefix did not reach the daemon", err)
	}
	if err = partial.SetReadDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	var probe [1]byte
	if n, readErr := partial.Read(probe[:]); n != 0 {
		t.Fatal("incomplete upload produced a response before process death")
	} else if timeout, ok := readErr.(net.Error); !ok || !timeout.Timeout() {
		t.Fatal("daemon ended the incomplete upload before the planned process kill", readErr)
	}
	kill()
	_ = partial.Close()
	start()
	if countFiles() != filesBeforeInterrupt || countIntents() != intentsBefore {
		t.Fatal("incomplete upload published a file or delivery intent across process death")
	}
	r, err = call("POST", origin, "/files", "process-interrupted-upload", sender, f.Payload,
		map[string]string{"Content-Type": "application/octet-stream", "X-File-Size": strconv.Itoa(len(f.Payload)), "X-Content-SHA256": secure.Digest(f.Payload)})
	var resumedUpload struct {
		File store.File `json:"file"`
	}
	if json.Unmarshal(read(r, err, 201), &resumedUpload) != nil || !store.ValidID(resumedUpload.File.ID) ||
		resumedUpload.File.SHA256 != secure.Digest(f.Payload) || resumedUpload.File.Size != int64(len(f.Payload)) ||
		countFiles() != filesBeforeInterrupt+1 {
		t.Fatal("full same-key upload did not start a fresh, exact durable acceptance")
	}
	evidence := map[string]any{"kind": "native-artifact-exchange-process-recovery", "state": "passed", "binary_sha256": binaryHash, "artifact_sha256": accepted.File.SHA256, "size_bytes": len(f.Payload), "file_id": accepted.File.ID, "exchange_id": original.Exchange.ID, "request_hash": original.Exchange.RequestHash, "starts": len(pids), "process_kills": kills, "committed_response_dropped": true, "original_receipt_recovered": true, "independent_receiver": "stock-curl-exact-bytes", "revocation_survives_restart": true, "extra_delivery_intents": 0, "receiver_persistence": "unknown", "business_processing": "unknown"}
	evidence["reply_exchange_id"] = reply.Exchange.ID
	evidence["reply_artifact_sha256"] = replyFile.File.SHA256
	evidence["partial_upload_published"] = false
	evidence["same_key_full_upload_accepted_after_kill"] = true
	evidence["notice_then_read_revocation_refused"] = true
	evidence["source_commit"] = sourceCommit
	encoded, _ := json.Marshal(evidence)
	t.Log(string(encoded))
}
