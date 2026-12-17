//go:build integration && graphcontract && (linux || darwin)

package api

import (
	"bytes"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/delivery"
	"github.com/ctlplne/freightctl/internal/protectedfs"
	"github.com/ctlplne/freightctl/internal/store"
)

// graphContract is a contract fake of the three Microsoft services a
// OneDrive or SharePoint delivery talks to: the Entra ID token endpoint,
// Graph and the drive's content host. It follows Microsoft's documented
// upload-session behavior (deferCommit, conflictBehavior=fail, 320 KiB
// chunk multiples, nextExpectedRanges, the empty commit POST, the
// pre-authenticated download URL). It establishes freightctl's own
// PostgreSQL, review, receipt and recovery behavior; it does not qualify
// Microsoft's live service.
type graphContract struct {
	mu       sync.Mutex
	content  string // host:port the URLs name
	items    map[string][]byte
	sessions map[string]string
	data     map[string][]byte
	requests int
}

func (g *graphContract) item(name string, data []byte) map[string]any {
	q := secure.NewQuickXorHash()
	q.Write(data)
	return map[string]any{"id": "01" + strings.ToUpper(secure.Digest([]byte(name))[:30]), "name": name[strings.LastIndexByte(name, '/')+1:], "eTag": `"{E},1"`, "size": len(data),
		"file":                         map[string]any{"hashes": map[string]string{"quickXorHash": secure.QuickXorBase64(q)}},
		"@microsoft.graph.downloadUrl": "https://" + g.content + "/download/" + url.PathEscape(name) + "?tempauth=capability"}
}

func (g *graphContract) serve(kind string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		g.mu.Lock()
		defer g.mu.Unlock()
		g.requests++
		drive := "/v1.0/drives/b!partner-drive"
		switch {
		case kind == "token":
			if r.ParseForm() != nil || r.PostForm.Get("grant_type") != "client_credentials" || r.PostForm.Get("client_assertion") == "" {
				w.WriteHeader(400)
				return
			}
			json.NewEncoder(w).Encode(map[string]any{"token_type": "Bearer", "expires_in": 3599, "access_token": "contract-token-not-for-logs"})
		case kind == "graph" && r.Header.Get("Authorization") != "Bearer contract-token-not-for-logs":
			w.WriteHeader(401)
		case kind == "graph" && r.Method == http.MethodGet && r.URL.Path == drive:
			json.NewEncoder(w).Encode(map[string]string{"id": "b!partner-drive"})
		case kind == "graph" && r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, ":/createUploadSession"):
			name := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, drive+"/root:/"), ":/createUploadSession")
			if _, exists := g.items[name]; exists {
				w.WriteHeader(409)
				return
			}
			id := secure.NewID()
			g.sessions[id] = name
			json.NewEncoder(w).Encode(map[string]any{"uploadUrl": "https://" + g.content + "/up/" + id + "?guid=capability"})
		case kind == "graph" && r.Method == http.MethodPut && strings.HasSuffix(r.URL.Path, ":/content"):
			name := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, drive+"/root:/"), ":/content")
			if _, exists := g.items[name]; exists || r.URL.Query().Get("@microsoft.graph.conflictBehavior") != "fail" {
				w.WriteHeader(409)
				return
			}
			body, _ := io.ReadAll(r.Body)
			g.items[name] = body
			w.WriteHeader(201)
			json.NewEncoder(w).Encode(g.item(name, body))
		case kind == "graph" && r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, drive+"/root:/"):
			name := strings.TrimPrefix(r.URL.Path, drive+"/root:/")
			if body, ok := g.items[name]; ok {
				json.NewEncoder(w).Encode(g.item(name, body))
				return
			}
			w.WriteHeader(404)
		case kind == "content" && r.Header.Get("Authorization") != "":
			w.WriteHeader(400)
		case kind == "content" && strings.HasPrefix(r.URL.Path, "/up/"):
			id := strings.TrimPrefix(r.URL.Path, "/up/")
			name, ok := g.sessions[id]
			if !ok {
				w.WriteHeader(404)
				return
			}
			if r.Method == http.MethodPut {
				var from, to, total int64
				chunk, _ := io.ReadAll(r.Body)
				if _, err := fmt.Sscanf(r.Header.Get("Content-Range"), "bytes %d-%d/%d", &from, &to, &total); err != nil || from != int64(len(g.data[id])) || int64(len(chunk)) != to-from+1 {
					w.WriteHeader(416)
					return
				}
				g.data[id] = append(g.data[id], chunk...)
				next := []string{}
				if int64(len(g.data[id])) < total {
					next = []string{strconv.Itoa(len(g.data[id])) + "-"}
				}
				w.WriteHeader(202)
				json.NewEncoder(w).Encode(map[string]any{"nextExpectedRanges": next})
				return
			}
			if _, exists := g.items[name]; exists {
				w.WriteHeader(409)
				return
			}
			g.items[name] = g.data[id]
			delete(g.sessions, id)
			w.WriteHeader(201)
			json.NewEncoder(w).Encode(g.item(name, g.items[name]))
		case kind == "content" && strings.HasPrefix(r.URL.Path, "/download/") && r.URL.Query().Get("tempauth") == "capability":
			w.Write(g.items[strings.TrimPrefix(r.URL.Path, "/download/")])
		default:
			w.WriteHeader(400)
		}
	}
}

func TestGraphDriveDeliveryContractReviewCommitLostAnswerAndOccupiedName(t *testing.T) {
	// httptest's own certificate covers *.example.com and is its own CA, so
	// the three services share it as one pinned CA bundle.
	names := []string{"graph.example.com", "login.example.com", "partner.example.com"}
	g := &graphContract{items: map[string][]byte{}, sessions: map[string]string{}, data: map[string][]byte{}}
	var der []byte
	start := func(kind string) string {
		server := httptest.NewUnstartedServer(g.serve(kind))
		server.Config.ErrorLog = log.New(io.Discard, "", 0)
		server.StartTLS()
		t.Cleanup(server.Close)
		der = server.Certificate().Raw
		return strings.TrimPrefix(server.URL, "https://")
	}
	graphAddress, tokenAddress, contentAddress := start("graph"), start("token"), start("content")
	proxy := startFaultProxy(t, contentAddress)
	g.content = names[2] + ":" + proxy.address[strings.LastIndexByte(proxy.address, ':')+1:]

	consumer, scope, token, server := browserAPI(t, 10*time.Minute)
	consumer.MaxFile, consumer.MaxStored = 32<<20, 256<<20
	private := t.TempDir()
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	caRef := filepath.Join(private, "microsoft-ca.pem")
	if err := os.WriteFile(caRef, ca, 0o644); err != nil {
		t.Fatal(err)
	}
	// The application's certificate credential, made by stock OpenSSL: one
	// PKCS #8 RSA key and its self-signed certificate in one PEM file.
	work := t.TempDir()
	s3OpenSSL(t, work, "req", "-x509", "-newkey", "rsa:2048", "-noenc", "-days", "1", "-subj", "/CN=freightctl-sender", "-keyout", "app.key", "-out", "app.crt")
	appKey, err := os.ReadFile(filepath.Join(work, "app.key"))
	if err != nil {
		t.Fatal(err)
	}
	appCert, err := os.ReadFile(filepath.Join(work, "app.crt"))
	if err != nil {
		t.Fatal(err)
	}
	credential := append(appKey, appCert...)
	credentialRef := filepath.Join(private, "graph-app.pem")
	f, err := protectedfs.CreateExclusive(credentialRef)
	if err != nil {
		t.Fatal(err)
	}
	_, werr := f.Write(credential)
	if err = errors.Join(werr, f.Close()); err != nil {
		t.Fatal(err)
	}
	contract := store.GraphDriveReceiverContract{Schema: 1, DocumentSHA256: secure.Digest([]byte("contract fake: deferred-commit sessions, conflictBehavior=fail, name carries the delivery, QuickXorHash and full read-back; not a live Microsoft service")),
		Visibility: "deferred-commit-session", Overwrite: "conflict-fail", Duplicates: "item-names-delivery-id", Receipt: "quickxor-and-full-readback"}
	definition := &delivery.GraphDriveDefinition{Destination: secure.GraphDriveDestination{Address: graphAddress, ServerName: names[0], TokenAddress: tokenAddress, TokenServerName: names[1],
		ContentAddress: proxy.address, ContentServerName: names[2], CAFile: caRef, CASHA256: secure.Digest(ca), Tenant: "11111111-2222-3333-4444-555555555555",
		ClientID: "66666666-7777-8888-9999-aaaaaaaaaaaa", CredentialFile: credentialRef, CredentialSHA256: secure.Digest(credential), DriveID: "b!partner-drive"},
		Folder: "Shared-Documents/inbound", ReceiverContract: contract}

	prefix := "/v1/tenants/" + scope.Tenant + "/partners/" + scope.Partner
	cookie, csrf := loginBrowser(t, server, scope, token)
	reviewerToken, reviewer := exchangeAPIParticipant(t, server, prefix, cookie, csrf, []string{"inspect", "workflow_approve"})
	ownerHeaders := map[string]string{"Authorization": "Bearer " + string(token.Bytes), "Idempotency-Key": "graph-policy"}
	exchangeAPIRequest(t, server, "POST", prefix+"/outbound-dispatch-policy", nil, ownerHeaders, exchangeAPIJSON(t, delivery.DispatchPolicyChange{Mode: "independent"}), 200)
	engine := &delivery.Service{Custody: consumer}
	step := 0
	approve := func(d *store.Delivery, name string) {
		t.Helper()
		step++
		if _, err := engine.Work(t.Context(), scope, d.ID); err != store.ErrDispatchApproval {
			t.Fatal("independent dispatch approval did not block the upload", err)
		}
		selection := delivery.DispatchSelection{DeliveryID: d.ID, DispatchDecision: delivery.DispatchDecision{Hash: d.DefinitionHash, Revision: d.Revision}, ReviewerID: reviewer.Actor}
		ownerHeaders["Idempotency-Key"] = fmt.Sprintf("graph-preview-%d", step)
		_, previewRaw := exchangeAPIRequest(t, server, "POST", prefix+"/outbound-dispatch-reviews/preview", nil, ownerHeaders, exchangeAPIJSON(t, selection), 200)
		var preview delivery.DispatchPreview
		if json.Unmarshal(previewRaw, &preview) != nil || preview.Definition.Schema != 15 || preview.ExternalContact || preview.GrantsFileAccess || preview.Definition.Effect.GraphDrive == nil ||
			preview.Definition.Effect.FinalPath != name || preview.Definition.Effect.GraphDrive.DriveID != "b!partner-drive" || preview.Definition.Effect.User != definition.Destination.ClientID ||
			bytes.Contains(previewRaw, []byte(credentialRef)) || bytes.Contains(previewRaw, []byte("PRIVATE KEY")) {
			t.Fatalf("reviewed Graph drive meaning invalid: %s", previewRaw)
		}
		tx, err := consumer.DB.Begin(t.Context(), scope)
		if err != nil {
			t.Fatal(err)
		}
		var valid, equal bool
		expected, _ := json.Marshal(preview.Definition.Effect)
		err = tx.Tx.QueryRow(t.Context(), `SELECT freightctl_graph_drive_delivery_definition(definition),freightctl_outbound_dispatch_expected_effect(d,'')=$2::jsonb FROM delivery_intents d WHERE delivery_id=$1`, d.ID, string(expected)).Scan(&valid, &equal)
		tx.Tx.Rollback(t.Context())
		if err != nil || !valid || !equal {
			t.Fatal("PostgreSQL definition shape or reviewed effect differs from Go", err)
		}
		ownerHeaders["Idempotency-Key"] = fmt.Sprintf("graph-propose-%d", step)
		_, proposedRaw := exchangeAPIRequest(t, server, "POST", prefix+"/outbound-dispatch-reviews", nil, ownerHeaders, exchangeAPIJSON(t, delivery.DispatchProposal{Selection: selection, Hash: preview.Hash}), 200)
		var proposed delivery.DispatchResult
		var review delivery.DispatchReviewResult
		if json.Unmarshal(proposedRaw, &proposed) != nil || json.Unmarshal(proposed.Resource, &review) != nil || !store.ValidID(review.Review.ID) {
			t.Fatal("review proposal invalid")
		}
		reviewerHeaders := map[string]string{"Authorization": "Bearer " + string(reviewerToken.Bytes), "Idempotency-Key": fmt.Sprintf("graph-approve-%d", step)}
		exchangeAPIRequest(t, server, "POST", prefix+"/outbound-dispatch-reviews/"+review.Review.ID+"/approve", nil, reviewerHeaders, exchangeAPIJSON(t, delivery.DispatchDecision{Hash: review.Review.Hash, Revision: review.Review.Revision}), 200)
		if _, err = engine.Command(t.Context(), scope, d.ID, fmt.Sprintf("graph-queue-%d", step), "approve", d.DefinitionHash, d.Revision); err != nil {
			t.Fatal(err)
		}
	}
	code := func(d *store.Delivery) string {
		var o struct {
			Code string `json:"code"`
		}
		_ = json.Unmarshal(d.Observation, &o)
		if bytes.Contains(d.Observation, []byte("capability")) || bytes.Contains(d.Observation, []byte("contract-token")) || bytes.Contains(d.Observation, []byte("PRIVATE KEY")) {
			t.Fatalf("an observation carries a capability or credential: %s", d.Observation)
		}
		return o.Code
	}
	n := 0
	create := func(data []byte) (*store.Delivery, string) {
		t.Helper()
		n++
		name := fmt.Sprintf("invoices-%d.csv", n)
		file, _, err := consumer.Accept(t.Context(), scope, fmt.Sprintf("invoices-%d", n), int64(len(data)), secure.Digest(data), bytes.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		created, err := engine.Create(t.Context(), scope, fmt.Sprintf("graph-create-%d", n), delivery.Request{FileID: file.ID, Filename: name, GraphDrive: definition})
		if err != nil {
			t.Fatal(err)
		}
		return created.Delivery, definition.Folder + "/" + created.Delivery.ID + "-" + name
	}
	receiptOf := func(d *store.Delivery) map[string]any {
		var r map[string]any
		if json.Unmarshal(d.Observation, &r) != nil {
			t.Fatalf("receipt: %s", d.Observation)
		}
		return r
	}
	stored := func(name string) ([]byte, bool) {
		g.mu.Lock()
		defer g.mu.Unlock()
		data, ok := g.items[name]
		return data, ok
	}

	// 1. A 25 MiB file: three 10 MiB-multiple chunks into a deferred-commit
	// session, the commit, then metadata and a full read-back.
	first := bytes.Repeat([]byte("invoice 1001;net 30;EUR 1200.00;"+strings.Repeat("x", 31)+"\n"), (25<<20)/64)
	d1, name1 := create(first)
	approve(d1, name1)
	worked, err := engine.Work(t.Context(), scope, d1.ID)
	if err != nil || worked.State != "succeeded" || code(worked) != "msgraph_drive_integrity_observed" {
		t.Fatalf("upload: %+v %v", worked, err)
	}
	r := receiptOf(worked)
	q := secure.NewQuickXorHash()
	q.Write(first)
	if r["item_path"] != name1 || r["chunks"] != float64(3) || r["commit_acknowledged"] != true || r["reconciled"] != false || r["quickxor"] != secure.QuickXorBase64(q) || r["business_acceptance"] != "unknown" {
		t.Fatalf("receipt: %s", worked.Observation)
	}
	if data, ok := stored(name1); !ok || !bytes.Equal(data, first) {
		t.Fatal("the drive holds different bytes")
	}

	// 2. An empty file is one PUT with conflictBehavior=fail.
	d2, name2 := create([]byte{})
	approve(d2, name2)
	if worked, err = engine.Work(t.Context(), scope, d2.ID); err != nil || worked.State != "succeeded" || receiptOf(worked)["chunks"] != float64(0) {
		t.Fatalf("empty file: %+v %v", worked, err)
	}

	// 3. The commit's answer is lost after the drive created the file.
	// freightctl stays ambiguous, never repeats the upload, and a
	// read-only reconciliation proves the exact bytes.
	third := bytes.Repeat([]byte("invoice 3003;net 15;EUR 75.00\n"), 4000)
	d3, name3 := create(third)
	approve(d3, name3)
	proxy.arm(2, 0) // content host: 1 the chunk, 2 the commit
	worked, err = engine.Work(t.Context(), scope, d3.ID)
	if err != nil || worked.State != "ambiguous" || code(worked) != "graph_commit_outcome_uncertain" || proxy.tripped.Load() != 1 {
		t.Fatalf("lost commit answer: %+v %v tripped=%d", worked, err, proxy.tripped.Load())
	}
	if data, ok := stored(name3); !ok || !bytes.Equal(data, third) {
		t.Fatal("the fault did not happen after the drive created the file")
	}
	if again, err := engine.Work(t.Context(), scope, d3.ID); !errors.Is(err, store.ErrState) || again != nil {
		t.Fatal("an ambiguous commit was attempted again", err)
	}
	g.mu.Lock()
	sessions := len(g.sessions)
	g.mu.Unlock()
	reconciled, err := engine.Reconcile(t.Context(), scope, d3.ID)
	if err != nil || reconciled.State != "succeeded" || reconciled.Attempts != 1 {
		t.Fatalf("read-only reconcile: %+v %v", reconciled, err)
	}
	if r = receiptOf(reconciled); r["reconciled"] != true || r["commit_acknowledged"] != false {
		t.Fatalf("reconciliation invented an acknowledgement: %s", reconciled.Observation)
	}
	g.mu.Lock()
	if len(g.sessions) != sessions {
		t.Fatal("reconciliation opened an upload session")
	}
	g.mu.Unlock()

	// 4. A file already at this delivery's name is never replaced.
	d4, name4 := create([]byte("invoice 4004\n"))
	approve(d4, name4)
	g.mu.Lock()
	g.items[name4] = []byte("not the accepted file")
	g.mu.Unlock()
	if worked, err = engine.Work(t.Context(), scope, d4.ID); err != nil || worked.State != "blocked" || code(worked) != "graph_item_occupied" {
		t.Fatalf("occupied name: %+v %v", worked, err)
	}
	if data, _ := stored(name4); string(data) != "not the accepted file" {
		t.Fatal("the existing file was replaced")
	}

	// 5. A file appears after the upload but before the commit: the commit
	// is refused (conflictBehavior=fail), the other file stays, and a
	// reconciliation does not claim it.
	d5, name5 := create([]byte("invoice 5005\n"))
	approve(d5, name5)
	proxy.armHook(2, func() {
		g.mu.Lock()
		g.items[name5] = []byte("arrived first")
		g.mu.Unlock()
	})
	if worked, err = engine.Work(t.Context(), scope, d5.ID); err != nil || worked.State != "ambiguous" || code(worked) != "graph_commit_refused_item_exists" {
		t.Fatalf("racing file: %+v %v", worked, err)
	}
	if reconciled, err = engine.Reconcile(t.Context(), scope, d5.ID); err != nil || reconciled.State != "ambiguous" {
		t.Fatalf("reconcile accepted the other file: %+v %v", reconciled, err)
	}
	if data, _ := stored(name5); string(data) != "arrived first" {
		t.Fatal("the commit replaced a file that arrived first")
	}

	// 6. PostgreSQL accepts freightctl's own receipt and refuses one that
	// names another item path.
	status, err := engine.Status(t.Context(), scope, d1.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		receipt string
		want    bool
	}{{string(status.Observation), true}, {strings.Replace(string(status.Observation), name1, name1+"x", 1), false}} {
		tx, err := consumer.DB.Begin(t.Context(), scope)
		if err != nil {
			t.Fatal(err)
		}
		var ok bool
		err = tx.Tx.QueryRow(t.Context(), `SELECT freightctl_graph_drive_receipt(definition,delivery_id,$2::jsonb) FROM delivery_intents WHERE delivery_id=$1`, d1.ID, c.receipt).Scan(&ok)
		tx.Tx.Rollback(t.Context())
		if err != nil || ok != c.want {
			t.Fatalf("PostgreSQL receipt check %v, want %v: %v", ok, c.want, err)
		}
	}
	t.Logf("contract journey complete: %d requests across the three services", g.requests)
}
