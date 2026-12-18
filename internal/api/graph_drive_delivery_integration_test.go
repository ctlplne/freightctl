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
	"github.com/ctlplne/freightctl/internal/workflow"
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
	folders  map[string]bool // folder paths this application can see
	sessions map[string]string
	data     map[string][]byte
	totals   map[string]int64
	requests int
	opened   int    // upload sessions created
	puts     int    // chunk PUTs that reached the content host
	statuses int    // session status reads
	throttle string // when set, the next chunk PUT gets 429 with this Retry-After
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
			g.opened++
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
			if g.folders[name] {
				json.NewEncoder(w).Encode(map[string]any{"id": "01FOLDER", "name": name[strings.LastIndexByte(name, '/')+1:], "folder": map[string]any{"childCount": 0}})
				return
			}
			w.WriteHeader(404)
			io.WriteString(w, `{"error":{"code":"itemNotFound","message":"The resource could not be found."}}`)
		case kind == "content" && r.Header.Get("Authorization") != "":
			w.WriteHeader(400)
		case kind == "content" && strings.HasPrefix(r.URL.Path, "/up/"):
			id := strings.TrimPrefix(r.URL.Path, "/up/")
			name, ok := g.sessions[id]
			if !ok {
				w.WriteHeader(404)
				return
			}
			if r.Method == http.MethodGet {
				// The session's status: Microsoft documents a GET of the
				// upload URL answering the ranges it still expects.
				g.statuses++
				next := []string{}
				if total, ok := g.totals[id]; !ok || int64(len(g.data[id])) < total {
					next = []string{strconv.Itoa(len(g.data[id])) + "-"}
				}
				json.NewEncoder(w).Encode(map[string]any{"expirationDateTime": time.Now().Add(time.Hour).UTC().Format(time.RFC3339), "nextExpectedRanges": next})
				return
			}
			if r.Method == http.MethodPut {
				g.puts++
				if g.throttle != "" {
					io.Copy(io.Discard, r.Body)
					w.Header().Set("Retry-After", g.throttle)
					g.throttle = ""
					w.WriteHeader(429)
					io.WriteString(w, `{"error":{"code":"activityLimitReached"}}`)
					return
				}
				var from, to, total int64
				chunk, _ := io.ReadAll(r.Body)
				if _, err := fmt.Sscanf(r.Header.Get("Content-Range"), "bytes %d-%d/%d", &from, &to, &total); err != nil || from != int64(len(g.data[id])) || int64(len(chunk)) != to-from+1 {
					w.WriteHeader(416)
					return
				}
				g.data[id] = append(g.data[id], chunk...)
				g.totals[id] = total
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

type graphFixture struct {
	contract                   *graphContract
	proxy                      *faultProxy
	graphAddress, tokenAddress string
	names                      []string
	caRef, credentialRef       string
	ca, credential             []byte
}

func (f *graphFixture) destination() secure.GraphDriveDestination {
	return secure.GraphDriveDestination{Address: f.graphAddress, ServerName: f.names[0], TokenAddress: f.tokenAddress, TokenServerName: f.names[1],
		ContentAddress: f.proxy.address, ContentServerName: f.names[2], CAFile: f.caRef, CASHA256: secure.Digest(f.ca), Tenant: "11111111-2222-3333-4444-555555555555",
		ClientID: "66666666-7777-8888-9999-aaaaaaaaaaaa", CredentialFile: f.credentialRef, CredentialSHA256: secure.Digest(f.credential), DriveID: "b!partner-drive"}
}

func startGraphFixture(t *testing.T) *graphFixture {
	t.Helper()
	// httptest's own certificate covers *.example.com and is its own CA, so
	// the three services share it as one pinned CA bundle.
	names := []string{"graph.example.com", "login.example.com", "partner.example.com"}
	g := &graphContract{items: map[string][]byte{}, sessions: map[string]string{}, data: map[string][]byte{}, totals: map[string]int64{}}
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
	return &graphFixture{contract: g, proxy: proxy, graphAddress: graphAddress, tokenAddress: tokenAddress, names: names, caRef: caRef, credentialRef: credentialRef, ca: ca, credential: credential}
}

func TestGraphDriveDeliveryContractReviewCommitLostAnswerAndOccupiedName(t *testing.T) {
	fx := startGraphFixture(t)
	g, proxy := fx.contract, fx.proxy
	consumer, scope, token, server := browserAPI(t, 10*time.Minute)
	consumer.MaxFile, consumer.MaxStored = 32<<20, 256<<20
	credentialRef := fx.credentialRef
	contract := store.GraphDriveReceiverContract{Schema: 1, DocumentSHA256: secure.Digest([]byte("contract fake: deferred-commit sessions, conflictBehavior=fail, name carries the delivery, QuickXorHash and full read-back; not a live Microsoft service")),
		Visibility: "deferred-commit-session", Overwrite: "conflict-fail", Duplicates: "item-names-delivery-id", Receipt: "quickxor-and-full-readback"}
	definition := &delivery.GraphDriveDefinition{Destination: fx.destination(),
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
	// The receipt records when the Graph API host's certificate expires,
	// exactly as stock OpenSSL reads it from the pinned certificate.
	if want := certificateNotAfter(t, fx.destination().CAFile); r["receiver_certificate_not_after"] != want {
		t.Fatalf("receipt certificate expiry %v, OpenSSL reads %s", r["receiver_certificate_not_after"], want)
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
	if _, ok := r["receiver_certificate_not_after"]; ok {
		t.Fatalf("a read-only reconciliation recorded a certificate it saw on no upload: %s", reconciled.Observation)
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

	// 7-10. An interrupted session is resumed, not restarted: freightctl
	// asks the session which byte it expects and goes on from there.
	counts := func() (opened, puts, statuses int) {
		g.mu.Lock()
		defer g.mu.Unlock()
		return g.opened, g.puts, g.statuses
	}
	resumed := func(label string, data []byte, prepare func(), wantPuts, wantStatuses int, minimum time.Duration) {
		t.Helper()
		d, name := create(data)
		approve(d, name)
		opened0, puts0, statuses0 := counts()
		tripped0 := proxy.tripped.Load()
		prepare()
		began := time.Now()
		worked, err := engine.Work(t.Context(), scope, d.ID)
		elapsed := time.Since(began)
		if err != nil || worked.State != "succeeded" || code(worked) != "msgraph_drive_integrity_observed" || receiptOf(worked)["chunks"] != float64((len(data)+secure.GraphChunkSize-1)/secure.GraphChunkSize) {
			t.Fatalf("%s: %+v %v", label, worked, err)
		}
		opened, puts, statuses := counts()
		if opened-opened0 != 1 || puts-puts0 != wantPuts || statuses-statuses0 != wantStatuses || elapsed < minimum {
			t.Fatalf("%s: %d sessions, %d PUTs (want %d), %d status reads (want %d), %v", label, opened-opened0, puts-puts0, wantPuts, statuses-statuses0, wantStatuses, elapsed)
		}
		if label != "throttled chunk" && proxy.tripped.Load() != tripped0+1 {
			t.Fatalf("%s: the fault did not happen", label)
		}
		if stored, ok := stored(name); !ok || !bytes.Equal(stored, data) {
			t.Fatalf("%s: the drive holds different bytes", label)
		}
	}
	resumeData := func(seed string) []byte {
		return bytes.Repeat([]byte(seed+";"+strings.Repeat("y", 63-len(seed))+"\n"), (21<<20)/64)
	}
	// 7. The second chunk's connection is cut after 4 MiB: the drive keeps
	// nothing of it, says it still expects byte 10 MiB, and that chunk
	// alone is sent again (4 PUTs for 3 chunks).
	resumed("cut chunk", resumeData("invoice 7007"), func() { proxy.arm(2, 4<<20) }, 4, 1, 0)
	// 8. The second chunk arrives whole but its answer is lost: the drive
	// says it expects byte 20 MiB, so nothing is sent twice (3 PUTs).
	resumed("lost chunk answer", resumeData("invoice 8008"), func() { proxy.arm(2, 0) }, 3, 1, 0)
	// 9. The drive throttles the first chunk with Retry-After: 1. freightctl
	// waits that second, asks the session, and sends it again.
	resumed("throttled chunk", resumeData("invoice 9009"), func() {
		g.mu.Lock()
		g.throttle = "1"
		g.mu.Unlock()
	}, 4, 1, time.Second)

	// 10. Retry-After longer than freightctl will wait (an hour) ends the
	// attempt as busy without sleeping on it; nothing is visible, and the
	// next attempt opens a new session and delivers.
	tenth := resumeData("invoice 1010")
	d10, name10 := create(tenth)
	approve(d10, name10)
	opened0, _, _ := counts()
	g.mu.Lock()
	g.throttle = "3600"
	g.mu.Unlock()
	began := time.Now()
	if worked, err = engine.Work(t.Context(), scope, d10.ID); err != nil || worked.State != "retry" || code(worked) != "graph_receiver_busy" || time.Since(began) > 30*time.Second {
		t.Fatalf("long Retry-After: %+v %v", worked, err)
	}
	if _, ok := stored(name10); ok {
		t.Fatal("a throttled upload became visible")
	}
	time.Sleep(time.Until(worked.NextAt) + 200*time.Millisecond)
	if worked, err = engine.Work(t.Context(), scope, d10.ID); err != nil || worked.State != "succeeded" {
		t.Fatalf("retry after throttling: %+v %v", worked, err)
	}
	if opened, _, _ := counts(); opened-opened0 != 2 {
		t.Fatalf("the retry used %d sessions, want a new one", opened-opened0)
	}
	if data, ok := stored(name10); !ok || !bytes.Equal(data, tenth) {
		t.Fatal("the retried delivery holds different bytes")
	}

	// 11. A restored record: the database went back to a backup taken
	// before this delivery's commit while the drive kept the file. Its own
	// name already holds exactly its bytes, so the first attempt the record
	// knows of records what the drive shows (reconciled) instead of opening
	// an upload session, and the file stays the one already there.
	eleventh := []byte("invoice 1111;restored record\n")
	d11, name11 := create(eleventh)
	approve(d11, name11)
	g.mu.Lock()
	g.items[name11] = append([]byte(nil), eleventh...)
	g.mu.Unlock()
	opened1, _, _ := counts()
	if worked, err = engine.Work(t.Context(), scope, d11.ID); err != nil || worked.State != "succeeded" || worked.Attempts != 1 {
		t.Fatalf("restored record: %+v %v", worked, err)
	}
	if r = receiptOf(worked); r["item_path"] != name11 || r["reconciled"] != true || r["commit_acknowledged"] != false {
		t.Fatalf("restored record receipt: %s", worked.Observation)
	}
	if opened, _, _ := counts(); opened != opened1 {
		t.Fatal("the restored delivery opened an upload session")
	}

	// 12. PostgreSQL itself (migration 157): after the "already published"
	// label the only success is a reconciled receipt, even through the
	// store's journaled write. A fresh approved delivery is leased and
	// labelled under the ordinary state, lease and fence rules; a commit
	// acknowledgement is then refused and the reconciled receipt accepted.
	d12, name12 := create(eleventh)
	approve(d12, name12)
	journal := func(change func(tx *store.Transaction, d *store.Delivery)) error {
		t.Helper()
		tx, err := consumer.DB.Begin(t.Context(), scope)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Tx.Rollback(t.Context())
		d, err := tx.Delivery(t.Context(), d12.ID, true)
		if err != nil {
			t.Fatal(err)
		}
		previous := d.Revision
		d.Revision++
		change(tx, d)
		if err = tx.SaveDelivery(t.Context(), d, previous); err != nil {
			return err
		}
		return tx.Tx.Commit(t.Context())
	}
	if err := journal(func(tx *store.Transaction, d *store.Delivery) {
		now, _ := tx.DatabaseTime(t.Context())
		until := now.Add(20 * time.Second)
		d.State, d.Fence, d.Attempts, d.LeaseOwner, d.LeaseUntil = "staging", d.Fence+1, d.Attempts+1, tx.Actor, &until
	}); err != nil {
		t.Fatal("lease:", err)
	}
	if err := journal(func(_ *store.Transaction, d *store.Delivery) {
		d.State, d.Observation = "publishing", json.RawMessage(`{"code":"reserved_destination_already_published"}`)
	}); err != nil {
		t.Fatal("the reserved label was refused:", err)
	}
	var claimed map[string]any
	if json.Unmarshal(worked.Observation, &claimed) != nil {
		t.Fatal("step 11 receipt")
	}
	claimed["item_path"] = name12
	claimed["commit_acknowledged"], claimed["reconciled"] = true, false
	succeed := func(_ *store.Transaction, d *store.Delivery) {
		d.State, d.LeaseOwner, d.LeaseUntil = "succeeded", "", nil
		d.Observation, _ = json.Marshal(claimed)
	}
	if err := journal(succeed); err == nil || !strings.Contains(err.Error(), "recorded only as reconciled") {
		t.Fatal("a commit was accepted after the reserved label:", err)
	}
	claimed["commit_acknowledged"], claimed["reconciled"] = false, true
	if err := journal(succeed); err != nil {
		t.Fatal("the reconciled receipt was refused after the reserved label:", err)
	}
	t.Logf("contract journey complete: %d requests across the three services; a restored record's own file reconciled without an upload session", g.requests)
}

// TestGraphDriveCollectionContractReadsNamedFilesIntoCustody registers a
// OneDrive/SharePoint folder as a read-only collection source and collects
// a manifest-named file from it into custody, against the contract fake.
func TestGraphDriveCollectionContractReadsNamedFilesIntoCustody(t *testing.T) {
	fx := startGraphFixture(t)
	g := fx.contract
	consumer, scope, token, server := browserAPI(t, 10*time.Minute)
	prefix := "/v1/tenants/" + scope.Tenant + "/partners/" + scope.Partner
	if _, err := consumer.PathCommand(t.Context(), scope, "graph-collection-directory", store.PathCommand{Operation: "mkdir", Path: "/inbox"}); err != nil {
		t.Fatal(err)
	}
	data := bytes.Repeat([]byte("partner ledger line; collected read-only from SharePoint\n"), 20000)
	manifest := exchangeAPIJSON(t, workflow.CollectionManifest{Schema: 1, Batch: secure.NewID(), Files: []workflow.CollectionFile{{Name: "ledger.csv", Size: int64(len(data)), SHA256: secure.Digest(data)}}})
	g.mu.Lock()
	g.items["Shared-Documents/outbound/ledger.csv"] = data
	g.items["Shared-Documents/outbound/batch.ready.json"] = manifest
	g.mu.Unlock()
	engine := &workflow.Service{Custody: consumer}
	source := &delivery.GraphCollectionSource{Schema: 1, Destination: fx.destination()}
	// A delivery-style or escaping folder is refused before registration.
	for _, directory := range []string{"/", "/Shared-Documents/../outside", "/Shared Documents"} {
		if _, err := engine.RegisterConnection(t.Context(), scope, "graph-collection-bad-"+secure.NewID()[:8], workflow.ConnectionRequest{Directory: directory, GraphDrive: source}); err == nil {
			t.Fatalf("folder %q registered", directory)
		}
	}
	registered, err := engine.RegisterConnection(t.Context(), scope, "graph-collection-register", workflow.ConnectionRequest{Directory: "/Shared-Documents/outbound", GraphDrive: source})
	if err != nil {
		t.Fatal(err)
	}
	var connection workflow.ConnectionView
	if json.Unmarshal(registered.Resource, &connection) != nil || connection.GraphDrive == nil || !connection.GraphDrive.ReadOnly || connection.Protocol != "msgraph-drive" ||
		bytes.Contains(registered.Resource, []byte(fx.credentialRef)) {
		t.Fatalf("Graph registration lost exact read-only metadata: %s", registered.Resource)
	}
	tx, err := consumer.DB.Begin(t.Context(), scope)
	if err != nil {
		t.Fatal(err)
	}
	configuration, err := tx.Configuration(t.Context(), true, connection.ID, connection.Version, false)
	if err != nil {
		t.Fatal(err)
	}
	var shape, viewEqual bool
	goView, _ := json.Marshal(connection)
	if err = tx.Tx.QueryRow(t.Context(), `SELECT freightctl_graph_collection_connection($1::jsonb),freightctl_collection_connection_view(c)=$2::jsonb FROM connection_revisions c WHERE connection_id=$3 AND version=$4`,
		configuration.Definition, string(goView), connection.ID, connection.Version).Scan(&shape, &viewEqual); err != nil || !shape || !viewEqual {
		t.Fatal("PostgreSQL refused the Graph connection shape or its view differs from Go", err, shape, viewEqual)
	}
	for _, change := range []func(map[string]any){
		func(d map[string]any) { d["directory"] = "/Shared-Documents/../outside" },
		func(d map[string]any) { d["schema_version"] = 4 },
		func(d map[string]any) {
			d["graph_drive"].(map[string]any)["destination"].(map[string]any)["content_address"] = "partner.example.com:443"
		},
		func(d map[string]any) {
			d["graph_drive"].(map[string]any)["destination"].(map[string]any)["credential_sha256"] = "invalid"
		},
	} {
		var altered map[string]any
		if json.Unmarshal(configuration.Definition, &altered) != nil {
			t.Fatal("stored definition invalid")
		}
		change(altered)
		if err = tx.Tx.QueryRow(t.Context(), `SELECT freightctl_graph_collection_connection($1::jsonb)`, exchangeAPIJSON(t, altered)).Scan(&shape); err != nil || shape {
			t.Fatal("PostgreSQL accepted an altered Graph connection", err)
		}
	}
	authority := tx.AuthorityRevision
	tx.Tx.Rollback(t.Context())
	// The collection connection can never be used to deliver.
	if _, err = workflow.DeliveryConnectionDefinition(configuration); err == nil {
		t.Fatal("a Graph collection source became a delivery connection")
	}
	definition := workflow.Definition{Schema: 1, Name: "SharePoint ledger collection", Steps: []workflow.Step{}, Source: &workflow.CollectionSource{Kind: "msgraph.collect",
		Connection: workflow.Reference{ID: connection.ID, Version: connection.Version, Hash: connection.Hash}, Manifest: "batch.ready.json", Directory: "/inbox",
		Contract: workflow.CollectionContract, MaxFiles: 4, MaxFile: 4 << 20, MaxTotal: 8 << 20}}
	drafted, err := engine.Draft(t.Context(), scope, "graph-collection-draft", workflow.DraftRequest{Definition: definition})
	if err != nil {
		t.Fatal(err)
	}
	var declared store.Configuration
	if json.Unmarshal(drafted.Resource, &declared) != nil {
		t.Fatal("workflow draft invalid")
	}
	if _, err = engine.Decide(t.Context(), scope, declared.ID, declared.Version, "graph-collection-approve", "approve", workflow.Decision{Hash: declared.Hash, Revision: declared.Revision}); err != nil {
		t.Fatal(err)
	}
	headers := map[string]string{"Authorization": "Bearer " + string(token.Bytes)}
	selection := workflow.CollectionSelection{Workflow: workflow.Reference{ID: declared.ID, Version: declared.Version, Hash: declared.Hash}, Timeout: 120, Authority: authority}
	g.mu.Lock()
	requestsBefore := g.requests
	g.mu.Unlock()
	_, raw := exchangeAPIRequest(t, server, "POST", prefix+"/workflow-collections/preview", nil, headers, exchangeAPIJSON(t, selection), 200)
	var preview workflow.CollectionPreview
	g.mu.Lock()
	contacted := g.requests != requestsBefore
	g.mu.Unlock()
	if json.Unmarshal(raw, &preview) != nil || preview.ExternalContact || contacted || preview.Definition.Connection.GraphDrive == nil || bytes.Contains(raw, []byte(fx.credentialRef)) {
		t.Fatalf("Graph collection preview contacted the source or leaked a reference: %s", raw)
	}
	headers["Idempotency-Key"] = "graph-collection-admit"
	_, raw = exchangeAPIRequest(t, server, "POST", prefix+"/workflow-collections", nil, headers, exchangeAPIJSON(t, workflow.CollectionStartRequest{Selection: selection, Hash: preview.Hash}), 200)
	var admitted workflow.Result
	var action workflow.CollectionAction
	if json.Unmarshal(raw, &admitted) != nil || json.Unmarshal(admitted.Resource, &action) != nil || !store.ValidID(action.ID) {
		t.Fatal("admission receipt invalid")
	}
	initial, err := engine.CollectionStatus(t.Context(), scope, action.ID)
	if err != nil || initial.Job == nil {
		t.Fatal(err)
	}
	headers["Idempotency-Key"] = "graph-collection-work"
	exchangeAPIRequest(t, server, "POST", prefix+"/workflow-collections/"+initial.Job.ID+"/work", nil, headers, exchangeAPIJSON(t, workflow.CollectionWorkRequest{Hash: initial.Job.Hash}), 200)
	view, err := engine.CollectionStatus(t.Context(), scope, initial.Job.ID)
	if err != nil || !view.Job.Captured || view.Job.State != "captured" || len(view.Inputs) != 1 || view.BusinessAcceptance != "unknown" {
		t.Fatalf("Graph collection did not capture the exact input: %+v %v", view, err)
	}
	stored, stream, err := consumer.DownloadPath(t.Context(), scope, view.Inputs[0].Target)
	if err != nil {
		t.Fatal(err)
	}
	actual, err := io.ReadAll(io.LimitReader(stream, int64(len(data))+1))
	stream.Close()
	if err != nil || !bytes.Equal(actual, data) || stored.SHA256 != secure.Digest(data) {
		t.Fatal("collected custody differs from the drive's file")
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if len(g.sessions) != 0 || len(g.items) != 2 || !bytes.Equal(g.items["Shared-Documents/outbound/ledger.csv"], data) {
		t.Fatal("collection wrote to the drive")
	}
	t.Logf("collected %d bytes read-only from the drive folder; %d requests", len(data), g.requests)
}
