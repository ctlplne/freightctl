//go:build integration && jetstreampeer

package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/delivery"
	"github.com/ctlplne/freightctl/internal/egress/egresstest"
	"github.com/ctlplne/freightctl/internal/jetstream"
	"github.com/ctlplne/freightctl/internal/protectedfs"
	"github.com/ctlplne/freightctl/internal/store"
)

// The independent receiver is the stock nats-server image pinned by digest:
// TLS 1.3, per-user subject permissions, JetStream file storage, and a stream
// created by the receiver's own operator account.
const jetstreamPeerImage = "nats@sha256:e4bf19f15fd3218814a4e3c9e0064e1334bd8aa20d5984b9f1a0afd084f8cc00"

type jetstreamPeer struct {
	address  string
	caPEM    []byte
	password []byte
	operator []byte
	// notAfter is when nats-server's TLS certificate expires, as OpenSSL
	// reads it (RFC 3339, UTC): a week out.
	notAfter string
}

func startJetStreamPeer(t *testing.T) *jetstreamPeer {
	t.Helper()
	dir := t.TempDir()
	if err := secure.DevCertificate(filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")); err != nil {
		t.Fatal(err)
	}
	p := &jetstreamPeer{password: []byte(secure.NewID()), operator: []byte(secure.NewID())}
	enddate, err := exec.Command("openssl", "x509", "-in", filepath.Join(dir, "tls.crt"), "-noout", "-enddate").Output()
	if err != nil {
		t.Fatal(err)
	}
	notAfter, err := time.Parse("Jan _2 15:04:05 2006 MST", strings.TrimSpace(strings.TrimPrefix(string(enddate), "notAfter=")))
	if err != nil {
		t.Fatalf("server certificate end date %q: %v", enddate, err)
	}
	p.notAfter = notAfter.UTC().Format(time.RFC3339)
	conf := fmt.Sprintf(`listen: 0.0.0.0:4222
max_payload: 131072
jetstream { store_dir: "/data", max_memory_store: 8MB, max_file_store: 32MB }
tls { cert_file: "/etc/freightctl-nats/tls.crt", key_file: "/etc/freightctl-nats/tls.key", timeout: 5 }
authorization {
  users = [
    { user: "freightctl", password: %q, permissions: {
        publish: ["files.>", "$JS.API.STREAM.MSG.GET.FILES"],
        subscribe: ["_INBOX.freightctl.>"] } },
    { user: "operator", password: %q }
  ]
}
`, p.password, p.operator)
	if err := os.WriteFile(filepath.Join(dir, "nats.conf"), []byte(conf), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"tls.crt", "tls.key"} { // container user reads the fixture
		if err := os.Chmod(filepath.Join(dir, f), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	name := "freightctl-nats-" + secure.NewID()[:8]
	out, err := exec.Command("docker", "run", "-d", "--rm", "--name", name, "--memory", "128m", "--cpus", "0.5", "--read-only",
		"--tmpfs", "/data:rw,size=48m", "-p", fmt.Sprintf("127.0.0.1:%d:4222", port), "-v", dir+":/etc/freightctl-nats:ro",
		jetstreamPeerImage, "--config", "/etc/freightctl-nats/nats.conf").CombinedOutput()
	if err != nil {
		t.Fatalf("nats: %v %s", err, out)
	}
	t.Cleanup(func() {
		if t.Failed() {
			logs, _ := exec.Command("docker", "logs", name).CombinedOutput()
			t.Logf("nats log:\n%.4000s", logs)
		}
		_ = exec.Command("docker", "stop", "--time", "3", name).Run()
	})
	p.address = fmt.Sprintf("127.0.0.1:%d", port)
	if p.caPEM, err = os.ReadFile(filepath.Join(dir, "tls.crt")); err != nil {
		t.Fatal(err)
	}
	for i := 0; ; i++ {
		c, err := jetstream.Dial(egresstest.Here(context.Background()), p.operatorDestination())
		if err == nil {
			cfg, _ := json.Marshal(map[string]any{"name": "FILES", "subjects": []string{"files.>"}, "storage": "file", "duplicate_window": int64(2 * time.Minute), "max_msg_size": 120000})
			raw, err := c.Request(context.Background(), "$JS.API.STREAM.CREATE.FILES", cfg)
			c.Close()
			if err != nil || bytes.Contains(raw, []byte(`"error"`)) {
				t.Fatalf("stream create: %v %s", err, raw)
			}
			return p
		}
		if i > 60 {
			t.Fatal("nats did not become ready:", err)
		}
		time.Sleep(250 * time.Millisecond)
	}
}

func (p *jetstreamPeer) operatorDestination() jetstream.Destination {
	return jetstream.Destination{Address: p.address, ServerName: "127.0.0.1", CAPEM: p.caPEM, User: "operator", Password: p.operator}
}

// streamState is the receiver operator's own view: message count and the
// last stored message on a subject.
func (p *jetstreamPeer) streamMessages(t *testing.T) int64 {
	t.Helper()
	c, err := jetstream.Dial(egresstest.Here(t.Context()), p.operatorDestination())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	raw, err := c.Request(t.Context(), "$JS.API.STREAM.INFO.FILES", nil)
	if err != nil {
		t.Fatal(err)
	}
	var info struct {
		State struct {
			Messages int64 `json:"messages"`
		} `json:"state"`
	}
	if json.Unmarshal(raw, &info) != nil {
		t.Fatalf("stream info: %s", raw)
	}
	return info.State.Messages
}

func (p *jetstreamPeer) stored(t *testing.T, subject string) (*jetstream.Stored, error) {
	t.Helper()
	c, err := jetstream.Dial(egresstest.Here(t.Context()), p.operatorDestination())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	return c.LastBySubject(t.Context(), "FILES", subject)
}

// lossyProxy forwards TCP both ways. Once armed, the first connection that
// carries more than threshold client bytes (the encrypted HPUB) has every
// later server reply discarded and is closed a moment later: the receiver
// stores the message, but the publish acknowledgement never arrives.
type lossyProxy struct {
	address   string
	armed     atomic.Bool
	tripped   atomic.Int32
	threshold int64
}

func startLossyProxy(t *testing.T, target string, threshold int64) *lossyProxy {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &lossyProxy{address: l.Addr().String(), threshold: threshold}
	var wg sync.WaitGroup
	t.Cleanup(func() { l.Close(); wg.Wait() })
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			client, err := l.Accept()
			if err != nil {
				return
			}
			server, err := net.Dial("tcp", target)
			if err != nil {
				client.Close()
				continue
			}
			var dropped atomic.Bool
			var sent int64
			wg.Add(2)
			go func() {
				defer wg.Done()
				buf := make([]byte, 32<<10)
				for {
					n, err := server.Read(buf)
					if n > 0 && !dropped.Load() {
						if _, werr := client.Write(buf[:n]); werr != nil {
							return
						}
					}
					if err != nil {
						client.Close()
						return
					}
				}
			}()
			go func() {
				defer wg.Done()
				buf := make([]byte, 32<<10)
				for {
					n, err := client.Read(buf)
					if n > 0 {
						sent += int64(n)
						if sent > p.threshold && !dropped.Load() && p.armed.CompareAndSwap(true, false) {
							dropped.Store(true)
							p.tripped.Add(1)
							go func() {
								time.Sleep(time.Second)
								client.Close()
								server.Close()
							}()
						}
						if _, werr := server.Write(buf[:n]); werr != nil {
							return
						}
					}
					if err != nil {
						server.Close()
						return
					}
				}
			}()
		}
	}()
	return p
}

func TestJetStreamDeliveryIndependentApprovalLostAcknowledgementAndReadOnlyReconcile(t *testing.T) {
	peer := startJetStreamPeer(t)
	proxy := startLossyProxy(t, peer.address, 40<<10)
	consumer, scope, token, server := browserAPI(t, 10*time.Minute)
	private := t.TempDir()
	caRef := filepath.Join(private, "receiver-ca.pem")
	if err := os.WriteFile(caRef, peer.caPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	passwordRef := filepath.Join(private, "receiver.password")
	f, err := protectedfs.CreateExclusive(passwordRef)
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.Write(peer.password)
	if cerr := f.Close(); err != nil || cerr != nil {
		t.Fatal("password reference")
	}
	contract := store.JetStreamReceiverContract{Schema: 1, DocumentSHA256: secure.Digest([]byte("stock nats-server fixture: PubAck means stored in file stream FILES; Nats-Msg-Id duplicate window 2m; last-by-subject read-back; not enterprise qualification")), Acknowledgement: "jetstream-puback", Duplicates: "nats-msg-id-window", Receipt: "stream-last-by-subject"}
	definition := func(address string) *delivery.JetStreamDefinition {
		return &delivery.JetStreamDefinition{Destination: delivery.JetStreamDestination{Address: address, ServerName: "127.0.0.1", CAFile: caRef, CASHA256: secure.Digest(peer.caPEM), User: "freightctl", PasswordFile: passwordRef, PasswordSHA256: secure.Digest(peer.password)}, Stream: "FILES", Subject: "files.acme.invoices", ReceiverContract: contract}
	}
	accept := func(name string, data []byte) *store.File {
		t.Helper()
		file, _, err := consumer.Accept(t.Context(), scope, name, int64(len(data)), secure.Digest(data), bytes.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		return file
	}
	prefix := "/v1/tenants/" + scope.Tenant + "/partners/" + scope.Partner
	cookie, csrf := loginBrowser(t, server, scope, token)
	reviewerToken, reviewer := exchangeAPIParticipant(t, server, prefix, cookie, csrf, []string{"inspect", "workflow_approve"})
	ownerHeaders := map[string]string{"Authorization": "Bearer " + string(token.Bytes), "Idempotency-Key": "jetstream-policy"}
	exchangeAPIRequest(t, server, "POST", prefix+"/outbound-dispatch-policy", nil, ownerHeaders, exchangeAPIJSON(t, delivery.DispatchPolicyChange{Mode: "independent"}), 200)
	engine := &delivery.Service{Custody: consumer}
	step := 0
	// approve runs the full independent review: preview, propose, the named
	// reviewer approves, then the owner queues the exact reviewed revision.
	approve := func(d *store.Delivery) {
		t.Helper()
		step++
		if _, err := engine.Work(t.Context(), scope, d.ID); err != store.ErrDispatchApproval {
			t.Fatal("independent dispatch approval did not block publishing", err)
		}
		selection := delivery.DispatchSelection{DeliveryID: d.ID, DispatchDecision: delivery.DispatchDecision{Hash: d.DefinitionHash, Revision: d.Revision}, ReviewerID: reviewer.Actor}
		ownerHeaders["Idempotency-Key"] = fmt.Sprintf("jetstream-preview-%d", step)
		_, previewRaw := exchangeAPIRequest(t, server, "POST", prefix+"/outbound-dispatch-reviews/preview", nil, ownerHeaders, exchangeAPIJSON(t, selection), 200)
		var preview delivery.DispatchPreview
		if json.Unmarshal(previewRaw, &preview) != nil || preview.Definition.Schema != 5 || preview.ExternalContact || preview.GrantsFileAccess || preview.Definition.Effect.JetStream == nil ||
			preview.Definition.Effect.FinalPath != "files.acme.invoices."+d.ID || bytes.Contains(previewRaw, []byte(passwordRef)) || bytes.Contains(previewRaw, peer.password) {
			t.Fatalf("reviewed JetStream meaning invalid: %s", previewRaw)
		}
		tx, err := consumer.DB.Begin(t.Context(), scope)
		if err != nil {
			t.Fatal(err)
		}
		var valid, equal bool
		expected, _ := json.Marshal(preview.Definition.Effect)
		err = tx.Tx.QueryRow(t.Context(), `SELECT freightctl_jetstream_delivery_definition(definition-'workflow_binding'),freightctl_outbound_dispatch_expected_effect(d,'')=$2::jsonb FROM delivery_intents d WHERE delivery_id=$1`, d.ID, string(expected)).Scan(&valid, &equal)
		tx.Tx.Rollback(t.Context())
		if err != nil || !valid || !equal {
			t.Fatal("PostgreSQL definition shape or reviewed effect differs from Go", err)
		}
		ownerHeaders["Idempotency-Key"] = fmt.Sprintf("jetstream-propose-%d", step)
		_, proposedRaw := exchangeAPIRequest(t, server, "POST", prefix+"/outbound-dispatch-reviews", nil, ownerHeaders, exchangeAPIJSON(t, delivery.DispatchProposal{Selection: selection, Hash: preview.Hash}), 200)
		var proposed delivery.DispatchResult
		var review delivery.DispatchReviewResult
		if json.Unmarshal(proposedRaw, &proposed) != nil || json.Unmarshal(proposed.Resource, &review) != nil || !store.ValidID(review.Review.ID) {
			t.Fatal("review proposal invalid")
		}
		reviewerHeaders := map[string]string{"Authorization": "Bearer " + string(reviewerToken.Bytes), "Idempotency-Key": fmt.Sprintf("jetstream-approve-%d", step)}
		exchangeAPIRequest(t, server, "POST", prefix+"/outbound-dispatch-reviews/"+review.Review.ID+"/approve", nil, reviewerHeaders, exchangeAPIJSON(t, delivery.DispatchDecision{Hash: review.Review.Hash, Revision: review.Review.Revision}), 200)
		if d.State != "draft" {
			return // a workflow has queued it already
		}
		if _, err = engine.Command(t.Context(), scope, d.ID, fmt.Sprintf("jetstream-queue-%d", step), "approve", d.DefinitionHash, d.Revision); err != nil {
			t.Fatal(err)
		}
	}
	code := func(d *store.Delivery) string {
		var o struct {
			Code string `json:"code"`
		}
		_ = json.Unmarshal(d.Observation, &o)
		return o.Code
	}

	// 1. Ordinary publish: one acknowledged, read-back-verified message.
	first := bytes.Repeat([]byte("invoice 1001;net 30;EUR 1200.00\n"), 1500)
	created, err := engine.Create(t.Context(), scope, "jetstream-create-1", delivery.Request{FileID: accept("invoices-1", first).ID, Filename: "invoices-1.csv", JetStream: definition(peer.address)})
	if err != nil {
		t.Fatal(err)
	}
	d1 := created.Delivery
	approve(d1)
	worked, err := engine.Work(t.Context(), scope, d1.ID)
	if err != nil || worked.State != "succeeded" || worked.Attempts != 1 || worked.Fence != 1 {
		t.Fatalf("publish: %+v %v", worked, err)
	}
	var receipt map[string]any
	if json.Unmarshal(worked.Observation, &receipt) != nil || receipt["sequence"] != float64(1) || receipt["publish_acknowledged"] != true || receipt["duplicate_acknowledged"] != false ||
		receipt["reconciled"] != false || receipt["business_acceptance"] != "unknown" || receipt["consumer_processing"] != "unknown" || receipt["subject"] != "files.acme.invoices."+d1.ID {
		t.Fatalf("receipt: %s", worked.Observation)
	}
	// The receipt records when the certificate nats-server presented to the
	// publishing connection expires (a week out), and Attention warns about
	// that server before deliveries fail on it.
	if receipt["receiver_certificate_not_after"] != peer.notAfter {
		t.Fatalf("server certificate expiry %v, want %s", receipt["receiver_certificate_not_after"], peer.notAfter)
	}
	attention, err := consumer.DB.Attention(t.Context(), scope, 8*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	warned := false
	for _, section := range attention.Sections {
		for _, item := range section.Items {
			warned = warned || section.Kind == "partner_certificate_expiry" && item.Label == peer.address && item.Detail == "expires_soon"
		}
	}
	if !warned {
		t.Fatalf("Attention did not warn about the NATS server's certificate: %+v", attention.Sections)
	}
	stored, err := peer.stored(t, "files.acme.invoices."+d1.ID)
	if err != nil || !bytes.Equal(stored.Data, first) || stored.Headers["Nats-Msg-Id"] != d1.ID || stored.Headers["Freightctl-Sha256"] != secure.Digest(first) || stored.Headers["Freightctl-Filename"] != "invoices-1.csv" {
		t.Fatalf("receiver operator read-back differs: %v", err)
	}

	// 2. The acknowledgement is lost after the receiver stored the message.
	second := bytes.Repeat([]byte("invoice 1002;net 45;EUR 980.50\n"), 2500)
	created, err = engine.Create(t.Context(), scope, "jetstream-create-2", delivery.Request{FileID: accept("invoices-2", second).ID, Filename: "invoices-2.csv", JetStream: definition(proxy.address)})
	if err != nil {
		t.Fatal(err)
	}
	d2 := created.Delivery
	approve(d2)
	proxy.armed.Store(true)
	worked, err = engine.Work(t.Context(), scope, d2.ID)
	if err != nil || worked.State != "ambiguous" || worked.Attempts != 1 || worked.Fence != 1 || code(worked) != "jetstream_publish_outcome_uncertain" || proxy.tripped.Load() != 1 {
		t.Fatalf("lost acknowledgement: %+v %v tripped=%d", worked, err, proxy.tripped.Load())
	}
	if stored, err = peer.stored(t, "files.acme.invoices."+d2.ID); err != nil || !bytes.Equal(stored.Data, second) {
		t.Fatal("the fault did not happen after the receiver stored the message", err)
	}
	before := peer.streamMessages(t)
	if again, err := engine.Work(t.Context(), scope, d2.ID); !errors.Is(err, store.ErrState) || again != nil {
		t.Fatal("an ambiguous publish was attempted again", err)
	}
	reconciled, err := engine.Reconcile(t.Context(), scope, d2.ID)
	if err != nil || reconciled.State != "succeeded" || reconciled.Attempts != 1 || reconciled.Fence != 1 {
		t.Fatalf("read-only reconcile: %+v %v", reconciled, err)
	}
	if json.Unmarshal(reconciled.Observation, &receipt) != nil || receipt["reconciled"] != true || receipt["publish_acknowledged"] != false || receipt["duplicate_acknowledged"] != false || receipt["sequence"] != float64(stored.Sequence) {
		t.Fatalf("reconciliation invented an acknowledgement: %s", reconciled.Observation)
	}
	// A read-only reconciliation published nothing, so it records no
	// certificate expiry either.
	var readOnly map[string]any
	if json.Unmarshal(reconciled.Observation, &readOnly) != nil || readOnly["receiver_certificate_not_after"] != nil {
		t.Fatalf("read-only reconciliation recorded a certificate expiry: %s", reconciled.Observation)
	}
	if after := peer.streamMessages(t); after != before || after != 2 {
		t.Fatalf("reconciliation published: %d -> %d messages", before, after)
	}

	// 3. A message already on this delivery's subject is never joined by a second one.
	third := []byte("invoice 1003;net 15;EUR 75.00\n")
	created, err = engine.Create(t.Context(), scope, "jetstream-create-3", delivery.Request{FileID: accept("invoices-3", third).ID, Filename: "invoices-3.csv", JetStream: definition(peer.address)})
	if err != nil {
		t.Fatal(err)
	}
	d3 := created.Delivery
	approve(d3)
	op, err := jetstream.Dial(egresstest.Here(t.Context()), peer.operatorDestination())
	if err != nil {
		t.Fatal(err)
	}
	if _, err = op.Publish(t.Context(), "files.acme.invoices."+d3.ID, "squatter", "FILES", nil, []byte("not the accepted file")); err != nil {
		t.Fatal(err)
	}
	op.Close()
	worked, err = engine.Work(t.Context(), scope, d3.ID)
	if err != nil || worked.State != "blocked" || code(worked) != "jetstream_subject_occupied" {
		t.Fatalf("occupied subject: %+v %v", worked, err)
	}
	// Reconcile cannot turn someone else's message into this delivery's receipt.
	if _, err = engine.Reconcile(t.Context(), scope, d3.ID); err == nil {
		t.Fatal("a blocked delivery was reconciled")
	}

	// 4. A replaced CA file is refused before any byte leaves.
	fourth := []byte("invoice 1004\n")
	created, err = engine.Create(t.Context(), scope, "jetstream-create-4", delivery.Request{FileID: accept("invoices-4", fourth).ID, Filename: "invoices-4.csv", JetStream: definition(peer.address)})
	if err != nil {
		t.Fatal(err)
	}
	d4 := created.Delivery
	approve(d4)
	if err = os.WriteFile(caRef, append(append([]byte{}, peer.caPEM...), '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
	worked, err = engine.Work(t.Context(), scope, d4.ID)
	if err != nil || worked.State != "blocked" || code(worked) != "jetstream_trust_reference_changed" {
		t.Fatalf("changed CA: %+v %v", worked, err)
	}
	if _, err = peer.stored(t, "files.acme.invoices."+d4.ID); !errors.Is(err, jetstream.ErrNotFound) {
		t.Fatal("a message left with an unpinned CA", err)
	}
	if err = os.WriteFile(caRef, peer.caPEM, 0o644); err != nil { // restore the pinned bytes
		t.Fatal(err)
	}
	// A swapped password file is refused the same way: its digest is pinned.
	created, err = engine.Create(t.Context(), scope, "jetstream-create-4b", delivery.Request{FileID: accept("invoices-4b", []byte("invoice 1004b\n")).ID, Filename: "invoices-4b.csv", JetStream: definition(peer.address)})
	if err != nil {
		t.Fatal(err)
	}
	d4b := created.Delivery
	approve(d4b)
	if err = os.WriteFile(passwordRef, []byte("a-different-password"), 0o600); err != nil {
		t.Fatal(err)
	}
	worked, err = engine.Work(t.Context(), scope, d4b.ID)
	if err != nil || worked.State != "blocked" || code(worked) != "jetstream_trust_reference_changed" {
		t.Fatalf("changed password reference: %+v %v", worked, err)
	}
	if err = os.WriteFile(passwordRef, peer.password, 0o600); err != nil {
		t.Fatal(err)
	}

	// 5. PostgreSQL itself refuses mixed or weaker definitions and invented receipts.
	tx, err := consumer.DB.Begin(t.Context(), scope)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Tx.Rollback(context.Background())
	for _, bad := range []string{
		`jsonb_set(definition,'{schema_version}','3')`,
		`jsonb_set(definition,'{jetstream,receiver_contract,duplicates}','"none"')`,
		`jsonb_set(definition,'{jetstream,subject}','"files.*"')`,
		`jsonb_set(definition,'{jetstream,subject}','"files.>"')`,
		`jsonb_set(definition,'{directory}','"/inbox"')`,
		`jsonb_set(definition,'{jetstream,destination,ca_reference}','"relative/ca.pem"')`,
		`jsonb_set(definition,'{jetstream,destination,ca_reference}','"/private/../etc/ca.pem"')`,
		`definition||'{"workflow_binding":{}}'::jsonb`,
		`definition||'{"dav":{}}'::jsonb`,
		`jsonb_set(definition,'{jetstream,destination,password}','"secret"')`,
	} {
		var valid bool
		if err = tx.Tx.QueryRow(t.Context(), `SELECT freightctl_jetstream_delivery_definition(`+bad+`) FROM delivery_intents WHERE delivery_id=$1`, d1.ID).Scan(&valid); err != nil || valid {
			t.Fatal("PostgreSQL admitted a mixed or unsafe JetStream definition:", bad, err)
		}
	}
	for _, bad := range []string{
		`jsonb_set(observation,'{business_acceptance}','"accepted"')`,
		`jsonb_set(observation,'{sequence}','0')`,
		`jsonb_set(observation,'{sha256}','"` + secure.Digest([]byte("other")) + `"')`,
		`jsonb_set(observation,'{subject}','"files.acme.invoices.other"')`,
		`observation-'readback_matched'`,
		`jsonb_set(jsonb_set(observation,'{reconciled}','true'),'{publish_acknowledged}','true')`,
	} {
		var valid bool
		if err = tx.Tx.QueryRow(t.Context(), `SELECT freightctl_jetstream_receipt(definition,delivery_id,`+bad+`) FROM delivery_intents WHERE delivery_id=$1`, d1.ID).Scan(&valid); err != nil || valid {
			t.Fatal("PostgreSQL admitted an invented JetStream receipt:", bad, err)
		}
	}
	var valid bool
	if err = tx.Tx.QueryRow(t.Context(), `SELECT freightctl_jetstream_receipt(definition,delivery_id,observation) FROM delivery_intents WHERE delivery_id=$1`, d1.ID).Scan(&valid); err != nil || !valid {
		t.Fatal("the genuine receipt was refused", err)
	}
	tx.Tx.Rollback(t.Context())

	// 6. The only path to success after an ambiguous publish is a receipt
	// PostgreSQL accepts. Even through the store's own journaled write, which
	// supplies the exact event, an invented business acceptance is refused.
	fifth := bytes.Repeat([]byte("invoice 1005;net 60;EUR 410.00\n"), 2500)
	created, err = engine.Create(t.Context(), scope, "jetstream-create-5", delivery.Request{FileID: accept("invoices-5", fifth).ID, Filename: "invoices-5.csv", JetStream: definition(proxy.address)})
	if err != nil {
		t.Fatal(err)
	}
	d5 := created.Delivery
	approve(d5)
	proxy.armed.Store(true)
	if worked, err = engine.Work(t.Context(), scope, d5.ID); err != nil || worked.State != "ambiguous" || proxy.tripped.Load() != 2 {
		t.Fatalf("second lost acknowledgement: %+v %v", worked, err)
	}
	forge := func(change func(map[string]any)) error {
		t.Helper()
		tx, err := consumer.DB.Begin(t.Context(), scope)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Tx.Rollback(context.Background())
		d, err := tx.Delivery(t.Context(), d5.ID, true)
		if err != nil {
			t.Fatal(err)
		}
		var spec map[string]any
		if err = json.Unmarshal(d.Definition, &spec); err != nil {
			t.Fatal(err)
		}
		claimed := map[string]any{"code": "jetstream_stream_receipt_observed", "protocol": "nats-jetstream", "stream": "FILES", "subject": "files.acme.invoices." + d5.ID, "message_id": d5.ID, "sequence": 4, "size_bytes": len(fifth), "sha256": secure.Digest(fifth), "publish_acknowledged": false, "duplicate_acknowledged": false, "readback_matched": true, "reconciled": true, "business_acceptance": "unknown", "consumer_processing": "unknown"}
		change(claimed)
		d.Observation, _ = json.Marshal(claimed)
		previous := d.Revision
		d.Revision++
		d.State = "succeeded"
		return tx.SaveDelivery(t.Context(), d, previous)
	}
	for name, change := range map[string]func(map[string]any){
		"business acceptance": func(o map[string]any) { o["business_acceptance"] = "accepted" },
		"consumer processing": func(o map[string]any) { o["consumer_processing"] = "processed" },
		"other bytes":         func(o map[string]any) { o["sha256"] = secure.Digest([]byte("other")) },
		"other subject":       func(o map[string]any) { o["subject"] = "files.acme.invoices.other" },
		"no read-back":        func(o map[string]any) { o["readback_matched"] = false },
		"invented ack":        func(o map[string]any) { o["publish_acknowledged"] = true },
	} {
		if err := forge(change); err == nil || !strings.Contains(err.Error(), "JetStream success requires the exact stored-message receipt") {
			t.Fatalf("forged receipt (%s) was not refused by the receipt guard: %v", name, err)
		}
	}
	// Control: the honest shape passes the same guard (then rolls back).
	if err := forge(func(map[string]any) {}); err != nil {
		t.Fatal("the honest receipt shape was refused:", err)
	}
	// A different message now last on the subject is not this delivery's
	// receipt: reconciliation keeps the delivery ambiguous.
	op, err = jetstream.Dial(egresstest.Here(t.Context()), peer.operatorDestination())
	if err != nil {
		t.Fatal(err)
	}
	// Inside the duplicate window, even different bytes under this delivery's
	// message id are recognized as a duplicate and not stored.
	dup, err := op.Publish(t.Context(), "files.acme.invoices."+d5.ID, d5.ID, "FILES", map[string]string{"Freightctl-Sha256": secure.Digest(fifth)}, []byte("substituted bytes"))
	if err != nil || !dup.Duplicate {
		t.Fatalf("the stream stored a second message under one delivery id: %+v %v", dup, err)
	}
	if _, err = op.Publish(t.Context(), "files.acme.invoices."+d5.ID, "substitute", "FILES", map[string]string{"Freightctl-Sha256": secure.Digest(fifth)}, []byte("substituted bytes")); err != nil {
		t.Fatal(err)
	}
	op.Close()
	if reconciled, err = engine.Reconcile(t.Context(), scope, d5.ID); err != nil || reconciled.State != "ambiguous" {
		t.Fatalf("reconcile accepted a substituted message: %+v %v", reconciled, err)
	}
	// The same stream as a step of a workflow.
	nightly := []byte("invoice 12012\n")
	dw := byWorkflow(t, consumer, scope, delivery.Receiver{JetStream: definition(peer.address)}, nightly, approve)
	if op, err = jetstream.Dial(egresstest.Here(t.Context()), peer.operatorDestination()); err != nil {
		t.Fatal(err)
	}
	stored, err = op.LastBySubject(t.Context(), "FILES", "files.acme.invoices."+dw.ID)
	op.Close()
	if err != nil || !bytes.Equal(stored.Data, nightly) {
		t.Fatal("the operator finds something else after the workflow", err)
	}
	t.Logf("stock nats-server: 2 lost acknowledgements (one reconciled read-only, one kept ambiguous against substituted bytes), 1 occupied subject blocked, 1 changed CA blocked; first SHA-256 %s", secure.Digest(first))
}
