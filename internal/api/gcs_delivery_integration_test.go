//go:build integration && gcspeer && (linux || darwin)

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
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/delivery"
	"github.com/ctlplne/freightctl/internal/protectedfs"
	"github.com/ctlplne/freightctl/internal/store"
)

// The independent receiver is Google's own storage-testbench, the Cloud
// Storage emulator Google's client libraries test against, served by
// gunicorn on loopback with TLS from a task-owned OpenSSL CA. Its operator
// uses Google's google-cloud-storage client, unchanged and installed apart
// from the testbench, to create buckets,
// put competing objects and read back what arrived. The testbench does not
// check credentials: freightctl still signs every request with the service
// account key, but refusals of authority are proven by unit tests only.

const (
	gcsServer  = "storage.freightctl.test"
	gcsAccount = "freightctl-sender@partner-project.iam.gserviceaccount.com"
)

type gcsPeer struct {
	dir, tools, address string
	caPEM, strangerPEM  []byte
	cmd                 *exec.Cmd
}

func startGCSPeer(t *testing.T) *gcsPeer {
	t.Helper()
	tools := os.Getenv("FREIGHTCTL_GCS_TOOLS")
	if tools == "" {
		t.Fatal("FREIGHTCTL_GCS_TOOLS must name a directory holding two Python environments: testbench (stock storage-testbench and gunicorn) and operator (google-cloud-storage)")
	}
	for _, need := range []string{"testbench/bin/gunicorn", "operator/bin/python"} {
		if _, err := os.Stat(filepath.Join(tools, need)); err != nil {
			t.Fatal("stock Cloud Storage tool missing:", need)
		}
	}
	dir, err := os.MkdirTemp("", "fc-gcs-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	tls := filepath.Join(dir, "tls")
	if err = os.MkdirAll(tls, 0o700); err != nil {
		t.Fatal(err)
	}
	p := &gcsPeer{dir: dir, tools: tools}
	p.caPEM = s3CA(t, tls, "service")
	p.strangerPEM = s3CA(t, tls, "stranger")
	s3OpenSSL(t, tls, "req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", "server.key", "-out", "server.csr", "-subj", "/CN="+gcsServer)
	writeS3File(t, filepath.Join(tls, "server.ext"), "subjectAltName=DNS:"+gcsServer+",IP:127.0.0.1\nextendedKeyUsage=serverAuth\n")
	s3OpenSSL(t, tls, "x509", "-req", "-in", "server.csr", "-CA", "service-ca.pem", "-CAkey", "service-ca.key", "-CAcreateserial", "-out", "server.pem", "-days", "2", "-extfile", "server.ext")
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	p.address = fmt.Sprintf("127.0.0.1:%d", port)
	log, err := os.OpenFile(filepath.Join(dir, "testbench.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	// One worker process: the testbench keeps its buckets in memory.
	p.cmd = exec.Command(filepath.Join(tools, "testbench/bin/gunicorn"), "--bind", p.address, "--workers", "1", "--worker-class", "gthread", "--threads", "4",
		"--certfile", filepath.Join(tls, "server.pem"), "--keyfile", filepath.Join(tls, "server.key"), "testbench:run()")
	p.cmd.Dir = dir
	p.cmd.Env = append(os.Environ(), "HOME="+dir, "PYTHONWARNINGS=ignore::FutureWarning")
	p.cmd.Stdout, p.cmd.Stderr = log, log
	p.cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err = p.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = syscall.Kill(-p.cmd.Process.Pid, syscall.SIGKILL)
		_ = p.cmd.Wait()
		if t.Failed() {
			b, _ := os.ReadFile(filepath.Join(dir, "testbench.log"))
			t.Logf("testbench output (last 4000 bytes):\n%s", b[max(0, len(b)-4000):])
		}
	})
	for i := 0; ; i++ {
		out, err := p.op(nil, "mkbucket", "partner-inbound")
		if err == nil {
			break
		}
		if i > 120 {
			t.Fatalf("testbench did not become ready: %s", out)
		}
		time.Sleep(250 * time.Millisecond)
	}
	return p
}

// op runs the operator's stock-client tool.
func (p *gcsPeer) op(stdin []byte, args ...string) ([]byte, error) {
	script, err := filepath.Abs("testdata/gcs-operator.py")
	if err != nil {
		return nil, err
	}
	cmd := exec.Command(filepath.Join(p.tools, "operator/bin/python"), append([]string{"-I", script}, args...)...)
	cmd.Dir = p.dir
	cmd.Env = append(os.Environ(), "REQUESTS_CA_BUNDLE="+filepath.Join(p.dir, "tls", "service-ca.pem"), "FC_GCS_ENDPOINT=https://"+p.address, "PYTHONWARNINGS=ignore::FutureWarning")
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err = cmd.Run(); err != nil {
		return stderr.Bytes(), err
	}
	return stdout.Bytes(), nil
}

func (p *gcsPeer) mustOp(t *testing.T, stdin []byte, args ...string) []byte {
	t.Helper()
	out, err := p.op(stdin, args...)
	if err != nil {
		t.Fatalf("operator %v: %v\n%s", args, err, out)
	}
	return out
}

type gcsStat struct {
	Exists     bool              `json:"exists"`
	Generation string            `json:"generation"`
	Size       int64             `json:"size"`
	MD5        string            `json:"md5"`
	CRC32C     string            `json:"crc32c"`
	Metadata   map[string]string `json:"metadata"`
}

// object is the receiver operator's own view of one object.
func (p *gcsPeer) object(t *testing.T, name string) ([]byte, gcsStat) {
	t.Helper()
	var stat gcsStat
	if out := p.mustOp(t, nil, "stat", "partner-inbound", name); json.Unmarshal(out, &stat) != nil {
		t.Fatalf("operator stat: %s", out)
	}
	if !stat.Exists {
		return nil, stat
	}
	return p.mustOp(t, nil, "cat", "partner-inbound", name), stat
}

func (p *gcsPeer) count(t *testing.T) int {
	t.Helper()
	n, err := strconv.Atoi(string(p.mustOp(t, nil, "count", "partner-inbound")))
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// gcsServiceAccountKey writes a service account key file in Google's format
// around an RSA key OpenSSL generates.
func gcsServiceAccountKey(t *testing.T, dir, name, email string) []byte {
	t.Helper()
	s3OpenSSL(t, dir, "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", name+".key")
	key, err := os.ReadFile(filepath.Join(dir, name+".key"))
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(map[string]string{"type": "service_account", "project_id": "partner-project", "private_key_id": secure.Digest(key)[:40], "private_key": string(key),
		"client_email": email, "client_id": "100000000000000000001", "token_uri": "https://oauth2.googleapis.com/token"})
	return raw
}

func TestGCSDeliveryStockTestbenchResumableConditionalFinalizeAndLostAnswer(t *testing.T) {
	peer := startGCSPeer(t)
	peer.mustOp(t, nil, "mkbucket", "other-partner")
	proxy := startFaultProxy(t, peer.address)
	consumer, scope, token, server := browserAPI(t, 10*time.Minute)
	// This fixture's own limits: a three-chunk file is over 16 MiB.
	consumer.MaxFile, consumer.MaxStored = 32<<20, 256<<20
	private := t.TempDir()
	caRef := filepath.Join(private, "receiver-ca.pem")
	strangerRef := filepath.Join(private, "stranger-ca.pem")
	if err := os.WriteFile(caRef, peer.caPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(strangerRef, peer.strangerPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	keys := filepath.Join(peer.dir, "keys")
	if err := os.MkdirAll(keys, 0o700); err != nil {
		t.Fatal(err)
	}
	keyRef := func(name string, value []byte) string {
		t.Helper()
		ref := filepath.Join(private, name)
		f, err := protectedfs.CreateExclusive(ref)
		if err != nil {
			t.Fatal(err)
		}
		_, err = f.Write(value)
		if cerr := f.Close(); err != nil || cerr != nil {
			t.Fatal("key reference")
		}
		return ref
	}
	goodKey := gcsServiceAccountKey(t, keys, "sender", gcsAccount)
	otherAccountKey := gcsServiceAccountKey(t, keys, "other", "someone-else@partner-project.iam.gserviceaccount.com")
	goodRef := keyRef("sender.json", goodKey)
	contract := store.GCSReceiverContract{Schema: 1, DocumentSHA256: secure.Digest([]byte("stock storage-testbench fixture: objects appear only on resumable finalize; ifGenerationMatch=0; name carries the delivery; generation and full media read-back; not enterprise qualification")),
		Visibility: "resumable-finalize", Overwrite: "if-generation-match-0", Duplicates: "object-names-delivery-id", Receipt: "generation-and-full-readback"}
	type option func(*delivery.GCSDefinition)
	definition := func(address string, options ...option) *delivery.GCSDefinition {
		d := &delivery.GCSDefinition{Destination: secure.GCSDestination{Address: named(t, "storage", address), ServerName: gcsServer, CAFile: caRef, CASHA256: secure.Digest(peer.caPEM),
			Bucket: "partner-inbound", ServiceAccount: gcsAccount, KeyFile: goodRef, KeySHA256: secure.Digest(goodKey)},
			Prefix: "acme/invoices", ReceiverContract: contract}
		for _, o := range options {
			o(d)
		}
		return d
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
	ownerHeaders := map[string]string{"Authorization": "Bearer " + string(token.Bytes), "Idempotency-Key": "gcs-policy"}
	exchangeAPIRequest(t, server, "POST", prefix+"/outbound-dispatch-policy", nil, ownerHeaders, exchangeAPIJSON(t, delivery.DispatchPolicyChange{Mode: "independent"}), 200)
	engine := &delivery.Service{Custody: consumer}
	step := 0
	bucket := "partner-inbound"
	// approve runs the independent review: preview, propose, the named
	// reviewer approves the exact effect, then the owner queues it.
	approve := func(d *store.Delivery, name string) {
		t.Helper()
		step++
		if _, err := engine.Work(t.Context(), scope, d.ID); err != store.ErrDispatchApproval {
			t.Fatal("independent dispatch approval did not block the upload", err)
		}
		selection := delivery.DispatchSelection{DeliveryID: d.ID, DispatchDecision: delivery.DispatchDecision{Hash: d.DefinitionHash, Revision: d.Revision}, ReviewerID: reviewer.Actor}
		ownerHeaders["Idempotency-Key"] = fmt.Sprintf("gcs-preview-%d", step)
		_, previewRaw := exchangeAPIRequest(t, server, "POST", prefix+"/outbound-dispatch-reviews/preview", nil, ownerHeaders, exchangeAPIJSON(t, selection), 200)
		var preview delivery.DispatchPreview
		if json.Unmarshal(previewRaw, &preview) != nil || preview.Definition.Schema != 10 || preview.ExternalContact || preview.GrantsFileAccess || preview.Definition.Effect.GCS == nil ||
			preview.Definition.Effect.FinalPath != name || preview.Definition.Effect.GCS.Bucket != bucket || preview.Definition.Effect.User != gcsAccount ||
			bytes.Contains(previewRaw, []byte(goodRef)) || bytes.Contains(previewRaw, []byte("PRIVATE KEY")) {
			t.Fatalf("reviewed Cloud Storage meaning invalid: %s", previewRaw)
		}
		tx, err := consumer.DB.Begin(t.Context(), scope)
		if err != nil {
			t.Fatal(err)
		}
		var valid, equal bool
		expected, _ := json.Marshal(preview.Definition.Effect)
		err = tx.Tx.QueryRow(t.Context(), `SELECT freightctl_gcs_delivery_definition(definition-'workflow_binding'),freightctl_outbound_dispatch_expected_effect(d,'')=$2::jsonb FROM delivery_intents d WHERE delivery_id=$1`, d.ID, string(expected)).Scan(&valid, &equal)
		tx.Tx.Rollback(t.Context())
		if err != nil || !valid || !equal {
			t.Fatal("PostgreSQL definition shape or reviewed effect differs from Go", err)
		}
		ownerHeaders["Idempotency-Key"] = fmt.Sprintf("gcs-propose-%d", step)
		_, proposedRaw := exchangeAPIRequest(t, server, "POST", prefix+"/outbound-dispatch-reviews", nil, ownerHeaders, exchangeAPIJSON(t, delivery.DispatchProposal{Selection: selection, Hash: preview.Hash}), 200)
		var proposed delivery.DispatchResult
		var review delivery.DispatchReviewResult
		if json.Unmarshal(proposedRaw, &proposed) != nil || json.Unmarshal(proposed.Resource, &review) != nil || !store.ValidID(review.Review.ID) {
			t.Fatal("review proposal invalid")
		}
		reviewerHeaders := map[string]string{"Authorization": "Bearer " + string(reviewerToken.Bytes), "Idempotency-Key": fmt.Sprintf("gcs-approve-%d", step)}
		exchangeAPIRequest(t, server, "POST", prefix+"/outbound-dispatch-reviews/"+review.Review.ID+"/approve", nil, reviewerHeaders, exchangeAPIJSON(t, delivery.DispatchDecision{Hash: review.Review.Hash, Revision: review.Review.Revision}), 200)
		if d.State != "draft" {
			return // a workflow has queued it already
		}
		if _, err = engine.Command(t.Context(), scope, d.ID, fmt.Sprintf("gcs-queue-%d", step), "approve", d.DefinitionHash, d.Revision); err != nil {
			t.Fatal(err)
		}
	}
	code := func(d *store.Delivery) string {
		var o struct {
			Code string `json:"code"`
		}
		_ = json.Unmarshal(d.Observation, &o)
		if bytes.Contains(d.Observation, []byte("upload_id")) || bytes.Contains(d.Observation, []byte("PRIVATE KEY")) || bytes.Contains(d.Observation, []byte("Bearer")) {
			t.Fatalf("an observation carries a capability or credential: %s", d.Observation)
		}
		return o.Code
	}
	n := 0
	create := func(data []byte, g *delivery.GCSDefinition) (*store.Delivery, string) {
		t.Helper()
		n++
		name := fmt.Sprintf("invoices-%d.csv", n)
		created, err := engine.Create(t.Context(), scope, fmt.Sprintf("gcs-create-%d", n), delivery.Request{FileID: accept(fmt.Sprintf("invoices-%d", n), data).ID, Filename: name, GCS: g})
		if err != nil {
			t.Fatal(err)
		}
		return created.Delivery, g.Prefix + "/" + created.Delivery.ID + "-" + name
	}
	receiptOf := func(d *store.Delivery) map[string]any {
		var r map[string]any
		if json.Unmarshal(d.Observation, &r) != nil {
			t.Fatalf("receipt: %s", d.Observation)
		}
		return r
	}
	waitNext := func(d *store.Delivery) {
		time.Sleep(time.Until(d.NextAt) + 200*time.Millisecond)
	}
	ownMetadata := func(id string, data []byte) string {
		m, _ := json.Marshal(map[string]string{"freightctl_delivery": id, "freightctl_sha256": secure.Digest(data), "freightctl_size": strconv.Itoa(len(data))})
		return string(m)
	}

	// 1. One small file: a session opened with its MD5, CRC32C and
	// ifGenerationMatch=0, one finalizing request, then the operator sees
	// exactly these bytes, this delivery's metadata and the receipt's
	// generation.
	first := bytes.Repeat([]byte("invoice 1001;net 30;EUR 1200.00\n"), 3000)
	d1, name1 := create(first, definition(peer.address))
	approve(d1, name1)
	worked, err := engine.Work(t.Context(), scope, d1.ID)
	if err != nil || worked.State != "succeeded" || worked.Attempts != 1 {
		t.Fatalf("upload: %+v %v", worked, err)
	}
	r := receiptOf(worked)
	if r["object"] != name1 || r["bucket"] != "partner-inbound" || r["chunks"] != float64(1) || r["finalize_acknowledged"] != true || r["reconciled"] != false || r["business_acceptance"] != "unknown" {
		t.Fatalf("receipt: %s", worked.Observation)
	}
	// The receipt records when the certificate the endpoint presented to the
	// upload expires (two days out), and Attention warns about that endpoint
	// before uploads fail on it.
	if want := certificateNotAfter(t, filepath.Join(peer.dir, "tls", "server.pem")); r["receiver_certificate_not_after"] != want {
		t.Fatalf("endpoint certificate expiry %v, want %s", r["receiver_certificate_not_after"], want)
	}
	if !attentionWarnsOfCertificate(t, consumer.DB, scope, named(t, "storage", peer.address)) {
		t.Fatal("Attention did not warn about the endpoint's certificate")
	}
	data, stat := peer.object(t, name1)
	if !stat.Exists || !bytes.Equal(data, first) || stat.Metadata["freightctl_delivery"] != d1.ID || stat.Metadata["freightctl_sha256"] != secure.Digest(first) || r["generation"] != stat.Generation {
		t.Fatalf("operator view differs: %+v receipt generation %v", stat, r["generation"])
	}

	// 1b. An empty file finalizes in one request with no bytes.
	d1b, name1b := create([]byte{}, definition(peer.address))
	approve(d1b, name1b)
	if worked, err = engine.Work(t.Context(), scope, d1b.ID); err != nil || worked.State != "succeeded" || receiptOf(worked)["chunks"] != float64(1) {
		t.Fatalf("empty file: %+v %v", worked, err)
	}
	if data, stat = peer.object(t, name1b); !stat.Exists || len(data) != 0 || stat.Size != 0 {
		t.Fatalf("empty object: %+v", stat)
	}

	// 2. A 20 MiB file is three requests: two 8 MiB chunks, then the
	// finalizing one. The connection carrying chunk 2 is cut after 2 MiB.
	// Nothing becomes visible. The session URL is not kept, so the next
	// attempt opens a new session and sends every chunk again.
	second := bytes.Repeat([]byte("invoice 2002;net 45;EUR 980.50;"+strings.Repeat("x", 33)+"\n"), (20<<20)/64)
	d2, name2 := create(second, definition(proxy.address))
	approve(d2, name2)
	proxy.arm(4, 2<<20) // 1 probe, 2 open, 3 chunk 1, 4 chunk 2
	worked, err = engine.Work(t.Context(), scope, d2.ID)
	if err != nil || worked.State != "retry" || code(worked) != "gcs_upload_incomplete" || proxy.tripped.Load() != 1 {
		t.Fatalf("broken chunk upload: %+v %v tripped=%d", worked, err, proxy.tripped.Load())
	}
	if _, stat = peer.object(t, name2); stat.Exists {
		t.Fatal("a broken chunk upload became visible")
	}
	waitNext(worked)
	worked, err = engine.Work(t.Context(), scope, d2.ID)
	if err != nil || worked.State != "succeeded" || worked.Attempts != 2 || receiptOf(worked)["chunks"] != float64(3) {
		t.Fatalf("second attempt: %+v %v", worked, err)
	}
	if data, stat = peer.object(t, name2); secure.Digest(data) != secure.Digest(second) || stat.Size != int64(len(second)) {
		t.Fatal("the object differs from the accepted file")
	}

	// 3. The finalizing answer is lost after the service created the
	// object. freightctl stays ambiguous, never repeats the upload, and a
	// read-only reconciliation proves the exact bytes.
	third := bytes.Repeat([]byte("invoice 3003;net 15;EUR 75.00\n"), 4000)
	d3, name3 := create(third, definition(proxy.address))
	approve(d3, name3)
	proxy.arm(3, 0) // 1 probe, 2 open, 3 finalize
	worked, err = engine.Work(t.Context(), scope, d3.ID)
	if err != nil || worked.State != "ambiguous" || code(worked) != "gcs_finalize_outcome_uncertain" || proxy.tripped.Load() != 2 {
		t.Fatalf("lost finalize answer: %+v %v tripped=%d", worked, err, proxy.tripped.Load())
	}
	if data, _ = peer.object(t, name3); !bytes.Equal(data, third) {
		t.Fatal("the fault did not happen after the service created the object")
	}
	before := peer.count(t)
	if again, err := engine.Work(t.Context(), scope, d3.ID); !errors.Is(err, store.ErrState) || again != nil {
		t.Fatal("an ambiguous finalization was attempted again", err)
	}
	reconciled, err := engine.Reconcile(t.Context(), scope, d3.ID)
	if err != nil || reconciled.State != "succeeded" || reconciled.Attempts != 1 {
		t.Fatalf("read-only reconcile: %+v %v", reconciled, err)
	}
	if r = receiptOf(reconciled); r["reconciled"] != true || r["finalize_acknowledged"] != false {
		t.Fatalf("reconciliation invented an acknowledgement: %s", reconciled.Observation)
	}
	if after := peer.count(t); after != before || after != 4 {
		t.Fatalf("reconciliation wrote: %d -> %d objects", before, after)
	}

	// 4. An object already at this delivery's name is never replaced.
	d4, name4 := create([]byte("invoice 4004\n"), definition(peer.address))
	approve(d4, name4)
	peer.mustOp(t, []byte("not the accepted file"), "put", "partner-inbound", name4)
	if worked, err = engine.Work(t.Context(), scope, d4.ID); err != nil || worked.State != "blocked" || code(worked) != "gcs_object_occupied" {
		t.Fatalf("occupied name: %+v %v", worked, err)
	}
	if data, _ = peer.object(t, name4); string(data) != "not the accepted file" {
		t.Fatal("the existing object was replaced")
	}

	// 4b. An object appears after the probe but before finalization: the
	// service refuses the finalization (ifGenerationMatch=0) and the other
	// object stays exactly as it was.
	d4b, name4b := create([]byte("invoice 4005\n"), definition(proxy.address))
	approve(d4b, name4b)
	proxy.armHook(3, func() { peer.mustOp(t, []byte("arrived first"), "put", "partner-inbound", name4b) }) // 3 is the finalize
	if worked, err = engine.Work(t.Context(), scope, d4b.ID); err != nil || worked.State != "ambiguous" || code(worked) != "gcs_finalize_refused_object_exists" {
		t.Fatalf("racing object: %+v %v", worked, err)
	}
	if data, _ = peer.object(t, name4b); string(data) != "arrived first" {
		t.Fatal("the finalization replaced an object that arrived first")
	}
	if reconciled, err = engine.Reconcile(t.Context(), scope, d4b.ID); err != nil || reconciled.State != "ambiguous" {
		t.Fatalf("reconcile accepted the other object: %+v %v", reconciled, err)
	}

	// 4c. The object is replaced right after finalization, before the
	// read-back.
	d4c, name4c := create([]byte("invoice 4006\n"), definition(proxy.address))
	approve(d4c, name4c)
	proxy.armHook(4, func() { peer.mustOp(t, []byte("swapped after finalize"), "put", "partner-inbound", name4c) }) // 4 is the metadata read
	if worked, err = engine.Work(t.Context(), scope, d4c.ID); err != nil || worked.State != "ambiguous" || code(worked) != "gcs_readback_uncertain" {
		t.Fatalf("swapped object: %+v %v", worked, err)
	}

	// 4d. The same bytes arrive from someone else before finalization. They
	// do not name this delivery, so nothing claims them.
	same := []byte("invoice 4007\n")
	d4d, name4d := create(same, definition(proxy.address))
	approve(d4d, name4d)
	proxy.armHook(3, func() { peer.mustOp(t, same, "put", "partner-inbound", name4d) })
	if worked, err = engine.Work(t.Context(), scope, d4d.ID); err != nil || worked.State != "ambiguous" || code(worked) != "gcs_finalize_refused_object_exists" {
		t.Fatalf("same bytes from someone else: %+v %v", worked, err)
	}
	if reconciled, err = engine.Reconcile(t.Context(), scope, d4d.ID); err != nil || reconciled.State != "ambiguous" {
		t.Fatalf("reconcile claimed an object it did not write: %+v %v", reconciled, err)
	}

	// 4e. Between the metadata read and the media read, the object is
	// replaced by the same bytes with this delivery's metadata copied. The
	// replacement is a new generation. The media read asks for exactly the
	// generation the metadata read saw, and a generation never changes, so
	// the receipt names the generation freightctl finalized, never the
	// replacement. (The testbench keeps every generation, like a versioned
	// bucket; an unversioned bucket answers 404 for the replaced generation
	// and the delivery stays ambiguous.)
	swap := []byte("invoice 4008\n")
	d4e, name4e := create(swap, definition(proxy.address))
	approve(d4e, name4e)
	var replaced gcsStat
	proxy.armHook(5, func() { // 5 is the media read
		peer.mustOp(t, swap, "put", "partner-inbound", name4e, ownMetadata(d4e.ID, swap))
		_, replaced = peer.object(t, name4e)
	})
	if worked, err = engine.Work(t.Context(), scope, d4e.ID); err != nil || worked.State != "succeeded" {
		t.Fatalf("swap between metadata and media reads: %+v %v", worked, err)
	}
	if r = receiptOf(worked); replaced.Metadata["freightctl_delivery"] != d4e.ID || replaced.Generation == "" || r["generation"] == replaced.Generation {
		t.Fatalf("the receipt names the replacement generation %s: %s", replaced.Generation, worked.Observation)
	}

	// 5. A bucket the service does not have: the probe sees no object, and
	// opening the session is refused with 404.
	d5, name5 := create([]byte("invoice 5005\n"), definition(peer.address, func(d *delivery.GCSDefinition) { d.Destination.Bucket = "missing-box" }))
	bucket = "missing-box"
	approve(d5, name5)
	bucket = "partner-inbound"
	if worked, err = engine.Work(t.Context(), scope, d5.ID); err != nil || worked.State != "blocked" || code(worked) != "gcs_bucket_missing" {
		t.Fatalf("missing bucket: %+v %v", worked, err)
	}

	// 6. Trust is pinned: a service whose certificate does not chain to the
	// pinned CA gets no request, a changed CA file or key file is refused
	// before connecting, and so is a correctly pinned key that belongs to
	// another service account.
	d6, name6 := create([]byte("invoice 6006\n"), definition(peer.address, func(d *delivery.GCSDefinition) {
		d.Destination.CAFile, d.Destination.CASHA256 = strangerRef, secure.Digest(peer.strangerPEM)
	}))
	approve(d6, name6)
	if worked, err = engine.Work(t.Context(), scope, d6.ID); err != nil || worked.State != "retry" || code(worked) != "gcs_receiver_unavailable" {
		t.Fatalf("stranger CA: %+v %v", worked, err)
	}
	d6b, name6b := create([]byte("invoice 6007\n"), definition(peer.address))
	approve(d6b, name6b)
	if err = os.WriteFile(caRef, append(append([]byte{}, peer.caPEM...), '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
	if worked, err = engine.Work(t.Context(), scope, d6b.ID); err != nil || worked.State != "blocked" || code(worked) != "gcs_trust_reference_changed" {
		t.Fatalf("changed CA: %+v %v", worked, err)
	}
	if err = os.WriteFile(caRef, peer.caPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	swappedRef := keyRef("swapped.json", goodKey)
	d6c, name6c := create([]byte("invoice 6008\n"), definition(peer.address, func(d *delivery.GCSDefinition) { d.Destination.KeyFile = swappedRef }))
	approve(d6c, name6c)
	if err = os.WriteFile(swappedRef, otherAccountKey, 0o600); err != nil {
		t.Fatal(err)
	}
	if worked, err = engine.Work(t.Context(), scope, d6c.ID); err != nil || worked.State != "blocked" || code(worked) != "gcs_trust_reference_changed" {
		t.Fatalf("changed key file: %+v %v", worked, err)
	}
	otherRef := keyRef("other-account.json", otherAccountKey)
	d6d, name6d := create([]byte("invoice 6009\n"), definition(peer.address, func(d *delivery.GCSDefinition) {
		d.Destination.KeyFile, d.Destination.KeySHA256 = otherRef, secure.Digest(otherAccountKey)
	}))
	approve(d6d, name6d)
	if worked, err = engine.Work(t.Context(), scope, d6d.ID); err != nil || worked.State != "blocked" || code(worked) != "gcs_trust_reference_changed" {
		t.Fatalf("another account's key: %+v %v", worked, err)
	}
	for _, name := range []string{name6, name6b, name6c, name6d} {
		if _, stat = peer.object(t, name); stat.Exists {
			t.Fatal("bytes left despite refused trust:", name)
		}
	}
	if _, stat = peer.object(t, name5); stat.Exists {
		t.Fatal("an object appeared for a missing bucket's name in another bucket")
	}

	// 7. PostgreSQL itself refuses mixed or weaker definitions and invented
	// receipts.
	tx, err := consumer.DB.Begin(t.Context(), scope)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Tx.Rollback(context.Background())
	for _, bad := range []string{
		`jsonb_set(definition,'{schema_version}','9')`,
		`jsonb_set(definition,'{gcs,receiver_contract,overwrite}','"replace"')`,
		`jsonb_set(definition,'{gcs,prefix}','"acme/../payroll"')`,
		`jsonb_set(definition,'{gcs,prefix}','"/acme"')`,
		`jsonb_set(definition,'{gcs,destination,address}','"storage:443"')`,
		`jsonb_set(definition,'{gcs,destination,server_name}','"127.0.0.1"')`,
		`jsonb_set(definition,'{gcs,destination,bucket}','"Partner"')`,
		`jsonb_set(definition,'{gcs,destination,bucket}','"goog-inbound"')`,
		`jsonb_set(definition,'{gcs,destination,bucket}','"my-google-box"')`,
		`jsonb_set(definition,'{gcs,destination,bucket}','"a..b"')`,
		`jsonb_set(definition,'{gcs,destination,bucket}','"192.168.5.4"')`,
		`jsonb_set(definition,'{gcs,destination,service_account}','"someone@example.com"')`,
		`jsonb_set(definition,'{directory}','"/inbox"')`,
		`jsonb_set(definition,'{gcs,destination,key_reference}','"relative/key.json"')`,
		`jsonb_set(definition,'{gcs,destination,private_key}','"x"')`,
		`definition||'{"workflow_binding":{}}'::jsonb`,
		`definition||'{"azure_blob":{}}'::jsonb`,
	} {
		var valid bool
		if err = tx.Tx.QueryRow(t.Context(), `SELECT freightctl_gcs_delivery_definition(`+bad+`) FROM delivery_intents WHERE delivery_id=$1`, d1.ID).Scan(&valid); err != nil || valid {
			t.Fatal("PostgreSQL admitted a mixed or unsafe Cloud Storage definition:", bad, err)
		}
	}
	for _, bad := range []string{
		`jsonb_set(observation,'{business_acceptance}','"accepted"')`,
		`jsonb_set(observation,'{chunks}','2')`,
		`jsonb_set(observation,'{sha256}','"` + secure.Digest([]byte("other")) + `"')`,
		`jsonb_set(observation,'{object}','"acme/invoices/other"')`,
		`jsonb_set(observation,'{bucket}','"other-partner"')`,
		`jsonb_set(observation,'{generation}','"0"')`,
		`jsonb_set(observation,'{generation}','17')`,
		`observation-'readback_matched'`,
		`jsonb_set(observation,'{reconciled}','true')`,
		`jsonb_set(observation,'{finalize_acknowledged}','false')`,
	} {
		var valid bool
		if err = tx.Tx.QueryRow(t.Context(), `SELECT freightctl_gcs_receipt(definition,delivery_id,`+bad+`) FROM delivery_intents WHERE delivery_id=$1`, d1.ID).Scan(&valid); err != nil || valid {
			t.Fatal("PostgreSQL admitted an invented Cloud Storage receipt:", bad, err)
		}
	}
	var valid bool
	if err = tx.Tx.QueryRow(t.Context(), `SELECT freightctl_gcs_receipt(definition,delivery_id,observation) FROM delivery_intents WHERE delivery_id IN ($1,$2,$3,$4) GROUP BY 1 HAVING count(*)=4`, d1.ID, d1b.ID, d2.ID, d3.ID).Scan(&valid); err != nil || !valid {
		t.Fatal("genuine receipts were refused", err)
	}
	tx.Tx.Rollback(t.Context())

	// 8. After another lost finalization, the only path to success is a
	// receipt PostgreSQL accepts, even through the store's journaled write.
	ninth := bytes.Repeat([]byte("invoice 9009;net 60;EUR 410.00\n"), 2500)
	d9, name9 := create(ninth, definition(proxy.address))
	approve(d9, name9)
	proxy.arm(3, 0)
	if worked, err = engine.Work(t.Context(), scope, d9.ID); err != nil || worked.State != "ambiguous" || proxy.tripped.Load() != 7 {
		t.Fatalf("second lost finalization: %+v %v tripped=%d", worked, err, proxy.tripped.Load())
	}
	forge := func(change func(map[string]any)) error {
		t.Helper()
		tx, err := consumer.DB.Begin(t.Context(), scope)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Tx.Rollback(context.Background())
		d, err := tx.Delivery(t.Context(), d9.ID, true)
		if err != nil {
			t.Fatal(err)
		}
		claimed := map[string]any{"code": "gcs_object_integrity_observed", "protocol": "gcs", "bucket": "partner-inbound", "object": name9, "generation": "1700000000000001",
			"size_bytes": len(ninth), "sha256": secure.Digest(ninth), "chunks": 1, "finalize_acknowledged": false, "readback_matched": true, "reconciled": true, "business_acceptance": "unknown"}
		change(claimed)
		d.Observation, _ = json.Marshal(claimed)
		previous := d.Revision
		d.Revision++
		d.State = "succeeded"
		return tx.SaveDelivery(t.Context(), d, previous)
	}
	for name, change := range map[string]func(map[string]any){
		"business acceptance": func(o map[string]any) { o["business_acceptance"] = "accepted" },
		"other bytes":         func(o map[string]any) { o["sha256"] = secure.Digest([]byte("other")) },
		"other object":        func(o map[string]any) { o["object"] = "acme/invoices/other" },
		"no read-back":        func(o map[string]any) { o["readback_matched"] = false },
		"invented finalize":   func(o map[string]any) { o["finalize_acknowledged"] = true },
		"other chunk count":   func(o map[string]any) { o["chunks"] = 2 },
	} {
		if err := forge(change); err == nil || !strings.Contains(err.Error(), "Cloud Storage success requires the exact object receipt") {
			t.Fatalf("forged receipt (%s) was not refused by the receipt guard: %v", name, err)
		}
	}
	if err := forge(func(map[string]any) {}); err != nil {
		t.Fatal("the honest receipt shape was refused:", err)
	}
	// Someone replaces the object with other bytes, then with same-length
	// bytes that copy this delivery's metadata: only the hash tells.
	peer.mustOp(t, ninth[:len(ninth)/2], "put", "partner-inbound", name9)
	if reconciled, err = engine.Reconcile(t.Context(), scope, d9.ID); err != nil || reconciled.State != "ambiguous" {
		t.Fatalf("reconcile accepted substituted bytes: %+v %v", reconciled, err)
	}
	forgedBytes := bytes.Repeat([]byte("invoice 9009;net 60;EUR 999.99\n"), 2500)
	peer.mustOp(t, forgedBytes, "put", "partner-inbound", name9, ownMetadata(d9.ID, ninth))
	if _, stat = peer.object(t, name9); stat.Metadata["freightctl_delivery"] != d9.ID || stat.Size != int64(len(ninth)) {
		t.Fatalf("the forged metadata did not reach the object: %+v", stat)
	}
	if reconciled, err = engine.Reconcile(t.Context(), scope, d9.ID); err != nil || reconciled.State != "ambiguous" {
		t.Fatalf("reconcile accepted bytes with copied metadata: %+v %v", reconciled, err)
	}
	// The metadata read checks the forged generation; just before the media
	// read, the genuine bytes return as a newer generation. The media read
	// asks for the generation that was checked, so the forged bytes are
	// hashed and nothing is claimed for a generation that was not hashed.
	proxy.armHook(2, func() { peer.mustOp(t, ninth, "put", "partner-inbound", name9, ownMetadata(d9.ID, ninth)) }) // 1 metadata, 2 media
	if reconciled, err = engine.Reconcile(t.Context(), scope, d9.ID); err != nil || reconciled.State != "ambiguous" || proxy.tripped.Load() != 8 {
		t.Fatalf("reconcile claimed a generation it did not hash: %+v %v", reconciled, err)
	}
	if data, _ = peer.object(t, name9); !bytes.Equal(data, ninth) {
		t.Fatal("the genuine bytes did not return before the media read")
	}

	// 10. A restored record: the database went back to a backup taken
	// before this delivery's finalize while the receiver kept the object.
	// Its own name already holds exactly its bytes with its own metadata, so
	// the first attempt the record knows of records what the receiver shows
	// instead of uploading again, and the object keeps its generation.
	tenth := bytes.Repeat([]byte("invoice 1010;restored record;EUR 10.10\n"), 2000)
	d10, name10 := create(tenth, definition(peer.address))
	approve(d10, name10)
	peer.mustOp(t, tenth, "put", "partner-inbound", name10, ownMetadata(d10.ID, tenth))
	_, kept := peer.object(t, name10)
	objectsBefore := peer.count(t)
	worked, err = engine.Work(t.Context(), scope, d10.ID)
	if err != nil || worked.State != "succeeded" || worked.Attempts != 1 {
		t.Fatalf("restored record: %+v %v", worked, err)
	}
	if r = receiptOf(worked); r["object"] != name10 || r["reconciled"] != true || r["finalize_acknowledged"] != false || r["generation"] != kept.Generation {
		t.Fatalf("restored record receipt: %s", worked.Observation)
	}
	if _, now := peer.object(t, name10); now.Generation != kept.Generation || peer.count(t) != objectsBefore {
		t.Fatal("the restored delivery uploaded a second copy")
	}
	// 11. The same bytes carrying another delivery's metadata are someone
	// else's object: blocked and untouched, never claimed.
	d11, name11 := create(tenth, definition(peer.address))
	approve(d11, name11)
	peer.mustOp(t, tenth, "put", "partner-inbound", name11, ownMetadata(d10.ID, tenth))
	_, foreign := peer.object(t, name11)
	if worked, err = engine.Work(t.Context(), scope, d11.ID); err != nil || worked.State != "blocked" || code(worked) != "gcs_object_occupied" {
		t.Fatalf("another delivery's object at this name: %+v %v", worked, err)
	}
	if _, now := peer.object(t, name11); now.Generation != foreign.Generation {
		t.Fatal("another delivery's object was replaced")
	}
	// The same bucket as a step of a workflow.
	nightly := []byte("invoice 12012\n")
	dw := byWorkflow(t, consumer, scope, delivery.Receiver{GCS: definition(peer.address)}, nightly, func(d *store.Delivery) { approve(d, "acme/invoices/"+d.ID+"-nightly.csv") })
	if data, _ := peer.object(t, "acme/invoices/"+dw.ID+"-nightly.csv"); !bytes.Equal(data, nightly) {
		t.Fatalf("the operator finds %q after the workflow", data)
	}
	t.Logf("stock storage-testbench: a restored record's own object reconciled without a second upload while another delivery's identical object stays blocked; empty file finalized, 1 broken chunk retried with a new session, 1 racing object kept by ifGenerationMatch=0, same bytes without delivery metadata never claimed, 1 swapped object left ambiguous, a replacement generation with copied metadata never named by the receipt, 2 lost finalizations (one reconciled read-only, one kept ambiguous against substituted bytes, with and without copied metadata, and against a newer genuine generation it had not checked), occupied name, missing bucket, stranger CA, changed CA, changed key and another account's key all refused; 20 MiB SHA-256 %s", secure.Digest(second))
}
