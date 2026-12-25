//go:build integration && s3peer && (linux || darwin)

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
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/delivery"
	"github.com/ctlplne/freightctl/internal/egress/egresstest"
	"github.com/ctlplne/freightctl/internal/protectedfs"
	"github.com/ctlplne/freightctl/internal/store"
)

// The independent receiver is stock MinIO, an S3-compatible service, on
// loopback with TLS from a task-owned OpenSSL CA. Its own operator (the root
// account, through the stock mc client) creates the bucket, the sender's
// access key and an IAM policy that grants that key one prefix only. Every
// assertion about what is stored uses mc as that operator, not freightctl.

type s3Peer struct {
	dir, address, mcConfig string
	port                   int
	caPEM, strangerPEM     []byte
	rootSecret             string
	cmd                    *exec.Cmd
}

func (p *s3Peer) mc(t *testing.T, stdin []byte, args ...string) ([]byte, error) {
	t.Helper()
	cmd := exec.Command("mc", append([]string{"--config-dir", p.mcConfig, "--no-color", "--disable-pager"}, args...)...)
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	return cmd.CombinedOutput()
}

func (p *s3Peer) mustMC(t *testing.T, stdin []byte, args ...string) []byte {
	t.Helper()
	out, err := p.mc(t, stdin, args...)
	if err != nil {
		t.Fatalf("mc %v: %v\n%s", args, err, out)
	}
	return out
}

func startS3Peer(t *testing.T) *s3Peer {
	t.Helper()
	if _, err := exec.LookPath("minio"); err != nil {
		t.Fatal("stock MinIO server (minio) is required")
	}
	if _, err := exec.LookPath("mc"); err != nil {
		t.Fatal("stock MinIO client (mc) is required")
	}
	dir, err := os.MkdirTemp("", "fc-s3-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	tls := filepath.Join(dir, "tls")
	for _, sub := range []string{"tls", "certs", "data", "mc/certs/CAs", "home"} {
		if err = os.MkdirAll(filepath.Join(dir, sub), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	p := &s3Peer{dir: dir, mcConfig: filepath.Join(dir, "mc"), rootSecret: secure.NewID()}
	p.caPEM = s3CA(t, tls, "service")
	p.strangerPEM = s3CA(t, tls, "stranger")
	s3OpenSSL(t, tls, "req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", "server.key", "-out", "server.csr", "-subj", "/CN=s3.freightctl.test")
	writeS3File(t, filepath.Join(tls, "server.ext"), "subjectAltName=DNS:s3.freightctl.test,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n")
	s3OpenSSL(t, tls, "x509", "-req", "-in", "server.csr", "-CA", "service-ca.pem", "-CAkey", "service-ca.key", "-CAcreateserial", "-out", "server.pem", "-days", "2", "-extfile", "server.ext")
	for from, to := range map[string]string{"server.pem": "certs/public.crt", "server.key": "certs/private.key", "service-ca.pem": "mc/certs/CAs/service-ca.crt"} {
		data, err := os.ReadFile(filepath.Join(tls, from))
		if err != nil {
			t.Fatal(err)
		}
		writeS3File(t, filepath.Join(dir, to), string(data))
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p.port = l.Addr().(*net.TCPAddr).Port
	l.Close()
	p.address = fmt.Sprintf("127.0.0.1:%d", p.port)
	p.start(t)
	t.Cleanup(func() {
		p.stop()
		if t.Failed() {
			b, _ := os.ReadFile(filepath.Join(dir, "minio.log"))
			t.Logf("minio output (last 4000 bytes):\n%s", b[max(0, len(b)-4000):])
		}
	})
	for i := 0; ; i++ {
		out, err := p.mc(t, nil, "alias", "set", "fc", "https://"+p.address, "freightctl-root", p.rootSecret)
		if err == nil {
			break
		}
		if i > 80 {
			t.Fatalf("minio did not become ready: %s", out)
		}
		time.Sleep(250 * time.Millisecond)
	}
	p.mustMC(t, nil, "mb", "fc/partner-inbound")
	return p
}

func (p *s3Peer) start(t *testing.T) {
	t.Helper()
	log, err := os.OpenFile(filepath.Join(p.dir, "minio.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	console := l.Addr().(*net.TCPAddr).Port
	l.Close()
	p.cmd = exec.Command("minio", "server", "--quiet", "--address", p.address, "--console-address", fmt.Sprintf("127.0.0.1:%d", console),
		"--certs-dir", filepath.Join(p.dir, "certs"), filepath.Join(p.dir, "data"))
	p.cmd.Env = append(os.Environ(), "HOME="+filepath.Join(p.dir, "home"), "MINIO_ROOT_USER=freightctl-root", "MINIO_ROOT_PASSWORD="+p.rootSecret,
		"MINIO_BROWSER=off", "MINIO_UPDATE=off")
	p.cmd.Stdout, p.cmd.Stderr = log, log
	p.cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err = p.cmd.Start(); err != nil {
		t.Fatal(err)
	}
}

func (p *s3Peer) stop() {
	if p.cmd != nil {
		_ = syscall.Kill(-p.cmd.Process.Pid, syscall.SIGKILL)
		_ = p.cmd.Wait()
		p.cmd = nil
	}
}

// grant creates the sender's access key with a policy for one prefix of the
// bucket: object reads and writes, multipart continuation and abort there,
// and listing only under that prefix.
func (p *s3Peer) grant(t *testing.T, user, secret, prefix string) {
	t.Helper()
	policy := fmt.Sprintf(`{"Version":"2012-10-17","Statement":[
{"Effect":"Allow","Action":["s3:PutObject","s3:GetObject","s3:AbortMultipartUpload","s3:ListMultipartUploadParts"],"Resource":["arn:aws:s3:::partner-inbound/%[1]s/*"]},
{"Effect":"Allow","Action":["s3:ListBucketMultipartUploads"],"Resource":["arn:aws:s3:::partner-inbound"]},
{"Effect":"Allow","Action":["s3:ListBucket"],"Resource":["arn:aws:s3:::partner-inbound"],"Condition":{"StringLike":{"s3:prefix":["%[1]s/*"]}}}]}`, prefix)
	file := filepath.Join(p.dir, user+"-policy.json")
	writeS3File(t, file, policy)
	p.mustMC(t, nil, "admin", "user", "add", "fc", user, secret)
	p.mustMC(t, nil, "admin", "policy", "create", "fc", user+"-policy", file)
	p.mustMC(t, nil, "admin", "policy", "attach", "fc", user+"-policy", "--user", user)
}

// object is the receiver operator's own view of one key.
func (p *s3Peer) object(t *testing.T, key string) (data []byte, metadata map[string]string, ok bool) {
	t.Helper()
	out, err := p.mc(t, nil, "stat", "--json", "fc/partner-inbound/"+key)
	if err != nil {
		if bytes.Contains(out, []byte("Object does not exist")) || bytes.Contains(out, []byte("NoSuchKey")) {
			return nil, nil, false
		}
		t.Fatalf("mc stat: %v %s", err, out)
	}
	var stat struct {
		Metadata map[string]string `json:"metadata"`
	}
	if json.Unmarshal(out, &stat) != nil {
		t.Fatalf("mc stat output: %s", out)
	}
	metadata = map[string]string{}
	for k, v := range stat.Metadata {
		metadata[strings.ToLower(k)] = v
	}
	return p.mustMC(t, nil, "cat", "fc/partner-inbound/"+key), metadata, true
}

// incomplete lists the unfinished multipart uploads the operator can see.
func (p *s3Peer) incomplete(t *testing.T) []string {
	t.Helper()
	out := p.mustMC(t, nil, "ls", "--incomplete", "--recursive", "--json", "fc/partner-inbound")
	var keys []string
	for _, line := range bytes.Split(bytes.TrimSpace(out), []byte("\n")) {
		var entry struct {
			Key string `json:"key"`
		}
		if len(line) > 0 && json.Unmarshal(line, &entry) == nil && entry.Key != "" {
			keys = append(keys, entry.Key)
		}
	}
	return keys
}

func (p *s3Peer) objects(t *testing.T) int {
	t.Helper()
	out := p.mustMC(t, nil, "ls", "--recursive", "--json", "fc/partner-inbound")
	return len(bytes.Split(bytes.TrimSpace(out), []byte("\n"))) - bytes.Count(out, []byte(`"status":"error"`)) - map[bool]int{true: 1, false: 0}[len(bytes.TrimSpace(out)) == 0]
}

func TestS3DeliveryStockMinIOPrefixPolicyMultipartResumeAndLostCompletion(t *testing.T) {
	peer := startS3Peer(t)
	senderSecret := secure.NewID() + secure.NewID()[:8]
	peer.grant(t, "freightctl-sender", senderSecret, "acme/invoices")
	proxy := startFaultProxy(t, peer.address)
	consumer, scope, token, server := browserAPI(t, 10*time.Minute)
	// This fixture's own limits: a three-part multipart file is over 16 MiB.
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
	secretRef := func(name, value string) string {
		t.Helper()
		ref := filepath.Join(private, name)
		f, err := protectedfs.CreateExclusive(ref)
		if err != nil {
			t.Fatal(err)
		}
		_, err = f.Write([]byte(value))
		if cerr := f.Close(); err != nil || cerr != nil {
			t.Fatal("secret reference")
		}
		return ref
	}
	goodSecret := secretRef("sender.secret", senderSecret)
	wrongSecret := secretRef("wrong.secret", "not-the-sender-secret")
	contract := store.S3ReceiverContract{Schema: 1, DocumentSHA256: secure.Digest([]byte("stock MinIO fixture: objects appear only on CompleteMultipartUpload; If-None-Match completion; key names the delivery; metadata and full GET read-back; not enterprise qualification")),
		Visibility: "complete-multipart-upload", Overwrite: "if-none-match", Duplicates: "key-names-delivery-id", Receipt: "metadata-and-full-readback"}
	type option func(*delivery.S3Definition)
	definition := func(address string, options ...option) *delivery.S3Definition {
		d := &delivery.S3Definition{Destination: secure.S3Destination{Address: named(t, "s3", address), ServerName: "s3.freightctl.test", CAFile: caRef, CASHA256: secure.Digest(peer.caPEM),
			Region: "us-east-1", Bucket: "partner-inbound", AccessKeyID: "freightctl-sender", SecretFile: goodSecret, SecretSHA256: secure.Digest([]byte(senderSecret))},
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
	ownerHeaders := map[string]string{"Authorization": "Bearer " + string(token.Bytes), "Idempotency-Key": "s3-policy"}
	exchangeAPIRequest(t, server, "POST", prefix+"/outbound-dispatch-policy", nil, ownerHeaders, exchangeAPIJSON(t, delivery.DispatchPolicyChange{Mode: "independent"}), 200)
	engine := &delivery.Service{Custody: consumer}
	step := 0
	// approve runs the independent review: preview, propose, the named
	// reviewer approves the exact effect, then the owner queues it.
	approve := func(d *store.Delivery, key string) {
		t.Helper()
		step++
		if _, err := engine.Work(t.Context(), scope, d.ID); err != store.ErrDispatchApproval {
			t.Fatal("independent dispatch approval did not block the upload", err)
		}
		selection := delivery.DispatchSelection{DeliveryID: d.ID, DispatchDecision: delivery.DispatchDecision{Hash: d.DefinitionHash, Revision: d.Revision}, ReviewerID: reviewer.Actor}
		ownerHeaders["Idempotency-Key"] = fmt.Sprintf("s3-preview-%d", step)
		_, previewRaw := exchangeAPIRequest(t, server, "POST", prefix+"/outbound-dispatch-reviews/preview", nil, ownerHeaders, exchangeAPIJSON(t, selection), 200)
		var preview delivery.DispatchPreview
		if json.Unmarshal(previewRaw, &preview) != nil || preview.Definition.Schema != 8 || preview.ExternalContact || preview.GrantsFileAccess || preview.Definition.Effect.S3 == nil ||
			preview.Definition.Effect.FinalPath != key || preview.Definition.Effect.S3.Bucket != "partner-inbound" ||
			bytes.Contains(previewRaw, []byte(goodSecret)) || bytes.Contains(previewRaw, []byte(senderSecret)) {
			t.Fatalf("reviewed S3 meaning invalid: %s", previewRaw)
		}
		tx, err := consumer.DB.Begin(t.Context(), scope)
		if err != nil {
			t.Fatal(err)
		}
		var valid, equal bool
		expected, _ := json.Marshal(preview.Definition.Effect)
		err = tx.Tx.QueryRow(t.Context(), `SELECT freightctl_s3_delivery_definition(definition-'workflow_binding'),freightctl_outbound_dispatch_expected_effect(d,'')=$2::jsonb FROM delivery_intents d WHERE delivery_id=$1`, d.ID, string(expected)).Scan(&valid, &equal)
		tx.Tx.Rollback(t.Context())
		if err != nil || !valid || !equal {
			t.Fatal("PostgreSQL definition shape or reviewed effect differs from Go", err)
		}
		ownerHeaders["Idempotency-Key"] = fmt.Sprintf("s3-propose-%d", step)
		_, proposedRaw := exchangeAPIRequest(t, server, "POST", prefix+"/outbound-dispatch-reviews", nil, ownerHeaders, exchangeAPIJSON(t, delivery.DispatchProposal{Selection: selection, Hash: preview.Hash}), 200)
		var proposed delivery.DispatchResult
		var review delivery.DispatchReviewResult
		if json.Unmarshal(proposedRaw, &proposed) != nil || json.Unmarshal(proposed.Resource, &review) != nil || !store.ValidID(review.Review.ID) {
			t.Fatal("review proposal invalid")
		}
		reviewerHeaders := map[string]string{"Authorization": "Bearer " + string(reviewerToken.Bytes), "Idempotency-Key": fmt.Sprintf("s3-approve-%d", step)}
		exchangeAPIRequest(t, server, "POST", prefix+"/outbound-dispatch-reviews/"+review.Review.ID+"/approve", nil, reviewerHeaders, exchangeAPIJSON(t, delivery.DispatchDecision{Hash: review.Review.Hash, Revision: review.Review.Revision}), 200)
		if d.State != "draft" {
			return // a workflow has queued it already
		}
		if _, err = engine.Command(t.Context(), scope, d.ID, fmt.Sprintf("s3-queue-%d", step), "approve", d.DefinitionHash, d.Revision); err != nil {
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
	n := 0
	create := func(data []byte, s3 *delivery.S3Definition) (*store.Delivery, string) {
		t.Helper()
		n++
		name := fmt.Sprintf("invoices-%d.csv", n)
		created, err := engine.Create(t.Context(), scope, fmt.Sprintf("s3-create-%d", n), delivery.Request{FileID: accept(fmt.Sprintf("invoices-%d", n), data).ID, Filename: name, S3: s3})
		if err != nil {
			t.Fatal(err)
		}
		return created.Delivery, s3.Prefix + "/" + created.Delivery.ID + "-" + name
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

	// 1. One small file: one part, completed only if the key is absent,
	// then the operator sees exactly these bytes and this delivery's tags.
	first := bytes.Repeat([]byte("invoice 1001;net 30;EUR 1200.00\n"), 3000)
	d1, key1 := create(first, definition(peer.address))
	approve(d1, key1)
	worked, err := engine.Work(t.Context(), scope, d1.ID)
	if err != nil || worked.State != "succeeded" || worked.Attempts != 1 {
		t.Fatalf("upload: %+v %v", worked, err)
	}
	r := receiptOf(worked)
	if r["key"] != key1 || r["parts"] != float64(1) || r["parts_reused"] != float64(0) || r["complete_acknowledged"] != true || r["reconciled"] != false || r["business_acceptance"] != "unknown" {
		t.Fatalf("receipt: %s", worked.Observation)
	}
	// The receipt records when the certificate the endpoint presented to the
	// upload expires (two days out), and Attention warns about that endpoint
	// before uploads fail on it.
	if want := certificateNotAfter(t, filepath.Join(peer.dir, "tls", "server.pem")); r["receiver_certificate_not_after"] != want {
		t.Fatalf("endpoint certificate expiry %v, want %s", r["receiver_certificate_not_after"], want)
	}
	if !attentionWarnsOfCertificate(t, consumer.DB, scope, named(t, "s3", peer.address)) {
		t.Fatal("Attention did not warn about the endpoint's certificate")
	}
	data, metadata, ok := peer.object(t, key1)
	if !ok || !bytes.Equal(data, first) || metadata["x-amz-meta-freightctl-delivery"] != d1.ID || metadata["x-amz-meta-freightctl-sha256"] != secure.Digest(first) {
		t.Fatalf("operator view differs: ok=%v metadata=%v", ok, metadata)
	}

	// 2. A 20 MiB file is three parts. The connection carrying part 2 is cut
	// after 2 MiB. Nothing becomes visible; the next attempt finds part 1
	// already held with the same SHA-256, reuses it, and finishes.
	second := bytes.Repeat([]byte("invoice 2002;net 45;EUR 980.50;"+strings.Repeat("x", 33)+"\n"), (20<<20)/64)
	d2, key2 := create(second, definition(proxy.address))
	approve(d2, key2)
	proxy.arm(5, 2<<20) // 1 probe, 2 list uploads, 3 create, 4 part 1, 5 part 2
	worked, err = engine.Work(t.Context(), scope, d2.ID)
	if err != nil || worked.State != "retry" || code(worked) != "s3_parts_incomplete" || proxy.tripped.Load() != 1 {
		t.Fatalf("broken part upload: %+v %v tripped=%d", worked, err, proxy.tripped.Load())
	}
	if _, _, ok = peer.object(t, key2); ok {
		t.Fatal("a broken multipart upload became visible")
	}
	if pending := peer.incomplete(t); len(pending) != 1 || pending[0] != key2 {
		t.Fatalf("the receiver does not hold exactly one unfinished upload: %v", pending)
	}
	waitNext(worked)
	worked, err = engine.Work(t.Context(), scope, d2.ID)
	if err != nil || worked.State != "succeeded" || worked.Attempts != 2 {
		t.Fatalf("resumed upload: %+v %v", worked, err)
	}
	r = receiptOf(worked)
	if r["parts"] != float64(3) || r["parts_reused"] != float64(1) || r["complete_acknowledged"] != true {
		t.Fatalf("resume receipt: %s", worked.Observation)
	}
	if data, _, ok = peer.object(t, key2); !ok || secure.Digest(data) != secure.Digest(second) {
		t.Fatal("the resumed object differs from the accepted file")
	}
	if pending := peer.incomplete(t); slices.Contains(pending, key2) {
		t.Fatalf("unfinished uploads remain: %v", pending)
	}

	// 2b. Someone else left an unfinished upload on a delivery's key with
	// parts of the same sizes but other bytes. None is reused: the upload is
	// aborted and started again, and the object is exactly the accepted file.
	other := bytes.Repeat([]byte("forged 2003;net 45;EUR 980.50;"+strings.Repeat("y", 34)+"\n"), (20<<20)/64)
	accepted := bytes.Repeat([]byte("invoice 2003;net 45;EUR 980.50;"+strings.Repeat("x", 33)+"\n"), (20<<20)/64)
	if len(other) != len(accepted) {
		t.Fatal("fixture sizes differ")
	}
	d2b, key2b := create(accepted, definition(peer.address))
	approve(d2b, key2b)
	rootRef := secretRef("root.secret", peer.rootSecret)
	squatter, err := secure.NewS3DeliveryClient(egresstest.Here(t.Context()), secure.S3Destination{Address: peer.address, ServerName: "s3.freightctl.test", CAFile: caRef, CASHA256: secure.Digest(peer.caPEM),
		Region: "us-east-1", Bucket: "partner-inbound", AccessKeyID: "freightctl-root", SecretFile: rootRef, SecretSHA256: secure.Digest([]byte(peer.rootSecret))}, key2b, "squatter", int64(len(other)), secure.Digest(other), func() error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	otherFile := filepath.Join(private, "other.bin")
	if err = os.WriteFile(otherFile, other, 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(otherFile)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = squatter.UploadParts(egresstest.Here(t.Context()), f); err != nil {
		t.Fatal("squatter upload:", err)
	}
	f.Close()
	squatter.Close()
	if pending := peer.incomplete(t); !slices.Contains(pending, key2b) {
		t.Fatalf("the squatter's unfinished upload is not visible to the operator: %v", pending)
	}
	worked, err = engine.Work(t.Context(), scope, d2b.ID)
	if err != nil || worked.State != "succeeded" || receiptOf(worked)["parts_reused"] != float64(0) {
		t.Fatalf("squatted upload: %+v %v", worked, err)
	}
	if data, _, ok = peer.object(t, key2b); !ok || secure.Digest(data) != secure.Digest(accepted) {
		t.Fatal("foreign parts entered the object")
	}
	if pending := peer.incomplete(t); slices.Contains(pending, key2b) {
		t.Fatalf("the squatter's upload was not aborted: %v", pending)
	}

	// 3. The completion answer is lost after the service assembled the
	// object. freightctl stays ambiguous, never repeats the upload, and a
	// read-only reconciliation proves the exact bytes.
	third := bytes.Repeat([]byte("invoice 3003;net 15;EUR 75.00\n"), 4000)
	d3, key3 := create(third, definition(proxy.address))
	approve(d3, key3)
	proxy.arm(5, 0) // 1 probe, 2 list uploads, 3 create, 4 part 1, 5 complete
	worked, err = engine.Work(t.Context(), scope, d3.ID)
	if err != nil || worked.State != "ambiguous" || code(worked) != "s3_complete_outcome_uncertain" || proxy.tripped.Load() != 2 {
		t.Fatalf("lost completion answer: %+v %v tripped=%d", worked, err, proxy.tripped.Load())
	}
	if data, _, ok = peer.object(t, key3); !ok || !bytes.Equal(data, third) {
		t.Fatal("the fault did not happen after the service completed the object")
	}
	before := peer.objects(t)
	if again, err := engine.Work(t.Context(), scope, d3.ID); !errors.Is(err, store.ErrState) || again != nil {
		t.Fatal("an ambiguous completion was attempted again", err)
	}
	reconciled, err := engine.Reconcile(t.Context(), scope, d3.ID)
	if err != nil || reconciled.State != "succeeded" || reconciled.Attempts != 1 {
		t.Fatalf("read-only reconcile: %+v %v", reconciled, err)
	}
	r = receiptOf(reconciled)
	if r["reconciled"] != true || r["complete_acknowledged"] != false || r["parts_reused"] != float64(0) {
		t.Fatalf("reconciliation invented an acknowledgement: %s", reconciled.Observation)
	}
	if after := peer.objects(t); after != before || after != 4 {
		t.Fatalf("reconciliation wrote: %d -> %d objects", before, after)
	}

	// 4. Something already at this delivery's key is never replaced.
	fourth := []byte("invoice 4004\n")
	d4, key4 := create(fourth, definition(peer.address))
	approve(d4, key4)
	peer.mustMC(t, []byte("not the accepted file"), "pipe", "fc/partner-inbound/"+key4)
	worked, err = engine.Work(t.Context(), scope, d4.ID)
	if err != nil || worked.State != "blocked" || code(worked) != "s3_object_occupied" {
		t.Fatalf("occupied key: %+v %v", worked, err)
	}
	if data, _, _ = peer.object(t, key4); string(data) != "not the accepted file" {
		t.Fatal("the existing object was replaced")
	}
	if _, err = engine.Reconcile(t.Context(), scope, d4.ID); err == nil {
		t.Fatal("a blocked delivery was reconciled")
	}

	// 4b. An object appears at the key after the probe but before the
	// completion: the conditional completion (If-None-Match: *) is refused by
	// the service, and the other object stays exactly as it was.
	d4b, key4b := create([]byte("invoice 4005\n"), definition(proxy.address))
	approve(d4b, key4b)
	proxy.armHook(5, func() { peer.mustMC(t, []byte("arrived first"), "pipe", "fc/partner-inbound/"+key4b) }) // 5 is the completion
	if worked, err = engine.Work(t.Context(), scope, d4b.ID); err != nil || worked.State != "ambiguous" || code(worked) != "s3_complete_refused_key_exists" {
		t.Fatalf("racing object: %+v %v", worked, err)
	}
	if data, _, _ = peer.object(t, key4b); string(data) != "arrived first" {
		t.Fatal("the completion replaced an object that arrived first")
	}
	if reconciled, err = engine.Reconcile(t.Context(), scope, d4b.ID); err != nil || reconciled.State != "ambiguous" {
		t.Fatalf("reconcile accepted the other object: %+v %v", reconciled, err)
	}

	// 4c. The object is replaced right after completion, before freightctl
	// reads it back: the read-back sees other metadata and bytes, so the
	// delivery stays ambiguous instead of succeeding.
	d4c, key4c := create([]byte("invoice 4006\n"), definition(proxy.address))
	approve(d4c, key4c)
	proxy.armHook(6, func() { peer.mustMC(t, []byte("swapped after completion"), "pipe", "fc/partner-inbound/"+key4c) }) // 6 is the read-back HEAD
	if worked, err = engine.Work(t.Context(), scope, d4c.ID); err != nil || worked.State != "ambiguous" || code(worked) != "s3_readback_uncertain" {
		t.Fatalf("swapped object: %+v %v", worked, err)
	}

	// 4d. The same bytes arrive at the key from someone else before the
	// completion. The bytes match, but the object does not name this
	// delivery, so neither the attempt nor a reconciliation claims it.
	same := []byte("invoice 4007\n")
	d4d, key4d := create(same, definition(proxy.address))
	approve(d4d, key4d)
	proxy.armHook(5, func() { peer.mustMC(t, same, "pipe", "fc/partner-inbound/"+key4d) })
	if worked, err = engine.Work(t.Context(), scope, d4d.ID); err != nil || worked.State != "ambiguous" || code(worked) != "s3_complete_refused_key_exists" {
		t.Fatalf("same bytes from someone else: %+v %v", worked, err)
	}
	if reconciled, err = engine.Reconcile(t.Context(), scope, d4d.ID); err != nil || reconciled.State != "ambiguous" {
		t.Fatalf("reconcile claimed an object it did not write: %+v %v", reconciled, err)
	}

	// 4e. Between the read-back HEAD and GET, the object is replaced by the
	// same bytes without freightctl's metadata. The GET is conditional on the
	// ETag the HEAD saw, so the service refuses it and nothing is claimed.
	swap := []byte("invoice 4008\n")
	d4e, key4e := create(swap, definition(proxy.address))
	approve(d4e, key4e)
	proxy.armHook(7, func() { peer.mustMC(t, swap, "pipe", "fc/partner-inbound/"+key4e) }) // 7 is the read-back GET
	if worked, err = engine.Work(t.Context(), scope, d4e.ID); err != nil || worked.State != "ambiguous" || code(worked) != "s3_readback_uncertain" {
		t.Fatalf("swap between HEAD and GET: %+v %v", worked, err)
	}

	// 5. A prefix the receiver's policy does not grant this key is refused
	// by the service itself; nothing is written or left unfinished.
	fifth := []byte("payroll 5005\n")
	d5, key5 := create(fifth, definition(peer.address, func(d *delivery.S3Definition) { d.Prefix = "acme/payroll" }))
	approve(d5, key5)
	worked, err = engine.Work(t.Context(), scope, d5.ID)
	if err != nil || worked.State != "blocked" || code(worked) != "s3_access_denied" {
		t.Fatalf("ungranted prefix: %+v %v", worked, err)
	}
	if _, _, ok = peer.object(t, key5); ok || slices.Contains(peer.incomplete(t), key5) {
		t.Fatal("bytes reached an ungranted prefix")
	}

	// 6. A wrong secret (pinned by its own digest) is refused as a
	// credential, not as a policy; an unknown access key likewise.
	sixth := []byte("invoice 6006\n")
	d6, key6 := create(sixth, definition(peer.address, func(d *delivery.S3Definition) {
		d.Destination.SecretFile, d.Destination.SecretSHA256 = wrongSecret, secure.Digest([]byte("not-the-sender-secret"))
	}))
	approve(d6, key6)
	if worked, err = engine.Work(t.Context(), scope, d6.ID); err != nil || worked.State != "blocked" || code(worked) != "s3_credentials_refused" {
		t.Fatalf("wrong secret: %+v %v", worked, err)
	}
	d6b, key6b := create([]byte("invoice 6007\n"), definition(peer.address, func(d *delivery.S3Definition) { d.Destination.AccessKeyID = "nobody-at-all" }))
	approve(d6b, key6b)
	if worked, err = engine.Work(t.Context(), scope, d6b.ID); err != nil || worked.State != "blocked" || code(worked) != "s3_credentials_refused" {
		t.Fatalf("unknown access key: %+v %v", worked, err)
	}

	// 7. Trust is pinned: a service whose certificate does not chain to the
	// pinned CA gets no request at all, and a changed CA file is refused
	// before connecting.
	d7, key7 := create([]byte("invoice 7007\n"), definition(peer.address, func(d *delivery.S3Definition) {
		d.Destination.CAFile, d.Destination.CASHA256 = strangerRef, secure.Digest(peer.strangerPEM)
	}))
	approve(d7, key7)
	if worked, err = engine.Work(t.Context(), scope, d7.ID); err != nil || worked.State != "retry" || code(worked) != "s3_receiver_unavailable" {
		t.Fatalf("stranger CA: %+v %v", worked, err)
	}
	d7b, key7b := create([]byte("invoice 7008\n"), definition(peer.address))
	approve(d7b, key7b)
	if err = os.WriteFile(caRef, append(append([]byte{}, peer.caPEM...), '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
	if worked, err = engine.Work(t.Context(), scope, d7b.ID); err != nil || worked.State != "blocked" || code(worked) != "s3_trust_reference_changed" {
		t.Fatalf("changed CA: %+v %v", worked, err)
	}
	if err = os.WriteFile(caRef, peer.caPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{key6, key6b, key7, key7b} {
		if _, _, ok = peer.object(t, key); ok {
			t.Fatal("bytes left despite refused trust or credentials:", key)
		}
	}

	// 8. PostgreSQL itself refuses mixed or weaker definitions and invented
	// receipts.
	tx, err := consumer.DB.Begin(t.Context(), scope)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Tx.Rollback(context.Background())
	for _, bad := range []string{
		`jsonb_set(definition,'{schema_version}','5')`,
		`jsonb_set(definition,'{s3,receiver_contract,overwrite}','"replace"')`,
		`jsonb_set(definition,'{s3,prefix}','"acme/../payroll"')`,
		`jsonb_set(definition,'{s3,prefix}','"/acme"')`,
		`jsonb_set(definition,'{s3,prefix}','"acme/*"')`,
		`jsonb_set(definition,'{s3,destination,address}','"s3:443"')`,
		`jsonb_set(definition,'{s3,destination,bucket}','"Partner"')`,
		`jsonb_set(definition,'{directory}','"/inbox"')`,
		`jsonb_set(definition,'{s3,destination,secret_key_reference}','"relative/secret"')`,
		`definition||'{"workflow_binding":{}}'::jsonb`,
		`definition||'{"jetstream":{}}'::jsonb`,
		`jsonb_set(definition,'{s3,destination,secret_key}','"inline"')`,
	} {
		var valid bool
		if err = tx.Tx.QueryRow(t.Context(), `SELECT freightctl_s3_delivery_definition(`+bad+`) FROM delivery_intents WHERE delivery_id=$1`, d1.ID).Scan(&valid); err != nil || valid {
			t.Fatal("PostgreSQL admitted a mixed or unsafe S3 definition:", bad, err)
		}
	}
	for _, bad := range []string{
		`jsonb_set(observation,'{business_acceptance}','"accepted"')`,
		`jsonb_set(observation,'{parts}','2')`,
		`jsonb_set(observation,'{parts_reused}','2')`,
		`jsonb_set(observation,'{sha256}','"` + secure.Digest([]byte("other")) + `"')`,
		`jsonb_set(observation,'{key}','"acme/invoices/other"')`,
		`jsonb_set(observation,'{bucket}','"other-bucket"')`,
		`observation-'readback_matched'`,
		`jsonb_set(observation,'{reconciled}','true')`,
		`jsonb_set(observation,'{complete_acknowledged}','false')`,
	} {
		var valid bool
		if err = tx.Tx.QueryRow(t.Context(), `SELECT freightctl_s3_receipt(definition,delivery_id,`+bad+`) FROM delivery_intents WHERE delivery_id=$1`, d1.ID).Scan(&valid); err != nil || valid {
			t.Fatal("PostgreSQL admitted an invented S3 receipt:", bad, err)
		}
	}
	var valid bool
	if err = tx.Tx.QueryRow(t.Context(), `SELECT freightctl_s3_receipt(definition,delivery_id,observation) FROM delivery_intents WHERE delivery_id IN ($1,$2,$3) GROUP BY 1 HAVING count(*)=3`, d1.ID, d2.ID, d3.ID).Scan(&valid); err != nil || !valid {
		t.Fatal("genuine receipts were refused", err)
	}
	tx.Tx.Rollback(t.Context())

	// 9. After another lost completion, the only path to success is a
	// receipt PostgreSQL accepts, even through the store's journaled write.
	ninth := bytes.Repeat([]byte("invoice 9009;net 60;EUR 410.00\n"), 2500)
	d9, key9 := create(ninth, definition(proxy.address))
	approve(d9, key9)
	proxy.arm(5, 0)
	if worked, err = engine.Work(t.Context(), scope, d9.ID); err != nil || worked.State != "ambiguous" || proxy.tripped.Load() != 7 {
		t.Fatalf("second lost completion: %+v %v", worked, err)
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
		claimed := map[string]any{"code": "s3_object_integrity_observed", "protocol": "s3", "bucket": "partner-inbound", "key": key9, "etag": `"` + strings.Repeat("a", 32) + `-1"`, "version_id": "",
			"size_bytes": len(ninth), "sha256": secure.Digest(ninth), "parts": 1, "parts_reused": 0, "complete_acknowledged": false, "readback_matched": true, "reconciled": true, "business_acceptance": "unknown"}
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
		"other key":           func(o map[string]any) { o["key"] = "acme/invoices/other" },
		"no read-back":        func(o map[string]any) { o["readback_matched"] = false },
		"invented completion": func(o map[string]any) { o["complete_acknowledged"] = true },
		"invented reuse":      func(o map[string]any) { o["parts_reused"] = 1 },
	} {
		if err := forge(change); err == nil || !strings.Contains(err.Error(), "S3 success requires the exact object receipt") {
			t.Fatalf("forged receipt (%s) was not refused by the receipt guard: %v", name, err)
		}
	}
	if err := forge(func(map[string]any) {}); err != nil {
		t.Fatal("the honest receipt shape was refused:", err)
	}
	// Someone replaces the object with other bytes: reconciliation keeps
	// the delivery ambiguous rather than calling foreign bytes delivered.
	peer.mustMC(t, ninth[:len(ninth)/2], "pipe", "fc/partner-inbound/"+key9)
	if reconciled, err = engine.Reconcile(t.Context(), scope, d9.ID); err != nil || reconciled.State != "ambiguous" {
		t.Fatalf("reconcile accepted substituted bytes: %+v %v", reconciled, err)
	}
	// The receiver's operator writes bytes of the same length that copy this
	// delivery's metadata exactly. Only the byte hash tells them apart.
	forgedBytes := bytes.Repeat([]byte("invoice 9009;net 60;EUR 999.99\n"), 2500)
	if len(forgedBytes) != len(ninth) {
		t.Fatal("fixture sizes differ")
	}
	peer.mustMC(t, forgedBytes, "pipe", "--attr", fmt.Sprintf("freightctl-delivery=%s;freightctl-sha256=%s;freightctl-size=%d", d9.ID, secure.Digest(ninth), len(ninth)), "fc/partner-inbound/"+key9)
	if _, meta, ok := peer.object(t, key9); !ok || !strings.Contains(strings.ToLower(fmt.Sprint(meta)), d9.ID) {
		t.Fatalf("the forged metadata did not reach the object: %v", meta)
	}
	if reconciled, err = engine.Reconcile(t.Context(), scope, d9.ID); err != nil || reconciled.State != "ambiguous" {
		t.Fatalf("reconcile accepted bytes with copied metadata: %+v %v", reconciled, err)
	}

	// 10. A restored record: the database went back to a backup taken
	// before this delivery's completion while the receiver kept the object.
	// Its own key already holds exactly its bytes with its own metadata, so
	// the first attempt the record knows of records what the receiver shows
	// instead of uploading again, and the object stays the one already there.
	etagOf := func(key string) string {
		t.Helper()
		var st struct {
			ETag string `json:"etag"`
		}
		if json.Unmarshal(peer.mustMC(t, nil, "stat", "--json", "fc/partner-inbound/"+key), &st) != nil || st.ETag == "" {
			t.Fatal("mc stat etag")
		}
		return st.ETag
	}
	tenth := bytes.Repeat([]byte("invoice 1010;restored record;EUR 10.10\n"), 2000)
	d10, key10 := create(tenth, definition(peer.address))
	approve(d10, key10)
	peer.mustMC(t, tenth, "pipe", "--attr", fmt.Sprintf("freightctl-delivery=%s;freightctl-sha256=%s;freightctl-size=%d", d10.ID, secure.Digest(tenth), len(tenth)), "fc/partner-inbound/"+key10)
	kept, unfinished := etagOf(key10), len(peer.incomplete(t))
	worked, err = engine.Work(t.Context(), scope, d10.ID)
	if err != nil || worked.State != "succeeded" || worked.Attempts != 1 {
		t.Fatalf("restored record: %+v %v", worked, err)
	}
	if r = receiptOf(worked); r["key"] != key10 || r["reconciled"] != true || r["complete_acknowledged"] != false || r["parts_reused"] != float64(0) || r["readback_matched"] != true {
		t.Fatalf("restored record receipt: %s", worked.Observation)
	}
	if etagOf(key10) != kept || len(peer.incomplete(t)) != unfinished {
		t.Fatal("the restored delivery uploaded a second copy")
	}
	// 11. The same bytes carrying another delivery's metadata are someone
	// else's object: blocked and untouched, never claimed.
	d11, key11 := create(tenth, definition(peer.address))
	approve(d11, key11)
	peer.mustMC(t, tenth, "pipe", "--attr", fmt.Sprintf("freightctl-delivery=%s;freightctl-sha256=%s;freightctl-size=%d", d10.ID, secure.Digest(tenth), len(tenth)), "fc/partner-inbound/"+key11)
	foreign := etagOf(key11)
	if worked, err = engine.Work(t.Context(), scope, d11.ID); err != nil || worked.State != "blocked" || code(worked) != "s3_object_occupied" {
		t.Fatalf("another delivery's object at this key: %+v %v", worked, err)
	}
	if etagOf(key11) != foreign {
		t.Fatal("another delivery's object was replaced")
	}
	// 12. PostgreSQL itself: after the "already published" label the only
	// success is a reconciled receipt, even through the store's journaled
	// write. A fresh approved delivery is leased and labelled under the
	// ordinary state, lease and fence rules, then a completion
	// acknowledgement is refused while the reconciled receipt is accepted.
	d12, key12 := create(tenth, definition(peer.address))
	approve(d12, key12)
	step12 := func(change func(tx *store.Transaction, d *store.Delivery)) error {
		t.Helper()
		tx, err := consumer.DB.Begin(t.Context(), scope)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Tx.Rollback(context.Background())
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
	if err := step12(func(tx *store.Transaction, d *store.Delivery) {
		now, _ := tx.DatabaseTime(t.Context())
		until := now.Add(20 * time.Second)
		d.State, d.Fence, d.Attempts, d.LeaseOwner, d.LeaseUntil = "staging", d.Fence+1, d.Attempts+1, tx.Actor, &until
	}); err != nil {
		t.Fatal("lease:", err)
	}
	if err := step12(func(_ *store.Transaction, d *store.Delivery) {
		d.State, d.Observation = "publishing", json.RawMessage(`{"code":"reserved_destination_already_published"}`)
	}); err != nil {
		t.Fatal("the reserved label was refused:", err)
	}
	acknowledged := map[string]any{"code": "s3_object_integrity_observed", "protocol": "s3", "bucket": "partner-inbound", "key": key12, "etag": `"` + strings.Repeat("b", 32) + `-1"`, "version_id": "",
		"size_bytes": len(tenth), "sha256": secure.Digest(tenth), "parts": 1, "parts_reused": 0, "complete_acknowledged": true, "readback_matched": true, "reconciled": false, "business_acceptance": "unknown"}
	succeed := func(tx *store.Transaction, d *store.Delivery) {
		d.State, d.LeaseOwner, d.LeaseUntil = "succeeded", "", nil
		d.Observation, _ = json.Marshal(acknowledged)
	}
	if err := step12(succeed); err == nil || !strings.Contains(err.Error(), "recorded only as reconciled") {
		t.Fatal("a completion was accepted after the reserved label:", err)
	}
	acknowledged["complete_acknowledged"], acknowledged["reconciled"] = false, true
	if err := step12(succeed); err != nil {
		t.Fatal("the reconciled receipt was refused after the reserved label:", err)
	}
	// The same bucket as a step of a workflow.
	nightly := []byte("invoice 12012\n")
	dw := byWorkflow(t, consumer, scope, delivery.Receiver{S3: definition(peer.address)}, nightly, func(d *store.Delivery) { approve(d, "acme/invoices/"+d.ID+"-nightly.csv") })
	if data, metadata, ok := peer.object(t, "acme/invoices/"+dw.ID+"-nightly.csv"); !ok || !bytes.Equal(data, nightly) || metadata["x-amz-meta-freightctl-delivery"] != dw.ID {
		t.Fatal("the operator finds something else after the workflow", ok, metadata)
	}
	t.Logf("stock MinIO: 1 broken part resumed (1 of 3 parts reused), 1 squatted upload aborted, 1 racing object kept by If-None-Match, same bytes without delivery metadata never claimed, 2 swapped objects left ambiguous, a restored record's own object reconciled without a second upload while another delivery's identical object stays blocked, 2 lost completions (one reconciled read-only, one kept ambiguous against substituted bytes, with and without copied metadata), occupied key, ungranted prefix, wrong secret, unknown key, stranger CA and changed CA all refused; 20 MiB SHA-256 %s", secure.Digest(second))
}
