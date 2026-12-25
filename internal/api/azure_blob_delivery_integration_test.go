//go:build integration && azurepeer && (linux || darwin)

package api

import (
	"bytes"
	"context"
	"encoding/base64"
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

// The independent receiver is stock Azurite, Microsoft's Azure Storage
// emulator, on loopback with TLS from a task-owned OpenSSL CA and a storage
// account whose key is generated here. Its operator uses Microsoft's own
// @azure/storage-blob client with that account key to create the container,
// issue freightctl's SAS and inspect what arrived; freightctl never holds the
// account key.

const azureAccount = "freightctlrecv"

type azurePeer struct {
	dir, tools, address, accountKey string
	caPEM, strangerPEM              []byte
	cmd                             *exec.Cmd
}

func startAzurePeer(t *testing.T) *azurePeer {
	t.Helper()
	tools := os.Getenv("FREIGHTCTL_AZURE_TOOLS")
	if tools == "" {
		t.Fatal("FREIGHTCTL_AZURE_TOOLS must name a directory whose node_modules hold stock azurite and @azure/storage-blob")
	}
	for _, need := range []string{"node_modules/.bin/azurite-blob", "node_modules/@azure/storage-blob/package.json"} {
		if _, err := os.Stat(filepath.Join(tools, need)); err != nil {
			t.Fatal("stock Azure tool missing:", need)
		}
	}
	if _, err := exec.LookPath("node"); err != nil {
		t.Fatal("node is required for the stock Azure tools")
	}
	dir, err := os.MkdirTemp("", "fc-azure-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	tls := filepath.Join(dir, "tls")
	for _, sub := range []string{"tls", "data"} {
		if err = os.MkdirAll(filepath.Join(dir, sub), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	// A task-generated account key; only the operator's tool holds it.
	p := &azurePeer{dir: dir, tools: tools, accountKey: base64.StdEncoding.EncodeToString([]byte(secure.NewID() + secure.NewID()))}
	p.caPEM = s3CA(t, tls, "service")
	p.strangerPEM = s3CA(t, tls, "stranger")
	name := azureAccount + ".blob.freightctl.test"
	s3OpenSSL(t, tls, "req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", "server.key", "-out", "server.csr", "-subj", "/CN="+name)
	writeS3File(t, filepath.Join(tls, "server.ext"), "subjectAltName=DNS:"+name+",IP:127.0.0.1\nextendedKeyUsage=serverAuth\n")
	s3OpenSSL(t, tls, "x509", "-req", "-in", "server.csr", "-CA", "service-ca.pem", "-CAkey", "service-ca.key", "-CAcreateserial", "-out", "server.pem", "-days", "2", "-extfile", "server.ext")
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	p.address = fmt.Sprintf("127.0.0.1:%d", port)
	log, err := os.OpenFile(filepath.Join(dir, "azurite.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	p.cmd = exec.Command(filepath.Join(tools, "node_modules/.bin/azurite-blob"), "--blobHost", "127.0.0.1", "--blobPort", strconv.Itoa(port), "--location", filepath.Join(dir, "data"),
		"--cert", filepath.Join(tls, "server.pem"), "--key", filepath.Join(tls, "server.key"), "--silent", "--disableTelemetry")
	p.cmd.Env = append(os.Environ(), "AZURITE_ACCOUNTS="+azureAccount+":"+p.accountKey, "HOME="+dir)
	p.cmd.Stdout, p.cmd.Stderr = log, log
	p.cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err = p.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = syscall.Kill(-p.cmd.Process.Pid, syscall.SIGKILL)
		_ = p.cmd.Wait()
		if t.Failed() {
			b, _ := os.ReadFile(filepath.Join(dir, "azurite.log"))
			t.Logf("azurite output (last 4000 bytes):\n%s", b[max(0, len(b)-4000):])
		}
	})
	for i := 0; ; i++ {
		out, err := p.op(nil, "mkcontainer", "partner-inbound")
		if err == nil {
			break
		}
		if i > 80 {
			t.Fatalf("azurite did not become ready: %s", out)
		}
		time.Sleep(250 * time.Millisecond)
	}
	return p
}

// op runs the operator's stock-SDK tool.
func (p *azurePeer) op(stdin []byte, args ...string) ([]byte, error) {
	script, err := filepath.Abs("testdata/azure-blob-operator.cjs")
	if err != nil {
		return nil, err
	}
	cmd := exec.Command("node", append([]string{script}, args...)...)
	cmd.Env = append(os.Environ(), "NODE_PATH="+filepath.Join(p.tools, "node_modules"), "NODE_EXTRA_CA_CERTS="+filepath.Join(p.dir, "tls", "service-ca.pem"),
		"FC_AZ_ACCOUNT="+azureAccount, "FC_AZ_KEY="+p.accountKey, "FC_AZ_ENDPOINT=https://"+p.address+"/"+azureAccount)
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err = cmd.Run()
	if err != nil {
		return stderr.Bytes(), err
	}
	return stdout.Bytes(), nil
}

func (p *azurePeer) mustOp(t *testing.T, stdin []byte, args ...string) []byte {
	t.Helper()
	out, err := p.op(stdin, args...)
	if err != nil {
		t.Fatalf("operator %v: %v\n%s", args, err, out)
	}
	return out
}

type azureStat struct {
	Exists   bool              `json:"exists"`
	ETag     string            `json:"etag"`
	Size     int64             `json:"size"`
	BlobType string            `json:"blob_type"`
	Metadata map[string]string `json:"metadata"`
}

// blob is the receiver operator's own view of one blob.
func (p *azurePeer) blob(t *testing.T, name string) ([]byte, azureStat) {
	t.Helper()
	var stat azureStat
	if out := p.mustOp(t, nil, "stat", "partner-inbound", name); json.Unmarshal(out, &stat) != nil {
		t.Fatalf("operator stat: %s", out)
	}
	if !stat.Exists {
		return nil, stat
	}
	return p.mustOp(t, nil, "cat", "partner-inbound", name), stat
}

func (p *azurePeer) count(t *testing.T) int {
	t.Helper()
	n, err := strconv.Atoi(string(p.mustOp(t, nil, "count", "partner-inbound")))
	if err != nil {
		t.Fatal(err)
	}
	return n
}

type azureBlockList struct {
	Committed   []struct{ Name string } `json:"committed"`
	Uncommitted []struct{ Name string } `json:"uncommitted"`
}

func (p *azurePeer) blocks(t *testing.T, name string) azureBlockList {
	t.Helper()
	var list azureBlockList
	if out := p.mustOp(t, nil, "blocks", "partner-inbound", name); json.Unmarshal(out, &list) != nil {
		t.Fatalf("operator blocks: %s", out)
	}
	return list
}

func TestAzureBlobDeliveryStockAzuriteBlocksConditionalCommitAndLostAnswer(t *testing.T) {
	peer := startAzurePeer(t)
	peer.mustOp(t, nil, "mkcontainer", "other-partner")
	proxy := startFaultProxy(t, peer.address)
	consumer, scope, token, server := browserAPI(t, 10*time.Minute)
	// This fixture's own limits: a three-block file is over 16 MiB.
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
	sasRef := func(name string, value []byte) string {
		t.Helper()
		ref := filepath.Join(private, name)
		f, err := protectedfs.CreateExclusive(ref)
		if err != nil {
			t.Fatal(err)
		}
		_, err = f.Write(value)
		if cerr := f.Close(); err != nil || cerr != nil {
			t.Fatal("SAS reference")
		}
		return ref
	}
	goodSAS := peer.mustOp(t, nil, "sas", "partner-inbound", "rw")
	readOnlySAS := peer.mustOp(t, nil, "sas", "partner-inbound", "r")
	otherSAS := peer.mustOp(t, nil, "sas", "other-partner", "rw")
	missingSAS := peer.mustOp(t, nil, "sas", "missing-box", "rw")
	// The same SAS with its signature changed: the service refuses it.
	tampered := []byte(strings.Replace(string(goodSAS), "sig=", "sig=AAAA", 1))
	goodRef := sasRef("good.sas", goodSAS)
	sig := func(raw []byte) string { return string(raw[strings.Index(string(raw), "sig="):]) }
	contract := store.AzureBlobReceiverContract{Schema: 1, DocumentSHA256: secure.Digest([]byte("stock Azurite fixture: blobs appear only on Put Block List; If-None-Match commit; name carries the delivery; metadata and full GET read-back; not enterprise qualification")),
		Visibility: "put-block-list", Overwrite: "if-none-match", Duplicates: "blob-names-delivery-id", Receipt: "metadata-and-full-readback"}
	type option func(*delivery.AzureBlobDefinition)
	withSAS := func(name string, value []byte) option {
		ref := sasRef(name, value)
		return func(d *delivery.AzureBlobDefinition) {
			d.Destination.SASFile, d.Destination.SASSHA256 = ref, secure.Digest(value)
		}
	}
	definition := func(address string, options ...option) *delivery.AzureBlobDefinition {
		d := &delivery.AzureBlobDefinition{Destination: secure.AzureBlobDestination{Address: named(t, "blob", address), ServerName: azureAccount + ".blob.freightctl.test", CAFile: caRef, CASHA256: secure.Digest(peer.caPEM),
			Account: azureAccount, Container: "partner-inbound", SASFile: goodRef, SASSHA256: secure.Digest(goodSAS)},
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
	ownerHeaders := map[string]string{"Authorization": "Bearer " + string(token.Bytes), "Idempotency-Key": "azure-policy"}
	exchangeAPIRequest(t, server, "POST", prefix+"/outbound-dispatch-policy", nil, ownerHeaders, exchangeAPIJSON(t, delivery.DispatchPolicyChange{Mode: "independent"}), 200)
	engine := &delivery.Service{Custody: consumer}
	step := 0
	container := "partner-inbound"
	// approve runs the independent review: preview, propose, the named
	// reviewer approves the exact effect, then the owner queues it.
	approve := func(d *store.Delivery, name string) {
		t.Helper()
		step++
		if _, err := engine.Work(t.Context(), scope, d.ID); err != store.ErrDispatchApproval {
			t.Fatal("independent dispatch approval did not block the upload", err)
		}
		selection := delivery.DispatchSelection{DeliveryID: d.ID, DispatchDecision: delivery.DispatchDecision{Hash: d.DefinitionHash, Revision: d.Revision}, ReviewerID: reviewer.Actor}
		ownerHeaders["Idempotency-Key"] = fmt.Sprintf("azure-preview-%d", step)
		_, previewRaw := exchangeAPIRequest(t, server, "POST", prefix+"/outbound-dispatch-reviews/preview", nil, ownerHeaders, exchangeAPIJSON(t, selection), 200)
		var preview delivery.DispatchPreview
		if json.Unmarshal(previewRaw, &preview) != nil || preview.Definition.Schema != 9 || preview.ExternalContact || preview.GrantsFileAccess || preview.Definition.Effect.AzureBlob == nil ||
			preview.Definition.Effect.FinalPath != name || preview.Definition.Effect.AzureBlob.Container != container || preview.Definition.Effect.User != azureAccount ||
			bytes.Contains(previewRaw, []byte(goodRef)) || bytes.Contains(previewRaw, []byte(sig(goodSAS))) || bytes.Contains(previewRaw, []byte("sig=")) {
			t.Fatalf("reviewed Azure Blob meaning invalid: %s", previewRaw)
		}
		tx, err := consumer.DB.Begin(t.Context(), scope)
		if err != nil {
			t.Fatal(err)
		}
		var valid, equal bool
		expected, _ := json.Marshal(preview.Definition.Effect)
		err = tx.Tx.QueryRow(t.Context(), `SELECT freightctl_azure_blob_delivery_definition(definition-'workflow_binding'),freightctl_outbound_dispatch_expected_effect(d,'')=$2::jsonb FROM delivery_intents d WHERE delivery_id=$1`, d.ID, string(expected)).Scan(&valid, &equal)
		tx.Tx.Rollback(t.Context())
		if err != nil || !valid || !equal {
			t.Fatal("PostgreSQL definition shape or reviewed effect differs from Go", err)
		}
		ownerHeaders["Idempotency-Key"] = fmt.Sprintf("azure-propose-%d", step)
		_, proposedRaw := exchangeAPIRequest(t, server, "POST", prefix+"/outbound-dispatch-reviews", nil, ownerHeaders, exchangeAPIJSON(t, delivery.DispatchProposal{Selection: selection, Hash: preview.Hash}), 200)
		var proposed delivery.DispatchResult
		var review delivery.DispatchReviewResult
		if json.Unmarshal(proposedRaw, &proposed) != nil || json.Unmarshal(proposed.Resource, &review) != nil || !store.ValidID(review.Review.ID) {
			t.Fatal("review proposal invalid")
		}
		reviewerHeaders := map[string]string{"Authorization": "Bearer " + string(reviewerToken.Bytes), "Idempotency-Key": fmt.Sprintf("azure-approve-%d", step)}
		exchangeAPIRequest(t, server, "POST", prefix+"/outbound-dispatch-reviews/"+review.Review.ID+"/approve", nil, reviewerHeaders, exchangeAPIJSON(t, delivery.DispatchDecision{Hash: review.Review.Hash, Revision: review.Review.Revision}), 200)
		if d.State != "draft" {
			return // a workflow has queued it already
		}
		if _, err = engine.Command(t.Context(), scope, d.ID, fmt.Sprintf("azure-queue-%d", step), "approve", d.DefinitionHash, d.Revision); err != nil {
			t.Fatal(err)
		}
	}
	code := func(d *store.Delivery) string {
		var o struct {
			Code string `json:"code"`
		}
		_ = json.Unmarshal(d.Observation, &o)
		if bytes.Contains(d.Observation, []byte("sig=")) {
			t.Fatalf("an observation carries a SAS: %s", d.Observation)
		}
		return o.Code
	}
	n := 0
	create := func(data []byte, a *delivery.AzureBlobDefinition) (*store.Delivery, string) {
		t.Helper()
		n++
		name := fmt.Sprintf("invoices-%d.csv", n)
		created, err := engine.Create(t.Context(), scope, fmt.Sprintf("azure-create-%d", n), delivery.Request{FileID: accept(fmt.Sprintf("invoices-%d", n), data).ID, Filename: name, AzureBlob: a})
		if err != nil {
			t.Fatal(err)
		}
		return created.Delivery, a.Prefix + "/" + created.Delivery.ID + "-" + name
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

	// 1. One small file: one block, committed only if the name is absent,
	// then the operator sees exactly these bytes and this delivery's
	// metadata.
	first := bytes.Repeat([]byte("invoice 1001;net 30;EUR 1200.00\n"), 3000)
	d1, name1 := create(first, definition(peer.address))
	approve(d1, name1)
	worked, err := engine.Work(t.Context(), scope, d1.ID)
	if err != nil || worked.State != "succeeded" || worked.Attempts != 1 {
		t.Fatalf("upload: %+v %v", worked, err)
	}
	r := receiptOf(worked)
	if r["blob"] != name1 || r["account"] != azureAccount || r["container"] != "partner-inbound" || r["blocks"] != float64(1) || r["commit_acknowledged"] != true || r["reconciled"] != false || r["business_acceptance"] != "unknown" {
		t.Fatalf("receipt: %s", worked.Observation)
	}
	// The receipt records when the certificate the endpoint presented to the
	// upload expires (two days out), and Attention warns about that endpoint
	// before uploads fail on it.
	if want := certificateNotAfter(t, filepath.Join(peer.dir, "tls", "server.pem")); r["receiver_certificate_not_after"] != want {
		t.Fatalf("endpoint certificate expiry %v, want %s", r["receiver_certificate_not_after"], want)
	}
	if !attentionWarnsOfCertificate(t, consumer.DB, scope, named(t, "blob", peer.address)) {
		t.Fatal("Attention did not warn about the endpoint's certificate")
	}
	data, stat := peer.blob(t, name1)
	if !stat.Exists || !bytes.Equal(data, first) || stat.BlobType != "BlockBlob" || stat.Metadata["freightctl_delivery"] != d1.ID || stat.Metadata["freightctl_sha256"] != secure.Digest(first) || r["etag"] != stat.ETag {
		t.Fatalf("operator view differs: %+v receipt etag %v", stat, r["etag"])
	}

	// 2. A 20 MiB file is three blocks. The connection carrying block 2 is
	// cut after 2 MiB. Nothing becomes visible. Azure cannot say what a
	// staged block holds, so the next attempt stages all three again under
	// new IDs, and its commit discards the earlier attempt's blocks.
	second := bytes.Repeat([]byte("invoice 2002;net 45;EUR 980.50;"+strings.Repeat("x", 33)+"\n"), (20<<20)/64)
	d2, name2 := create(second, definition(proxy.address))
	approve(d2, name2)
	proxy.arm(3, 2<<20) // 1 probe, 2 block 1, 3 block 2
	worked, err = engine.Work(t.Context(), scope, d2.ID)
	if err != nil || worked.State != "retry" || code(worked) != "azure_blocks_incomplete" || proxy.tripped.Load() != 1 {
		t.Fatalf("broken block upload: %+v %v tripped=%d", worked, err, proxy.tripped.Load())
	}
	if _, stat = peer.blob(t, name2); stat.Exists {
		t.Fatal("a broken block upload became visible")
	}
	if list := peer.blocks(t, name2); len(list.Committed) != 0 || len(list.Uncommitted) != 1 {
		t.Fatalf("the receiver does not hold exactly the one staged block: %+v", list)
	}
	waitNext(worked)
	worked, err = engine.Work(t.Context(), scope, d2.ID)
	if err != nil || worked.State != "succeeded" || worked.Attempts != 2 || receiptOf(worked)["blocks"] != float64(3) {
		t.Fatalf("second attempt: %+v %v", worked, err)
	}
	if data, _ = peer.blob(t, name2); secure.Digest(data) != secure.Digest(second) {
		t.Fatal("the blob differs from the accepted file")
	}
	if list := peer.blocks(t, name2); len(list.Committed) != 3 || len(list.Uncommitted) != 0 {
		t.Fatalf("blocks of the broken attempt remain: %+v", list)
	}

	// 2b. Someone else staged blocks of other bytes on a delivery's name and
	// never committed them. The commit names only freightctl's blocks.
	other := bytes.Repeat([]byte("forged 2003;net 45;EUR 980.50;"+strings.Repeat("y", 34)+"\n"), (20<<20)/64)
	accepted := bytes.Repeat([]byte("invoice 2003;net 45;EUR 980.50;"+strings.Repeat("x", 33)+"\n"), (20<<20)/64)
	d2b, name2b := create(accepted, definition(peer.address))
	approve(d2b, name2b)
	peer.mustOp(t, other, "stage-foreign", "partner-inbound", name2b)
	if list := peer.blocks(t, name2b); len(list.Uncommitted) != 3 {
		t.Fatalf("the foreign staged blocks are not visible to the operator: %+v", list)
	}
	if worked, err = engine.Work(t.Context(), scope, d2b.ID); err != nil || worked.State != "succeeded" {
		t.Fatalf("upload beside foreign blocks: %+v %v", worked, err)
	}
	if data, _ = peer.blob(t, name2b); secure.Digest(data) != secure.Digest(accepted) {
		t.Fatal("foreign blocks entered the blob")
	}
	if list := peer.blocks(t, name2b); len(list.Uncommitted) != 0 {
		t.Fatalf("foreign staged blocks survived the commit: %+v", list)
	}

	// 3. The commit answer is lost after the service committed the blob.
	// freightctl stays ambiguous, never repeats the upload, and a read-only
	// reconciliation proves the exact bytes.
	third := bytes.Repeat([]byte("invoice 3003;net 15;EUR 75.00\n"), 4000)
	d3, name3 := create(third, definition(proxy.address))
	approve(d3, name3)
	proxy.arm(3, 0) // 1 probe, 2 block, 3 commit
	worked, err = engine.Work(t.Context(), scope, d3.ID)
	if err != nil || worked.State != "ambiguous" || code(worked) != "azure_commit_outcome_uncertain" || proxy.tripped.Load() != 2 {
		t.Fatalf("lost commit answer: %+v %v tripped=%d", worked, err, proxy.tripped.Load())
	}
	if data, _ = peer.blob(t, name3); !bytes.Equal(data, third) {
		t.Fatal("the fault did not happen after the service committed the blob")
	}
	before := peer.count(t)
	if again, err := engine.Work(t.Context(), scope, d3.ID); !errors.Is(err, store.ErrState) || again != nil {
		t.Fatal("an ambiguous commit was attempted again", err)
	}
	reconciled, err := engine.Reconcile(t.Context(), scope, d3.ID)
	if err != nil || reconciled.State != "succeeded" || reconciled.Attempts != 1 {
		t.Fatalf("read-only reconcile: %+v %v", reconciled, err)
	}
	if r = receiptOf(reconciled); r["reconciled"] != true || r["commit_acknowledged"] != false {
		t.Fatalf("reconciliation invented an acknowledgement: %s", reconciled.Observation)
	}
	if after := peer.count(t); after != before || after != 4 {
		t.Fatalf("reconciliation wrote: %d -> %d blobs", before, after)
	}

	// 4. A blob already at this delivery's name is never replaced.
	d4, name4 := create([]byte("invoice 4004\n"), definition(peer.address))
	approve(d4, name4)
	peer.mustOp(t, []byte("not the accepted file"), "put", "partner-inbound", name4)
	if worked, err = engine.Work(t.Context(), scope, d4.ID); err != nil || worked.State != "blocked" || code(worked) != "azure_blob_occupied" {
		t.Fatalf("occupied name: %+v %v", worked, err)
	}
	if data, _ = peer.blob(t, name4); string(data) != "not the accepted file" {
		t.Fatal("the existing blob was replaced")
	}

	// 4b. A blob appears after the probe but before the commit: the
	// conditional commit (If-None-Match: *) is refused by the service and
	// the other blob stays exactly as it was.
	d4b, name4b := create([]byte("invoice 4005\n"), definition(proxy.address))
	approve(d4b, name4b)
	proxy.armHook(3, func() { peer.mustOp(t, []byte("arrived first"), "put", "partner-inbound", name4b) }) // 3 is the commit
	if worked, err = engine.Work(t.Context(), scope, d4b.ID); err != nil || worked.State != "ambiguous" || code(worked) != "azure_commit_refused_blob_exists" {
		t.Fatalf("racing blob: %+v %v", worked, err)
	}
	if data, _ = peer.blob(t, name4b); string(data) != "arrived first" {
		t.Fatal("the commit replaced a blob that arrived first")
	}
	if reconciled, err = engine.Reconcile(t.Context(), scope, d4b.ID); err != nil || reconciled.State != "ambiguous" {
		t.Fatalf("reconcile accepted the other blob: %+v %v", reconciled, err)
	}

	// 4c. The blob is replaced right after the commit, before the read-back.
	d4c, name4c := create([]byte("invoice 4006\n"), definition(proxy.address))
	approve(d4c, name4c)
	proxy.armHook(4, func() { peer.mustOp(t, []byte("swapped after commit"), "put", "partner-inbound", name4c) }) // 4 is the read-back HEAD
	if worked, err = engine.Work(t.Context(), scope, d4c.ID); err != nil || worked.State != "ambiguous" || code(worked) != "azure_readback_uncertain" {
		t.Fatalf("swapped blob: %+v %v", worked, err)
	}

	// 4d. The same bytes arrive from someone else before the commit. They
	// do not name this delivery, so nothing claims them.
	same := []byte("invoice 4007\n")
	d4d, name4d := create(same, definition(proxy.address))
	approve(d4d, name4d)
	proxy.armHook(3, func() { peer.mustOp(t, same, "put", "partner-inbound", name4d) })
	if worked, err = engine.Work(t.Context(), scope, d4d.ID); err != nil || worked.State != "ambiguous" || code(worked) != "azure_commit_refused_blob_exists" {
		t.Fatalf("same bytes from someone else: %+v %v", worked, err)
	}
	if reconciled, err = engine.Reconcile(t.Context(), scope, d4d.ID); err != nil || reconciled.State != "ambiguous" {
		t.Fatalf("reconcile claimed a blob it did not write: %+v %v", reconciled, err)
	}

	// 4e. Between the read-back HEAD and GET, the blob is replaced by the
	// same bytes with this delivery's metadata copied. Every write gets a new
	// ETag, so the GET conditional on the HEAD's ETag is refused.
	swap := []byte("invoice 4008\n")
	d4e, name4e := create(swap, definition(proxy.address))
	approve(d4e, name4e)
	proxy.armHook(5, func() { peer.mustOp(t, swap, "put", "partner-inbound", name4e, ownMetadata(d4e.ID, swap)) }) // 5 is the read-back GET
	if worked, err = engine.Work(t.Context(), scope, d4e.ID); err != nil || worked.State != "ambiguous" || code(worked) != "azure_readback_uncertain" {
		t.Fatalf("swap between HEAD and GET: %+v %v", worked, err)
	}

	// 4f. Put Block List checks block names, not contents. A writer with
	// rights to the container restages freightctl's blocks (same IDs, same
	// sizes, other bytes) just before the commit. The service commits the
	// substituted bytes under this delivery's metadata; only the full
	// read-back tells, so the delivery stays ambiguous and never succeeds.
	genuine := bytes.Repeat([]byte("invoice 4009;net 30;EUR 10.00\n"), 3000)
	forged := bytes.Repeat([]byte("invoice 4009;net 30;EUR 99.99\n"), 3000)
	d4f, name4f := create(genuine, definition(proxy.address))
	approve(d4f, name4f)
	proxy.armHook(3, func() {
		if restaged := peer.mustOp(t, forged, "restage", "partner-inbound", name4f); string(restaged) != "1" {
			t.Errorf("restaged %s blocks", restaged)
		}
	})
	if worked, err = engine.Work(t.Context(), scope, d4f.ID); err != nil || worked.State != "ambiguous" || code(worked) != "azure_readback_uncertain" {
		t.Fatalf("restaged block: %+v %v", worked, err)
	}
	if data, stat = peer.blob(t, name4f); !bytes.Equal(data, forged) || stat.Metadata["freightctl_delivery"] != d4f.ID {
		t.Fatal("the restaged bytes were not what the service committed")
	}
	if reconciled, err = engine.Reconcile(t.Context(), scope, d4f.ID); err != nil || reconciled.State != "ambiguous" {
		t.Fatalf("reconcile accepted restaged bytes: %+v %v", reconciled, err)
	}

	// 5. A SAS without write permission: the probe may read, but the
	// service refuses the first block. Nothing is written.
	d5, name5 := create([]byte("invoice 5005\n"), definition(peer.address, withSAS("read-only.sas", readOnlySAS)))
	approve(d5, name5)
	if worked, err = engine.Work(t.Context(), scope, d5.ID); err != nil || worked.State != "blocked" || code(worked) != "azure_access_denied" {
		t.Fatalf("read-only SAS: %+v %v", worked, err)
	}
	if list := peer.blocks(t, name5); len(list.Uncommitted)+len(list.Committed) != 0 {
		t.Fatal("a read-only SAS staged a block")
	}
	// A SAS signed for another container does not open this one, and a SAS
	// whose signature was changed is refused. Azurite reports both as
	// AuthorizationFailure; Azure reports a bad signature as
	// AuthenticationFailed (azure_credentials_refused, unit-tested).
	for _, c := range []struct {
		ref string
		sas []byte
	}{{"other.sas", otherSAS}, {"tampered.sas", tampered}} {
		d, name := create([]byte("invoice 5006\n"), definition(peer.address, withSAS(c.ref, c.sas)))
		approve(d, name)
		if worked, err = engine.Work(t.Context(), scope, d.ID); err != nil || worked.State != "blocked" || code(worked) != "azure_access_denied" {
			t.Fatalf("%s: %+v %v", c.ref, worked, err)
		}
	}
	// A container the account does not have.
	d5c, name5c := create([]byte("invoice 5007\n"), definition(peer.address, withSAS("missing.sas", missingSAS), func(d *delivery.AzureBlobDefinition) { d.Destination.Container = "missing-box" }))
	container = "missing-box"
	approve(d5c, name5c)
	container = "partner-inbound"
	if worked, err = engine.Work(t.Context(), scope, d5c.ID); err != nil || worked.State != "blocked" || code(worked) != "azure_container_missing" {
		t.Fatalf("missing container: %+v %v", worked, err)
	}

	// 6. Trust is pinned: a service whose certificate does not chain to the
	// pinned CA gets no request, a changed CA file is refused before
	// connecting, and so is a changed SAS file.
	d6, name6 := create([]byte("invoice 6006\n"), definition(peer.address, func(d *delivery.AzureBlobDefinition) {
		d.Destination.CAFile, d.Destination.CASHA256 = strangerRef, secure.Digest(peer.strangerPEM)
	}))
	approve(d6, name6)
	if worked, err = engine.Work(t.Context(), scope, d6.ID); err != nil || worked.State != "retry" || code(worked) != "azure_receiver_unavailable" {
		t.Fatalf("stranger CA: %+v %v", worked, err)
	}
	d6b, name6b := create([]byte("invoice 6007\n"), definition(peer.address))
	approve(d6b, name6b)
	if err = os.WriteFile(caRef, append(append([]byte{}, peer.caPEM...), '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
	if worked, err = engine.Work(t.Context(), scope, d6b.ID); err != nil || worked.State != "blocked" || code(worked) != "azure_trust_reference_changed" {
		t.Fatalf("changed CA: %+v %v", worked, err)
	}
	if err = os.WriteFile(caRef, peer.caPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	swappedRef := sasRef("swapped.sas", goodSAS)
	d6c, name6c := create([]byte("invoice 6008\n"), definition(peer.address, func(d *delivery.AzureBlobDefinition) { d.Destination.SASFile = swappedRef }))
	approve(d6c, name6c)
	if err = os.WriteFile(swappedRef, otherSAS, 0o600); err != nil {
		t.Fatal(err)
	}
	if worked, err = engine.Work(t.Context(), scope, d6c.ID); err != nil || worked.State != "blocked" || code(worked) != "azure_trust_reference_changed" {
		t.Fatalf("changed SAS file: %+v %v", worked, err)
	}
	for _, name := range []string{name5, name5c, name6, name6b, name6c} {
		if _, stat = peer.blob(t, name); stat.Exists {
			t.Fatal("bytes left despite refused trust or authority:", name)
		}
	}

	// 7. PostgreSQL itself refuses mixed or weaker definitions and invented
	// receipts.
	tx, err := consumer.DB.Begin(t.Context(), scope)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Tx.Rollback(context.Background())
	for _, bad := range []string{
		`jsonb_set(definition,'{schema_version}','8')`,
		`jsonb_set(definition,'{azure_blob,receiver_contract,overwrite}','"replace"')`,
		`jsonb_set(definition,'{azure_blob,prefix}','"acme/../payroll"')`,
		`jsonb_set(definition,'{azure_blob,prefix}','"/acme"')`,
		`jsonb_set(definition,'{azure_blob,destination,address}','"blob:443"')`,
		`jsonb_set(definition,'{azure_blob,destination,server_name}','"other.blob.freightctl.test"')`,
		`jsonb_set(definition,'{azure_blob,destination,server_name}','"freightctlrecv.blob."')`,
		`jsonb_set(definition,'{azure_blob,destination,container}','"Partner"')`,
		`jsonb_set(definition,'{azure_blob,destination,container}','"a--b"')`,
		`jsonb_set(definition,'{azure_blob,destination,account}','"Freightctl"')`,
		`jsonb_set(definition,'{directory}','"/inbox"')`,
		`jsonb_set(definition,'{azure_blob,destination,sas_reference}','"relative/sas"')`,
		`jsonb_set(definition,'{azure_blob,destination,sas}','"sv=x&sig=y"')`,
		`definition||'{"workflow_binding":{}}'::jsonb`,
		`definition||'{"s3":{}}'::jsonb`,
	} {
		var valid bool
		if err = tx.Tx.QueryRow(t.Context(), `SELECT freightctl_azure_blob_delivery_definition(`+bad+`) FROM delivery_intents WHERE delivery_id=$1`, d1.ID).Scan(&valid); err != nil || valid {
			t.Fatal("PostgreSQL admitted a mixed or unsafe Azure Blob definition:", bad, err)
		}
	}
	for _, bad := range []string{
		`jsonb_set(observation,'{business_acceptance}','"accepted"')`,
		`jsonb_set(observation,'{blocks}','2')`,
		`jsonb_set(observation,'{sha256}','"` + secure.Digest([]byte("other")) + `"')`,
		`jsonb_set(observation,'{blob}','"acme/invoices/other"')`,
		`jsonb_set(observation,'{container}','"other-partner"')`,
		`jsonb_set(observation,'{account}','"otheraccount"')`,
		`observation-'readback_matched'`,
		`jsonb_set(observation,'{reconciled}','true')`,
		`jsonb_set(observation,'{commit_acknowledged}','false')`,
	} {
		var valid bool
		if err = tx.Tx.QueryRow(t.Context(), `SELECT freightctl_azure_blob_receipt(definition,delivery_id,`+bad+`) FROM delivery_intents WHERE delivery_id=$1`, d1.ID).Scan(&valid); err != nil || valid {
			t.Fatal("PostgreSQL admitted an invented Azure Blob receipt:", bad, err)
		}
	}
	var valid bool
	if err = tx.Tx.QueryRow(t.Context(), `SELECT freightctl_azure_blob_receipt(definition,delivery_id,observation) FROM delivery_intents WHERE delivery_id IN ($1,$2,$3) GROUP BY 1 HAVING count(*)=3`, d1.ID, d2.ID, d3.ID).Scan(&valid); err != nil || !valid {
		t.Fatal("genuine receipts were refused", err)
	}
	tx.Tx.Rollback(t.Context())

	// 8. After another lost commit, the only path to success is a receipt
	// PostgreSQL accepts, even through the store's journaled write.
	ninth := bytes.Repeat([]byte("invoice 9009;net 60;EUR 410.00\n"), 2500)
	d9, name9 := create(ninth, definition(proxy.address))
	approve(d9, name9)
	proxy.arm(3, 0)
	if worked, err = engine.Work(t.Context(), scope, d9.ID); err != nil || worked.State != "ambiguous" || proxy.tripped.Load() != 8 {
		t.Fatalf("second lost commit: %+v %v tripped=%d", worked, err, proxy.tripped.Load())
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
		claimed := map[string]any{"code": "azure_blob_integrity_observed", "protocol": "azure-blob", "account": azureAccount, "container": "partner-inbound", "blob": name9, "etag": `"0x8DD0123456789AB"`, "version_id": "",
			"size_bytes": len(ninth), "sha256": secure.Digest(ninth), "blocks": 1, "commit_acknowledged": false, "readback_matched": true, "reconciled": true, "business_acceptance": "unknown"}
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
		"other blob":          func(o map[string]any) { o["blob"] = "acme/invoices/other" },
		"no read-back":        func(o map[string]any) { o["readback_matched"] = false },
		"invented commit":     func(o map[string]any) { o["commit_acknowledged"] = true },
		"other block count":   func(o map[string]any) { o["blocks"] = 2 },
	} {
		if err := forge(change); err == nil || !strings.Contains(err.Error(), "Azure Blob success requires the exact blob receipt") {
			t.Fatalf("forged receipt (%s) was not refused by the receipt guard: %v", name, err)
		}
	}
	if err := forge(func(map[string]any) {}); err != nil {
		t.Fatal("the honest receipt shape was refused:", err)
	}
	// Someone replaces the blob with other bytes, then with same-length
	// bytes that copy this delivery's metadata: only the hash tells.
	peer.mustOp(t, ninth[:len(ninth)/2], "put", "partner-inbound", name9)
	if reconciled, err = engine.Reconcile(t.Context(), scope, d9.ID); err != nil || reconciled.State != "ambiguous" {
		t.Fatalf("reconcile accepted substituted bytes: %+v %v", reconciled, err)
	}
	forgedBytes := bytes.Repeat([]byte("invoice 9009;net 60;EUR 999.99\n"), 2500)
	peer.mustOp(t, forgedBytes, "put", "partner-inbound", name9, ownMetadata(d9.ID, ninth))
	if _, stat = peer.blob(t, name9); stat.Metadata["freightctl_delivery"] != d9.ID || stat.Size != int64(len(ninth)) {
		t.Fatalf("the forged metadata did not reach the blob: %+v", stat)
	}
	if reconciled, err = engine.Reconcile(t.Context(), scope, d9.ID); err != nil || reconciled.State != "ambiguous" {
		t.Fatalf("reconcile accepted bytes with copied metadata: %+v %v", reconciled, err)
	}

	// 10. A restored record: the database went back to a backup taken
	// before this delivery's commit while the receiver kept the blob. Its
	// own name already holds exactly its bytes with its own metadata, so the
	// first attempt the record knows of records what the receiver shows
	// instead of uploading again, and the blob stays the one already there.
	tenth := bytes.Repeat([]byte("invoice 1010;restored record;EUR 10.10\n"), 2000)
	d10, name10 := create(tenth, definition(peer.address))
	approve(d10, name10)
	peer.mustOp(t, tenth, "put", "partner-inbound", name10, ownMetadata(d10.ID, tenth))
	_, kept := peer.blob(t, name10)
	blobsBefore := peer.count(t)
	worked, err = engine.Work(t.Context(), scope, d10.ID)
	if err != nil || worked.State != "succeeded" || worked.Attempts != 1 {
		t.Fatalf("restored record: %+v %v", worked, err)
	}
	if r := receiptOf(worked); r["blob"] != name10 || r["reconciled"] != true || r["commit_acknowledged"] != false || r["readback_matched"] != true {
		t.Fatalf("restored record receipt: %s", worked.Observation)
	}
	if _, now := peer.blob(t, name10); now.ETag != kept.ETag || peer.count(t) != blobsBefore || len(peer.blocks(t, name10).Uncommitted) != 0 {
		t.Fatal("the restored delivery uploaded a second copy")
	}
	// 11. The same bytes carrying another delivery's metadata are someone
	// else's blob: blocked and untouched, never claimed.
	d11, name11 := create(tenth, definition(peer.address))
	approve(d11, name11)
	peer.mustOp(t, tenth, "put", "partner-inbound", name11, ownMetadata(d10.ID, tenth))
	_, foreign := peer.blob(t, name11)
	if worked, err = engine.Work(t.Context(), scope, d11.ID); err != nil || worked.State != "blocked" || code(worked) != "azure_blob_occupied" {
		t.Fatalf("another delivery's blob at this name: %+v %v", worked, err)
	}
	if _, now := peer.blob(t, name11); now.ETag != foreign.ETag {
		t.Fatal("another delivery's blob was replaced")
	}
	// The same container as a step of a workflow.
	nightly := []byte("invoice 12012\n")
	dw := byWorkflow(t, consumer, scope, delivery.Receiver{AzureBlob: definition(peer.address)}, nightly, func(d *store.Delivery) { approve(d, "acme/invoices/"+d.ID+"-nightly.csv") })
	if data, _ := peer.blob(t, "acme/invoices/"+dw.ID+"-nightly.csv"); !bytes.Equal(data, nightly) {
		t.Fatalf("the operator finds %q after the workflow", data)
	}
	t.Logf("stock Azurite: a restored record's own blob reconciled without a second upload while another delivery's identical blob stays blocked; 1 broken block retried (all 3 blocks restaged, stale block discarded), foreign staged blocks discarded, 1 racing blob kept by If-None-Match, same bytes without delivery metadata never claimed, 3 swapped or restaged blobs left ambiguous, 2 lost commits (one reconciled read-only, one kept ambiguous against substituted bytes, with and without copied metadata), occupied name, read-only SAS, other-container SAS, tampered SAS, missing container, stranger CA, changed CA and changed SAS all refused; 20 MiB SHA-256 %s", secure.Digest(second))
}
