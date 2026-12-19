//go:build integration && as1peer

package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/delivery"
	"github.com/ctlplne/freightctl/internal/smtpd"
	"github.com/ctlplne/freightctl/internal/store"
)

// The partner's mail server is stock: nginx terminates TLS 1.3 and Python's
// standard smtpd module stores each message it accepts. The partner's AS1
// system is stock OpenSSL: it decrypts, verifies our signature and signs the
// receipt. The receipt travels back by stock curl to freightctl's own AS1
// mail drop route.
const as1SinkScript = `
import asyncore, json, os, smtpd, sys
port_file, out = sys.argv[1:3]
class Sink(smtpd.SMTPServer):
    def process_message(self, peer, mailfrom, rcpttos, data, **kw):
        n = len([f for f in os.listdir(out) if f.endswith(".eml")])
        path = os.path.join(out, "%04d" % n)
        with open(path + ".json", "w") as f:
            json.dump({"from": mailfrom, "to": rcpttos}, f)
        with open(path + ".tmp", "wb") as f:
            f.write(data)
        os.rename(path + ".tmp", path + ".eml")
s = Sink(("127.0.0.1", 0), None, decode_data=False, data_size_limit=32 << 20)
with open(port_file + ".tmp", "w") as f:
    f.write(str(s.socket.getsockname()[1]))
os.rename(port_file + ".tmp", port_file)
asyncore.loop()
`

type as1Peer struct {
	dir, address string
	caPEM        []byte
}

func startAS1Peer(t *testing.T, ssl func(...string), dir string) *as1Peer {
	t.Helper()
	python, nginx := "/usr/bin/python3", "/opt/homebrew/bin/nginx"
	if out, err := exec.Command(python, "-c", "import smtpd").CombinedOutput(); err != nil {
		t.Fatalf("stock Python with smtpd required: %s", out)
	}
	if _, err := exec.LookPath(nginx); err != nil {
		t.Fatal("stock nginx with stream TLS required")
	}
	spool := filepath.Join(dir, "spool")
	if err := os.Mkdir(spool, 0o700); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, "sink.py"), []byte(as1SinkScript), 0o600)
	sink := exec.Command(python, "-I", filepath.Join(dir, "sink.py"), filepath.Join(dir, "sink.port"), spool)
	sink.Stderr = os.Stderr
	if err := sink.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sink.Process.Kill(); sink.Wait() })
	var sinkPort []byte
	for i := 0; i < 100 && len(sinkPort) == 0; i++ {
		time.Sleep(50 * time.Millisecond)
		sinkPort, _ = os.ReadFile(filepath.Join(dir, "sink.port"))
	}
	if len(sinkPort) == 0 {
		t.Fatal("stock smtpd did not start")
	}
	// The partner's server certificate, issued by the partner's own CA.
	ssl("req", "-new", "-newkey", "rsa:3072", "-noenc", "-x509", "-sha256", "-days", "1", "-subj", "/CN=freightctl-AS1-partner-CA",
		"-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign", "-keyout", "mx-ca.key", "-out", "mx-ca.pem")
	ssl("req", "-new", "-newkey", "rsa:3072", "-noenc", "-subj", "/CN=127.0.0.1", "-keyout", "mx.key", "-out", "mx.csr")
	os.WriteFile(filepath.Join(dir, "mx.ext"), []byte("subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\n"), 0o600)
	ssl("x509", "-req", "-in", "mx.csr", "-CA", "mx-ca.pem", "-CAkey", "mx-ca.key", "-days", "1", "-sha256", "-extfile", "mx.ext", "-out", "mx.pem")
	port := freePort(t)
	conf := fmt.Sprintf(`daemon off; worker_processes 1; pid %[1]s/nginx.pid; error_log %[1]s/nginx-error.log;
events { worker_connections 64; }
stream { server { listen 127.0.0.1:%[2]d ssl; ssl_protocols TLSv1.3; ssl_certificate %[1]s/mx.pem; ssl_certificate_key %[1]s/mx.key; proxy_pass 127.0.0.1:%[3]s; } }
`, dir, port, strings.TrimSpace(string(sinkPort)))
	os.WriteFile(filepath.Join(dir, "nginx.conf"), []byte(conf), 0o600)
	front := exec.Command(nginx, "-p", dir, "-e", filepath.Join(dir, "nginx-error.log"), "-c", filepath.Join(dir, "nginx.conf"))
	if err := front.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { front.Process.Kill(); front.Wait() })
	address := fmt.Sprintf("127.0.0.1:%d", port)
	for i := 0; ; i++ {
		c, err := net.Dial("tcp", address)
		if err == nil {
			c.Close()
			break
		}
		if i > 100 {
			log, _ := os.ReadFile(filepath.Join(dir, "nginx-error.log"))
			t.Fatalf("stock nginx did not listen: %s", log)
		}
		time.Sleep(50 * time.Millisecond)
	}
	ca, _ := os.ReadFile(filepath.Join(dir, "mx-ca.pem"))
	return &as1Peer{dir: spool, address: address, caPEM: ca}
}

// messages returns what the partner's server accepted, in order.
func (p *as1Peer) messages(t *testing.T) [][]byte {
	t.Helper()
	entries, _ := os.ReadDir(p.dir)
	var names []string
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".eml") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	var out [][]byte
	for _, n := range names {
		b, err := os.ReadFile(filepath.Join(p.dir, n))
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, b)
	}
	return out
}

// replyDropper forwards a TCP stream but, once armed and once the client has
// sent more than threshold bytes, swallows everything the server says and
// then closes both sides: the server keeps the message, the 250 is lost.
type replyDropper struct {
	address   string
	threshold int64
	armed     atomic.Bool
	tripped   atomic.Int32
}

func startReplyDropper(t *testing.T, target string, threshold int64) *replyDropper {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &replyDropper{address: l.Addr().String(), threshold: threshold}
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
			var sent atomic.Int64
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
						if sent.Add(int64(n)) > p.threshold && !dropped.Load() && p.armed.CompareAndSwap(true, false) {
							dropped.Store(true)
							p.tripped.Add(1)
							go func() {
								time.Sleep(1500 * time.Millisecond)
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

func TestAS1DeliveryIndependentApprovalLostReplyAndSignedReceiptReconcile(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Minute)
	defer cancel()
	consumer, scope, token, server := browserAPI(t, 10*time.Minute)
	private := filepath.Join(t.TempDir(), "freightctl-as1")
	if err := os.Mkdir(private, 0o700); err != nil {
		t.Fatal(err)
	}
	path := func(name string) string { return filepath.Join(private, name) }
	sslErr := func(args ...string) error {
		c := exec.CommandContext(ctx, "openssl", args...)
		c.Dir = private
		out, err := c.CombinedOutput()
		if err != nil {
			return fmt.Errorf("%v %s", err, out)
		}
		return nil
	}
	ssl := func(args ...string) {
		t.Helper()
		if err := sslErr(args...); err != nil {
			t.Fatalf("independent OpenSSL %s: %v", args[0], err)
		}
	}
	read := func(name string) []byte {
		t.Helper()
		b, err := os.ReadFile(path(name))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	write := func(name string, data []byte) {
		t.Helper()
		if err := os.WriteFile(path(name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// Our signing pair, the partner's decryption pair, the partner's receipt
	// pair and a stranger's pair. Certificates are DER and keys PKCS#8 DER
	// for freightctl; OpenSSL keeps PEM copies.
	for name, usage := range map[string]string{"ours": "digitalSignature", "partner": "keyEncipherment", "partner-receipt": "digitalSignature", "stranger": "digitalSignature"} {
		ssl("req", "-new", "-newkey", "rsa:3072", "-noenc", "-x509", "-sha256", "-days", "1", "-subj", "/CN=freightctl-AS1-"+name,
			"-addext", "basicConstraints=critical,CA:FALSE", "-addext", "keyUsage=critical,"+usage, "-addext", "extendedKeyUsage=emailProtection",
			"-keyout", name+".key", "-out", name+".pem")
		ssl("x509", "-in", name+".pem", "-outform", "DER", "-out", name+".der")
		ssl("pkcs8", "-topk8", "-nocrypt", "-in", name+".key", "-outform", "DER", "-out", name+".pkcs8")
		for _, ext := range []string{".der", ".pkcs8", ".key", ".pem"} {
			os.Chmod(path(name+ext), 0o600)
		}
	}
	peer := startAS1Peer(t, ssl, private)
	dropper := startReplyDropper(t, peer.address, 24<<10)
	write("mx-ca-pinned.pem", peer.caPEM)

	// freightctl's own AS1 mail drop route "edi" receives the partner's receipts.
	for i, folder := range []string{"/inbound", "/inbound/edi"} {
		if _, err := consumer.PathCommand(ctx, scope, fmt.Sprintf("as1-folder-%d", i), store.PathCommand{Operation: "mkdir", Path: folder}); err != nil {
			t.Fatal(err)
		}
	}
	routeConfig, _ := json.Marshal(map[string]any{"schema_version": 1, "domain": "files.example.net", "routes": []any{map[string]any{"name": "edi", "directory": "/inbound/edi", "as1": map[string]any{
		"sender": "as1@partner.example", "sender_certificate_reference": path("partner-receipt.der"), "sender_certificate_sha256": secure.Digest(read("partner-receipt.der")),
		"recipient_certificate_reference": path("ours.der"), "recipient_certificate_sha256": secure.Digest(read("ours.der")), "recipient_key_reference": path("ours.pkcs8"),
		"receipt_signer_certificate_reference": path("ours.der"), "receipt_signer_certificate_sha256": secure.Digest(read("ours.der")), "receipt_signer_key_reference": path("ours.pkcs8"),
		"partner_receipt_certificate_reference": path("partner-receipt.der"), "partner_receipt_certificate_sha256": secure.Digest(read("partner-receipt.der")),
	}}}})
	cfg, err := smtpd.ParseConfig(bytes.NewReader(routeConfig))
	if err != nil {
		t.Fatal(err)
	}
	var dropLog bytes.Buffer
	var dropLogMu sync.Mutex
	drop, err := smtpd.New(cfg, consumer, slog.New(slog.NewJSONHandler(lockedWriter{&dropLog, &dropLogMu}, nil)))
	if err != nil {
		t.Fatal(err)
	}
	// The mail drop completes a sent delivery as soon as its receipt is filed,
	// with the delivery operator's own scope.
	autoReconcile := &delivery.Service{Custody: consumer}
	drop.SetReconciler(func(ctx context.Context, id string) (string, error) {
		d, err := autoReconcile.Reconcile(ctx, scope, id)
		if err != nil {
			return "", err
		}
		return d.State, nil
	})
	if err = secure.DevCertificate(path("drop.crt"), path("drop.key")); err != nil {
		t.Fatal(err)
	}
	tcp, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	listener, err := secure.NewSMTPSListener(tcp, path("drop.crt"), path("drop.key"))
	if err != nil {
		t.Fatal(err)
	}
	dropCtx, stopDrop := context.WithCancel(context.Background())
	dropDone := make(chan error, 1)
	go func() { dropDone <- drop.Serve(dropCtx, listener) }()
	t.Cleanup(func() { stopDrop(); <-dropDone })
	write("netrc", []byte("machine 127.0.0.1 login "+scope.Tenant+"/"+scope.Partner+" password "+string(token.Bytes)+"\n"))
	mailReceipt := func(message []byte) (string, error) {
		t.Helper()
		name := secure.NewID() + ".eml"
		write(name, message)
		out, err := exec.CommandContext(ctx, "curl", "--silent", "--show-error", "--ssl-reqd", "--cacert", path("drop.crt"), "--netrc-file", path("netrc"),
			"--login-options", "AUTH=PLAIN", "--mail-from", "as1@partner.example", "--mail-rcpt", "edi@files.example.net",
			"--upload-file", path(name), "smtps://"+tcp.Addr().String()).CombinedOutput()
		return string(out), err
	}

	// The partner's side of one message: decrypt with the partner key, verify
	// our signature with our certificate alone, and return the signed entity.
	partnerOpen := func(message []byte) []byte {
		t.Helper()
		write("received.eml", message)
		ssl("cms", "-decrypt", "-binary", "-inform", "SMIME", "-in", "received.eml", "-recip", "partner.pem", "-inkey", "partner.key", "-out", "received-signed.mime")
		ssl("cms", "-verify", "-binary", "-crlfeol", "-inform", "SMIME", "-in", "received-signed.mime", "-nointern", "-certfile", "ours.pem", "-CAfile", "ours.pem", "-out", "received-entity.mime")
		return read("received-entity.mime")
	}
	// partnerReceipt writes and signs an RFC 3798 disposition report with
	// OpenSSL, then wraps it as the partner's receipt mail.
	partnerReceipt := func(original string, entity []byte, disposition, signer string) []byte {
		t.Helper()
		mic := sha256Base64(entity)
		report := "Content-Type: multipart/report; report-type=disposition-notification; boundary=\"partner-report\"\r\n\r\n--partner-report\r\nContent-Type: text/plain\r\n\r\nThe message was received.\r\n" +
			"--partner-report\r\nContent-Type: message/disposition-notification\r\nContent-Transfer-Encoding: 7bit\r\n\r\nReporting-UA: partner-as1; OpenSSL\r\nFinal-Recipient: rfc822; as1@partner.example\r\n" +
			"Original-Message-ID: " + original + "\r\nDisposition: automatic-action/MDN-sent-automatically; " + disposition + "\r\nReceived-Content-MIC: " + mic + ", sha-256\r\n\r\n--partner-report--\r\n"
		write("report.mime", []byte(report))
		os.Remove(path("report.smime"))
		ssl("cms", "-sign", "-binary", "-crlfeol", "-in", "report.mime", "-signer", signer+".pem", "-inkey", signer+".key", "-md", "sha256", "-outform", "SMIME", "-out", "report.smime")
		// The partner's mail agent sends CRLF lines; OpenSSL folds the
		// signature's base64 with bare LF, outside the signed bytes.
		smime := bytes.ReplaceAll(bytes.ReplaceAll(read("report.smime"), []byte("\r\n"), []byte("\n")), []byte("\n"), []byte("\r\n"))
		return append([]byte("Message-ID: <mdn-"+secure.NewID()+"@partner.example>\r\nFrom: <as1@partner.example>\r\nTo: <edi@files.example.net>\r\nSubject: AS1 receipt\r\n"), smime...)
	}

	contract := store.AS1ReceiverContract{Schema: 1, DocumentSHA256: secure.Digest([]byte("stock nginx+smtpd fixture: 250 means queued; signed SHA-256 MDN mailed to edi@files.example.net; not enterprise qualification")), Acceptance: "smtp-250-queued", Receipt: "signed-mdn-sha256"}
	definition := func(address string) *delivery.AS1Definition {
		return &delivery.AS1Definition{Destination: delivery.AS1Destination{Address: address, ServerName: "127.0.0.1", CAFile: path("mx-ca-pinned.pem"), CASHA256: secure.Digest(peer.caPEM)},
			From: "edi@files.example.net", To: "as1@partner.example",
			SignerCertificate: path("ours.der"), SignerCertificateSHA256: secure.Digest(read("ours.der")), SignerKey: path("ours.pkcs8"),
			RecipientCertificate: path("partner.der"), RecipientCertificateSHA256: secure.Digest(read("partner.der")),
			ReceiptSignerCertificate: path("partner-receipt.der"), ReceiptSignerCertificateSHA256: secure.Digest(read("partner-receipt.der")),
			ReceiptDirectory: "/inbound/edi", ReceiverContract: contract}
	}
	accept := func(name string, data []byte) *store.File {
		t.Helper()
		file, _, err := consumer.Accept(ctx, scope, name, int64(len(data)), secure.Digest(data), bytes.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		return file
	}
	prefix := "/v1/tenants/" + scope.Tenant + "/partners/" + scope.Partner
	cookie, csrf := loginBrowser(t, server, scope, token)
	reviewerToken, reviewer := exchangeAPIParticipant(t, server, prefix, cookie, csrf, []string{"inspect", "workflow_approve"})
	ownerHeaders := map[string]string{"Authorization": "Bearer " + string(token.Bytes), "Idempotency-Key": "as1-policy"}
	exchangeAPIRequest(t, server, "POST", prefix+"/outbound-dispatch-policy", nil, ownerHeaders, exchangeAPIJSON(t, delivery.DispatchPolicyChange{Mode: "independent"}), 200)
	engine := &delivery.Service{Custody: consumer}
	step := 0
	approve := func(d *store.Delivery) {
		t.Helper()
		step++
		if _, err := engine.Work(ctx, scope, d.ID); err != store.ErrDispatchApproval {
			t.Fatal("independent dispatch approval did not block sending", err)
		}
		selection := delivery.DispatchSelection{DeliveryID: d.ID, DispatchDecision: delivery.DispatchDecision{Hash: d.DefinitionHash, Revision: d.Revision}, ReviewerID: reviewer.Actor}
		ownerHeaders["Idempotency-Key"] = fmt.Sprintf("as1-preview-%d", step)
		_, previewRaw := exchangeAPIRequest(t, server, "POST", prefix+"/outbound-dispatch-reviews/preview", nil, ownerHeaders, exchangeAPIJSON(t, selection), 200)
		var preview delivery.DispatchPreview
		if json.Unmarshal(previewRaw, &preview) != nil || preview.Definition.Schema != 6 || preview.Definition.Effect.AS1 == nil ||
			preview.Definition.Effect.FinalPath != "as1@partner.example" || preview.Definition.Effect.AS1.MessageID != "<"+d.ID+"@files.example.net>" ||
			bytes.Contains(previewRaw, []byte(private)) {
			t.Fatalf("reviewed AS1 meaning invalid: %s", previewRaw)
		}
		tx, err := consumer.DB.Begin(ctx, scope)
		if err != nil {
			t.Fatal(err)
		}
		var valid, equal bool
		expected, _ := json.Marshal(preview.Definition.Effect)
		err = tx.Tx.QueryRow(ctx, `SELECT freightctl_as1_delivery_definition(definition),freightctl_outbound_dispatch_expected_effect(d,'')=$2::jsonb FROM delivery_intents d WHERE delivery_id=$1`, d.ID, string(expected)).Scan(&valid, &equal)
		tx.Tx.Rollback(ctx)
		if err != nil || !valid || !equal {
			t.Fatal("PostgreSQL definition shape or reviewed effect differs from Go", err, string(expected))
		}
		ownerHeaders["Idempotency-Key"] = fmt.Sprintf("as1-propose-%d", step)
		_, proposedRaw := exchangeAPIRequest(t, server, "POST", prefix+"/outbound-dispatch-reviews", nil, ownerHeaders, exchangeAPIJSON(t, delivery.DispatchProposal{Selection: selection, Hash: preview.Hash}), 200)
		var proposed delivery.DispatchResult
		var review delivery.DispatchReviewResult
		if json.Unmarshal(proposedRaw, &proposed) != nil || json.Unmarshal(proposed.Resource, &review) != nil || !store.ValidID(review.Review.ID) {
			t.Fatal("review proposal invalid")
		}
		reviewerHeaders := map[string]string{"Authorization": "Bearer " + string(reviewerToken.Bytes), "Idempotency-Key": fmt.Sprintf("as1-approve-%d", step)}
		exchangeAPIRequest(t, server, "POST", prefix+"/outbound-dispatch-reviews/"+review.Review.ID+"/approve", nil, reviewerHeaders, exchangeAPIJSON(t, delivery.DispatchDecision{Hash: review.Review.Hash, Revision: review.Review.Revision}), 200)
		if _, err = engine.Command(ctx, scope, d.ID, fmt.Sprintf("as1-queue-%d", step), "approve", d.DefinitionHash, d.Revision); err != nil {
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
	create := func(n int, data []byte, address string) *store.Delivery {
		t.Helper()
		created, err := engine.Create(ctx, scope, fmt.Sprintf("as1-create-%d", n), delivery.Request{FileID: accept(fmt.Sprintf("as1-%d", n), data).ID, Filename: fmt.Sprintf("invoice-%d.x12", n), AS1: definition(address)})
		if err != nil {
			t.Fatal(err)
		}
		return created.Delivery
	}
	id := func(d *store.Delivery) string { return "<" + d.ID + "@files.example.net>" }

	// 1. Ordinary send: the partner's server queues it, the partner opens and
	// verifies it, and its signed receipt completes the delivery.
	first := []byte(strings.Repeat("ISA*00*          *00*          *ZZ*FREIGHTCTL     *ZZ*PARTNER        ~", 500))
	d1 := create(1, first, peer.address)
	approve(d1)
	worked, err := engine.Work(ctx, scope, d1.ID)
	if err != nil || worked.State != "ambiguous" || code(worked) != "as1_receipt_pending" || worked.Attempts != 1 {
		t.Fatalf("send: %+v %v", worked, err)
	}
	// The handoff keeps when the partner mail server's certificate expires,
	// as stock openssl reads it, until the receipt can record it.
	enddate, err := exec.CommandContext(ctx, "openssl", "x509", "-in", path("mx.pem"), "-noout", "-enddate").Output()
	if err != nil {
		t.Fatal(err)
	}
	mxExpiry, err := time.Parse("Jan _2 15:04:05 2006 MST", strings.TrimSpace(strings.TrimPrefix(string(enddate), "notAfter=")))
	if err != nil {
		t.Fatal(err)
	}
	mxNotAfter := mxExpiry.UTC().Format(time.RFC3339)
	var pending map[string]any
	if json.Unmarshal(worked.Observation, &pending) != nil || pending["receiver_certificate_not_after"] != mxNotAfter {
		t.Fatalf("the handoff did not keep the mail server's certificate expiry %s: %s", mxNotAfter, worked.Observation)
	}
	got := peer.messages(t)
	if len(got) != 1 || !bytes.Contains(got[0], []byte("Message-ID: "+id(d1))) || !bytes.Contains(got[0], []byte("Disposition-Notification-To: <edi@files.example.net>")) {
		t.Fatalf("partner server holds %d messages", len(got))
	}
	envelope, _ := os.ReadFile(filepath.Join(peer.dir, "0000.json"))
	if string(envelope) != `{"from": "edi@files.example.net", "to": ["as1@partner.example"]}` {
		t.Fatalf("SMTP envelope: %s", envelope)
	}
	entity := partnerOpen(got[0])
	if !bytes.Contains(entity, []byte("filename=\"invoice-1.x12\"")) || !bytes.Equal(decodeEntity(t, entity), first) {
		t.Fatal("partner decrypted different bytes")
	}
	// Before the receipt exists, reconcile only records that nothing was found.
	if r, err := engine.Reconcile(ctx, scope, d1.ID); err != nil || r.State != "ambiguous" {
		t.Fatalf("reconcile without a receipt: %+v %v", r, err)
	}
	if out, err := mailReceipt(partnerReceipt(id(d1), entity, "processed", "partner-receipt")); err != nil {
		t.Fatalf("partner receipt mail: %v %s\n%s", err, out, dropLog.String())
	}
	// The receipt's arrival completed the delivery: nobody ran reconcile.
	done, err := engine.Status(ctx, scope, d1.ID)
	if err != nil || done.State != "succeeded" {
		t.Fatalf("delivery after the signed receipt arrived: %+v %v\n%s", done, err, dropLog.String())
	}
	if again, err := engine.Reconcile(ctx, scope, d1.ID); err != nil || again.State != "succeeded" || !bytes.Equal(again.Observation, done.Observation) {
		t.Fatalf("a later reconcile changed the completed delivery: %+v %v", again, err)
	}
	var receipt map[string]any
	json.Unmarshal(done.Observation, &receipt)
	mdn, _ := receipt["mdn"].(map[string]any)
	if receipt["code"] != "as1_signed_mdn_observed" || receipt["message_id"] != id(d1) || receipt["sha256"] != secure.Digest(first) || receipt["receiver_certificate_not_after"] != mxNotAfter ||
		mdn["content_mic_sha256"] != secure.Digest(entity) || mdn["disposition"] != "processed" || mdn["business_acceptance"] != "unknown" ||
		mdn["signer_certificate_sha256"] != secure.Digest(read("partner-receipt.der")) {
		t.Fatalf("receipt: %s", done.Observation)
	}

	// Attention lists the partner's mail server, whose certificate expires
	// within two days, from this receipt.
	attention, err := consumer.DB.Attention(ctx, scope, 48*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	listed := false
	for _, section := range attention.Sections {
		for _, item := range section.Items {
			if section.Kind == "partner_certificate_expiry" && item.Label == peer.address && item.Detail == "expires_soon" && item.At.Equal(mxExpiry) {
				listed = true
			}
		}
	}
	if !listed {
		t.Fatalf("Attention does not list the AS1 partner's certificate expiry: %+v", attention.Sections)
	}

	// 2. The partner's 250 is lost after its server stored the message. The
	// delivery stays ambiguous, is never resent, and completes only by the
	// partner's signed receipt.
	second := bytes.Repeat([]byte("ST*850*0001~BEG*00*SA*PO-2002**20261204~"), 1500)
	d2 := create(2, second, dropper.address)
	approve(d2)
	dropper.armed.Store(true)
	worked, err = engine.Work(ctx, scope, d2.ID)
	if err != nil || worked.State != "ambiguous" || code(worked) != "as1_message_reply_unconfirmed" || dropper.tripped.Load() != 1 {
		t.Fatalf("lost reply: %+v %v (tripped %d)", worked, err, dropper.tripped.Load())
	}
	time.Sleep(2 * time.Second)
	got = peer.messages(t)
	if len(got) != 2 || !bytes.Contains(got[1], []byte("Message-ID: "+id(d2))) {
		t.Fatalf("partner server should hold the lost-reply message: %d", len(got))
	}
	if _, err = engine.Work(ctx, scope, d2.ID); err != store.ErrState {
		t.Fatal("an ambiguous AS1 send was attempted again", err)
	}
	if len(peer.messages(t)) != 2 {
		t.Fatal("ambiguous send produced a second message")
	}
	entity2 := partnerOpen(got[1])
	if out, err := mailReceipt(partnerReceipt(id(d2), entity2, "processed", "partner-receipt")); err != nil {
		t.Fatalf("receipt for the lost reply: %v %s", err, out)
	}
	if done, err = engine.Reconcile(ctx, scope, d2.ID); err != nil || done.State != "succeeded" {
		t.Fatalf("lost reply reconcile: %+v %v", done, err)
	}

	// 3. Receipts that must not complete a delivery.
	third := []byte(strings.Repeat("GS*PO*FREIGHTCTL*PARTNER*20261204~", 300))
	d3 := create(3, third, peer.address)
	approve(d3)
	if worked, err = engine.Work(ctx, scope, d3.ID); err != nil || code(worked) != "as1_receipt_pending" {
		t.Fatal("third send", err)
	}
	entity3 := partnerOpen(peer.messages(t)[2])
	receiptFolders := func() int {
		t.Helper()
		page, err := consumer.ListPath(ctx, scope, "/inbound/edi", "", 100)
		if err != nil {
			t.Fatal(err)
		}
		return len(page.Entries)
	}
	if n := receiptFolders(); n != 2 {
		t.Fatalf("receipt folders before refusals: %d", n)
	}
	// A stranger's signature never reaches custody (554 5.7.5, as1_security).
	if out, err := mailReceipt(partnerReceipt(id(d3), entity3, "processed", "stranger")); err == nil {
		t.Fatalf("stranger-signed receipt accepted: %s", out)
	}
	// A receipt for a message this domain never sent is refused (550 5.7.1,
	// as1_receipt_original).
	if out, err := mailReceipt(partnerReceipt("<"+secure.NewID()+"@elsewhere.example>", entity3, "processed", "partner-receipt")); err == nil {
		t.Fatalf("foreign receipt accepted: %s", out)
	}
	if n := receiptFolders(); n != 2 {
		t.Fatalf("a refused receipt left a folder: %d", n)
	}
	// A genuine signature over the wrong MIC is filed, but reconcile refuses it.
	if out, err := mailReceipt(partnerReceipt(id(d3), append(append([]byte{}, entity3...), 'x'), "processed", "partner-receipt")); err != nil {
		t.Fatalf("wrong-MIC receipt mail: %v %s", err, out)
	}
	if r, err := engine.Reconcile(ctx, scope, d3.ID); err != nil || r.State != "ambiguous" {
		t.Fatalf("wrong MIC completed the delivery: %+v %v", r, err)
	}
	fourth := []byte(strings.Repeat("IEA*1*000000004~", 400))
	d4 := create(4, fourth, peer.address)
	approve(d4)
	if worked, err = engine.Work(ctx, scope, d4.ID); err != nil || code(worked) != "as1_receipt_pending" {
		t.Fatal("fourth send", err)
	}
	entity4 := partnerOpen(peer.messages(t)[3])
	if out, err := mailReceipt(partnerReceipt(id(d4), entity4, "processed/error: decryption-failed", "partner-receipt")); err != nil {
		t.Fatalf("failed-disposition receipt mail: %v %s", err, out)
	}
	if r, err := engine.Reconcile(ctx, scope, d4.ID); err != nil || r.State != "ambiguous" {
		t.Fatalf("an error disposition completed the delivery: %+v %v", r, err)
	}

	// 4. A changed CA, signing key or partner receipt certificate blocks
	// before any byte leaves.
	fifth := []byte("ISA*05~")
	for n, swap := range []struct{ file, with, want string }{
		{"mx-ca-pinned.pem", "stranger.pem", "as1_trust_reference_changed"},
		{"ours.pkcs8", "stranger.pkcs8", "as1_signing_material_changed"},
		{"partner-receipt.der", "stranger.der", "as1_receipt_certificate_changed"},
	} {
		d := create(5+n, append(fifth, byte('0'+n)), peer.address)
		approve(d)
		original := read(swap.file)
		os.Remove(path(swap.file))
		write(swap.file, read(swap.with))
		worked, err = engine.Work(ctx, scope, d.ID)
		os.Remove(path(swap.file))
		write(swap.file, original)
		if err != nil || worked.State != "blocked" || code(worked) != swap.want {
			t.Fatalf("%s: %+v %v", swap.file, worked, err)
		}
	}
	if len(peer.messages(t)) != 4 {
		t.Fatal("a blocked delivery reached the partner")
	}

	// 5. PostgreSQL refuses weaker definitions and invented receipts, and the
	// delivery guard refuses a forged success on the ambiguous-to-succeeded path.
	tx, err := consumer.DB.Begin(ctx, scope)
	if err != nil {
		t.Fatal(err)
	}
	var stored []byte
	if err = tx.Tx.QueryRow(ctx, `SELECT definition FROM delivery_intents WHERE delivery_id=$1`, d3.ID).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	tx.Tx.Rollback(ctx)
	sqlCheck := func(fn string, args ...any) bool {
		t.Helper()
		tx, err := consumer.DB.Begin(ctx, scope)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Tx.Rollback(ctx)
		var ok bool
		if err = tx.Tx.QueryRow(ctx, fn, args...).Scan(&ok); err != nil {
			t.Fatal(err)
		}
		return ok
	}
	mutate := func(raw []byte, change func(map[string]any)) string {
		var v map[string]any
		json.Unmarshal(raw, &v)
		change(v)
		b, _ := json.Marshal(v)
		return string(b)
	}
	if !sqlCheck(`SELECT freightctl_as1_delivery_definition($1::jsonb)`, string(stored)) {
		t.Fatal("PostgreSQL refused the genuine definition")
	}
	as1 := func(v map[string]any) map[string]any { return v["as1"].(map[string]any) }
	for name, change := range map[string]func(map[string]any){
		"wildcard recipient":   func(v map[string]any) { as1(v)["to"] = "*@partner.example" },
		"display-name sender":  func(v map[string]any) { as1(v)["from"] = "EDI <edi@files.example.net>" },
		"unpinned CA":          func(v map[string]any) { as1(v)["destination"].(map[string]any)["ca_sha256"] = "" },
		"relative key":         func(v map[string]any) { as1(v)["signer_key_reference"] = "ours.pkcs8" },
		"dotted certificate":   func(v map[string]any) { as1(v)["recipient_certificate_reference"] = "/private/../partner.der" },
		"weak envelope":        func(v map[string]any) { as1(v)["envelope_profile"] = "des-ede3-cbc" },
		"control receipt path": func(v map[string]any) { as1(v)["receipt_directory"] = "/.freightctl/edi" },
		"unsigned receipts":    func(v map[string]any) { as1(v)["receiver_contract"].(map[string]any)["receipt"] = "unsigned-mdn" },
		"missing entity hash":  func(v map[string]any) { delete(as1(v), "signed_entity_sha256") },
		"extra authority":      func(v map[string]any) { as1(v)["password_reference"] = "/private/x" },
		"directory mixed in":   func(v map[string]any) { v["directory"] = "/outbox" },
		"jetstream mixed in":   func(v map[string]any) { v["jetstream"] = map[string]any{} },
	} {
		if sqlCheck(`SELECT freightctl_as1_delivery_definition($1::jsonb)`, mutate(stored, change)) {
			t.Error("PostgreSQL admitted definition:", name)
		}
	}
	var honest map[string]any
	json.Unmarshal(done.Observation, &honest)
	// d2's own definition is the one these receipts claim to complete.
	var stored2 []byte
	tx, _ = consumer.DB.Begin(ctx, scope)
	tx.Tx.QueryRow(ctx, `SELECT definition FROM delivery_intents WHERE delivery_id=$1`, d2.ID).Scan(&stored2)
	tx.Tx.Rollback(ctx)
	if !sqlCheck(`SELECT freightctl_as1_receipt($1::jsonb,$2::uuid,$3::jsonb)`, string(stored2), d2.ID, string(done.Observation)) {
		t.Fatal("PostgreSQL refused the genuine receipt")
	}
	mdnOf := func(v map[string]any) map[string]any { return v["mdn"].(map[string]any) }
	forgeries := map[string]func(map[string]any){
		"business accepted": func(v map[string]any) { mdnOf(v)["business_acceptance"] = "accepted" },
		"other MIC":         func(v map[string]any) { mdnOf(v)["content_mic_sha256"] = secure.Digest([]byte("other")) },
		"MIC unchecked":     func(v map[string]any) { mdnOf(v)["content_mic_status"] = "absent" },
		"other signer":      func(v map[string]any) { mdnOf(v)["signer_certificate_sha256"] = secure.Digest(read("stranger.der")) },
		"failed":            func(v map[string]any) { mdnOf(v)["disposition"] = "failed" },
		"other message":     func(v map[string]any) { v["message_id"] = id(d1) },
		"other bytes":       func(v map[string]any) { v["sha256"] = secure.Digest([]byte("other")) },
		"extra claim":       func(v map[string]any) { v["consumer_processing"] = "done" },
	}
	for name, change := range forgeries {
		if sqlCheck(`SELECT freightctl_as1_receipt($1::jsonb,$2::uuid,$3::jsonb)`, string(stored2), d2.ID, mutate(done.Observation, change)) {
			t.Error("PostgreSQL admitted receipt:", name)
		}
	}
	// d3 is ambiguous: forge success through the store's own journaled write.
	forge := func(observation string) error {
		tx, err := consumer.DB.Begin(ctx, scope)
		if err != nil {
			return err
		}
		defer tx.Tx.Rollback(ctx)
		d, err := tx.Delivery(ctx, d3.ID, true)
		if err != nil {
			return err
		}
		if d.State != "ambiguous" {
			return fmt.Errorf("d3 is %s", d.State)
		}
		previous := d.Revision
		d.Revision++
		d.State = "succeeded"
		d.Observation = json.RawMessage(observation)
		if err = tx.SaveDelivery(ctx, d, previous); err != nil {
			return err
		}
		return nil // rolled back: proof of acceptance only
	}
	honest3 := mutate(done.Observation, func(v map[string]any) {
		v["message_id"], v["sha256"], v["size_bytes"], v["signed_entity_sha256"] = id(d3), secure.Digest(third), len(third), secure.Digest(entity3)
		mdnOf(v)["content_mic_sha256"], mdnOf(v)["original_message_id_sha256"] = secure.Digest(entity3), secure.Digest([]byte(id(d3)))
	})
	if err = forge(honest3); err != nil {
		t.Fatal("honest-shape receipt refused by the delivery guard", err)
	}
	for name, change := range forgeries {
		if err = forge(mutate([]byte(honest3), change)); err == nil {
			t.Error("delivery guard admitted forged success:", name)
		}
	}

	// 6. The mail drop log names outcomes and no key material.
	stopDrop()
	<-dropDone
	dropDone <- nil
	dropLogMu.Lock()
	text := dropLog.String()
	dropLogMu.Unlock()
	for _, want := range []string{`"as1_receipt":true`, `"reason":"as1_security"`, `"reason":"as1_receipt_original"`, `"event":"as1_reconcile"`, `"outcome":"succeeded"`, `"outcome":"ambiguous"`} {
		if !strings.Contains(text, want) {
			t.Fatalf("mail drop log lacks %s:\n%s", want, text)
		}
	}
	if strings.Contains(text, string(token.Bytes)) {
		t.Fatal("mail drop log contains the credential")
	}
}
