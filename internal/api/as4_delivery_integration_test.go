//go:build integration && as4peer && (linux || darwin)

package api

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/as4offer"
	"github.com/ctlplne/freightctl/internal/as4recv"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/delivery"
	"github.com/ctlplne/freightctl/internal/protectedfs"
	"github.com/ctlplne/freightctl/internal/store"
)

// The independent receiver is stock Holodeck B2B 8.1.1, an open-source AS4
// ebHandler (scripts/peers/holodeck), in a task-owned container capped at
// 768 MiB and one CPU. Holodeck's own HTTP listener has no TLS, so a stock
// nginx 1.29 container on the same task-owned network terminates TLS 1.3
// with a task-owned CA and forwards to it, the way a partner would front
// it. freightctl reaches nginx through a TCP fault proxy, which can only
// cut or drop encrypted bytes. The receiver's operator reads what Holodeck
// delivered from its delivery directory.

const (
	as4PeerImage  = "freightctl-as4-peer:holodeck-8.1.1"
	as4TLSImage   = "nginx:1.29-alpine@sha256:5616878291a2eed594aee8db4dade5878cf7edcb475e59193904b198d9b830de"
	as4ServerName = "as4.partner.test"
	as4Path       = "/holodeckb2b/as4"
)

type as4Peer struct {
	t                  *testing.T
	holodeck, frontend string
	address            string
	caPEM, receiverDER []byte
	// decryptDER is the partner's payload decryption certificate.
	decryptDER []byte
	// serverNotAfter is when nginx's TLS certificate expires, as OpenSSL
	// reads it (RFC 3339, UTC): two days out, inside a week's horizon.
	serverNotAfter string
}

func as4Docker(args ...string) ([]byte, error) {
	cmd := exec.Command("docker", args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("docker %s: %v: %s", args[0], err, stderr.Bytes())
	}
	return stdout.Bytes(), nil
}

func as4Identity(t *testing.T, dir, name string) (der, pkcs8 []byte) {
	t.Helper()
	s3OpenSSL(t, dir, "req", "-x509", "-newkey", "rsa:3072", "-sha256", "-nodes", "-days", "2", "-subj", "/CN="+name,
		"-addext", "keyUsage=critical,digitalSignature", "-addext", "basicConstraints=critical,CA:FALSE", "-keyout", name+".key", "-out", name+".pem")
	s3OpenSSL(t, dir, "pkcs8", "-topk8", "-nocrypt", "-in", name+".key", "-outform", "DER", "-out", name+".p8")
	s3OpenSSL(t, dir, "x509", "-in", name+".pem", "-outform", "DER", "-out", name+".der")
	der, err := os.ReadFile(filepath.Join(dir, name+".der"))
	if err != nil {
		t.Fatal(err)
	}
	if pkcs8, err = os.ReadFile(filepath.Join(dir, name+".p8")); err != nil {
		t.Fatal(err)
	}
	return der, pkcs8
}

func startAS4Peer(t *testing.T, dir string, senderPEM []byte) *as4Peer {
	t.Helper()
	if _, err := exec.LookPath("docker"); err != nil {
		t.Fatal("docker is required for the Holodeck peer")
	}
	out, err := as4Docker("image", "inspect", "--format", `{{index .Config.Labels "freightctl.peer.holodeck"}}`, as4PeerImage)
	if err != nil || strings.TrimSpace(string(out)) != "8.1.1" {
		t.Fatalf("build the stock Holodeck peer first: docker build --tag %s scripts/peers/holodeck (%v)", as4PeerImage, err)
	}
	id := secure.NewID()[:8]
	p := &as4Peer{t: t, holodeck: "freightctl-as4-hb-" + id, frontend: "freightctl-as4-tls-" + id}
	network := "freightctl-as4-" + id
	if _, err = as4Docker("network", "create", "--label", "freightctl.purpose=as4-interoperability", network); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if t.Failed() {
			if log, err := as4Docker("exec", p.holodeck, "sh", "-c", "tail -c 6000 logs/holodeckb2b.log; tail -c 2000 logs/ebms_errors.log 2>/dev/null"); err == nil {
				t.Logf("Holodeck log:\n%s", log)
			}
			if log, err := exec.Command("docker", "logs", "--tail", "40", p.frontend).CombinedOutput(); err == nil {
				t.Logf("nginx log:\n%s", log)
			}
		}
		_, _ = as4Docker("rm", "-f", p.holodeck, p.frontend)
		_, _ = as4Docker("network", "rm", network)
	})
	tls := filepath.Join(dir, "tls")
	if err = os.MkdirAll(tls, 0o700); err != nil {
		t.Fatal(err)
	}
	p.caPEM = s3CA(t, tls, "as4")
	s3OpenSSL(t, tls, "req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", "server.key", "-out", "server.csr", "-subj", "/CN="+as4ServerName)
	writeS3File(t, filepath.Join(tls, "server.ext"), "subjectAltName=DNS:"+as4ServerName+"\nextendedKeyUsage=serverAuth\n")
	s3OpenSSL(t, tls, "x509", "-req", "-in", "server.csr", "-CA", "as4-ca.pem", "-CAkey", "as4-ca.key", "-CAcreateserial", "-out", "server.pem", "-days", "2", "-extfile", "server.ext")
	serverPEM, _ := os.ReadFile(filepath.Join(tls, "server.pem"))
	serverKey, _ := os.ReadFile(filepath.Join(tls, "server.key"))
	enddate, err := exec.Command("openssl", "x509", "-in", filepath.Join(tls, "server.pem"), "-noout", "-enddate").Output()
	if err != nil {
		t.Fatal(err)
	}
	notAfter, err := time.Parse("Jan _2 15:04:05 2006 MST", strings.TrimSpace(strings.TrimPrefix(string(enddate), "notAfter=")))
	if err != nil {
		t.Fatalf("server certificate end date %q: %v", enddate, err)
	}
	p.serverNotAfter = notAfter.UTC().Format(time.RFC3339)

	if _, err = as4Docker("run", "-d", "--name", p.holodeck, "--network", network, "--network-alias", "holodeck", "--memory", "768m", "--cpus", "1", "--pids-limit", "512",
		"--label", "freightctl.purpose=as4-interoperability", "-p", "127.0.0.1::8080", "-e", "FREIGHTCTL_SENDER_PEM="+string(senderPEM), as4PeerImage); err != nil {
		t.Fatal(err)
	}
	conf := `worker_processes 1;
events { worker_connections 64; }
http {
  access_log /dev/stdout;
  server {
    listen 8443 ssl;
    server_name ` + as4ServerName + `;
    ssl_certificate /etc/nginx/server.pem;
    ssl_certificate_key /etc/nginx/server.key;
    ssl_protocols TLSv1.3;
    client_max_body_size 64m;
    location = ` + as4Path + ` { proxy_pass http://holodeck:8080; proxy_read_timeout 60s; }
    location / { return 404; }
  }
}
`
	if _, err = as4Docker("run", "-d", "--name", p.frontend, "--network", network, "--memory", "64m", "--cpus", "0.5", "--pids-limit", "64",
		"--label", "freightctl.purpose=as4-interoperability", "-p", "127.0.0.1::8443",
		"-e", "NGINX_CONF="+conf, "-e", "SERVER_PEM="+string(serverPEM), "-e", "SERVER_KEY="+string(serverKey), "--entrypoint", "sh", as4TLSImage,
		"-c", `umask 077; printf '%s' "$NGINX_CONF" > /etc/nginx/nginx.conf && printf '%s' "$SERVER_PEM" > /etc/nginx/server.pem && printf '%s' "$SERVER_KEY" > /etc/nginx/server.key && unset SERVER_KEY && exec nginx -g 'daemon off;'`); err != nil {
		t.Fatal(err)
	}
	port := func(name, inner string) string {
		out, err := as4Docker("port", name, inner+"/tcp")
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(strings.Split(string(out), "\n")[0])
	}
	p.address = port(p.frontend, "8443")
	direct := port(p.holodeck, "8080")
	deadline := time.Now().Add(120 * time.Second)
	for {
		logs, _ := exec.Command("docker", "logs", p.holodeck).Output()
		deployed, _ := as4Docker("exec", p.holodeck, "sh", "-c", `grep -c "Successfully deployed P-Mode \[freightctl-push-nrr\]" logs/holodeckb2b.log 2>/dev/null || true`)
		conn, dialErr := net.DialTimeout("tcp", direct, time.Second)
		if dialErr == nil {
			conn.Close()
		}
		sealing, _ := as4Docker("exec", p.holodeck, "sh", "-c", `grep -c "Successfully deployed P-Mode \[freightctl-push-nrr-encrypted\]" logs/holodeckb2b.log 2>/dev/null || true`)
		dbegin, dend := bytes.Index(logs, []byte("freightctl-decrypt-certificate-begin\n")), bytes.Index(logs, []byte("freightctl-decrypt-certificate-end"))
		if begin, end := bytes.Index(logs, []byte("freightctl-receiver-certificate-begin\n")), bytes.Index(logs, []byte("freightctl-receiver-certificate-end")); begin >= 0 && end > begin &&
			dbegin >= 0 && dend > dbegin && strings.TrimSpace(string(deployed)) == "1" && strings.TrimSpace(string(sealing)) == "1" && dialErr == nil {
			pem := logs[begin+len("freightctl-receiver-certificate-begin\n") : end]
			writeS3File(t, filepath.Join(tls, "receiver.pem"), string(pem))
			s3OpenSSL(t, tls, "x509", "-in", "receiver.pem", "-outform", "DER", "-out", "receiver.der")
			if p.receiverDER, err = os.ReadFile(filepath.Join(tls, "receiver.der")); err != nil {
				t.Fatal(err)
			}
			writeS3File(t, filepath.Join(tls, "decrypt.pem"), string(logs[dbegin+len("freightctl-decrypt-certificate-begin\n"):dend]))
			s3OpenSSL(t, tls, "x509", "-in", "decrypt.pem", "-outform", "DER", "-out", "decrypt.der")
			if p.decryptDER, err = os.ReadFile(filepath.Join(tls, "decrypt.der")); err != nil {
				t.Fatal(err)
			}
			break
		}
		if refused, _ := as4Docker("exec", p.holodeck, "sh", "-c", `grep -c "Could not deploy" logs/holodeckb2b.log 2>/dev/null || true`); strings.TrimSpace(string(refused)) != "0" && len(bytes.TrimSpace(refused)) > 0 {
			t.Fatal("Holodeck refused the P-Mode")
		}
		if time.Now().After(deadline) {
			t.Fatal("Holodeck did not deploy the P-Mode")
		}
		time.Sleep(time.Second)
	}
	return p
}

var as4Location = regexp.MustCompile(`name="org:holodeckb2b:location">([A-Za-z0-9._-]+)<`)

// delivered is the receiver operator's view: every message Holodeck handed
// to its back end with this message id, and the payload bytes of each.
func (p *as4Peer) delivered(messageID string) [][]byte {
	p.t.Helper()
	out, err := as4Docker("exec", p.holodeck, "sh", "-c", `grep -l "<eb3:MessageId>$1</eb3:MessageId>" data/msg_in/*.xml 2>/dev/null || true`, "sh", messageID)
	if err != nil {
		p.t.Fatal(err)
	}
	var payloads [][]byte
	for _, name := range strings.Fields(string(out)) {
		meta, err := as4Docker("exec", p.holodeck, "cat", name)
		if err != nil {
			p.t.Fatal(err)
		}
		m := as4Location.FindSubmatch(meta)
		if m == nil || !bytes.Contains(meta, []byte(`<eb3:Property name="MimeType">text/csv</eb3:Property>`)) {
			p.t.Fatalf("delivered metadata: %s", meta)
		}
		data, err := as4Docker("exec", p.holodeck, "cat", "data/msg_in/"+string(m[1]))
		if err != nil {
			p.t.Fatal(err)
		}
		payloads = append(payloads, data)
	}
	return payloads
}

func TestAS4DeliveryStockHolodeckSignedReceiptDuplicateEliminationAndLostAnswer(t *testing.T) {
	dir, err := os.MkdirTemp("", "fc-as4-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	keys := filepath.Join(dir, "keys")
	if err = os.MkdirAll(keys, 0o700); err != nil {
		t.Fatal(err)
	}
	senderDER, senderKey := as4Identity(t, keys, "freightctl-sender")
	strangerDER, strangerKey := as4Identity(t, keys, "freightctl-stranger")
	senderPEM, _ := os.ReadFile(filepath.Join(keys, "freightctl-sender.pem"))
	peer := startAS4Peer(t, dir, senderPEM)
	proxy := startFaultProxy(t, peer.address)
	// A dropped answer must leave time for a 20 MiB request to arrive and
	// for Holodeck to deliver it before the connection closes.
	proxy.dropWait = 20 * time.Second

	consumer, scope, token, server := browserAPI(t, 10*time.Minute)
	consumer.MaxFile, consumer.MaxStored = 32<<20, 256<<20
	private := t.TempDir()
	reference := func(name string, value []byte) string {
		t.Helper()
		ref := filepath.Join(private, name)
		f, err := protectedfs.CreateExclusive(ref)
		if err != nil {
			t.Fatal(err)
		}
		_, err = f.Write(value)
		if cerr := f.Close(); err != nil || cerr != nil {
			t.Fatal("reference")
		}
		return ref
	}
	caRef := reference("as4-ca.pem", peer.caPEM)
	signerKeyRef, signerCertRef := reference("sender.p8", senderKey), reference("sender.der", senderDER)
	receiverRef := reference("receiver.der", peer.receiverDER)
	strangerKeyRef, strangerCertRef := reference("stranger.p8", strangerKey), reference("stranger.der", strangerDER)
	contract := store.AS4ReceiverContract{Schema: 1, DocumentSHA256: secure.Digest([]byte("stock Holodeck B2B 8.1.1 fixture behind stock nginx TLS 1.3: one-way push, signed receipt in the HTTP response with the signed references, duplicate detection by message id, attachment delivered as its exact octets; not enterprise qualification")),
		Receipt: "signed-nrr-response", Duplicates: "duplicate-elimination", Payload: "octet-stream-exact-bytes"}
	request := func(address string, options ...func(*delivery.AS4Request)) *delivery.AS4Request {
		r := &delivery.AS4Request{
			Destination: secure.AS4Destination{Address: address, ServerName: as4ServerName, Path: as4Path, CAFile: caRef, CASHA256: secure.Digest(peer.caPEM)},
			Keys: secure.AS4Keys{SignerKey: signerKeyRef, SignerCertificate: signerCertRef, SignerPin: secure.Digest(senderDER),
				ReceiverCertificate: receiverRef, ReceiverPin: secure.Digest(peer.receiverDER)},
			From: secure.AS4Party{ID: "urn:freightctl:acme", Role: "Sender"}, To: secure.AS4Party{ID: "urn:partner:receiver", Role: "Receiver"},
			Agreement: "urn:agreement:invoices", Service: "Invoices", ServiceType: "urn:services", Action: "Deliver", ConversationID: "invoices-2026-12",
			PayloadMIME: "text/csv", ReceiverContract: contract,
		}
		for _, o := range options {
			o(r)
		}
		return r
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
	ownerHeaders := map[string]string{"Authorization": "Bearer " + string(token.Bytes), "Idempotency-Key": "as4-policy"}
	exchangeAPIRequest(t, server, "POST", prefix+"/outbound-dispatch-policy", nil, ownerHeaders, exchangeAPIJSON(t, delivery.DispatchPolicyChange{Mode: "independent"}), 200)
	engine := &delivery.Service{Custody: consumer}
	step := 0
	messageOf := func(d *store.Delivery) secure.AS4UserMessage {
		var def struct {
			AS4 struct {
				Message secure.AS4UserMessage `json:"message"`
			} `json:"as4"`
		}
		if json.Unmarshal(d.Definition, &def) != nil || def.AS4.Message.MessageID == "" {
			t.Fatalf("definition: %s", d.Definition)
		}
		return def.AS4.Message
	}
	approve := func(d *store.Delivery, action string) {
		t.Helper()
		step++
		if _, err := engine.Work(t.Context(), scope, d.ID); err != store.ErrDispatchApproval {
			t.Fatal("independent dispatch approval did not block the send", err)
		}
		selection := delivery.DispatchSelection{DeliveryID: d.ID, DispatchDecision: delivery.DispatchDecision{Hash: d.DefinitionHash, Revision: d.Revision}, ReviewerID: reviewer.Actor}
		ownerHeaders["Idempotency-Key"] = fmt.Sprintf("as4-preview-%d", step)
		_, previewRaw := exchangeAPIRequest(t, server, "POST", prefix+"/outbound-dispatch-reviews/preview", nil, ownerHeaders, exchangeAPIJSON(t, selection), 200)
		var preview delivery.DispatchPreview
		if json.Unmarshal(previewRaw, &preview) != nil {
			t.Fatalf("preview: %s", previewRaw)
		}
		effect := preview.Definition.Effect
		if preview.Definition.Schema != 12 || preview.ExternalContact || preview.GrantsFileAccess || effect.AS4 == nil || effect.Protocol != "as4" ||
			effect.FinalPath != messageOf(d).MessageID || effect.AS4.Profile != "freightctl-as4-push-signed-nrr-v1" || effect.AS4.To != "urn:partner:receiver" ||
			effect.AS4.Action != action || effect.AS4.ServerName != as4ServerName || effect.AS4.Path != as4Path ||
			bytes.Contains(previewRaw, []byte(private)) || bytes.Contains(previewRaw, []byte("PRIVATE KEY")) {
			t.Fatalf("reviewed AS4 meaning invalid: %s", previewRaw)
		}
		tx, err := consumer.DB.Begin(t.Context(), scope)
		if err != nil {
			t.Fatal(err)
		}
		var valid, equal bool
		expected, _ := json.Marshal(effect)
		err = tx.Tx.QueryRow(t.Context(), `SELECT freightctl_as4_delivery_definition(definition),freightctl_outbound_dispatch_expected_effect(d,'')=$2::jsonb FROM delivery_intents d WHERE delivery_id=$1`, d.ID, string(expected)).Scan(&valid, &equal)
		tx.Tx.Rollback(t.Context())
		if err != nil || !valid || !equal {
			t.Fatal("PostgreSQL definition shape or reviewed effect differs from Go", err)
		}
		ownerHeaders["Idempotency-Key"] = fmt.Sprintf("as4-propose-%d", step)
		_, proposedRaw := exchangeAPIRequest(t, server, "POST", prefix+"/outbound-dispatch-reviews", nil, ownerHeaders, exchangeAPIJSON(t, delivery.DispatchProposal{Selection: selection, Hash: preview.Hash}), 200)
		var proposed delivery.DispatchResult
		var review delivery.DispatchReviewResult
		if json.Unmarshal(proposedRaw, &proposed) != nil || json.Unmarshal(proposed.Resource, &review) != nil || !store.ValidID(review.Review.ID) {
			t.Fatal("review proposal invalid")
		}
		reviewerHeaders := map[string]string{"Authorization": "Bearer " + string(reviewerToken.Bytes), "Idempotency-Key": fmt.Sprintf("as4-approve-%d", step)}
		exchangeAPIRequest(t, server, "POST", prefix+"/outbound-dispatch-reviews/"+review.Review.ID+"/approve", nil, reviewerHeaders, exchangeAPIJSON(t, delivery.DispatchDecision{Hash: review.Review.Hash, Revision: review.Review.Revision}), 200)
		if _, err = engine.Command(t.Context(), scope, d.ID, fmt.Sprintf("as4-queue-%d", step), "approve", d.DefinitionHash, d.Revision); err != nil {
			t.Fatal(err)
		}
	}
	code := func(d *store.Delivery) string {
		var o struct {
			Code string `json:"code"`
		}
		_ = json.Unmarshal(d.Observation, &o)
		if bytes.Contains(d.Observation, []byte(private)) {
			t.Fatalf("an observation carries a key location: %s", d.Observation)
		}
		return o.Code
	}
	n := 0
	create := func(data []byte, r *delivery.AS4Request) *store.Delivery {
		t.Helper()
		n++
		created, err := engine.Create(t.Context(), scope, fmt.Sprintf("as4-create-%d", n), delivery.Request{FileID: accept(fmt.Sprintf("invoices-%d", n), data).ID, Filename: fmt.Sprintf("invoices-%d.csv", n), AS4: r})
		if err != nil {
			t.Fatal(err)
		}
		return created.Delivery
	}
	receiptOf := func(d *store.Delivery) map[string]any {
		var r map[string]any
		if json.Unmarshal(d.Observation, &r) != nil {
			t.Fatalf("receipt: %s", d.Observation)
		}
		return r
	}
	exactlyOnce := func(d *store.Delivery, want []byte) {
		t.Helper()
		got := peer.delivered(messageOf(d).MessageID)
		if len(got) != 1 || secure.Digest(got[0]) != secure.Digest(want) {
			t.Fatalf("Holodeck delivered %d copies of %s (want exactly one with the accepted bytes)", len(got), messageOf(d).MessageID)
		}
	}
	never := func(d *store.Delivery) {
		t.Helper()
		if got := peer.delivered(messageOf(d).MessageID); len(got) != 0 {
			t.Fatalf("Holodeck delivered %s despite the refusal", messageOf(d).MessageID)
		}
	}

	// 1. One file, mixed CRLF and LF lines: signed, pushed, and answered by
	// Holodeck's signed receipt in the same response. Holodeck's operator
	// holds exactly the accepted octets once, with the business type in the
	// signed part properties.
	first := bytes.Repeat([]byte("invoice 1001;net 30;EUR 1200.00\r\ninvoice 1002;net 45;EUR 75.10\n"), 16000)
	d1 := create(first, request(peer.address))
	approve(d1, "Deliver")
	m1 := messageOf(d1)
	worked, err := engine.Work(t.Context(), scope, d1.ID)
	if err != nil || worked.State != "succeeded" || worked.Attempts != 1 {
		t.Fatalf("send: %+v %v", worked, err)
	}
	r := receiptOf(worked)
	sum, _ := hex.DecodeString(secure.Digest(first))
	refs, _ := r["non_repudiation_references"].([]any)
	if r["message_id"] != m1.MessageID || r["code"] != "as4_receipt_verified" || r["reconciled"] != false || r["business_acceptance"] != "unknown" ||
		r["receiver_certificate_sha256"] != secure.Digest(peer.receiverDER) || len(refs) != 3 ||
		refs[2].(map[string]any)["uri"] != "cid:"+m1.PayloadID || refs[2].(map[string]any)["digest"] != base64.StdEncoding.EncodeToString(sum) {
		t.Fatalf("receipt: %s", worked.Observation)
	}
	exactlyOnce(d1, first)
	// The receipt came back on the POST's own reply, so it records when the
	// certificate nginx presented expires (two days out), and Attention
	// warns about that endpoint before deliveries fail on it.
	if r["receiver_certificate_not_after"] != peer.serverNotAfter {
		t.Fatalf("receiver certificate expiry %v, want %s", r["receiver_certificate_not_after"], peer.serverNotAfter)
	}
	attention, err := consumer.DB.Attention(t.Context(), scope, 7*24*time.Hour)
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
		t.Fatalf("Attention did not warn about the AS4 endpoint's certificate: %+v", attention.Sections)
	}

	// 1b. The same kind of file under the gzip receiver contract: freightctl
	// signs and sends one gzip member (application/gzip part, signed
	// CompressionType property) and Holodeck's operator holds exactly the
	// accepted octets once after Holodeck decompressed them. The receipt
	// repeats the signed reference to the member, which the record names.
	compressedData := bytes.Repeat([]byte("invoice 1501;net 30;EUR 310.00\r\ninvoice 1502;net 60;EUR 12.75\n"), 24000)
	dz := create(compressedData, request(peer.address, func(r *delivery.AS4Request) { r.ReceiverContract.Payload = delivery.AS4PayloadGzip }))
	approve(dz, "Deliver")
	worked, err = engine.Work(t.Context(), scope, dz.ID)
	if err != nil || worked.State != "succeeded" || worked.Attempts != 1 {
		t.Fatalf("compressed send: %+v %v", worked, err)
	}
	rz := receiptOf(worked)
	member, _ := rz["compressed_sha256"].(string)
	memberSize, _ := rz["compressed_size_bytes"].(float64)
	memberSum, _ := hex.DecodeString(member)
	zrefs, _ := rz["non_repudiation_references"].([]any)
	if rz["sha256"] != secure.Digest(compressedData) || len(member) != 64 || memberSize <= 20 || int(memberSize) >= len(compressedData)/4 || len(zrefs) != 3 ||
		zrefs[2].(map[string]any)["digest"] != base64.StdEncoding.EncodeToString(memberSum) {
		t.Fatalf("compressed receipt: %s", worked.Observation)
	}
	exactlyOnce(dz, compressedData)
	t.Logf("compressed delivery: %d accepted bytes sent as a %d-byte gzip member, delivered exactly once", len(compressedData), int(memberSize))

	// 1c. Encrypted (receiver contract names encrypted_to_certificate_sha256):
	// freightctl signs, then encrypts the payload to the partner's pinned
	// decryption certificate (AES-128-GCM under RSA-OAEP); Holodeck
	// decrypts, verifies the signature over the plaintext, returns a signed
	// receipt for exactly those references and its operator holds the
	// accepted octets once. Then the same with compression inside.
	decryptRef := reference("partner-decrypt.der", peer.decryptDER)
	for _, tc := range []struct {
		name    string
		payload string
		data    []byte
	}{
		{"encrypted", delivery.AS4PayloadExact, bytes.Repeat([]byte("remittance 7007;EUR 4410.50;PAID\r\n"), 30000)},
		{"compressed and encrypted", delivery.AS4PayloadGzip, bytes.Repeat([]byte("remittance 7008;EUR 12.00;PAID\r\nremittance 7009;EUR 1.50;OPEN\n"), 20000)},
	} {
		dx := create(tc.data, request(peer.address, func(r *delivery.AS4Request) {
			r.Action, r.ReceiverContract.Payload = "Seal", tc.payload
			r.ReceiverContract.EncryptedTo = secure.Digest(peer.decryptDER)
			r.Keys.EncryptionCertificate, r.Keys.EncryptionPin = decryptRef, secure.Digest(peer.decryptDER)
		}))
		approve(dx, "Seal")
		worked, err = engine.Work(t.Context(), scope, dx.ID)
		if err != nil || worked.State != "succeeded" || worked.Attempts != 1 {
			t.Fatalf("%s send: %+v %v", tc.name, worked, err)
		}
		rx := receiptOf(worked)
		xrefs, _ := rx["non_repudiation_references"].([]any)
		if rx["sha256"] != secure.Digest(tc.data) || len(xrefs) != 3 {
			t.Fatalf("%s receipt: %s", tc.name, worked.Observation)
		}
		if tc.payload == delivery.AS4PayloadExact {
			plainSum, _ := hex.DecodeString(secure.Digest(tc.data))
			if xrefs[2].(map[string]any)["digest"] != base64.StdEncoding.EncodeToString(plainSum) {
				t.Fatalf("%s: the receipt does not repeat the plaintext digest: %s", tc.name, worked.Observation)
			}
		}
		exactlyOnce(dx, tc.data)
		decrypted, _ := as4Docker("exec", peer.holodeck, "sh", "-c", `grep -i -E "decrypt" logs/holodeckb2b.log | tail -3`)
		t.Logf("%s delivery: %d accepted bytes signed, encrypted to the partner's certificate and delivered exactly once; Holodeck log:\n%s", tc.name, len(tc.data), decrypted)
	}

	// 1e. The receipt posted back (receiver contract signed-nrr-callback).
	// The partner here is freightctl's own AS4 receiver (serve-as4) behind a
	// path-mapping front, with receipt_callback set: it takes the message
	// with an empty 202, the delivery waits as as4_receipt_pending, and the
	// receiver then posts its signed receipt over TLS 1.3 to freightctl's
	// AS4 receipt counter, which checks it against the pinned receiver
	// certificate and the signed references and completes the delivery.
	// (Stock Holodeck 8.1.1 as receiver created its callback receipt but
	// never opened a connection to send it in this setup; F724 already
	// shows stock Holodeck accepting receipts this receiver posts.)
	cbDir := filepath.Join(dir, "callback")
	if err = os.MkdirAll(cbDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cbCA := s3CA(t, cbDir, "cb")
	tlsFor := func(name string) {
		s3OpenSSL(t, cbDir, "req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", name+".key", "-out", name+".csr", "-subj", "/CN="+name)
		writeS3File(t, filepath.Join(cbDir, name+".ext"), "subjectAltName=DNS:"+name+"\nextendedKeyUsage=serverAuth\n")
		s3OpenSSL(t, cbDir, "x509", "-req", "-in", name+".csr", "-CA", "cb-ca.pem", "-CAkey", "cb-ca.key", "-CAcreateserial", "-out", name+".pem", "-days", "2", "-extfile", name+".ext")
	}
	tlsFor("freightctl.test")
	tlsFor(as4ServerName)
	cbCARef := reference("cb-ca.pem", cbCA)
	// The receipt counter.
	counterLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	receiptCounter, err := as4offer.New(engine, scope, as4offer.Config{Schema: 1, CallbackReceipts: true})
	if err != nil {
		t.Fatal(err)
	}
	counterServer := &http.Server{Handler: receiptCounter, TLSConfig: secure.TLSConfig(), ReadHeaderTimeout: 5 * time.Second}
	go counterServer.ServeTLS(counterLn, filepath.Join(cbDir, "freightctl.test.pem"), filepath.Join(cbDir, "freightctl.test.key"))
	t.Cleanup(func() { counterServer.Close() })
	// The partner: freightctl's AS4 receiver with its own receipt key.
	cbReceiptDER, cbReceiptKey := as4Identity(t, keys, "callback-receipt")
	if _, err = consumer.PathCommand(t.Context(), scope, "mkdir-as4-callback", store.PathCommand{Operation: "mkdir", Path: "/as4-callback"}); err != nil {
		t.Fatal(err)
	}
	receiver, err := as4recv.New(t.Context(), consumer, scope, as4recv.Config{Schema: 1,
		From: secure.AS4Party{ID: "urn:freightctl:acme", Role: "Sender"}, To: secure.AS4Party{ID: "urn:partner:receiver", Role: "Receiver"},
		Agreement: "urn:agreement:invoices", Service: "Invoices", ServiceType: "urn:services", Action: "Later", Directory: "/as4-callback",
		SenderCert: signerCertRef, SenderPin: secure.Digest(senderDER),
		ReceiptCert: reference("callback-receipt.der", cbReceiptDER), ReceiptKey: reference("callback-receipt.p8", cbReceiptKey), ReceiptPin: secure.Digest(cbReceiptDER),
		ReceiptCallback: &secure.AS4Destination{Address: counterLn.Addr().String(), ServerName: "freightctl.test", Path: as4offer.Path, CAFile: cbCARef, CASHA256: secure.Digest(cbCA)}})
	if err != nil {
		t.Fatal(err)
	}
	receiverLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	receiverServer := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == as4Path { // the front maps the partner's published path
			r.URL.Path, r.URL.RawPath = as4recv.ReceivePath, ""
		}
		receiver.ServeHTTP(w, r)
	}), TLSConfig: secure.TLSConfig(), ReadHeaderTimeout: 5 * time.Second}
	go receiverServer.ServeTLS(receiverLn, filepath.Join(cbDir, as4ServerName+".pem"), filepath.Join(cbDir, as4ServerName+".key"))
	t.Cleanup(func() { receiverServer.Close() })
	laterData := bytes.Repeat([]byte("statement 8800;EUR 120.00;posted later\r\n"), 25000)
	dl := create(laterData, request(receiverLn.Addr().String(), func(r *delivery.AS4Request) {
		r.Destination.CAFile, r.Destination.CASHA256 = cbCARef, secure.Digest(cbCA)
		r.Keys.ReceiverCertificate, r.Keys.ReceiverPin = reference("callback-receiver.der", cbReceiptDER), secure.Digest(cbReceiptDER)
		r.Action, r.ReceiverContract.Receipt = "Later", delivery.AS4ReceiptCallback
	}))
	approve(dl, "Later")
	worked, err = engine.Work(t.Context(), scope, dl.ID)
	if err != nil || worked.State != "ambiguous" || code(worked) != "as4_receipt_pending" {
		t.Fatalf("callback send: %+v %v", worked, err)
	}
	var completed *store.Delivery
	for deadline := time.Now().Add(60 * time.Second); time.Now().Before(deadline); time.Sleep(250 * time.Millisecond) {
		if d, gerr := engine.Status(t.Context(), scope, dl.ID); gerr == nil && d.State == "succeeded" {
			completed = d
			break
		}
	}
	if completed == nil {
		t.Fatal("the posted-back receipt did not complete the delivery")
	}
	rl := receiptOf(completed)
	// The receipt came by callback, not on the connection that showed the
	// certificate, so it records no certificate expiry.
	if rl["sha256"] != secure.Digest(laterData) || len(rl["non_repudiation_references"].([]any)) != 3 || rl["receiver_certificate_not_after"] != nil {
		t.Fatalf("callback receipt: %s", completed.Observation)
	}
	// A receipt posted for a message nobody waits for changes nothing.
	if _, err := engine.AcceptAS4CallbackReceipt(t.Context(), scope, messageOf(dl).MessageID, []byte("<x/>")); !errors.Is(err, delivery.ErrAS4PullReceipt) {
		t.Fatalf("a second receipt for a completed delivery: %v", err)
	}
	t.Logf("callback receipt: %d bytes taken with an empty answer; the signed receipt posted back to the receipt counter completed the delivery", len(laterData))

	// 2. A 20 MiB file. The receipt is lost after Holodeck delivered: the
	// delivery is ambiguous and is never worked again. Reconciliation
	// resends the identical signed message; Holodeck's duplicate detection
	// answers with a receipt and delivers nothing new.
	second := bytes.Repeat([]byte("invoice 2002;net 45;EUR 980.50;"+strings.Repeat("x", 33)+"\n"), (20<<20)/64)
	d2 := create(second, request(proxy.address))
	approve(d2, "Deliver")
	proxy.arm(1, 0)
	worked, err = engine.Work(t.Context(), scope, d2.ID)
	if err != nil || worked.State != "ambiguous" || code(worked) != "as4_receipt_missing" || proxy.tripped.Load() != 1 {
		t.Fatalf("lost receipt: %+v %v tripped=%d", worked, err, proxy.tripped.Load())
	}
	exactlyOnce(d2, second)
	if again, err := engine.Work(t.Context(), scope, d2.ID); !errors.Is(err, store.ErrState) || again != nil {
		t.Fatal("an ambiguous send was worked again", err)
	}
	reconciled, err := engine.Reconcile(t.Context(), scope, d2.ID)
	// The identical resend's receipt came back on its own reply, so it also
	// records the certificate's expiry.
	if err != nil || reconciled.State != "succeeded" || reconciled.Attempts != 1 || receiptOf(reconciled)["reconciled"] != true ||
		receiptOf(reconciled)["receiver_certificate_not_after"] != peer.serverNotAfter {
		t.Fatalf("reconcile by identical resend: %+v %v", reconciled, err)
	}
	exactlyOnce(d2, second)

	// 3. The request is cut after 64 KiB: nginx never forwards a partial
	// request, so Holodeck has nothing. Reconciliation's resend is then the
	// first complete message, delivered once.
	third := bytes.Repeat([]byte("invoice 3003;net 15;EUR 75.00\n"), 20000)
	d3 := create(third, request(proxy.address))
	approve(d3, "Deliver")
	proxy.arm(1, 64<<10)
	if worked, err = engine.Work(t.Context(), scope, d3.ID); err != nil || worked.State != "ambiguous" || code(worked) != "as4_receipt_missing" || proxy.tripped.Load() != 2 {
		t.Fatalf("cut request: %+v %v", worked, err)
	}
	never(d3)
	if reconciled, err = engine.Reconcile(t.Context(), scope, d3.ID); err != nil || reconciled.State != "succeeded" || receiptOf(reconciled)["reconciled"] != true {
		t.Fatalf("reconcile after a cut request: %+v %v", reconciled, err)
	}
	exactlyOnce(d3, third)

	// 4. The operator pinned another receiver certificate. Holodeck
	// delivers and signs its receipt with its own key, which is not the
	// pinned one: the delivery stays ambiguous however often it is
	// reconciled, and Holodeck still holds one copy.
	fourth := []byte("invoice 4004\n")
	d4 := create(fourth, request(peer.address, func(r *delivery.AS4Request) {
		r.Keys.ReceiverCertificate, r.Keys.ReceiverPin = strangerCertRef, secure.Digest(strangerDER)
	}))
	approve(d4, "Deliver")
	if worked, err = engine.Work(t.Context(), scope, d4.ID); err != nil || worked.State != "ambiguous" || code(worked) != "as4_receipt_invalid" {
		t.Fatalf("receipt from an unpinned key: %+v %v", worked, err)
	}
	if reconciled, err = engine.Reconcile(t.Context(), scope, d4.ID); err != nil || reconciled.State != "ambiguous" {
		t.Fatalf("reconcile accepted an unpinned receipt: %+v %v", reconciled, err)
	}
	exactlyOnce(d4, fourth)

	// 5. freightctl signs with a key Holodeck does not know for this
	// sender: Holodeck answers with an ebMS error signal and delivers
	// nothing. A signal is unauthenticated, so the delivery is ambiguous,
	// never failed or succeeded.
	d5 := create([]byte("invoice 5005\n"), request(peer.address, func(r *delivery.AS4Request) {
		r.Keys.SignerKey, r.Keys.SignerCertificate, r.Keys.SignerPin = strangerKeyRef, strangerCertRef, secure.Digest(strangerDER)
	}))
	approve(d5, "Deliver")
	if worked, err = engine.Work(t.Context(), scope, d5.ID); err != nil || worked.State != "ambiguous" || code(worked) != "as4_receiver_error_signal" {
		t.Fatalf("unknown signer: %+v %v", worked, err)
	}
	never(d5)

	// 6. An action the partner agreement does not have: Holodeck finds no
	// P-Mode and answers with an error signal.
	d6 := create([]byte("invoice 6006\n"), request(peer.address, func(r *delivery.AS4Request) { r.Action = "Cancel" }))
	approve(d6, "Cancel")
	if worked, err = engine.Work(t.Context(), scope, d6.ID); err != nil || worked.State != "ambiguous" || code(worked) != "as4_receiver_error_signal" {
		t.Fatalf("unknown action: %+v %v", worked, err)
	}
	never(d6)

	// 7. The signer key and certificate files are both swapped after
	// approval for another matching pair: the pair is self-consistent, so
	// only the approved certificate pin can catch it. Nothing is signed and
	// no connection is opened.
	changedKeyRef, changedRef := reference("changed-sender.p8", senderKey), reference("changed-sender.der", senderDER)
	d7 := create([]byte("invoice 7007\n"), request(proxy.address, func(r *delivery.AS4Request) {
		r.Keys.SignerKey, r.Keys.SignerCertificate = changedKeyRef, changedRef
	}))
	approve(d7, "Deliver")
	if err = os.WriteFile(changedKeyRef, strangerKey, 0o600); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(changedRef, strangerDER, 0o600); err != nil {
		t.Fatal(err)
	}
	proxy.arm(1000, 0)
	if worked, err = engine.Work(t.Context(), scope, d7.ID); err != nil || worked.State != "blocked" || code(worked) != "as4_trust_reference_changed" || proxy.count.Load() != 0 {
		t.Fatalf("changed certificate: %+v %v connections=%d", worked, err, proxy.count.Load())
	}
	never(d7)

	// 8. PostgreSQL itself refuses mixed or weaker definitions and invented
	// receipts on the real rows.
	tx, err := consumer.DB.Begin(t.Context(), scope)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Tx.Rollback(context.Background())
	for _, bad := range []string{
		`jsonb_set(definition,'{schema_version}','11')`,
		`jsonb_set(definition,'{as4,receiver_contract,duplicates}','"none"')`,
		`jsonb_set(definition,'{as4,receiver_contract,payload}','"text-canonicalised"')`,
		`jsonb_set(definition,'{as4,destination,address}','"as4.partner.test:8443"')`,
		`jsonb_set(definition,'{as4,destination,path}','"/a/../as4"')`,
		`jsonb_set(definition,'{as4,keys,signer_key_reference}','"relative/key"')`,
		`jsonb_set(definition,'{as4,keys,signer_key}','"-----BEGIN PRIVATE KEY-----"')`,
		`jsonb_set(definition,'{as4,message,payload_sha256}','"` + secure.Digest([]byte("other")) + `"')`,
		`jsonb_set(definition,'{as4,message,message_id}','"m@partner.test"')`,
		`jsonb_set(definition,'{as4,message,to,party_id}','"urn:freightctl:acme"')`,
		`jsonb_set(definition,'{directory}','"/inbox"')`,
		`definition||'{"workflow_binding":{}}'::jsonb`,
		`definition||'{"smb":{}}'::jsonb`,
	} {
		var valid bool
		if err = tx.Tx.QueryRow(t.Context(), `SELECT freightctl_as4_delivery_definition(`+bad+`) FROM delivery_intents WHERE delivery_id=$1`, d1.ID).Scan(&valid); err != nil || valid {
			t.Fatal("PostgreSQL admitted a mixed or unsafe AS4 definition:", bad, err)
		}
	}
	for _, bad := range []string{
		`jsonb_set(observation,'{business_acceptance}','"accepted"')`,
		`jsonb_set(observation,'{sha256}','"` + secure.Digest([]byte("other")) + `"')`,
		`jsonb_set(observation,'{message_id}','"m-other@freightctl.invalid"')`,
		`jsonb_set(observation,'{receiver_certificate_sha256}','"` + secure.Digest(strangerDER) + `"')`,
		`jsonb_set(observation,'{non_repudiation_references,2,digest}','"` + base64.StdEncoding.EncodeToString(make([]byte, 32)) + `"')`,
		`jsonb_set(observation,'{non_repudiation_references}',(observation->'non_repudiation_references')-2)`,
		`observation-'receipt_sha256'`,
	} {
		var valid bool
		if err = tx.Tx.QueryRow(t.Context(), `SELECT freightctl_as4_receipt(definition,`+bad+`) FROM delivery_intents WHERE delivery_id=$1`, d1.ID).Scan(&valid); err != nil || valid {
			t.Fatal("PostgreSQL admitted an invented AS4 receipt:", bad, err)
		}
	}
	var valid bool
	if err = tx.Tx.QueryRow(t.Context(), `SELECT bool_and(freightctl_as4_receipt(definition,observation)) FROM delivery_intents WHERE delivery_id IN ($1,$2,$3) HAVING count(*)=3`, d1.ID, d2.ID, d3.ID).Scan(&valid); err != nil || !valid {
		t.Fatal("genuine receipts were refused", err)
	}
	tx.Tx.Rollback(t.Context())

	// 9. For the message Holodeck refused, the only path to success is a
	// receipt PostgreSQL accepts, even through the store's journaled write.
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
		m := messageOf(d)
		payload := []byte("invoice 5005\n")
		raw, _ := hex.DecodeString(secure.Digest(payload))
		digest := base64.StdEncoding.EncodeToString(make([]byte, 32))
		claimed := map[string]any{"code": "as4_receipt_verified", "protocol": "as4", "server_name": as4ServerName, "path": as4Path, "message_id": m.MessageID,
			"receipt_message_id": "forged@receiver", "receipt_sha256": secure.Digest([]byte("forged")),
			"non_repudiation_references":  []map[string]string{{"uri": "#freightctl-messaging", "digest": digest}, {"uri": "#freightctl-body", "digest": digest}, {"uri": "cid:" + m.PayloadID, "digest": base64.StdEncoding.EncodeToString(raw)}},
			"receiver_certificate_sha256": secure.Digest(peer.receiverDER), "size_bytes": len(payload), "sha256": secure.Digest(payload), "reconciled": true, "business_acceptance": "unknown"}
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
		"other message":       func(o map[string]any) { o["message_id"] = "m-other@freightctl.invalid" },
		"no references":       func(o map[string]any) { o["non_repudiation_references"] = []any{} },
		"unpinned receiver":   func(o map[string]any) { o["receiver_certificate_sha256"] = secure.Digest(strangerDER) },
	} {
		if err := forge(change); err == nil || !strings.Contains(err.Error(), "AS4 success requires the exact signed receipt") {
			t.Fatalf("forged receipt (%s) was not refused by the receipt guard: %v", name, err)
		}
	}
	if err := forge(func(map[string]any) {}); err != nil {
		t.Fatal("the honest receipt shape was refused:", err)
	}
	t.Logf("stock Holodeck B2B 8.1.1 behind stock nginx TLS 1.3: signed AS4 push with signed NRR receipt for a %d-byte CRLF/LF file delivered as exact octets; 20 MiB message with lost receipt reconciled by identical resend and delivered once (SHA-256 %s); cut request reconciled into the first delivery; receipt from an unpinned key, unknown signer and unknown action left ambiguous; changed certificate blocked before any connection", len(first), secure.Digest(second))
}
