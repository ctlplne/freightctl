//go:build integration && as4peer && (linux || darwin)

package api

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/as4offer"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/delivery"
	"github.com/ctlplne/freightctl/internal/protectedfs"
	"github.com/ctlplne/freightctl/internal/store"
)

const pullOfferMPC = "urn:freightctl:mpc:outbox"

// pullOfferMPC2 is a second channel the same responder serves.
const pullOfferMPC2 = "urn:freightctl:mpc:outbox-2"

// The test-only username token Holodeck adds to its pulls; the first
// channel requires it, the second relies on the signature alone.
const (
	pullOfferUsername = "holodeck-puller"
	pullOfferPassword = "test-only.offer-password_2"
)

func TestAS4PullOfferCollectedByStockHolodeckWithSignedCallbackReceipts(t *testing.T) {
	if _, err := exec.LookPath("docker"); err != nil {
		t.Fatal("docker is required for the Holodeck peer")
	}
	dir, err := os.MkdirTemp("", "fc-as4o-")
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
	tlsDir := filepath.Join(dir, "tls")
	if err = os.MkdirAll(tlsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	caPEM := s3CA(t, tlsDir, "offer")
	s3OpenSSL(t, tlsDir, "req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", "server.key", "-out", "server.csr", "-subj", "/CN=freightctl.test")
	writeS3File(t, filepath.Join(tlsDir, "server.ext"), "subjectAltName=DNS:freightctl.test\nextendedKeyUsage=serverAuth\n")
	s3OpenSSL(t, tlsDir, "x509", "-req", "-in", "server.csr", "-CA", "offer-ca.pem", "-CAkey", "offer-ca.key", "-CAcreateserial", "-out", "server.pem", "-days", "2", "-extfile", "server.ext")

	id := secure.NewID()[:8]
	network, holodeck := "freightctl-as4o-"+id, "freightctl-as4o-hb-"+id
	if _, err = as4Docker("network", "create", "--label", "freightctl.purpose=as4-interoperability", network); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if t.Failed() {
			if log, err := as4Docker("exec", holodeck, "sh", "-c", "grep -E 'ERROR|WARN|Exception|Caused' logs/holodeckb2b.log | tail -60; ls -la data/msg_in"); err == nil {
				t.Logf("Holodeck log:\n%s", log)
			}
		}
		_, _ = as4Docker("rm", "-f", holodeck)
		_, _ = as4Docker("network", "rm", network)
	})
	host, addHost := "127.0.0.1", "freightctl.test:host-gateway"
	if runtime.GOOS == "linux" {
		gw, err := as4Docker("network", "inspect", "-f", "{{(index .IPAM.Config 0).Gateway}}", network)
		if err != nil {
			t.Fatal(err)
		}
		host = strings.TrimSpace(string(gw))
		addHost = "freightctl.test:" + host
	}
	listener, err := net.Listen("tcp", host+":0")
	if err != nil {
		t.Fatal(err)
	}
	url := fmt.Sprintf("https://freightctl.test:%d%s", listener.Addr().(*net.TCPAddr).Port, as4offer.Path)
	if _, err = as4Docker("run", "-d", "--name", holodeck, "--network", network, "--add-host", addHost, "--memory", "768m", "--cpus", "1", "--pids-limit", "512",
		"--label", "freightctl.purpose=as4-interoperability", "-e", "FREIGHTCTL_PEER_ROLE=puller", "-e", "FREIGHTCTL_SENDER_PEM="+string(senderPEM),
		"-e", "FREIGHTCTL_TLS_CA_PEM="+string(caPEM), "-e", "FREIGHTCTL_OFFER_URL="+url, "-e", "FREIGHTCTL_MPC="+pullOfferMPC, "-e", "FREIGHTCTL_MPC2="+pullOfferMPC2,
		"-e", "FREIGHTCTL_PULL_USERNAME="+pullOfferUsername, "-e", "FREIGHTCTL_PULL_PASSWORD="+pullOfferPassword, as4PeerImage); err != nil {
		t.Fatal(err)
	}
	var partnerDER []byte
	deadline := time.Now().Add(120 * time.Second)
	for partnerDER == nil {
		logs, _ := exec.Command("docker", "logs", holodeck).CombinedOutput()
		if begin, end := bytes.Index(logs, []byte("freightctl-partner-certificate-begin")), bytes.Index(logs, []byte("freightctl-partner-certificate-end")); begin >= 0 && end > begin {
			if block, _ := pem.Decode(logs[begin:end]); block != nil {
				partnerDER = block.Bytes
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("Holodeck printed no certificate:\n%s", logs)
		}
		time.Sleep(time.Second)
	}

	consumer, scope, _, _ := browserAPI(t, 10*time.Minute)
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
	partnerRef := reference("partner.der", partnerDER)
	signerKeyRef, signerCertRef := reference("sender.p8", senderKey), reference("sender.der", senderDER)
	engine := &delivery.Service{Custody: consumer}
	// One responder, two channels, each pulled with the partner's pinned
	// certificate.
	passwordRef := reference("pull-password", []byte(pullOfferPassword))
	handler, err := as4offer.New(engine, scope, as4offer.Config{Schema: 1, Channels: []as4offer.Channel{
		{MPC: pullOfferMPC, PullerCert: partnerRef, PullerPin: secure.Digest(partnerDER), PullerUsername: pullOfferUsername, PullerPassword: passwordRef},
		{MPC: pullOfferMPC2, PullerCert: partnerRef, PullerPin: secure.Digest(partnerDER)}}})
	if err != nil {
		t.Fatal(err)
	}
	// dropReceipts swallows that many receipt callbacks before freightctl
	// sees them: the TCP connection is closed as if the link failed.
	var dropReceipts atomic.Int64
	front := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(io.LimitReader(r.Body, secure.MaxAS4Inbound+1))
		if err != nil {
			http.Error(w, "read", http.StatusBadRequest)
			return
		}
		if kind, _ := secure.AS4SignalKind(body); kind == "receipt" && dropReceipts.Add(-1) >= 0 {
			if conn, _, err := http.NewResponseController(w).Hijack(); err == nil {
				conn.Close()
				return
			}
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		handler.ServeHTTP(w, r)
	})
	server := &http.Server{Handler: front, TLSConfig: secure.TLSConfig(), ReadHeaderTimeout: 5 * time.Second}
	go server.ServeTLS(listener, filepath.Join(tlsDir, "server.pem"), filepath.Join(tlsDir, "server.key"))
	t.Cleanup(func() { server.Close() })

	contract := store.AS4ReceiverContract{Schema: 1, DocumentSHA256: secure.Digest([]byte("stock Holodeck B2B 8.1.1 pulling freightctl's channel over TLS 1.3: signed pull requests, signed receipts by callback, duplicate detection by message id; not enterprise qualification")),
		Receipt: "signed-nrr-response", Duplicates: "duplicate-elimination", Payload: delivery.AS4PayloadExact}
	request := func(payload string) *delivery.AS4Request {
		c := contract
		c.Payload = payload
		return &delivery.AS4Request{
			Pull: &delivery.AS4PullOffer{MPC: pullOfferMPC, PullerCert: partnerRef, PullerPin: secure.Digest(partnerDER)},
			Keys: secure.AS4Keys{SignerKey: signerKeyRef, SignerCertificate: signerCertRef, SignerPin: secure.Digest(senderDER),
				ReceiverCertificate: partnerRef, ReceiverPin: secure.Digest(partnerDER)},
			From: secure.AS4Party{ID: "urn:freightctl:acme", Role: "Sender"}, To: secure.AS4Party{ID: "urn:partner:receiver", Role: "Receiver"},
			Agreement: "urn:agreement:invoices", Service: "Invoices", ServiceType: "urn:services", Action: "Deliver", ConversationID: "invoices-2026-12",
			PayloadMIME: "text/csv", ReceiverContract: c,
		}
	}
	n := 0
	create := func(data []byte, r *delivery.AS4Request) *store.Delivery {
		t.Helper()
		n++
		file, _, err := consumer.Accept(t.Context(), scope, fmt.Sprintf("offer-%d", n), int64(len(data)), secure.Digest(data), bytes.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		created, err := engine.Create(t.Context(), scope, fmt.Sprintf("as4-offer-%d", n), delivery.Request{FileID: file.ID, Filename: fmt.Sprintf("offer-%d.csv", n), AS4: r})
		if err != nil {
			t.Fatal(err)
		}
		d := created.Delivery
		if _, err = engine.Command(t.Context(), scope, d.ID, fmt.Sprintf("as4-offer-queue-%d", n), "approve", d.DefinitionHash, d.Revision); err != nil {
			t.Fatal(err)
		}
		return d
	}
	load := func(id string) *store.Delivery {
		t.Helper()
		tx, err := consumer.DB.Begin(t.Context(), scope)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Tx.Rollback(t.Context())
		d, err := tx.Delivery(t.Context(), id, false)
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	messageID := func(d *store.Delivery) string {
		var def struct {
			AS4 struct {
				Message secure.AS4UserMessage `json:"message"`
			} `json:"as4"`
		}
		if json.Unmarshal(d.Definition, &def) != nil {
			t.Fatal("definition")
		}
		return def.AS4.Message.MessageID
	}
	delivered := func(mid string) [][]byte {
		t.Helper()
		out, err := as4Docker("exec", holodeck, "sh", "-c", `grep -l "<eb3:MessageId>$1</eb3:MessageId>" data/msg_in/*.xml 2>/dev/null || true`, "sh", mid)
		if err != nil {
			t.Fatal(err)
		}
		var got [][]byte
		for _, name := range strings.Fields(string(out)) {
			meta, err := as4Docker("exec", holodeck, "cat", name)
			if err != nil {
				t.Fatal(err)
			}
			m := as4Location.FindSubmatch(meta)
			if m == nil {
				continue
			}
			data, err := as4Docker("exec", holodeck, "cat", "data/msg_in/"+string(m[1]))
			if err != nil {
				t.Fatal(err)
			}
			got = append(got, data)
		}
		return got
	}
	waitFor := func(what string, limit time.Duration, done func() bool) {
		t.Helper()
		end := time.Now().Add(limit)
		for !done() {
			if time.Now().After(end) {
				t.Fatalf("timed out waiting for %s", what)
			}
			time.Sleep(500 * time.Millisecond)
		}
	}
	observed := func(d *store.Delivery) map[string]any {
		var r map[string]any
		if json.Unmarshal(d.Observation, &r) != nil {
			t.Fatalf("observation: %s", d.Observation)
		}
		return r
	}

	// 0. A PullRequest signed by a key freightctl does not pin for this
	// channel is refused (EBMS:0101) before anything is looked up.
	stamp := time.Now().UTC().Format("2006-01-02T15:04:05.000Z")
	forged, err := secure.SignAS4PullRequest("pull-forged@freightctl.invalid", stamp, pullOfferMPC, strangerDER, strangerKey, secure.Digest(strangerDER), nil, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	clientTLS, err := secure.TLSConfigWithRoots(caPEM)
	if err != nil {
		t.Fatal(err)
	}
	clientTLS.ServerName = "freightctl.test"
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: clientTLS, Proxy: nil}}
	answer := func(body []byte) string {
		t.Helper()
		req, _ := http.NewRequest("POST", fmt.Sprintf("https://%s%s", listener.Addr().String(), as4offer.Path), bytes.NewReader(body))
		req.Host = "freightctl.test"
		req.Header.Set("Content-Type", "application/soap+xml; charset=UTF-8")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		return string(raw)
	}
	if got := answer(forged); !strings.Contains(got, `errorCode="EBMS:0101"`) {
		t.Fatalf("a stranger's pull: %s", got)
	}

	// 1. A mixed CRLF/LF CSV offered on the channel: Holodeck pulls it,
	// verifies freightctl's signature, delivers the exact bytes once, and
	// posts its signed receipt, which completes the delivery.
	var csv bytes.Buffer
	for i := 0; csv.Len() < 1_008_000; i++ {
		sep := "\n"
		if i%3 == 0 {
			sep = "\r\n"
		}
		fmt.Fprintf(&csv, "%08d,invoice,%08d%s", i, i*7, sep)
	}
	first := csv.Bytes()[:1_008_000]
	d1 := create(first, request(delivery.AS4PayloadExact))
	worked, err := engine.Work(t.Context(), scope, d1.ID)
	if err != nil || worked.State != "ambiguous" || !bytes.Contains(worked.Observation, []byte(`"as4_pull_offered"`)) {
		t.Fatalf("offer: %+v %v", worked, err)
	}
	// PostgreSQL's reviewed effect for a pull offer equals Go's.
	tx, err := consumer.DB.Begin(t.Context(), scope)
	if err != nil {
		t.Fatal(err)
	}
	var valid bool
	var effect string
	err = tx.Tx.QueryRow(t.Context(), `SELECT freightctl_as4_delivery_definition(definition),freightctl_outbound_dispatch_expected_effect(d,'')::text FROM delivery_intents d WHERE delivery_id=$1`, d1.ID).Scan(&valid, &effect)
	tx.Tx.Rollback(t.Context())
	if err != nil || !valid || !strings.Contains(effect, `"profile": "freightctl-as4-pull-offer-signed-nrr-v1"`) || !strings.Contains(effect, pullOfferMPC) || !strings.Contains(effect, `"address": ""`) {
		t.Fatalf("PostgreSQL pull offer effect: %v %v %s", err, valid, effect)
	}
	waitFor("Holodeck to pull and receipt the first offer", 120*time.Second, func() bool { return load(d1.ID).State == "succeeded" })
	got := delivered(messageID(d1))
	if len(got) != 1 || !bytes.Equal(got[0], first) {
		t.Fatalf("Holodeck delivered %d copies (want exactly one with the accepted bytes)", len(got))
	}
	r := observed(load(d1.ID))
	sum, _ := hex.DecodeString(secure.Digest(first))
	refs, _ := r["non_repudiation_references"].([]any)
	if r["code"] != "as4_receipt_verified" || r["mpc"] != pullOfferMPC || r["reconciled"] != false || r["server_name"] != nil || len(refs) != 3 ||
		refs[2].(map[string]any)["digest"] != base64.StdEncoding.EncodeToString(sum) {
		t.Fatalf("receipt: %v", r)
	}

	// 1b. The second channel on the same responder: Holodeck pulls it with
	// its second P-Mode, and the receipt names that channel.
	other := bytes.Repeat([]byte("invoice 1901;net 30;EUR 77.00\r\n"), 30000)
	second2 := request(delivery.AS4PayloadExact)
	second2.Pull.MPC = pullOfferMPC2
	d1b := create(other, second2)
	if worked, err = engine.Work(t.Context(), scope, d1b.ID); err != nil || worked.State != "ambiguous" {
		t.Fatalf("second channel offer: %+v %v", worked, err)
	}
	waitFor("Holodeck to pull and receipt the second channel's offer", 120*time.Second, func() bool { return load(d1b.ID).State == "succeeded" })
	if got = delivered(messageID(d1b)); len(got) != 1 || !bytes.Equal(got[0], other) {
		t.Fatalf("second channel: Holodeck delivered %d copies", len(got))
	}
	if r = observed(load(d1b.ID)); r["mpc"] != pullOfferMPC2 || r["code"] != "as4_receipt_verified" {
		t.Fatalf("second channel receipt: %v", r)
	}

	// 2. A compressed offer: Holodeck pulls one gzip member, unwraps it
	// and delivers exactly the accepted bytes; the receipt names the member.
	second := bytes.Repeat([]byte("invoice 2501;net 30;EUR 310.00\r\n"), 40000)
	d2 := create(second, request(delivery.AS4PayloadGzip))
	if worked, err = engine.Work(t.Context(), scope, d2.ID); err != nil || worked.State != "ambiguous" {
		t.Fatalf("compressed offer: %+v %v", worked, err)
	}
	waitFor("Holodeck to pull and receipt the compressed offer", 120*time.Second, func() bool { return load(d2.ID).State == "succeeded" })
	if got = delivered(messageID(d2)); len(got) != 1 || !bytes.Equal(got[0], second) {
		t.Fatalf("compressed: Holodeck delivered %d copies", len(got))
	}
	if r = observed(load(d2.ID)); r["compressed_sha256"] == nil || r["mpc"] != pullOfferMPC {
		t.Fatalf("compressed receipt: %v", r)
	}

	// 3. The receipt for an offer is lost on the way in. The delivery stays
	// offered; after the hold freightctl offers the identical message
	// again, Holodeck's duplicate detection keeps one delivered copy, and
	// its second receipt completes the delivery.
	third := bytes.Repeat([]byte("invoice 3003;net 60;EUR 41.00\n"), 20000)
	dropReceipts.Store(1)
	d3 := create(third, request(delivery.AS4PayloadExact))
	if worked, err = engine.Work(t.Context(), scope, d3.ID); err != nil || worked.State != "ambiguous" {
		t.Fatalf("third offer: %+v %v", worked, err)
	}
	waitFor("Holodeck to deliver the third offer", 90*time.Second, func() bool { return len(delivered(messageID(d3))) == 1 })
	time.Sleep(5 * time.Second)
	if s := load(d3.ID).State; s != "ambiguous" || dropReceipts.Load() != 0 {
		t.Fatalf("a lost receipt must leave the delivery offered: %s (drops left %d)", s, dropReceipts.Load())
	}
	waitFor("the re-offer and Holodeck's second receipt", 120*time.Second, func() bool { return load(d3.ID).State == "succeeded" })
	if got = delivered(messageID(d3)); len(got) != 1 || !bytes.Equal(got[0], third) {
		t.Fatalf("re-offered: Holodeck delivered %d copies", len(got))
	}

	// 4. With nothing left on the channel, Holodeck keeps pulling every two
	// seconds; neither receipted delivery is offered or delivered again.
	time.Sleep(6 * time.Second)
	if len(delivered(messageID(d1))) != 1 || len(delivered(messageID(d2))) != 1 || len(delivered(messageID(d3))) != 1 {
		t.Fatal("a receipted offer was delivered again")
	}
}
