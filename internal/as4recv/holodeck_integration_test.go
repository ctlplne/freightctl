//go:build integration && as4peer && (linux || darwin)

package as4recv_test

import (
	"bytes"
	"context"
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
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/as4recv"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
)

const holodeckPeerImage = "freightctl-as4-peer:holodeck-8.1.1"

// answerDropper sits between Holodeck and freightctl. Normally it passes
// bytes both ways; armed, it lets one request through and then cuts the
// connection as soon as its answer starts, so the sender never sees it.
type answerDropper struct {
	ln     net.Listener
	target string
	drop   atomic.Int32
	cuts   atomic.Int32
}

func (p *answerDropper) serve() {
	for {
		client, err := p.ln.Accept()
		if err != nil {
			return
		}
		go func() {
			defer client.Close()
			server, err := net.Dial("tcp", p.target)
			if err != nil {
				return
			}
			defer server.Close()
			go io.Copy(server, client)
			// Holodeck keeps connections alive, so the cut is decided when
			// answer bytes arrive, not when the connection opens.
			buf := make([]byte, 32<<10)
			for {
				n, err := server.Read(buf)
				if n > 0 {
					if p.drop.Load() > 0 && p.drop.Add(-1) >= 0 {
						p.cuts.Add(1)
						return
					}
					if _, werr := client.Write(buf[:n]); werr != nil {
						return
					}
				}
				if err != nil {
					return
				}
			}
		}()
	}
}

// statusCounter records the answers freightctl gave, by HTTP status.
type statusCounter struct {
	next http.Handler
	mu   sync.Mutex
	seen map[int]int
}

type recordingWriter struct {
	http.ResponseWriter
	status int
}

func (w *recordingWriter) WriteHeader(code int) { w.status = code; w.ResponseWriter.WriteHeader(code) }

func (s *statusCounter) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rw := &recordingWriter{ResponseWriter: w, status: http.StatusOK}
	s.next.ServeHTTP(rw, r)
	s.mu.Lock()
	s.seen[rw.status]++
	s.mu.Unlock()
}

func (s *statusCounter) count(code int) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.seen[code]
}

func docker(ctx context.Context, stdin []byte, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, "docker", args...)
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func TestAS4ReceiveFromStockHolodeckWithSignedReceiptsAndResends(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Minute)
	defer cancel()
	if _, err := exec.LookPath("docker"); err != nil {
		t.Fatal("docker is required for the Holodeck peer")
	}
	fx := newReceiveFixture(t, ctx, 32<<20)
	dir := fx.dir
	ssl := func(args ...string) {
		t.Helper()
		cmd := exec.Command("openssl", args...)
		cmd.Dir = dir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("openssl %v: %v %s", args, err, out)
		}
	}
	// A task-owned CA and a server certificate for freightctl.test, the
	// name Holodeck uses to reach the receiver.
	ssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-noenc", "-days", "1", "-subj", "/CN=freightctl AS4 test CA",
		"-keyout", "tls-ca.key", "-out", "tls-ca.pem")
	ssl("req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-noenc", "-subj", "/CN=freightctl.test", "-keyout", "tls.key", "-out", "tls.csr")
	if err := os.WriteFile(filepath.Join(dir, "tls.ext"), []byte("subjectAltName=DNS:freightctl.test\nextendedKeyUsage=serverAuth\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ssl("x509", "-req", "-in", "tls.csr", "-CA", "tls-ca.pem", "-CAkey", "tls-ca.key", "-CAcreateserial", "-days", "1", "-extfile", "tls.ext", "-out", "tls.pem")
	ssl("x509", "-in", fx.receipt.certPath, "-inform", "DER", "-out", "receipt.pem")
	// freightctl's payload decryption identity: Holodeck encrypts to it.
	ssl("req", "-x509", "-newkey", "rsa:3072", "-noenc", "-days", "1", "-subj", "/CN=freightctl-as4-decrypt", "-addext", "keyUsage=critical,keyEncipherment",
		"-addext", "basicConstraints=critical,CA:FALSE", "-keyout", "decrypt.key", "-out", "decrypt.pem")
	ssl("x509", "-in", "decrypt.pem", "-outform", "DER", "-out", "decrypt.der")
	ssl("pkcs8", "-topk8", "-nocrypt", "-in", "decrypt.key", "-outform", "DER", "-out", "decrypt.p8")
	readText := func(name string) string {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}

	id := secure.NewID()[:8]
	network, container := "freightctl-as4r-"+id, "freightctl-as4r-hb-"+id
	if out, err := docker(ctx, nil, "network", "create", network); err != nil {
		t.Fatal(out, err)
	}
	t.Cleanup(func() {
		if t.Failed() {
			logs, _ := docker(context.Background(), nil, "logs", "--tail", "120", container)
			t.Log("Holodeck log:\n" + logs)
			hl, _ := docker(context.Background(), nil, "exec", container, "sh", "-c", "grep -E 'ERROR|WARN|Exception|Caused' logs/holodeckb2b.log | tail -60")
			t.Log("Holodeck warnings:\n" + hl)
		}
		docker(context.Background(), nil, "rm", "-f", container)
		docker(context.Background(), nil, "network", "rm", network)
	})
	// Holodeck reaches the host-side receiver: Docker Desktop forwards
	// host-gateway to the host's loopback; on Linux the receiver listens
	// on this network's own gateway address only.
	host, addHost := "127.0.0.1", "freightctl.test:host-gateway"
	if runtime.GOOS == "linux" {
		gw, err := docker(ctx, nil, "network", "inspect", "-f", "{{(index .IPAM.Config 0).Gateway}}", network)
		if err != nil {
			t.Fatal(gw, err)
		}
		host = strings.TrimSpace(gw)
		addHost = "freightctl.test:" + host
	}
	backend, err := net.Listen("tcp", host+":0")
	if err != nil {
		t.Fatal(err)
	}
	front, err := net.Listen("tcp", host+":0")
	if err != nil {
		t.Fatal(err)
	}
	proxy := &answerDropper{ln: front, target: backend.Addr().String()}
	go proxy.serve()
	defer front.Close()
	url := fmt.Sprintf("https://freightctl.test:%d%s", front.Addr().(*net.TCPAddr).Port, as4recv.ReceivePath)

	if out, err := docker(ctx, nil, "run", "-d", "--name", container, "--network", network, "--add-host", addHost,
		"--memory", "768m", "--cpus", "1", "--pids-limit", "512",
		"-e", "FREIGHTCTL_PEER_ROLE=sender", "-e", "FREIGHTCTL_RECEIPT_PEM="+readText("receipt.pem"),
		"-e", "FREIGHTCTL_TLS_CA_PEM="+readText("tls-ca.pem"), "-e", "FREIGHTCTL_ENCRYPT_PEM="+readText("decrypt.pem"), "-e", "FREIGHTCTL_SECOND_PARTNER=1",
		"-e", "FREIGHTCTL_RECEIVER_URL="+url, holodeckPeerImage); err != nil {
		t.Fatal(out, err)
	}
	var partnerDER, secondDER []byte
	deadline := time.Now().Add(90 * time.Second)
	for {
		logs, _ := docker(ctx, nil, "logs", container)
		if partnerDER == nil {
			if begin, end := strings.Index(logs, "freightctl-partner-certificate-begin"), strings.Index(logs, "freightctl-partner-certificate-end"); begin >= 0 && end > begin {
				block, _ := pem.Decode([]byte(logs[begin:end]))
				if block != nil {
					partnerDER = block.Bytes
				}
			}
		}
		deployed, _ := docker(ctx, nil, "exec", container, "sh", "-c", `grep -c "Successfully deployed P-Mode \[freightctl-out" logs/holodeckb2b.log 2>/dev/null || true`)
		refused, _ := docker(ctx, nil, "exec", container, "sh", "-c", `grep -c "Could not deploy" logs/holodeckb2b.log 2>/dev/null || true`)
		if secondDER == nil {
			if begin, end := strings.Index(logs, "freightctl-second-certificate-begin"), strings.Index(logs, "freightctl-second-certificate-end"); begin >= 0 && end > begin {
				if block, _ := pem.Decode([]byte(logs[begin:end])); block != nil {
					secondDER = block.Bytes
				}
			}
		}
		if partnerDER != nil && secondDER != nil && strings.TrimSpace(deployed) == "7" {
			break
		}
		if r := strings.TrimSpace(refused); (r != "" && r != "0") || time.Now().After(deadline) {
			hl, _ := docker(ctx, nil, "exec", container, "sh", "-c", "tail -40 logs/holodeckb2b.log")
			t.Fatalf("Holodeck did not deploy its P-Modes:\n%s\n%s", logs, hl)
		}
		time.Sleep(time.Second)
	}
	partnerPath := filepath.Join(dir, "holodeck-partner.der")
	if err = os.WriteFile(partnerPath, partnerDER, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := fx.cfg
	cfg.SenderCert, cfg.SenderPin = partnerPath, secure.Digest(partnerDER)
	decryptDER, err := os.ReadFile(filepath.Join(dir, "decrypt.der"))
	if err != nil {
		t.Fatal(err)
	}
	cfg.DecryptionCert, cfg.DecryptionKey, cfg.DecryptionPin = filepath.Join(dir, "decrypt.der"), filepath.Join(dir, "decrypt.p8"), secure.Digest(decryptDER)
	// Two agreements on this one listener: the partner's, and a second
	// partner party signing with its own key into its own folder.
	secondPath := filepath.Join(dir, "holodeck-second.der")
	if err = os.WriteFile(secondPath, secondDER, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err = fx.service.PathCommand(ctx, fx.writerScope, "mkdir-second", store.PathCommand{Operation: "mkdir", Path: "/second"}); err != nil {
		t.Fatal(err)
	}
	first := as4recv.Agreement{From: cfg.From, To: cfg.To, Agreement: cfg.Agreement, Service: cfg.Service, ServiceType: cfg.ServiceType,
		Action: cfg.Action, Directory: cfg.Directory, SenderCert: cfg.SenderCert, SenderPin: cfg.SenderPin}
	second := first
	second.From.ID, second.Directory, second.SenderCert, second.SenderPin = "urn:partner:second", "/second", secondPath, secure.Digest(secondDER)
	cfg.Agreements = []as4recv.Agreement{first, second}
	cfg.From, cfg.To, cfg.Agreement, cfg.Service, cfg.ServiceType, cfg.Action = secure.AS4Party{}, secure.AS4Party{}, "", "", "", ""
	cfg.Directory, cfg.SenderCert, cfg.SenderPin = "", "", ""
	handler, err := as4recv.New(ctx, fx.service, fx.writerScope, cfg)
	if err != nil {
		t.Fatal(err)
	}
	counter := &statusCounter{next: handler, seen: map[int]int{}}
	server := &http.Server{Handler: counter, TLSConfig: secure.TLSConfig(), ReadHeaderTimeout: 5 * time.Second}
	go server.ServeTLS(backend, filepath.Join(dir, "tls.pem"), filepath.Join(dir, "tls.key"))
	defer server.Close()

	submit := func(messageID, pmode string, payload []byte) {
		t.Helper()
		name := strings.NewReplacer("@", "_", ".", "_").Replace(messageID)
		// When Holodeck compresses, it writes the MimeType part property
		// from the part's mimeType, so the compressed CSV names its type
		// there; otherwise the part stays octet-stream and the property
		// names the type.
		mimeType := "application/octet-stream"
		if strings.HasSuffix(pmode, "-gzip") {
			mimeType = "text/csv"
		}
		if out, err := docker(ctx, payload, "exec", "-i", container, "sh", "-c", "cat > data/payloads/"+name+".bin"); err != nil {
			t.Fatal(out, err)
		}
		mmd := `<?xml version="1.0" encoding="UTF-8"?>
<MessageMetaData xmlns="http://holodeck-b2b.org/schemas/2014/06/mmd">
    <MessageInfo><MessageId>` + messageID + `</MessageId></MessageInfo>
    <CollaborationInfo><AgreementRef pmode="` + pmode + `"/><ConversationId>conversation-` + name + `</ConversationId></CollaborationInfo>
    <PayloadInfo deleteFilesAfterSubmit="false">
        <PartInfo containment="attachment" mimeType="` + mimeType + `" location="/opt/holodeckb2b/data/payloads/` + name + `.bin">
            <PartProperties><Property name="MimeType">text/csv</Property></PartProperties>
        </PartInfo>
    </PayloadInfo>
</MessageMetaData>`
		if out, err := docker(ctx, []byte(mmd), "exec", "-i", container, "sh", "-c",
			"cat > data/msg_out/"+name+".tmp && mv data/msg_out/"+name+".tmp data/msg_out/"+name+".mmd"); err != nil {
			t.Fatal(out, err)
		}
	}
	// notified reports what Holodeck told its back end about a message:
	// a receipt it accepted, or an error.
	notified := func(messageID, kind string) bool {
		out, _ := docker(ctx, nil, "exec", container, "sh", "-c",
			"grep -l -F '"+messageID+"' data/msg_in/* 2>/dev/null | xargs -r grep -l '"+kind+"' 2>/dev/null")
		return strings.TrimSpace(out) != ""
	}
	waitFor := func(what string, limit time.Duration, done func() bool) {
		t.Helper()
		end := time.Now().Add(limit)
		for !done() {
			if time.Now().After(end) {
				listing, _ := docker(ctx, nil, "exec", container, "sh", "-c", "ls -la data/msg_in data/msg_out; cat data/msg_out/*.err* 2>/dev/null | head -40; for f in data/msg_in/mi-e-*; do echo == $f; cat $f; echo; done")
				t.Fatalf("timed out waiting for %s\n%s", what, listing)
			}
			time.Sleep(500 * time.Millisecond)
		}
	}
	from, to := "urn:partner:sender", "urn:freightctl:acme"

	// 1. A mixed CRLF/LF CSV is stored as exact bytes; Holodeck accepts
	// freightctl's signed receipt and does not resend.
	var csv bytes.Buffer
	for i := 0; csv.Len() < 1_008_000; i++ {
		sep := "\n"
		if i%3 == 0 {
			sep = "\r\n"
		}
		fmt.Fprintf(&csv, "%08d,invoice,%08d%s", i, i*7, sep)
	}
	one := csv.Bytes()[:1_008_000]
	m1 := "freightctl-receive-1@partner.test"
	submit(m1, "freightctl-out", one)
	k1 := fx.key(from, to, m1)
	waitFor("the first message", 90*time.Second, func() bool { m, _ := fx.counts(t, k1); return m == 1 })
	waitFor("Holodeck to accept the first receipt", 60*time.Second, func() bool { return notified(m1, "Receipt") })
	if got := fx.stored(t, k1); !bytes.Equal(got, one) {
		t.Fatalf("stored %d bytes, want the exact %d", len(got), len(one))
	}
	time.Sleep(8 * time.Second) // longer than the resend interval
	if m, r := fx.counts(t, k1); m != 1 || r != 1 || notified(m1, "Error") {
		t.Fatalf("first message: %d messages, %d receipts", m, r)
	}

	// 2. The answer to an 8 MiB message is lost on the way back. freightctl
	// already kept it; Holodeck's reception awareness resends the same
	// message, which is answered with a second receipt and stored once.
	big := bytes.Repeat([]byte("0123456789abcdef"), 8<<20/16)
	big[0] = 'x'
	m2 := "freightctl-receive-2@partner.test"
	proxy.drop.Store(1)
	submit(m2, "freightctl-out", big)
	k2 := fx.key(from, to, m2)
	waitFor("the resend to be answered", 120*time.Second, func() bool { _, r := fx.counts(t, k2); return r == 2 })
	waitFor("Holodeck to accept the resend's receipt", 60*time.Second, func() bool { return notified(m2, "Receipt") })
	if m, _ := fx.counts(t, k2); m != 1 || proxy.cuts.Load() != 1 || !bytes.Equal(fx.stored(t, k2), big) {
		t.Fatalf("lost answer: %d messages, %d cuts", m, proxy.cuts.Load())
	}

	// 3. A signer freightctl does not pin, and 4. an action outside the
	// agreement: Holodeck receives an ebMS error and nothing is kept.
	m3, m4 := "freightctl-receive-3@partner.test", "freightctl-receive-4@partner.test"
	submit(m3, "freightctl-out-stranger", []byte("stranger,1\n"))
	submit(m4, "freightctl-out-cancel", []byte("cancel,1\n"))
	// The stranger's error does not name its message: freightctl does not
	// echo an id it could not authenticate. It is the only EBMS:0101 here.
	unauthenticated := func() string {
		out, _ := docker(ctx, nil, "exec", container, "sh", "-c", "grep -l 'EBMS:0101' data/msg_in/* 2>/dev/null | xargs -r cat")
		return out
	}
	waitFor("Holodeck to report both refusals", 60*time.Second, func() bool {
		return notified(m4, "EBMS:0010") && strings.Contains(unauthenticated(), "FailedAuthentication")
	})
	if e := unauthenticated(); strings.Contains(e, "RefToMessageId") || strings.Count(e, "<eb3:Messaging") != 1 {
		t.Fatalf("unauthenticated refusal:\n%s", e)
	}
	for _, m := range []string{m3, m4} {
		if n, _ := fx.counts(t, fx.key(from, to, m)); n != 0 || fx.staged(fx.key(from, to, m)) {
			t.Fatalf("%s was kept after a refusal", m)
		}
	}

	// 5. freightctl cannot sign receipts (its key file no longer matches the
	// pinned certificate): it answers "try later" and commits nothing.
	// Once the key is back, Holodeck's resend is accepted exactly once.
	key, err := os.ReadFile(fx.receipt.keyPath)
	if err != nil {
		t.Fatal(err)
	}
	other := newIdentity(t, dir, "other-receipt-key")
	otherKey, _ := os.ReadFile(other.keyPath)
	if err = os.WriteFile(fx.receipt.keyPath, otherKey, 0o600); err != nil {
		t.Fatal(err)
	}
	m5 := "freightctl-receive-5@partner.test"
	k5 := fx.key(from, to, m5)
	before := counter.count(http.StatusServiceUnavailable)
	submit(m5, "freightctl-out", []byte("late,5\n"))
	waitFor("a refused signing attempt", 60*time.Second, func() bool { return counter.count(http.StatusServiceUnavailable) > before })
	if n, r := fx.counts(t, k5); n != 0 || r != 0 {
		t.Fatalf("an unsigned acceptance committed: %d %d", n, r)
	}
	if err = os.WriteFile(fx.receipt.keyPath, key, 0o600); err != nil {
		t.Fatal(err)
	}
	waitFor("the resend after the key returned", 60*time.Second, func() bool { _, r := fx.counts(t, k5); return r >= 1 })
	waitFor("Holodeck to accept that receipt", 60*time.Second, func() bool { return notified(m5, "Receipt") })
	if n, _ := fx.counts(t, k5); n != 1 || string(fx.stored(t, k5)) != "late,5\n" {
		t.Fatalf("after recovery: %d messages", n)
	}
	// 6. Holodeck's AS4 compression: it gzips a 4 MB CSV and signs the gzip
	// bytes; freightctl checks that signature, unpacks one member within
	// the file limit, keeps the CSV and returns a receipt Holodeck accepts.
	var ledger bytes.Buffer
	for i := 0; ledger.Len() < 4_000_000; i++ {
		fmt.Fprintf(&ledger, "%08d,invoice,EUR,%d.%02d\r\n", i, i%9973, i%100)
	}
	m6 := "freightctl-receive-6@partner.test"
	submit(m6, "freightctl-out-gzip", ledger.Bytes())
	k6 := fx.key(from, to, m6)
	waitFor("the compressed message", 90*time.Second, func() bool { m, _ := fx.counts(t, k6); return m == 1 })
	waitFor("Holodeck to accept the compressed message's receipt", 60*time.Second, func() bool { return notified(m6, "Receipt") })
	if got := fx.stored(t, k6); !bytes.Equal(got, ledger.Bytes()) {
		t.Fatalf("stored %d bytes, want the unpacked %d", len(got), ledger.Len())
	}
	x, err := fx.db.Begin(ctx, fx.writerScope)
	if err != nil {
		t.Fatal(err)
	}
	record, err := x.AS4Inbound(ctx, k6)
	x.Tx.Rollback(ctx)
	if err != nil || record.Binding.Profile != store.AS4ReceiveGzipProfile || record.Binding.Compression != secure.AS4Gzip ||
		record.Binding.PayloadMIME != "text/csv" || record.Binding.StoredSHA256 != secure.Digest(ledger.Bytes()) ||
		record.Binding.PayloadSHA256 == record.Binding.StoredSHA256 || notified(m6, "Error") {
		t.Fatalf("compressed message record %+v %v", record, err)
	}

	// 7. Holodeck encrypts the payload to freightctl's decryption
	// certificate the eDelivery way (signed, then AES-128-GCM with the key
	// under RSA-OAEP): freightctl checks the signature, decrypts, keeps the
	// plaintext and returns a receipt Holodeck accepts.
	var sealed bytes.Buffer
	for i := 0; sealed.Len() < 2_000_000; i++ {
		fmt.Fprintf(&sealed, "%08d,remittance,EUR,%d.%02d\r\n", i, i%7919, i%100)
	}
	m7 := "freightctl-receive-7@partner.test"
	submit(m7, "freightctl-out-encrypted", sealed.Bytes())
	k7 := fx.key(from, to, m7)
	waitFor("the encrypted message", 90*time.Second, func() bool { m, _ := fx.counts(t, k7); return m == 1 })
	waitFor("Holodeck to accept the encrypted message's receipt", 60*time.Second, func() bool { return notified(m7, "Receipt") })
	if got := fx.stored(t, k7); !bytes.Equal(got, sealed.Bytes()) {
		t.Fatalf("stored %d bytes, want the decrypted %d", len(got), sealed.Len())
	}
	x, err = fx.db.Begin(ctx, fx.writerScope)
	if err != nil {
		t.Fatal(err)
	}
	record, err = x.AS4Inbound(ctx, k7)
	x.Tx.Rollback(ctx)
	if err != nil || record.Binding.Profile != store.AS4ReceiveProfile || record.Binding.Encryption != "aes128-gcm" ||
		record.Binding.DecryptionPin != cfg.DecryptionPin || record.Binding.PayloadSHA256 != secure.Digest(sealed.Bytes()) || notified(m7, "Error") {
		t.Fatalf("encrypted message record %+v %v", record, err)
	}
	// 7b. The second agreement: a second partner party, signed with its own
	// key, is checked against its own pinned certificate and lands in its
	// own folder; Holodeck accepts the receipt.
	m9 := "freightctl-receive-9@partner.test"
	secondCSV := []byte("second-partner,invoice,1\r\nsecond-partner,invoice,2\r\n")
	submit(m9, "freightctl-out-second", secondCSV)
	k9 := fx.key("urn:partner:second", to, m9)
	waitFor("the second partner's message", 90*time.Second, func() bool { m, _ := fx.counts(t, k9); return m == 1 })
	waitFor("Holodeck to accept the second partner's receipt", 60*time.Second, func() bool { return notified(m9, "Receipt") })
	x, err = fx.db.Begin(ctx, fx.writerScope)
	if err != nil {
		t.Fatal(err)
	}
	record, err = x.AS4Inbound(ctx, k9)
	x.Tx.Rollback(ctx)
	if err != nil || record.Binding.From != "urn:partner:second" || record.Binding.SenderPin != second.SenderPin ||
		!strings.HasPrefix(record.Binding.Target, "/second/") || !bytes.Equal(fx.stored(t, k9), secondCSV) {
		t.Fatalf("second agreement record %+v %v", record, err)
	}

	// 8. The decryption key no longer belongs to the pinned certificate:
	// nothing can be opened, Holodeck gets EBMS:0102 FailedDecryption and
	// nothing is kept.
	decryptKey, err := os.ReadFile(cfg.DecryptionKey)
	if err != nil {
		t.Fatal(err)
	}
	stray := newIdentity(t, dir, "stray-decrypt-key")
	strayKey, _ := os.ReadFile(stray.keyPath)
	if err = os.WriteFile(cfg.DecryptionKey, strayKey, 0o600); err != nil {
		t.Fatal(err)
	}
	m8 := "freightctl-receive-8@partner.test"
	submit(m8, "freightctl-out-encrypted", []byte("sealed,8\n"))
	waitFor("Holodeck to report the failed decryption", 60*time.Second, func() bool { return notified(m8, "EBMS:0102") })
	if n, _ := fx.counts(t, fx.key(from, to, m8)); n != 0 || fx.staged(fx.key(from, to, m8)) {
		t.Fatal("a payload that could not be decrypted was kept")
	}
	os.WriteFile(cfg.DecryptionKey, decryptKey, 0o600)
	t.Logf("answers by status: %v; cuts %d", counter.seen, proxy.cuts.Load())
}
