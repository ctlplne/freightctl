//go:build integration && as4peer && (linux || darwin)

package as4recv_test

import (
	"bytes"
	"context"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/as4recv"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
)

const (
	pullTLSImage   = "nginx:1.29-alpine@sha256:5616878291a2eed594aee8db4dade5878cf7edcb475e59193904b198d9b830de"
	pullServerName = "as4.partner.test"
	pullPath       = "/holodeckb2b/as4"
	pullMPC        = "urn:freightctl:mpc:acme"
	// pullUsername and pullPassword are the test-only username token the
	// stock pull role requires on each pull.
	pullUsername = "freightctl-puller"
	pullPassword = "test-only.pull-password_1"
)

// connectionCutter is a TCP relay that can refuse one chosen connection
// (counted from when it was armed), the way a lost link drops a request.
type connectionCutter struct {
	ln     net.Listener
	target string
	cut    atomic.Int64 // connection number to cut, 0 = none
	seen   atomic.Int64
	wg     sync.WaitGroup
}

func (c *connectionCutter) serve() {
	for {
		conn, err := c.ln.Accept()
		if err != nil {
			return
		}
		n := c.seen.Add(1)
		if want := c.cut.Load(); want != 0 && n == want {
			conn.Close()
			continue
		}
		c.wg.Add(1)
		go func() {
			defer c.wg.Done()
			defer conn.Close()
			up, err := net.Dial("tcp", c.target)
			if err != nil {
				return
			}
			defer up.Close()
			done := make(chan struct{}, 2)
			go func() { io.Copy(up, conn); up.(*net.TCPConn).CloseWrite(); done <- struct{}{} }()
			go func() { io.Copy(conn, up); conn.(*net.TCPConn).CloseWrite(); done <- struct{}{} }()
			<-done
			<-done
		}()
	}
}

// arm cuts the nth connection from now on.
func (c *connectionCutter) arm(nth int64) { c.cut.Store(c.seen.Load() + nth) }

func TestAS4PullFromStockHolodeckWithCallbackReceiptsAndReofferedMessages(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Minute)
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
	// A task-owned CA and a TLS certificate for the partner's front door.
	ssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "1", "-subj", "/CN=partner AS4 test CA",
		"-keyout", "pull-ca.key", "-out", "pull-ca.pem")
	ssl("req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-subj", "/CN="+pullServerName, "-keyout", "pull-tls.key", "-out", "pull-tls.csr")
	if err := os.WriteFile(filepath.Join(dir, "pull-tls.ext"), []byte("subjectAltName=DNS:"+pullServerName+"\nextendedKeyUsage=serverAuth\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ssl("x509", "-req", "-in", "pull-tls.csr", "-CA", "pull-ca.pem", "-CAkey", "pull-ca.key", "-CAcreateserial", "-days", "1", "-extfile", "pull-tls.ext", "-out", "pull-tls.pem")
	ssl("x509", "-in", fx.receipt.certPath, "-inform", "DER", "-out", "puller.pem")
	// freightctl's payload decryption identity: Holodeck encrypts to it.
	ssl("req", "-x509", "-newkey", "rsa:3072", "-nodes", "-days", "1", "-subj", "/CN=freightctl-as4-pull-decrypt", "-addext", "keyUsage=critical,keyEncipherment",
		"-addext", "basicConstraints=critical,CA:FALSE", "-keyout", "decrypt.key", "-out", "decrypt.pem")
	ssl("x509", "-in", "decrypt.pem", "-outform", "DER", "-out", "decrypt.der")
	ssl("pkcs8", "-topk8", "-nocrypt", "-in", "decrypt.key", "-outform", "DER", "-out", "decrypt.p8")
	read := func(name string) []byte {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return data
	}

	id := secure.NewID()[:8]
	network, holodeck, frontend := "freightctl-as4p-"+id, "freightctl-as4p-hb-"+id, "freightctl-as4p-tls-"+id
	if out, err := docker(ctx, nil, "network", "create", "--label", "freightctl.purpose=as4-interoperability", network); err != nil {
		t.Fatal(out, err)
	}
	t.Cleanup(func() {
		if t.Failed() {
			hl, _ := docker(context.Background(), nil, "exec", holodeck, "sh", "-c", "grep -E 'ERROR|WARN|Exception|Caused' logs/holodeckb2b.log | tail -60; ls -la data/msg_in data/msg_out")
			t.Log("Holodeck warnings:\n" + hl)
		}
		docker(context.Background(), nil, "rm", "-f", holodeck, frontend)
		docker(context.Background(), nil, "network", "rm", network)
	})
	if out, err := docker(ctx, nil, "run", "-d", "--name", holodeck, "--network", network, "--network-alias", "holodeck",
		"--memory", "768m", "--cpus", "1", "--pids-limit", "512", "--label", "freightctl.purpose=as4-interoperability",
		"-e", "FREIGHTCTL_PEER_ROLE=pull", "-e", "FREIGHTCTL_RECEIPT_PEM="+string(read("puller.pem")), "-e", "FREIGHTCTL_MPC="+pullMPC,
		"-e", "FREIGHTCTL_ENCRYPT_PEM="+string(read("decrypt.pem")),
		"-e", "FREIGHTCTL_PULL_USERNAME="+pullUsername, "-e", "FREIGHTCTL_PULL_PASSWORD="+pullPassword, holodeckPeerImage); err != nil {
		t.Fatal(out, err)
	}
	conf := `worker_processes 1;
events { worker_connections 64; }
http {
  access_log /dev/stdout;
  server {
    listen 8443 ssl;
    server_name ` + pullServerName + `;
    ssl_certificate /etc/nginx/server.pem;
    ssl_certificate_key /etc/nginx/server.key;
    ssl_protocols TLSv1.3;
    client_max_body_size 64m;
    location = ` + pullPath + ` { proxy_pass http://holodeck:8080; proxy_read_timeout 60s; }
    location / { return 404; }
  }
}
`
	if out, err := docker(ctx, nil, "run", "-d", "--name", frontend, "--network", network, "--memory", "64m", "--cpus", "0.5", "--pids-limit", "64",
		"--label", "freightctl.purpose=as4-interoperability", "-p", "127.0.0.1::8443",
		"-e", "NGINX_CONF="+conf, "-e", "SERVER_PEM="+string(read("pull-tls.pem")), "-e", "SERVER_KEY="+string(read("pull-tls.key")), "--entrypoint", "sh", pullTLSImage,
		"-c", `umask 077; printf '%s' "$NGINX_CONF" > /etc/nginx/nginx.conf && printf '%s' "$SERVER_PEM" > /etc/nginx/server.pem && printf '%s' "$SERVER_KEY" > /etc/nginx/server.key && unset SERVER_KEY && exec nginx -g 'daemon off;'`); err != nil {
		t.Fatal(out, err)
	}
	var partnerDER []byte
	deadline := time.Now().Add(120 * time.Second)
	for {
		logs, _ := docker(ctx, nil, "logs", holodeck)
		if partnerDER == nil {
			if begin, end := strings.Index(logs, "freightctl-partner-certificate-begin"), strings.Index(logs, "freightctl-partner-certificate-end"); begin >= 0 && end > begin {
				if block, _ := pem.Decode([]byte(logs[begin:end])); block != nil {
					partnerDER = block.Bytes
				}
			}
		}
		deployed, _ := docker(ctx, nil, "exec", holodeck, "sh", "-c", `grep -c "Successfully deployed P-Mode \[freightctl-pull" logs/holodeckb2b.log 2>/dev/null || true`)
		refused, _ := docker(ctx, nil, "exec", holodeck, "sh", "-c", `grep -c "Could not deploy" logs/holodeckb2b.log 2>/dev/null || true`)
		if partnerDER != nil && strings.TrimSpace(deployed) == "4" {
			break
		}
		if r := strings.TrimSpace(refused); (r != "" && r != "0") || time.Now().After(deadline) {
			hl, _ := docker(ctx, nil, "exec", holodeck, "sh", "-c", "tail -60 logs/holodeckb2b.log")
			t.Fatalf("Holodeck did not deploy its pull P-Modes:\n%s\n%s", logs, hl)
		}
		time.Sleep(time.Second)
	}
	published, err := docker(ctx, nil, "port", frontend, "8443/tcp")
	if err != nil {
		t.Fatal(published, err)
	}
	front := strings.TrimSpace(strings.Split(published, "\n")[0])
	relay, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	cutter := &connectionCutter{ln: relay, target: front}
	go cutter.serve()
	t.Cleanup(func() { relay.Close(); cutter.wg.Wait() })

	partnerPath, caPath := filepath.Join(dir, "holodeck-partner.der"), filepath.Join(dir, "pull-ca-ref.pem")
	if err = os.WriteFile(partnerPath, partnerDER, 0o600); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(caPath, read("pull-ca.pem"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := fx.cfg
	cfg.SenderCert, cfg.SenderPin = partnerPath, secure.Digest(partnerDER)
	// Holodeck also requires a username token on each pull: freightctl
	// sends a one-time digest of the shared password kept in its file.
	passwordPath := filepath.Join(dir, "pull-password")
	if err = os.WriteFile(passwordPath, []byte(pullPassword), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg.Pull = &as4recv.PullConfig{MPC: pullMPC, Destination: secure.AS4Destination{Address: relay.Addr().String(), ServerName: pullServerName,
		Path: pullPath, CAFile: caPath, CASHA256: secure.Digest(read("pull-ca.pem"))}, Username: pullUsername, PasswordReference: passwordPath}
	cfg.DecryptionCert, cfg.DecryptionKey, cfg.DecryptionPin = filepath.Join(dir, "decrypt.der"), filepath.Join(dir, "decrypt.p8"), secure.Digest(read("decrypt.der"))
	handler, err := as4recv.New(ctx, fx.service, fx.writerScope, cfg)
	if err != nil {
		t.Fatal(err)
	}

	submit := func(messageID, pmode string, payload []byte) {
		t.Helper()
		name := strings.NewReplacer("@", "_", ".", "_").Replace(messageID)
		mimeType := "application/octet-stream"
		if strings.HasSuffix(pmode, "-gzip") {
			mimeType = "text/csv"
		}
		if out, err := docker(ctx, payload, "exec", "-i", holodeck, "sh", "-c", "cat > data/payloads/"+name+".bin"); err != nil {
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
		if out, err := docker(ctx, []byte(mmd), "exec", "-i", holodeck, "sh", "-c",
			"cat > data/msg_out/"+name+".tmp && mv data/msg_out/"+name+".tmp data/msg_out/"+name+".mmd"); err != nil {
			t.Fatal(out, err)
		}
	}
	notified := func(messageID, kind string) bool {
		out, _ := docker(ctx, nil, "exec", holodeck, "sh", "-c",
			"grep -l -F '"+messageID+"' data/msg_in/* 2>/dev/null | xargs -r grep -l '"+kind+"' 2>/dev/null")
		return strings.TrimSpace(out) != ""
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
	// pull pulls until the channel answers something other than empty.
	pull := func(h *as4recv.Handler, limit time.Duration) *as4recv.PullResult {
		t.Helper()
		end := time.Now().Add(limit)
		for {
			r, err := h.PullOnce(ctx)
			if err != nil {
				t.Fatalf("pull: %v", err)
			}
			if r.State != "empty" || time.Now().After(end) {
				return r
			}
			time.Sleep(time.Second)
		}
	}
	profile := func(key string) (string, string) {
		t.Helper()
		x, err := fx.db.Begin(ctx, fx.writerScope)
		if err != nil {
			t.Fatal(err)
		}
		defer x.Tx.Rollback(ctx)
		var p, mpc string
		if err = x.Tx.QueryRow(ctx, `SELECT evidence->'binding'->>'profile', coalesce(evidence->'binding'->>'mpc','') FROM as4_inbound_messages WHERE request_key=$1`, key).Scan(&p, &mpc); err != nil {
			t.Fatal(err)
		}
		return p, mpc
	}
	from, to := "urn:partner:sender", "urn:freightctl:acme"

	// 0. Nothing waits on the channel: the signed pull is authorised and
	// answered "empty" (EBMS:0006).
	// Holodeck logs its P-Modes before its listener answers: wait for it.
	var first *as4recv.PullResult
	waitFor("Holodeck to answer pulls", 90*time.Second, func() bool {
		r, err := handler.PullOnce(ctx)
		first = r
		return err == nil
	})
	if first.State != "empty" {
		t.Fatalf("empty channel: %+v", first)
	}
	// The same signed pull with a wrong password, and with no username
	// token at all, is refused by Holodeck.
	wrongPath := filepath.Join(dir, "pull-password-wrong")
	if err = os.WriteFile(wrongPath, []byte(pullPassword+"x"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*as4recv.PullConfig){
		"wrong password":    func(p *as4recv.PullConfig) { p.PasswordReference = wrongPath },
		"no username token": func(p *as4recv.PullConfig) { p.Username, p.PasswordReference = "", "" },
	} {
		c := cfg
		p := *cfg.Pull
		change(&p)
		c.Pull = &p
		h, err := as4recv.New(ctx, fx.service, fx.writerScope, c)
		if err != nil {
			t.Fatal(err)
		}
		if r, err := h.PullOnce(ctx); err != nil || r.State != "error_signal" || len(r.Codes) == 0 {
			t.Fatalf("pull with %s: %+v %v", name, r, err)
		} else {
			t.Logf("pull with %s refused: %v", name, r.Codes)
		}
	}

	// 1. A mixed CRLF/LF CSV waits for the pull: freightctl collects it,
	// stores its exact bytes, and Holodeck accepts the callback receipt.
	var csv bytes.Buffer
	for i := 0; csv.Len() < 1_008_000; i++ {
		sep := "\n"
		if i%3 == 0 {
			sep = "\r\n"
		}
		fmt.Fprintf(&csv, "%08d,invoice,%08d%s", i, i*7, sep)
	}
	one := csv.Bytes()[:1_008_000]
	m1 := "freightctl-pull-1@partner.test"
	submit(m1, "freightctl-pull", one)
	k1 := fx.key(from, to, m1)
	if r := pull(handler, 60*time.Second); r.State != "received" || r.MessageID != m1 || !r.AnswerDelivered || r.ReceiptID == "" {
		t.Fatalf("first pull: %+v", r)
	}
	if m, n := fx.counts(t, k1); m != 1 || n != 1 || !bytes.Equal(fx.stored(t, k1), one) {
		t.Fatalf("first message: %d messages, %d receipts", m, n)
	}
	if p, mpc := profile(k1); p != store.AS4PullProfile || mpc != pullMPC {
		t.Fatalf("record names profile %q and channel %q", p, mpc)
	}
	waitFor("Holodeck to accept the callback receipt", 60*time.Second, func() bool { return notified(m1, "Receipt") })
	if r, err := handler.PullOnce(ctx); err != nil || r.State != "empty" {
		t.Fatalf("a receipted message must not be offered again: %+v %v", r, err)
	}

	// 2. The receipt for an 8 MiB message is lost on the way back (its
	// connection is cut). The message is stored once; Holodeck offers it
	// again after its retry interval; freightctl recognises the resend,
	// keeps nothing new and delivers a second receipt.
	big := bytes.Repeat([]byte("invoice 2002;net 45;EUR 980.50;"+strings.Repeat("x", 33)+"\n"), (8<<20)/64)
	m2 := "freightctl-pull-2@partner.test"
	submit(m2, "freightctl-pull", big)
	k2 := fx.key(from, to, m2)
	waitFor("the second message to be offered", 60*time.Second, func() bool {
		out, _ := docker(ctx, nil, "exec", holodeck, "sh", "-c", "ls data/msg_out/*.mmd 2>/dev/null | wc -l")
		return strings.TrimSpace(out) == "0"
	})
	cutter.arm(2) // the pull is connection 1, the receipt connection 2
	if r := pull(handler, 60*time.Second); r.State != "received" || r.MessageID != m2 || r.AnswerDelivered {
		t.Fatalf("pull with a lost receipt: %+v", r)
	}
	if m, n := fx.counts(t, k2); m != 1 || n != 1 {
		t.Fatalf("lost receipt: %d messages, %d receipts", m, n)
	}
	var again *as4recv.PullResult
	waitFor("Holodeck to offer the unreceipted message again", 90*time.Second, func() bool {
		r, err := handler.PullOnce(ctx)
		if err != nil {
			t.Fatalf("pull: %v", err)
		}
		if r.State != "empty" {
			again = r
			return true
		}
		return false
	})
	if again.State != "duplicate" || again.MessageID != m2 || !again.AnswerDelivered {
		t.Fatalf("re-offered message: %+v", again)
	}
	if m, n := fx.counts(t, k2); m != 1 || n != 2 || !bytes.Equal(fx.stored(t, k2), big) {
		t.Fatalf("after the re-offer: %d messages, %d receipts", m, n)
	}
	waitFor("Holodeck to accept the second receipt", 60*time.Second, func() bool { return notified(m2, "Receipt") })

	// 3. AS4 compression: Holodeck gzips before signing; freightctl stores
	// the unwrapped bytes under the compressed pull profile.
	m3 := "freightctl-pull-3@partner.test"
	submit(m3, "freightctl-pull-gzip", one)
	k3 := fx.key(from, to, m3)
	if r := pull(handler, 60*time.Second); r.State != "received" || r.MessageID != m3 || !r.AnswerDelivered {
		t.Fatalf("compressed pull: %+v", r)
	}
	if p, mpc := profile(k3); p != store.AS4PullGzipProfile || mpc != pullMPC || !bytes.Equal(fx.stored(t, k3), one) {
		t.Fatalf("compressed record: profile %q channel %q", p, mpc)
	}

	// 3b. Signed, then encrypted to freightctl's decryption certificate on
	// the pulled channel: freightctl verifies, decrypts and stores the
	// plaintext under the pull profile with its channel and cipher.
	m3b := "freightctl-pull-3b@partner.test"
	submit(m3b, "freightctl-pull-encrypted", one)
	k3b := fx.key(from, to, m3b)
	if r := pull(handler, 60*time.Second); r.State != "received" || r.MessageID != m3b || !r.AnswerDelivered {
		t.Fatalf("encrypted pull: %+v", r)
	}
	x, err := fx.db.Begin(ctx, fx.writerScope)
	if err != nil {
		t.Fatal(err)
	}
	sealedRecord, err := x.AS4Inbound(ctx, k3b)
	x.Tx.Rollback(ctx)
	if err != nil || sealedRecord.Binding.Profile != store.AS4PullProfile || sealedRecord.Binding.MPC != pullMPC ||
		sealedRecord.Binding.Encryption != "aes128-gcm" || sealedRecord.Binding.DecryptionPin != cfg.DecryptionPin || !bytes.Equal(fx.stored(t, k3b), one) {
		t.Fatalf("encrypted pulled record %+v %v", sealedRecord, err)
	}
	waitFor("Holodeck to accept the encrypted message's receipt", 60*time.Second, func() bool { return notified(m3b, "Receipt") })

	// 4. A message on the channel signed by a key freightctl does not pin
	// is refused (EBMS:0101): nothing is kept and the error goes back.
	m4 := "freightctl-pull-4@partner.test"
	submit(m4, "freightctl-pull-stranger", one)
	k4 := fx.key(from, to, m4)
	// The refusal names no message (its seal failed), so Holodeck cannot
	// match it and answers with its own error; it offers the message again
	// until its retries run out, and each offer is refused the same way.
	r4 := pull(handler, 60*time.Second)
	if r4.State != "refused" || r4.Code != "EBMS:0101" || r4.MessageID != "" {
		t.Fatalf("stranger-signed message: %+v", r4)
	}
	t.Logf("anonymous refusal answered by Holodeck with %v (delivered %v)", r4.Codes, r4.AnswerDelivered)
	if m, _ := fx.counts(t, k4); m != 0 || fx.staged(k4) {
		t.Fatal("a refused message was kept")
	}

	// 5. A pull signed by a key the partner did not authorise for the
	// channel gets nothing; the authorised pull then collects the message.
	m5 := "freightctl-pull-5@partner.test"
	submit(m5, "freightctl-pull", one[:4096])
	k5 := fx.key(from, to, m5)
	waitFor("the fifth message to be offered", 60*time.Second, func() bool {
		out, _ := docker(ctx, nil, "exec", holodeck, "sh", "-c", "ls data/msg_out/*.mmd 2>/dev/null | wc -l")
		return strings.TrimSpace(out) == "0"
	})
	time.Sleep(3 * time.Second)
	other := newIdentity(t, dir, "stranger-puller")
	strangerCfg := cfg
	strangerCfg.ReceiptCert, strangerCfg.ReceiptKey, strangerCfg.ReceiptPin = other.certPath, other.keyPath, other.pin
	stranger, err := as4recv.New(ctx, fx.service, fx.writerScope, strangerCfg)
	if err != nil {
		t.Fatal(err)
	}
	r, err := stranger.PullOnce(ctx)
	if err != nil || r.State == "received" || r.State == "duplicate" {
		t.Fatalf("an unauthorised pull collected something: %+v %v", r, err)
	}
	if m, _ := fx.counts(t, k5); m != 0 {
		t.Fatal("an unauthorised pull stored a message")
	}
	// The refused stranger message may be offered again first; skip those.
	var r5 *as4recv.PullResult
	waitFor("the authorised pull to collect the fifth message", 90*time.Second, func() bool {
		r, err := handler.PullOnce(ctx)
		if err != nil {
			t.Fatalf("pull: %v", err)
		}
		if r.State == "refused" && r.MessageID == "" || r.State == "empty" {
			return false
		}
		r5 = r
		return true
	})
	if r5.State != "received" || r5.MessageID != m5 || !r5.AnswerDelivered || !bytes.Equal(fx.stored(t, k5), one[:4096]) {
		t.Fatalf("authorised pull after the refused one: %+v", r5)
	}
	t.Logf("unauthorised pull answered %q %v", r.State, r.Codes)
}
