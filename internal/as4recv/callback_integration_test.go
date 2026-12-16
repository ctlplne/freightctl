//go:build integration && as4peer && (linux || darwin)

package as4recv_test

import (
	"bytes"
	"context"
	"encoding/pem"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/as4recv"
	secure "github.com/ctlplne/freightctl/internal/crypto"
)

func TestAS4ReceiveFromStockHolodeckWithCallbackReceipts(t *testing.T) {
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
	// One task-owned CA issues both TLS certificates: freightctl.test for
	// our receiver, as4.partner.test for Holodeck's front door.
	ssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "1", "-subj", "/CN=AS4 callback test CA",
		"-keyout", "cb-ca.key", "-out", "cb-ca.pem")
	for _, name := range []string{"freightctl.test", pullServerName} {
		ssl("req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-subj", "/CN="+name, "-keyout", name+".key", "-out", name+".csr")
		if err := os.WriteFile(filepath.Join(dir, name+".ext"), []byte("subjectAltName=DNS:"+name+"\nextendedKeyUsage=serverAuth\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		ssl("x509", "-req", "-in", name+".csr", "-CA", "cb-ca.pem", "-CAkey", "cb-ca.key", "-CAcreateserial", "-days", "1", "-extfile", name+".ext", "-out", name+".pem")
	}
	ssl("x509", "-in", fx.receipt.certPath, "-inform", "DER", "-out", "receipt.pem")
	read := func(name string) []byte {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return data
	}

	id := secure.NewID()[:8]
	network, holodeck, frontend := "freightctl-as4c-"+id, "freightctl-as4c-hb-"+id, "freightctl-as4c-tls-"+id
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
	url := fmt.Sprintf("https://freightctl.test:%d%s", backend.Addr().(*net.TCPAddr).Port, as4recv.ReceivePath)
	if out, err := docker(ctx, nil, "run", "-d", "--name", holodeck, "--network", network, "--network-alias", "holodeck", "--add-host", addHost,
		"--memory", "768m", "--cpus", "1", "--pids-limit", "512", "--label", "freightctl.purpose=as4-interoperability",
		"-e", "FREIGHTCTL_PEER_ROLE=sender", "-e", "FREIGHTCTL_RECEIPT_PEM="+string(read("receipt.pem")),
		"-e", "FREIGHTCTL_TLS_CA_PEM="+string(read("cb-ca.pem")), "-e", "FREIGHTCTL_RECEIVER_URL="+url, holodeckPeerImage); err != nil {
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
    client_max_body_size 1m;
    location = ` + pullPath + ` { proxy_pass http://holodeck:8080; proxy_read_timeout 60s; }
    location / { return 404; }
  }
}
`
	if out, err := docker(ctx, nil, "run", "-d", "--name", frontend, "--network", network, "--memory", "64m", "--cpus", "0.5", "--pids-limit", "64",
		"--label", "freightctl.purpose=as4-interoperability", "-p", "127.0.0.1::8443",
		"-e", "NGINX_CONF="+conf, "-e", "SERVER_PEM="+string(read(pullServerName+".pem")), "-e", "SERVER_KEY="+string(read(pullServerName+".key")), "--entrypoint", "sh", pullTLSImage,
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
		deployed, _ := docker(ctx, nil, "exec", holodeck, "sh", "-c", `grep -c "Successfully deployed P-Mode \[freightctl-out" logs/holodeckb2b.log 2>/dev/null || true`)
		if partnerDER != nil && strings.TrimSpace(deployed) == "5" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("Holodeck did not deploy its P-Modes:\n%s", logs)
		}
		time.Sleep(time.Second)
	}
	published, err := docker(ctx, nil, "port", frontend, "8443/tcp")
	if err != nil {
		t.Fatal(published, err)
	}
	relay, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	cutter := &connectionCutter{ln: relay, target: strings.TrimSpace(strings.Split(published, "\n")[0])}
	go cutter.serve()
	t.Cleanup(func() { relay.Close(); cutter.wg.Wait() })

	partnerPath, caPath := filepath.Join(dir, "holodeck-partner.der"), filepath.Join(dir, "cb-ca-ref.pem")
	if err = os.WriteFile(partnerPath, partnerDER, 0o600); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(caPath, read("cb-ca.pem"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := fx.cfg
	cfg.SenderCert, cfg.SenderPin = partnerPath, secure.Digest(partnerDER)
	cfg.ReceiptCallback = &secure.AS4Destination{Address: relay.Addr().String(), ServerName: pullServerName, Path: pullPath, CAFile: caPath, CASHA256: secure.Digest(read("cb-ca.pem"))}
	handler, err := as4recv.New(ctx, fx.service, fx.writerScope, cfg)
	if err != nil {
		t.Fatal(err)
	}
	counter := &statusCounter{next: handler, seen: map[int]int{}}
	server := &http.Server{Handler: counter, TLSConfig: secure.TLSConfig(), ReadHeaderTimeout: 5 * time.Second}
	go server.ServeTLS(backend, filepath.Join(dir, "freightctl.test.pem"), filepath.Join(dir, "freightctl.test.key"))
	defer server.Close()

	submit := func(messageID string, payload []byte) {
		t.Helper()
		name := strings.NewReplacer("@", "_", ".", "_").Replace(messageID)
		if out, err := docker(ctx, payload, "exec", "-i", holodeck, "sh", "-c", "cat > data/payloads/"+name+".bin"); err != nil {
			t.Fatal(out, err)
		}
		mmd := `<?xml version="1.0" encoding="UTF-8"?>
<MessageMetaData xmlns="http://holodeck-b2b.org/schemas/2014/06/mmd">
    <MessageInfo><MessageId>` + messageID + `</MessageId></MessageInfo>
    <CollaborationInfo><AgreementRef pmode="freightctl-out-callback"/><ConversationId>conversation-` + name + `</ConversationId></CollaborationInfo>
    <PayloadInfo deleteFilesAfterSubmit="false">
        <PartInfo containment="attachment" mimeType="application/octet-stream" location="/opt/holodeckb2b/data/payloads/` + name + `.bin">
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
	from, to := "urn:partner:sender", "urn:freightctl:acme"

	// 1. Holodeck pushes; freightctl stores the exact bytes, answers 202
	// and posts its signed receipt, which Holodeck accepts.
	one := bytes.Repeat([]byte("invoice 7001;net 30;EUR 99.00\r\ninvoice 7002;net 15;EUR 12.50\n"), 12000)
	m1 := "freightctl-callback-1@partner.test"
	submit(m1, one)
	k1 := fx.key(from, to, m1)
	waitFor("the first message", 90*time.Second, func() bool { m, _ := fx.counts(t, k1); return m == 1 })
	waitFor("Holodeck to accept the callback receipt", 60*time.Second, func() bool { return notified(m1, "Receipt") })
	if !bytes.Equal(fx.stored(t, k1), one) || counter.count(http.StatusAccepted) < 1 || counter.count(http.StatusOK) != 0 {
		t.Fatalf("callback acceptance: 202=%d 200=%d", counter.count(http.StatusAccepted), counter.count(http.StatusOK))
	}
	time.Sleep(8 * time.Second) // longer than Holodeck's resend interval
	if m, r := fx.counts(t, k1); m != 1 || r != 1 || notified(m1, "Error") {
		t.Fatalf("a receipted message was resent: %d messages, %d receipts", m, r)
	}

	// 2. The callback carrying the receipt for a second message is cut.
	// The message is stored once; Holodeck resends it after its retry
	// interval; freightctl answers the resend with a second receipt, which
	// arrives.
	two := bytes.Repeat([]byte("invoice 7003;net 45;EUR 7.10\n"), 30000)
	m2 := "freightctl-callback-2@partner.test"
	cutter.arm(1)
	submit(m2, two)
	k2 := fx.key(from, to, m2)
	waitFor("the second message", 90*time.Second, func() bool { m, _ := fx.counts(t, k2); return m == 1 })
	waitFor("Holodeck's resend and the second receipt", 90*time.Second, func() bool { _, r := fx.counts(t, k2); return r == 2 })
	waitFor("Holodeck to accept the second callback receipt", 60*time.Second, func() bool { return notified(m2, "Receipt") })
	if m, _ := fx.counts(t, k2); m != 1 || !bytes.Equal(fx.stored(t, k2), two) {
		t.Fatal("the resent message was stored twice or changed")
	}
}
