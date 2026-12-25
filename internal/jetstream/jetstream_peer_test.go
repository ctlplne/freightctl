//go:build jetstreampeer

package jetstream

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
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/egress/egresstest"
)

// The independent receiver is the stock nats-server image pinned by digest,
// with TLS, per-user subject permissions and JetStream file storage.
const natsImage = "nats@sha256:e4bf19f15fd3218814a4e3c9e0064e1334bd8aa20d5984b9f1a0afd084f8cc00"

type natsPeer struct {
	address  string
	ca       []byte
	password []byte
	admin    []byte
}

func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

func startNATS(t *testing.T) *natsPeer {
	t.Helper()
	dir := t.TempDir()
	if err := secure.DevCertificate(filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")); err != nil {
		t.Fatal(err)
	}
	p := &natsPeer{password: []byte(secure.NewID()), admin: []byte(secure.NewID())}
	conf := fmt.Sprintf(`listen: 0.0.0.0:4222
max_payload: 65536
jetstream { store_dir: "/data", max_memory_store: 8MB, max_file_store: 32MB }
tls { cert_file: "/etc/freightctl-nats/tls.crt", key_file: "/etc/freightctl-nats/tls.key", timeout: 5 }
authorization {
  users = [
    { user: "freightctl", password: %q, permissions: {
        publish: ["files.>", "nostream.>", "$JS.API.STREAM.MSG.GET.FILES"],
        subscribe: ["_INBOX.freightctl.>"] } },
    { user: "operator", password: %q }
  ]
}
`, p.password, p.admin)
	if err := os.WriteFile(filepath.Join(dir, "nats.conf"), []byte(conf), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"tls.crt", "tls.key"} {
		if err := os.Chmod(filepath.Join(dir, f), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	port := freePort(t)
	name := "freightctl-nats-" + secure.NewID()[:8]
	out, err := exec.Command("docker", "run", "-d", "--rm", "--name", name, "--memory", "128m", "--cpus", "0.5", "--read-only",
		"--tmpfs", "/data:rw,size=48m", "-p", fmt.Sprintf("127.0.0.1:%d:4222", port), "-v", dir+":/etc/freightctl-nats:ro",
		natsImage, "--config", "/etc/freightctl-nats/nats.conf").CombinedOutput()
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
	p.ca, err = os.ReadFile(filepath.Join(dir, "tls.crt"))
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; ; i++ {
		c, err := Dial(egresstest.Here(context.Background()), p.destination("operator", p.admin))
		if err == nil {
			// The receiver's operator owns the stream; freightctl never
			// creates or changes streams.
			cfg, _ := json.Marshal(map[string]any{"name": "FILES", "subjects": []string{"files.>"}, "storage": "file", "duplicate_window": int64(2 * time.Minute), "max_msg_size": 60000})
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

func (p *natsPeer) destination(user string, password []byte) Destination {
	return Destination{Address: p.address, ServerName: "127.0.0.1", CAPEM: p.ca, User: user, Password: password}
}

func TestJetStreamPublishAcknowledgesDeduplicatesAndReadsBack(t *testing.T) {
	ctx := egresstest.Here(context.Background())
	p := startNATS(t)

	if _, err := Dial(ctx, p.destination("freightctl", []byte("wrong"))); !errors.Is(err, ErrAuth) {
		t.Fatal("wrong password:", err)
	}
	untrusted := p.destination("freightctl", p.password)
	untrusted.CAPEM = nil
	if _, err := Dial(ctx, untrusted); err == nil {
		t.Fatal("an untrusted server certificate was accepted")
	}
	c, err := Dial(ctx, p.destination("freightctl", p.password))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if c.MaxPayload() != 65536 {
		t.Fatal("max payload", c.MaxPayload())
	}

	payload := bytes.Repeat([]byte("invoice;"), 1000)
	extra := map[string]string{"Freightctl-Sha256": secure.Digest(payload)}
	first, err := c.Publish(ctx, "files.acme.d1", "d1", "FILES", extra, payload)
	if err != nil || first.Stream != "FILES" || first.Sequence != 1 || first.Duplicate {
		t.Fatalf("first publish: %+v %v", first, err)
	}
	// The same message id within the duplicate window is recognized, not
	// stored again: a retried publish after a lost acknowledgment is safe.
	again, err := c.Publish(ctx, "files.acme.d1", "d1", "FILES", extra, payload)
	if err != nil || !again.Duplicate || again.Sequence != 1 {
		t.Fatalf("duplicate publish: %+v %v", again, err)
	}
	stored, err := c.LastBySubject(ctx, "FILES", "files.acme.d1")
	if err != nil || stored.Sequence != 1 || !bytes.Equal(stored.Data, payload) || stored.Headers["Nats-Msg-Id"] != "d1" || stored.Headers["Freightctl-Sha256"] != secure.Digest(payload) {
		t.Fatalf("read back: %+v %v", stored, err)
	}
	if _, err := c.LastBySubject(ctx, "FILES", "files.acme.never"); !errors.Is(err, ErrNotFound) {
		t.Fatal("absent message:", err)
	}
	if _, err := c.Publish(ctx, "nostream.x", "d2", "", nil, []byte("x")); !errors.Is(err, ErrNoResponders) {
		t.Fatal("no stream:", err)
	}
	var ackErr *AckError
	if _, err := c.Publish(ctx, "files.acme.d3", "d3", "OTHER", nil, []byte("x")); !errors.As(err, &ackErr) {
		t.Fatal("wrong expected stream:", err)
	}
	if _, err := c.Publish(ctx, "files.acme.d4", "d4", "FILES", nil, make([]byte, 70000)); !errors.Is(err, ErrTooLarge) {
		t.Fatal("oversized:", err)
	}
	if _, err := c.Publish(ctx, "files.acme.d5", "d5", "FILES", nil, make([]byte, 61000)); !errors.As(err, &ackErr) {
		t.Fatal("over the stream's max message size:", err)
	}
	c2, err := Dial(ctx, p.destination("freightctl", p.password))
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	if _, err := c2.Publish(ctx, "secret.x", "d6", "", nil, []byte("x")); err == nil {
		t.Fatal("a subject outside the user's permissions was accepted")
	}
}
