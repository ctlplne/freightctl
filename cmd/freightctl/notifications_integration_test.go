//go:build integration && (linux || darwin)

package main

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/notify"
	"github.com/ctlplne/freightctl/internal/store"
)

// An independent receiver: Python's standard library only. It checks the
// HMAC-SHA256 signature and timestamp itself, keeps the notification ids it
// has seen, answers 503 once for "flaky" files and 400 for "refuse" files,
// and writes every accepted body to a JSON-lines file.
const notificationReceiver = `
import hashlib, hmac, http.server, json, ssl, sys, time
cert, key, secret_file, record, port_file = sys.argv[1:6]
secret = open(secret_file, 'rb').read()
seen, flaky = set(), set()
class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def answer(self, code):
        self.send_response(code); self.send_header('Content-Length', '0'); self.end_headers()
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get('Content-Length', '0')))
        sig = dict(p.split('=', 1) for p in self.headers.get('Freightctl-Signature', '').split(',') if '=' in p)
        want = hmac.new(secret, sig.get('t', '').encode() + b'.' + body, hashlib.sha256).hexdigest()
        if self.path != '/hooks/files' or not hmac.compare_digest(want, sig.get('v1', '')) or abs(time.time() - int(sig.get('t', '0'))) > 300:
            return self.answer(401)
        doc = json.loads(body)
        nid = self.headers.get('Freightctl-Notification-Id')
        if nid != doc['notification_id']:
            return self.answer(400)
        if 'refuse' in doc['path']:
            return self.answer(400)
        if 'flaky' in doc['path'] and nid not in flaky:
            flaky.add(nid); return self.answer(503)
        with open(record, 'a') as f:
            f.write(json.dumps({'duplicate': nid in seen, 'body': doc}) + '\n')
        seen.add(nid)
        self.answer(204)
server = http.server.HTTPServer(('127.0.0.1', 0), H)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(cert, key)
server.socket = ctx.wrap_socket(server.socket, server_side=True)
open(port_file, 'w').write(str(server.server_address[1]))
server.serve_forever()
`

func TestFilePublishedNotificationsReachAnIndependentHTTPSReceiver(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Minute)
	defer cancel()
	adminRef, runtimeRef := os.Getenv("FREIGHTCTL_TEST_ADMIN_FILE"), os.Getenv("FREIGHTCTL_TEST_RUNTIME_FILE")
	if adminRef == "" || runtimeRef == "" {
		t.Fatal("task-owned PostgreSQL is required")
	}
	for _, tool := range []string{"openssl", "python3", "ssh-keygen", "sftp"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Fatalf("%s is required", tool)
		}
	}
	dir, err := os.MkdirTemp("", "fc-notify-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	os.Chmod(dir, 0o700)
	path := func(name string) string { return filepath.Join(dir, name) }
	root, _ := filepath.Abs("../..")
	binary := path("freightctl")
	build := exec.CommandContext(ctx, "sh", "scripts/go.sh", "build", "-o", binary, "./cmd/freightctl")
	build.Dir = root
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v %s", err, out)
	}
	run := func(args ...string) []byte {
		t.Helper()
		out, err := exec.CommandContext(ctx, binary, args...).CombinedOutput()
		if err != nil {
			t.Fatalf("%s: %v %s", args[0], err, out)
		}
		return out
	}

	// Two partners; B must never hear about A's files.
	provision := func(name string) store.Scope {
		scope := store.Scope{Tenant: secure.NewID(), Partner: secure.NewID()}
		if err := secure.WriteToken(path(name + ".token")); err != nil {
			t.Fatal(err)
		}
		if err := store.Provision(ctx, adminRef, scope.Tenant, scope.Partner, path(name+".token")); err != nil {
			t.Fatal(err)
		}
		tok, _ := secure.ReadSecret(path(name+".token"), 64)
		scope.TokenHash = secure.Digest(tok.Bytes)
		tok.Close()
		return scope
	}
	a, b := provision("a"), provision("b")
	selectors := func(scope store.Scope, name string) []string {
		return []string{"--tenant", scope.Tenant, "--partner", scope.Partner, "--dsn-file", runtimeRef, "--token-file", path(name + ".token"), "--storage", path("custody")}
	}

	// The receiver's TLS identity, made by stock openssl, and the shared secret.
	os.WriteFile(path("tls.cnf"), []byte("[req]\ndistinguished_name=dn\nx509_extensions=v3\nprompt=no\n[dn]\nCN=notify.test\n[v3]\nsubjectAltName=DNS:notify.test\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n"), 0o600)
	if out, err := exec.CommandContext(ctx, "openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "2",
		"-config", path("tls.cnf"), "-keyout", path("receiver.key"), "-out", path("receiver.pem")).CombinedOutput(); err != nil {
		t.Fatalf("openssl: %v %s", err, out)
	}
	os.Chmod(path("receiver.pem"), 0o644)
	secret := []byte(secure.NewID() + secure.NewID())
	os.WriteFile(path("hook.secret"), secret, 0o600)
	os.WriteFile(path("receiver.py"), []byte(notificationReceiver), 0o600)
	receiver := exec.Command("python3", "-I", path("receiver.py"), path("receiver.pem"), path("receiver.key"), path("hook.secret"), path("received.jsonl"), path("receiver.port"))
	receiverLog, _ := os.Create(path("receiver.log"))
	receiver.Stdout, receiver.Stderr = receiverLog, receiverLog
	if err = receiver.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { receiver.Process.Kill(); receiver.Wait() })
	var receiverPort string
	for i := 0; receiverPort == ""; i++ {
		if p, _ := os.ReadFile(path("receiver.port")); len(p) > 0 {
			receiverPort = string(p)
		} else if i > 100 {
			log, _ := os.ReadFile(path("receiver.log"))
			t.Fatalf("receiver did not start: %s", log)
		} else {
			time.Sleep(100 * time.Millisecond)
		}
	}
	pem, _ := os.ReadFile(path("receiver.pem"))
	endpoint := secure.NotificationEndpoint{Address: "127.0.0.1:" + receiverPort, ServerName: "notify.test", Path: "/hooks/files",
		CAReference: path("receiver.pem"), CASHA256: secure.Digest(pem), SecretReference: path("hook.secret"), SecretSHA256: secure.Digest(secret)}

	// freightctl SFTP with partner A's operator key, enrolled by stock ssh-keygen.
	run("ssh-host-keygen", "--ssh-host-key-file", path("host"))
	if out, err := exec.CommandContext(ctx, "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", path("client")).CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen: %v %s", err, out)
	}
	run("ssh-key-enroll", "--tenant", a.Tenant, "--partner", a.Partner, "--admin-dsn-file", adminRef, "--token-file", path("a.token"), "--ssh-public-file", path("client.pub"))
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	sftpListen := ln.Addr().String()
	ln.Close()
	daemon := exec.Command(binary, "serve-sftp", "--dsn-file", runtimeRef, "--storage", path("custody"), "--listen", sftpListen, "--ssh-host-key-file", path("host"),
		"--max-file-bytes", "1048576", "--max-stored-bytes", "67108864")
	daemonLog, _ := os.Create(path("serve-sftp.log"))
	daemon.Stdout, daemon.Stderr = daemonLog, daemonLog
	if err = daemon.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { daemon.Process.Kill(); daemon.Wait() })
	for i := 0; ; i++ {
		if c, err := net.Dial("tcp", sftpListen); err == nil {
			c.Close()
			break
		} else if i > 100 {
			t.Fatal("serve-sftp did not listen")
		}
		time.Sleep(100 * time.Millisecond)
	}
	hostPub, _ := os.ReadFile(path("host.pub"))
	_, port, _ := strings.Cut(sftpListen, ":")
	os.WriteFile(path("known_hosts"), []byte("[127.0.0.1]:"+port+" "+string(hostPub)), 0o600)
	sftp := func(batch string) {
		t.Helper()
		os.WriteFile(path("batch"), []byte(batch), 0o600)
		out, err := exec.CommandContext(ctx, "sftp", "-q", "-b", path("batch"), "-i", path("client"), "-P", port,
			"-o", "UserKnownHostsFile="+path("known_hosts"), "-o", "StrictHostKeyChecking=yes", "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes",
			a.Tenant+"."+a.Partner+"."+actorOf(t, ctx, runtimeRef, a)+"@127.0.0.1").CombinedOutput()
		if err != nil {
			log, _ := os.ReadFile(path("serve-sftp.log"))
			t.Fatalf("stock sftp: %v %s\n%s", err, out, log)
		}
	}
	sftp("mkdir inbox\nmkdir inbox/sub\nmkdir other\n")

	// Subscriptions: A on /inbox (*.csv, not recursive); B on its whole root.
	subscribe := func(scope store.Scope, name, folder, regex string, recursive bool) store.NotificationSubscription {
		raw, _ := json.Marshal(store.NotificationSubscription{Folder: folder, Recursive: recursive, FilenameRegex: regex, Endpoint: &endpoint})
		os.WriteFile(path(name+"-sub.json"), raw, 0o600)
		var sub store.NotificationSubscription
		if err := json.Unmarshal(run(append([]string{"notification-subscribe", "--request-file", path(name + "-sub.json")}, selectors(scope, name)...)...), &sub); err != nil || sub.State != "active" || sub.Folder != folder {
			t.Fatalf("subscribe %s: %v %+v", name, err, sub)
		}
		return sub
	}
	subA := subscribe(a, "a", "/inbox", `\.csv$`, false)
	subscribe(b, "b", "/", `.*`, true)

	// Files: three that match, three that must not, one refused by the
	// receiver, and one uploaded under a temporary name and renamed.
	contents := map[string]string{"a.csv": "id;amount\n1;10\n", "flaky.csv": "id;amount\n2;20\n", "refuse.csv": "x\n", "notes.txt": "n\n", "b.csv": "b\n", "c.csv": "c\n", "d.csv": "id;amount\n4;40\n"}
	os.Mkdir(path("local"), 0o700)
	for name, body := range contents {
		os.WriteFile(path("local/"+name), []byte(body), 0o600)
	}
	sftp("put " + path("local/a.csv") + " inbox/a.csv\nput " + path("local/flaky.csv") + " inbox/flaky.csv\nput " + path("local/refuse.csv") + " inbox/refuse.csv\n" +
		"put " + path("local/notes.txt") + " inbox/notes.txt\nput " + path("local/b.csv") + " inbox/sub/b.csv\nput " + path("local/c.csv") + " other/c.csv\n" +
		"put " + path("local/d.csv") + " inbox/d.csv.filepart\nrename inbox/d.csv.filepart inbox/d.csv\n")

	worker := exec.Command(binary, append([]string{"notify-worker", "--poll", "1s"}, selectors(a, "a")...)...)
	workerLog, _ := os.Create(path("worker.log"))
	worker.Stdout, worker.Stderr = workerLog, workerLog
	if err = worker.Start(); err != nil {
		t.Fatal(err)
	}
	received := func() map[string]map[string]any {
		out := map[string]map[string]any{}
		f, err := os.Open(path("received.jsonl"))
		if err != nil {
			return out
		}
		defer f.Close()
		s := bufio.NewScanner(f)
		for s.Scan() {
			var line struct {
				Duplicate bool           `json:"duplicate"`
				Body      map[string]any `json:"body"`
			}
			json.Unmarshal(s.Bytes(), &line)
			if line.Duplicate {
				t.Fatalf("receiver saw a notification twice: %s", s.Text())
			}
			out[line.Body["path"].(string)] = line.Body
		}
		return out
	}
	status := func(scope store.Scope, name, id string) store.NotificationStatus {
		var s store.NotificationStatus
		json.Unmarshal(run(append([]string{"notification-status", "--subscription-id", id}, selectors(scope, name)...)...), &s)
		return s
	}
	deadline := time.Now().Add(60 * time.Second)
	for {
		s := status(a, "a", subA.ID)
		if s.Counts["delivered"] == 3 && s.Counts["failed"] == 1 && s.Counts["queued"] == 0 {
			break
		}
		if time.Now().After(deadline) {
			log, _ := os.ReadFile(path("worker.log"))
			t.Fatalf("notifications did not settle: %+v\n%s", s, log)
		}
		time.Sleep(time.Second)
	}
	worker.Process.Signal(os.Interrupt)
	worker.Wait()
	got := received()
	if len(got) != 3 || got["/inbox/a.csv"] == nil || got["/inbox/flaky.csv"] == nil || got["/inbox/d.csv"] == nil {
		t.Fatalf("receiver got %v", got)
	}
	for p, body := range got {
		want := contents[strings.TrimPrefix(p, "/inbox/")]
		if body["type"] != "file.published" || body["tenant_id"] != a.Tenant || body["partner_id"] != a.Partner || body["subscription_id"] != subA.ID ||
			body["sha256"] != secure.Digest([]byte(want)) || int(body["size_bytes"].(float64)) != len(want) {
			t.Fatalf("notification for %s: %v", p, body)
		}
	}
	if got["/inbox/flaky.csv"]["attempt"].(float64) != 2 {
		t.Fatalf("the flaky file should have arrived on its second attempt: %v", got["/inbox/flaky.csv"])
	}
	for _, r := range status(a, "a", subA.ID).Latest {
		if r.Path == "/inbox/refuse.csv" && (r.State != "failed" || r.LastStatus == nil || *r.LastStatus != 400 || r.Attempts != 1) {
			t.Fatalf("refused notification: %+v", r)
		}
	}

	// Partner B's worker has nothing: A's files are invisible to B.
	if out := run(append([]string{"notify-worker", "--once"}, selectors(b, "b")...)...); len(strings.TrimSpace(string(out))) != 0 {
		t.Fatalf("partner B was told about: %s", out)
	}

	// A file replaced before the worker runs: the older notification is
	// superseded, the current one delivered.
	os.WriteFile(path("local/e1.csv"), []byte("first\n"), 0o600)
	os.WriteFile(path("local/e2.csv"), []byte("second\n"), 0o600)
	sftp("put " + path("local/e1.csv") + " inbox/e.csv\nput " + path("local/e2.csv") + " inbox/e.csv\n")
	var states []string
	for _, line := range strings.Split(strings.TrimSpace(string(run(append([]string{"notify-worker", "--once"}, selectors(a, "a")...)...))), "\n") {
		var r notify.Result
		json.Unmarshal([]byte(line), &r)
		states = append(states, r.Path+":"+r.State)
	}
	if strings.Join(states, ",") != "/inbox/e.csv:superseded,/inbox/e.csv:delivered" || received()["/inbox/e.csv"]["sha256"] != secure.Digest([]byte("second\n")) {
		t.Fatalf("replacement: %v %v", states, received()["/inbox/e.csv"])
	}

	// The runtime role cannot invent or settle notifications by hand.
	db, err := store.Open(ctx, runtimeRef)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Pool.Close()
	tx, err := db.Begin(ctx, a)
	if err != nil {
		t.Fatal(err)
	}
	for _, sql := range []string{
		`INSERT INTO notification_outbox(tenant_id,partner_id,subscription_id,path,file_id,publication_event_id,state) SELECT tenant_id,partner_id,subscription_id,path,file_id,publication_event_id,'queued' FROM notification_outbox LIMIT 1`,
		`UPDATE notification_outbox SET state='delivered',last_status=200 WHERE state='failed'`,
		`UPDATE notification_subscriptions SET folder='/other'`,
		`DELETE FROM notification_outbox`,
	} {
		tx.Tx.Exec(ctx, "SAVEPOINT forge")
		if _, err := tx.Tx.Exec(ctx, sql); err == nil {
			t.Fatalf("accepted: %s", sql)
		}
		tx.Tx.Exec(ctx, "ROLLBACK TO SAVEPOINT forge")
	}
	tx.Tx.Rollback(ctx)

	// After revocation nothing new is queued.
	run(append([]string{"notification-revoke", "--subscription-id", subA.ID}, selectors(a, "a")...)...)
	sftp("put " + path("local/a.csv") + " inbox/after.csv\n")
	if s := status(a, "a", subA.ID); s.Subscription.State != "revoked" || s.Counts["queued"] != 0 || len(s.Latest) == 0 || s.Latest[0].Path == "/inbox/after.csv" {
		t.Fatalf("after revocation: %+v", s)
	}
	t.Logf("notified: %d files delivered (one after a 503), one refused with 400, one superseded, none to the other partner, none after revocation", len(received()))
}

func actorOf(t *testing.T, ctx context.Context, runtimeRef string, scope store.Scope) string {
	t.Helper()
	db, err := store.Open(ctx, runtimeRef)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Pool.Close()
	tx, err := db.Begin(ctx, scope)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Tx.Rollback(ctx)
	return tx.Actor
}
