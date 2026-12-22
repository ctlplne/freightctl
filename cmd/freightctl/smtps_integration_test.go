//go:build integration

package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/store"
)

// smtpClientScript drives Python's standard smtplib and ssl modules, a stock
// client independent of freightctl. The token arrives on stdin, never argv.
const smtpClientScript = `
import base64, json, smtplib, socket, ssl, sys
mode, host, port, cafile, user = sys.argv[1:6]
port = int(port)
token = sys.stdin.readline().strip()
ctx = ssl.create_default_context(cafile=cafile)
def out(v):
    print(json.dumps(v))
if mode == "send":
    rcpt, path = sys.argv[6], sys.argv[7]
    s = smtplib.SMTP_SSL(host, port, context=ctx, timeout=30)
    s.ehlo("python.partner.example")
    s.login(user, token)
    code, reply = s.mail("sender@partner.example")
    if code == 250:
        code, reply = s.rcpt(rcpt)
    if code == 250:
        try:
            code, reply = s.data(open(path, "rb").read())
        except smtplib.SMTPDataError as e:
            code, reply = e.smtp_code, e.smtp_error
    out({"code": code, "reply": reply.decode()})
    s.quit()
elif mode == "raw":
    steps = json.loads(sys.argv[6])
    raw = socket.create_connection((host, port), timeout=30)
    s = ctx.wrap_socket(raw, server_hostname=host)
    f = s.makefile("rb")
    def replies(n):
        got = []
        for _ in range(n):
            while True:
                line = f.readline().decode()
                got.append(line.rstrip("\r\n"))
                if len(line) < 4 or line[3] != "-":
                    break
        return got
    log = replies(1)
    for text, n in steps:
        if text == "AUTH":
            text = "AUTH PLAIN " + base64.b64encode(("\0" + user + "\0" + token).encode()).decode() + "\r\n"
        s.sendall(text.encode("latin-1"))
        log += replies(n)
    out(log)
elif mode == "capacity":
    n = int(sys.argv[6])
    held, greetings = [], []
    for i in range(n + 1):
        c = ctx.wrap_socket(socket.create_connection((host, port), timeout=30), server_hostname=host)
        greetings.append(c.makefile("rb").readline().decode().rstrip("\r\n"))
        held.append(c)
    out(greetings)
elif mode == "slow":
    # Two messages whose senders stop half way until they are told to go on.
    rcpt, path = sys.argv[6], sys.argv[7]
    body = open(path, "rb").read()
    senders = []
    for i in range(2):
        s = smtplib.SMTP_SSL(host, port, context=ctx, timeout=60)
        s.ehlo("slow%d.partner.example" % i)
        s.login(user, token)
        s.mail("sender@partner.example")
        s.rcpt(rcpt)
        s.putcmd("data")
        s.getreply()
        mine = body.replace(b"slow-message", b"slow-message-%d" % i)
        s.sock.sendall(mine[:len(mine) // 2])
        senders.append((s, mine))
    print("half way", flush=True)
    sys.stdin.readline()
    replies = []
    for s, mine in senders:
        s.sock.sendall(mine[len(mine) // 2:] + b".\r\n")
        replies.append(s.getreply()[0])
        s.quit()
    out(replies)
elif mode == "plain":
    c = socket.create_connection((host, port), timeout=10)
    c.sendall(b"EHLO plain.example\r\n")
    data = b""
    try:
        while len(data) < 4096:
            chunk = c.recv(4096)
            if not chunk:
                break
            data += chunk
    except Exception:
        pass
    out({"greeting": data.startswith(b"220"), "bytes": len(data)})
`

func TestSMTPSMailDropAcceptsStockClientsIntoCustody(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	adminRef, runtimeRef := os.Getenv("FREIGHTCTL_TEST_ADMIN_FILE"), os.Getenv("FREIGHTCTL_TEST_RUNTIME_FILE")
	if adminRef == "" || runtimeRef == "" {
		t.Fatal("real PostgreSQL references required")
	}
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Fatal("stock curl required")
	}
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Fatal("stock python3 required")
	}
	dir := t.TempDir()
	root, _ := filepath.Abs("../..")
	binary := filepath.Join(dir, "freightctl")
	build := exec.CommandContext(ctx, "sh", "scripts/go.sh", "build", "-o", binary, "./cmd/freightctl")
	build.Dir = root
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v %s", err, out)
	}

	// One writer partner, and one credential without write permission.
	scope := store.Scope{Tenant: secure.NewID(), Partner: secure.NewID()}
	tokenFile := filepath.Join(dir, "writer.token")
	if err := secure.WriteToken(tokenFile); err != nil {
		t.Fatal(err)
	}
	if err := store.Provision(ctx, adminRef, scope.Tenant, scope.Partner, tokenFile); err != nil {
		t.Fatal(err)
	}
	reader := store.Scope{Tenant: scope.Tenant, Partner: secure.NewID()}
	readerToken := filepath.Join(dir, "reader.token")
	if err := secure.WriteToken(readerToken); err != nil {
		t.Fatal(err)
	}
	if err := store.ProvisionPolicy(ctx, adminRef, reader.Tenant, reader.Partner, readerToken, []string{"read"}, "/"); err != nil {
		t.Fatal(err)
	}
	token, err := secure.ReadSecret(tokenFile, 64)
	if err != nil {
		t.Fatal(err)
	}
	defer token.Close()
	scope.TokenHash = secure.Digest(token.Bytes)
	db, err := store.Open(ctx, runtimeRef)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Pool.Close()
	storage := filepath.Join(dir, "custody")
	disk, err := custody.Open(storage)
	if err != nil {
		t.Fatal(err)
	}
	defer disk.Close()
	service := &custody.Service{DB: db, Disk: disk, MaxFile: 1 << 20, MaxStored: 64 << 20}
	if _, err := service.PathCommand(ctx, scope, "mail-route-inbound", store.PathCommand{Operation: "mkdir", Path: "/inbound"}); err != nil {
		t.Fatal(err)
	}
	if _, err := service.PathCommand(ctx, scope, "mail-route-folder", store.PathCommand{Operation: "mkdir", Path: "/inbound/mail"}); err != nil {
		t.Fatal(err)
	}

	cert, key := filepath.Join(dir, "smtps.crt"), filepath.Join(dir, "smtps.key")
	if err := secure.DevCertificate(cert, key); err != nil {
		t.Fatal(err)
	}
	config := filepath.Join(dir, "mail.json")
	if err := os.WriteFile(config, []byte(`{"schema_version":1,"domain":"files.example.net","routes":[{"name":"invoices","directory":"/inbound/mail"},{"name":"unready","directory":"/missing"}],"max_message_bytes":2097152,"max_attachments":4,"max_sessions":3}`), 0o600); err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(dir, "smtps.log")
	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer logFile.Close()
	listenerMetrics := filepath.Join(dir, "listener.prom")
	daemon := exec.Command(binary, "serve-smtps", "--dsn-file", runtimeRef, "--storage", storage, "--listen", "127.0.0.1:0",
		"--cert", cert, "--key", key, "--request-file", config, "--max-file-bytes", "1048576", "--max-stored-bytes", "67108864",
		"--metrics-file", listenerMetrics)
	daemon.Stderr = logFile
	stdout, _ := daemon.StdoutPipe()
	if err := daemon.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan error, 1)
	t.Cleanup(func() {
		daemon.Process.Kill()
		<-exited
	})
	lines := bufio.NewScanner(stdout)
	listening := lines.Scan() && strings.Contains(lines.Text(), "listening on")
	// Start the exit waiter before any failure: the cleanup above waits for
	// it, so failing first would leave the test hung instead of failed.
	go func() { io.Copy(io.Discard, stdout); exited <- daemon.Wait() }()
	if !listening {
		t.Fatalf("daemon did not report its listener: %q", lines.Text())
	}
	// The listener has no /metrics of its own: before listening it wrote,
	// for node_exporter's textfile collector, when the certificate SMTP
	// clients see expires.
	notAfter, err := secure.CertificateNotAfter(cert)
	if err != nil {
		t.Fatal(err)
	}
	if text, err := os.ReadFile(listenerMetrics); err != nil ||
		!strings.Contains(string(text), fmt.Sprintf("freightctl_tls_certificate_expiry_timestamp_seconds{listener=\"serve-smtps\"} %d\n", notAfter.Unix())) {
		t.Fatalf("listener certificate textfile: %v %q", err, text)
	}
	fields := strings.Fields(lines.Text())
	address := fields[6]
	host, port, _ := strings.Cut(address, ":")

	script := filepath.Join(dir, "smtp_client.py")
	if err := os.WriteFile(script, []byte(smtpClientScript), 0o600); err != nil {
		t.Fatal(err)
	}
	user := scope.Tenant + "/" + scope.Partner
	pythonRun := func(secret []byte, args ...string) []byte {
		t.Helper()
		cmd := exec.CommandContext(ctx, python, append([]string{"-I", script}, args...)...)
		cmd.Stdin = bytes.NewReader(append(append([]byte{}, secret...), '\n'))
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("python %s: %v %s", args[0], err, out)
		}
		return out
	}
	pythonSend := func(rcpt string, message []byte) (int, string) {
		t.Helper()
		path := filepath.Join(dir, secure.NewID()+".eml")
		if err := os.WriteFile(path, message, 0o600); err != nil {
			t.Fatal(err)
		}
		var r struct {
			Code  int
			Reply string
		}
		if err := json.Unmarshal(pythonRun(token.Bytes, "send", host, port, cert, user, rcpt, path), &r); err != nil {
			t.Fatal(err)
		}
		return r.Code, r.Reply
	}
	netrc := filepath.Join(dir, "netrc")
	writeNetrc := func(secret []byte) {
		t.Helper()
		os.Remove(netrc)
		if err := os.WriteFile(netrc, []byte("machine "+host+" login "+user+" password "+string(secret)+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	curlSend := func(message []byte) error {
		t.Helper()
		path := filepath.Join(dir, secure.NewID()+".eml")
		if err := os.WriteFile(path, message, 0o600); err != nil {
			t.Fatal(err)
		}
		cmd := exec.CommandContext(ctx, curl, "--silent", "--show-error", "--ssl-reqd", "--cacert", cert, "--netrc-file", netrc,
			"--login-options", "AUTH=PLAIN", "--mail-from", "sender@partner.example", "--mail-rcpt", "invoices@files.example.net",
			"--upload-file", path, "smtps://"+address)
		out, err := cmd.CombinedOutput()
		if err != nil {
			text, _ := os.ReadFile(logPath)
			t.Logf("curl: %s\nmail drop log:\n%s", bytes.TrimSpace(out), text)
		}
		return err
	}
	folderOf := func(route, messageID string) string {
		return "/inbound/mail/mail-" + secure.Digest([]byte(route + "\n" + messageID))[:24]
	}
	read := func(virtual string) ([]byte, *store.File) {
		t.Helper()
		f, r, err := service.OpenPathReader(ctx, scope, virtual)
		if err != nil {
			t.Fatalf("read %s: %v", virtual, err)
		}
		defer r.Close()
		b, err := io.ReadAll(io.NewSectionReader(r, 0, f.Size))
		if err != nil {
			t.Fatal(err)
		}
		return b, f
	}
	listing := func(folder string) []string {
		t.Helper()
		page, err := service.ListPath(ctx, scope, folder, "", 100)
		if err != nil {
			t.Fatalf("list %s: %v", folder, err)
		}
		var names []string
		for _, e := range page.Entries {
			names = append(names, filepath.Base(e.Path))
		}
		return names
	}

	// 1. Stock curl: a binary attachment and a CSV whose line starts with a
	// dot (dot-stuffed on the wire) land byte-exact, then the manifest.
	invoice := make([]byte, 300<<10)
	secure.FillRandom(invoice)
	csv := "id,amount\r\n.5,10"
	messageID := "<inv-" + secure.NewID() + "@partner.example>"
	message := buildMail(messageID, attachmentPart("invoices.bin", "application/octet-stream", invoice), plainAttachment("summary.csv", csv))
	writeNetrc(token.Bytes)
	if err := curlSend(message); err != nil {
		t.Fatalf("stock curl send: %v", err)
	}
	folder := folderOf("invoices", messageID)
	if names := listing(folder); strings.Join(names, ",") != "invoices.bin,ready.json,summary.csv" {
		t.Fatalf("message folder: %v", names)
	}
	got, first := read(folder + "/invoices.bin")
	if !bytes.Equal(got, invoice) {
		t.Fatal("binary attachment differs")
	}
	if got, _ := read(folder + "/summary.csv"); string(got) != csv {
		t.Fatalf("csv attachment: %q", got)
	}
	manifest, _ := read(folder + "/ready.json")
	var ready struct {
		Schema int    `json:"schema_version"`
		Batch  string `json:"batch_id"`
		Files  []struct {
			Name   string `json:"name"`
			Size   int64  `json:"size_bytes"`
			SHA256 string `json:"sha256"`
		} `json:"files"`
	}
	if err := json.Unmarshal(manifest, &ready); err != nil || ready.Schema != 1 || "/inbound/mail/"+ready.Batch != folder || len(ready.Files) != 2 ||
		ready.Files[0].Name != "invoices.bin" || ready.Files[0].SHA256 != secure.Digest(invoice) || ready.Files[1].Size != int64(len(csv)) {
		t.Fatalf("manifest: %s", manifest)
	}

	// 2. A resend after a lost reply replays: same revisions, no copies.
	if err := curlSend(message); err != nil {
		t.Fatalf("resend: %v", err)
	}
	if _, again := read(folder + "/invoices.bin"); again.ID != first.ID {
		t.Fatal("resend created a new revision")
	}
	if names := listing(folder); len(names) != 3 {
		t.Fatalf("resend added files: %v", names)
	}

	// 3. Python smtplib: the same Message-ID with different bytes is refused;
	// a new message is accepted and the 250 names its batch.
	changed := buildMail(messageID, attachmentPart("invoices.bin", "application/octet-stream", invoice[:1000]), plainAttachment("summary.csv", csv))
	if code, reply := pythonSend("invoices@files.example.net", changed); code != 554 || !strings.Contains(reply, "different content") {
		t.Fatalf("reused Message-ID: %d %s", code, reply)
	}
	secondID := "<second-" + secure.NewID() + "@partner.example>"
	if code, reply := pythonSend("Invoices@FILES.example.net", buildMail(secondID, plainAttachment("notes.txt", "hello"))); code != 250 ||
		!strings.Contains(reply, "accepted 1 attachment(s) as "+filepath.Base(folderOf("invoices", secondID))) {
		t.Fatalf("python send: %d %s", code, reply)
	}

	// 4. Refusals a sender can act on, each leaving nothing behind.
	if code, _ := pythonSend("payroll@files.example.net", buildMail("<x1@p>", plainAttachment("a.txt", "a"))); code != 550 {
		t.Fatalf("unknown route: %d", code)
	}
	if code, _ := pythonSend("invoices@elsewhere.example", buildMail("<x2@p>", plainAttachment("a.txt", "a"))); code != 550 {
		t.Fatalf("foreign domain: %d", code)
	}
	if code, reply := pythonSend("invoices@files.example.net", []byte("Message-ID: <x3@p>\r\nSubject: hi\r\n\r\nno files\r\n")); code != 550 || !strings.Contains(reply, "no attachment") {
		t.Fatalf("no attachment: %d %s", code, reply)
	}
	if code, _ := pythonSend("invoices@files.example.net", buildMail("<x4@p>", attachmentPart("big.bin", "application/octet-stream", make([]byte, 1100<<10)))); code != 552 {
		t.Fatalf("attachment over custody limit: %d", code)
	}
	if code, reply := pythonSend("unready@files.example.net", buildMail("<x5@p>", plainAttachment("a.txt", "a"))); code != 451 || !strings.Contains(reply, "not ready") {
		t.Fatalf("missing route folder: %d %s", code, reply)
	}
	if names := listing("/inbound/mail"); len(names) != 2 {
		t.Fatalf("refused messages left folders: %v", names)
	}

	// 5. SMTP smuggling: a bare-LF "." inside DATA neither ends the message
	// nor lets a second, hidden transaction through.
	smuggle := `[["EHLO raw.example\r\n",1],["AUTH",1],["MAIL FROM:<a@p>\r\n",1],["RCPT TO:<invoices@files.example.net>\r\n",1],["DATA\r\n",1],` +
		`["Message-ID: <smuggle@p>\r\nContent-Disposition: attachment; filename=a.txt\r\n\r\nx\n.\nMAIL FROM:<b@p>\r\nRCPT TO:<invoices@files.example.net>\r\nDATA\r\n.\r\n",1],["QUIT\r\n",1]]`
	var log []string
	if err := json.Unmarshal(pythonRun(token.Bytes, "raw", host, port, cert, user, smuggle), &log); err != nil {
		t.Fatal(err)
	}
	if len(log) < 3 || !strings.HasPrefix(log[len(log)-2], "550 5.6.0 bare CR or LF") || !strings.HasPrefix(log[len(log)-1], "221") {
		t.Fatalf("smuggling transcript: %q", log)
	}
	if names := listing("/inbound/mail"); len(names) != 2 {
		t.Fatalf("smuggled message stored: %v", names)
	}

	// 6. Sign-in: unknown token and a read-only credential are refused; mail
	// before sign-in is refused; a plaintext client never sees a greeting.
	wrong := make([]byte, 64)
	for i := range wrong {
		wrong[i] = 'a'
	}
	writeNetrc(wrong)
	if err := curlSend(message); err == nil {
		t.Fatal("unknown credential accepted")
	} else if exit, ok := err.(*exec.ExitError); !ok || exit.ExitCode() != 67 {
		t.Fatalf("unknown credential: %v", err)
	}
	readSecret, _ := secure.ReadSecret(readerToken, 64)
	readerUser := reader.Tenant + "/" + reader.Partner
	if err := json.Unmarshal(pythonRun(readSecret.Bytes, "raw", host, port, cert, readerUser, `[["EHLO r\r\n",1],["AUTH",1],["MAIL FROM:<a@p>\r\n",1]]`), &log); err != nil {
		t.Fatal(err)
	}
	readSecret.Close()
	if len(log) < 4 || !strings.HasPrefix(log[len(log)-2], "535 5.7.8") || !strings.HasPrefix(log[len(log)-1], "530 5.7.0") {
		t.Fatalf("read-only credential: %q", log)
	}
	var plain struct {
		Greeting bool
		Bytes    int
	}
	if err := json.Unmarshal(pythonRun(nil, "plain", host, port, cert, user), &plain); err != nil || plain.Greeting {
		t.Fatalf("plaintext client: %+v %v", plain, err)
	}

	// 6b. Two senders stop half way through their messages. A message holds
	// only the memory its bytes need so far, so a third is accepted at once,
	// and the two are accepted too when they go on.
	slowMail := filepath.Join(dir, "slow.eml")
	if err := os.WriteFile(slowMail, buildMail("<slow-message@partner.example>", attachmentPart("slow.csv", "text/csv", bytes.Repeat([]byte("1,2,3\n"), 2000))), 0o600); err != nil {
		t.Fatal(err)
	}
	slow := exec.CommandContext(ctx, python, "-I", script, "slow", host, port, cert, user, "invoices@files.example.net", slowMail)
	goOn, err := slow.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	said, err := slow.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err = slow.Start(); err != nil {
		t.Fatal(err)
	}
	if _, err = goOn.Write(append(append([]byte{}, token.Bytes...), '\n')); err != nil {
		t.Fatal(err)
	}
	slowSays := bufio.NewScanner(said)
	if !slowSays.Scan() || slowSays.Text() != "half way" {
		t.Fatal("the slow senders did not get half way:", slowSays.Text())
	}
	if code, reply := pythonSend("invoices@files.example.net", buildMail("<beside-slow@partner.example>", attachmentPart("beside.csv", "text/csv", []byte("4,5,6\n")))); code != 250 {
		t.Fatalf("a message beside two slow ones: %d %s", code, reply)
	}
	if _, err = goOn.Write([]byte("go on\n")); err != nil {
		t.Fatal(err)
	}
	if !slowSays.Scan() || slowSays.Text() != "[250, 250]" {
		t.Fatal("the slow messages, once complete:", slowSays.Text())
	}
	if err = slow.Wait(); err != nil {
		t.Fatal(err)
	}

	// 7. Capacity: with three sessions open the fourth is told 421.
	var greetings []string
	if err := json.Unmarshal(pythonRun(nil, "capacity", host, port, cert, user, "3"), &greetings); err != nil {
		t.Fatal(err)
	}
	if len(greetings) != 4 || !strings.HasPrefix(greetings[0], "220 files.example.net") || !strings.HasPrefix(greetings[3], "421 4.3.2") {
		t.Fatalf("capacity: %q", greetings)
	}

	// 7b. The certificate is renewed without a restart: the files are
	// replaced and SIGHUP is sent. A new session verifying the new
	// certificate sends mail; curl trusting only the old one is refused
	// (exit 60); the listener's expiry file follows.
	oldCert := filepath.Join(dir, "smtps-old.crt")
	if raw, err := os.ReadFile(cert); err != nil || os.WriteFile(oldCert, raw, 0o600) != nil {
		t.Fatal("keep the old certificate", err)
	}
	renewed, renewedKey := filepath.Join(dir, "smtps-2.crt"), filepath.Join(dir, "smtps-2.key")
	renewedUntil := time.Now().Add(72 * time.Hour)
	if err := secure.DevCertificateValid(renewed, renewedKey, time.Now().Add(-time.Minute), renewedUntil); err != nil {
		t.Fatal(err)
	}
	for from, to := range map[string]string{renewed: cert, renewedKey: key} {
		raw, err := os.ReadFile(from)
		if err != nil || os.WriteFile(to, raw, 0o600) != nil {
			t.Fatal("replace the certificate files", err)
		}
	}
	daemon.Process.Signal(syscall.SIGHUP)
	writeNetrc(token.Bytes)
	reloaded := false
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
		if text, _ := os.ReadFile(logPath); strings.Contains(string(text), `"event":"tls_reloaded"`) {
			reloaded = true
			break
		}
	}
	if !reloaded {
		t.Fatal("serve-smtps did not reload its certificate")
	}
	renewedMessage := buildMail("<renewed-"+secure.NewID()+"@partner.example>", plainAttachment("after-renewal.csv", "id\r\n1"))
	if err := curlSend(renewedMessage); err != nil {
		t.Fatalf("a new session with the renewed certificate: %v", err)
	}
	old := exec.CommandContext(ctx, curl, "--silent", "--show-error", "--ssl-reqd", "--cacert", oldCert, "--netrc-file", netrc,
		"--login-options", "AUTH=PLAIN", "--mail-from", "sender@partner.example", "--mail-rcpt", "invoices@files.example.net", "--upload-file", oldCert, "smtps://"+address)
	if err := old.Run(); err == nil {
		t.Fatal("curl trusting only the old certificate was not refused")
	} else if exit, ok := err.(*exec.ExitError); !ok || exit.ExitCode() != 60 {
		t.Fatalf("curl trusting only the old certificate: %v, want exit 60", err)
	}
	if text, err := os.ReadFile(listenerMetrics); err != nil ||
		!strings.Contains(string(text), fmt.Sprintf("freightctl_tls_certificate_expiry_timestamp_seconds{listener=\"serve-smtps\"} %d\n", renewedUntil.Unix())) {
		t.Fatalf("listener certificate textfile after the renewal: %v %q", err, text)
	}

	// 8. SIGTERM ends the daemon cleanly; the log names outcomes, never secrets.
	daemon.Process.Signal(syscall.SIGTERM)
	select {
	case err := <-exited:
		if err != nil {
			t.Fatalf("daemon exit: %v", err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("daemon did not stop")
	}
	exited <- nil
	text, _ := os.ReadFile(logPath)
	for _, want := range []string{`"event":"mail_accepted"`, `"reason":"message_id_conflict"`, `"reason":"bare_line_ending"`, `"event":"mail_auth_failed"`, `"event":"mail_capacity"`} {
		if !strings.Contains(string(text), want) {
			t.Fatalf("log lacks %s:\n%s", want, text)
		}
	}
	for _, secret := range [][]byte{token.Bytes, []byte(base64.StdEncoding.EncodeToString(token.Bytes))} {
		if bytes.Contains(text, secret) {
			t.Fatal("log contains the credential")
		}
	}
	t.Logf("mail drop log: %d lines", bytes.Count(text, []byte("\n")))
}

func buildMail(messageID string, parts ...string) []byte {
	var b strings.Builder
	b.WriteString("From: Partner <sender@partner.example>\r\nTo: invoices@files.example.net\r\nSubject: files\r\n")
	b.WriteString("Message-ID: " + messageID + "\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"frontier\"\r\n\r\n")
	b.WriteString("--frontier\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nFiles attached.\r\n")
	for _, p := range parts {
		b.WriteString("--frontier\r\n" + p + "\r\n")
	}
	b.WriteString("--frontier--\r\n")
	return []byte(b.String())
}

func attachmentPart(name, contentType string, data []byte) string {
	enc := base64.StdEncoding.EncodeToString(data)
	var lines []string
	for len(enc) > 76 {
		lines = append(lines, enc[:76])
		enc = enc[76:]
	}
	lines = append(lines, enc)
	return "Content-Type: " + contentType + "\r\nContent-Disposition: attachment; filename=\"" + name + "\"\r\nContent-Transfer-Encoding: base64\r\n\r\n" + strings.Join(lines, "\r\n")
}

func plainAttachment(name, body string) string {
	return "Content-Type: text/plain\r\nContent-Disposition: attachment; filename=\"" + name + "\"\r\n\r\n" + body
}
