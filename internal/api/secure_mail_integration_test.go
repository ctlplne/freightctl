//go:build integration && securemailpeer

package api

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/http"
	"net/mail"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/smtpd"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/jackc/pgx/v5/pgconn"
)

// The operator's relay is stock: nginx terminates TLS 1.3 and a small SMTP
// sink written on Python's standard library (socketserver; the old smtpd
// module is gone from Python 3.12) keeps every message it accepts,
// refusing any message for a "nobody" mailbox at the end of its data.
// Between them a plain-text proxy can be armed to swallow the relay's
// reply to the next end of data, so the relay keeps the message and
// freightctl never hears that it did.
const secureRelaySink = `
import json, os, socketserver, sys, threading
port_file, out = sys.argv[1:3]
lock = threading.Lock()
LIMIT = 1 << 20
class SMTP(socketserver.StreamRequestHandler):
    def reply(self, line):
        self.wfile.write((line + "\r\n").encode())
        self.wfile.flush()
    def handle(self):
        self.reply("220 sink ESMTP")
        mailfrom, rcpts = None, []
        while True:
            raw = self.rfile.readline(4096)
            if not raw:
                return
            line = raw.decode("utf-8", "replace").rstrip("\r\n")
            verb = line[:4].upper()
            if verb == "EHLO":
                self.wfile.write(b"250-sink\r\n250-8BITMIME\r\n250 SIZE %d\r\n" % LIMIT)
                self.wfile.flush()
            elif verb == "HELO" or verb == "NOOP":
                self.reply("250 OK")
            elif verb == "RSET":
                mailfrom, rcpts = None, []
                self.reply("250 OK")
            elif line[:10].upper() == "MAIL FROM:":
                mailfrom, rcpts = line[10:].split()[0].strip("<>"), []
                self.reply("250 OK")
            elif line[:8].upper() == "RCPT TO:":
                if mailfrom is None:
                    self.reply("503 need MAIL")
                    continue
                rcpts.append(line[8:].split()[0].strip("<>"))
                self.reply("250 OK")
            elif verb == "DATA":
                if mailfrom is None or not rcpts:
                    self.reply("503 need RCPT")
                    continue
                self.reply("354 end with .")
                data, size = [], 0
                while True:
                    chunk = self.rfile.readline(1 << 16)
                    if not chunk:
                        return
                    if chunk in (b".\r\n", b".\n"):
                        break
                    if chunk.startswith(b"."):
                        chunk = chunk[1:]
                    # Stored with LF line ends, as smtpd kept them.
                    if chunk.endswith(b"\r\n"):
                        chunk = chunk[:-2] + b"\n"
                    size += len(chunk)
                    data.append(chunk)
                if size > LIMIT:
                    self.reply("552 too big")
                elif any(r.startswith("nobody@") for r in rcpts):
                    self.reply("550 5.1.1 mailbox unavailable")
                else:
                    with lock:
                        n = len([f for f in os.listdir(out) if f.endswith(".eml")])
                        path = os.path.join(out, "%04d" % n)
                        with open(path + ".json", "w") as f:
                            json.dump({"from": mailfrom, "to": rcpts}, f)
                        with open(path + ".tmp", "wb") as f:
                            f.write(b"".join(data))
                        os.rename(path + ".tmp", path + ".eml")
                    self.reply("250 OK queued")
                mailfrom, rcpts = None, []
            elif verb == "QUIT":
                self.reply("221 bye")
                return
            else:
                self.reply("502 not implemented")
class Server(socketserver.ThreadingTCPServer):
    daemon_threads = True
s = Server(("127.0.0.1", 0), SMTP)
with open(port_file + ".tmp", "w") as f:
    f.write(str(s.server_address[1]))
os.rename(port_file + ".tmp", port_file)
s.serve_forever()
`

// The sender's mail clients are stock Python: email composes the message
// (UTF-8 subject, a note and attachments) and smtplib sends it over
// implicit TLS with AUTH PLAIN. The token arrives on stdin, never argv.
const secureMailClient = `
import json, smtplib, ssl, sys
from email.message import EmailMessage
mode, host, port, cafile, user, sender, rcpt, msgid, spec = sys.argv[1:10]
spec = json.loads(spec)
m = EmailMessage()
m["From"], m["To"], m["Subject"], m["Message-ID"] = sender, ", ".join(rcpt.split(",")), spec["subject"], msgid
if "html" in spec:
    m.set_content(spec["html"], subtype="html")
else:
    m.set_content(spec["note"])
for a in spec["files"]:
    data = open(a["path"], "rb").read()
    maintype, subtype = a["type"].split("/")
    m.add_attachment(data, maintype=maintype, subtype=subtype, filename=a["name"])
raw = m.as_bytes(policy=m.policy.clone(linesep="\r\n"))
if mode == "write":
    open(spec["out"], "wb").write(raw)
    sys.exit(0)
token = sys.stdin.readline().strip()
s = smtplib.SMTP_SSL(host, int(port), context=ssl.create_default_context(cafile=cafile), timeout=240)
s.ehlo("laptop.corp.example")
s.login(user, token)
try:
    refused = s.sendmail(sender, rcpt.split(","), raw)
    out = {"code": 250, "refused": {k: v[0] for k, v in refused.items()}}
except smtplib.SMTPRecipientsRefused as e:
    code, reply = list(e.recipients.values())[0]
    out = {"code": code, "reply": reply.decode()}
except smtplib.SMTPResponseException as e:
    out = {"code": e.smtp_code, "reply": e.smtp_error.decode()}
print(json.dumps(out))
s.quit()
`

type secureRelay struct {
	spool, address string
	// submission is stock nginx's mail proxy on the same relay: plain SMTP
	// that requires STARTTLS, then AUTH PLAIN checked by the test's
	// auth_http service; plain is the stock smtpd itself, which offers
	// neither.
	submission, plain string
	password          string
	signIns, refusals atomic.Int32
	caPEM             []byte
	// loseAt, when set, makes the next session lose the relay's reply to
	// its loseAt-th end of data.
	loseAt atomic.Int32
	lost   atomic.Int32
}

// loseReplyProxy forwards plain SMTP to the sink. Once armed, after the
// chosen end of data (CRLF.CRLF) in the next session it swallows the sink's
// reply and closes both sides: the sink keeps the message, the 250 never
// arrives.
func (r *secureRelay) loseReplyProxy(t *testing.T, target string) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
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
			var swallow atomic.Bool
			loseAt := r.loseAt.Swap(0)
			wg.Add(2)
			go func() {
				defer wg.Done()
				buf := make([]byte, 32<<10)
				for {
					n, err := server.Read(buf)
					if n > 0 && !swallow.Load() {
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
				var tail []byte
				ends := int32(0)
				for {
					n, err := client.Read(buf)
					if n > 0 {
						tail = append(tail, buf[:n]...)
						if bytes.Contains(tail, []byte("\r\n.\r\n")) {
							ends++
							tail = tail[:0]
						}
						if loseAt > 0 && ends == loseAt && !swallow.Load() {
							swallow.Store(true)
							r.lost.Add(1)
							go func() {
								time.Sleep(1500 * time.Millisecond)
								client.Close()
								server.Close()
							}()
						}
						if len(tail) > 8 {
							tail = tail[len(tail)-8:]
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
	return l.Addr().String()
}

func startSecureRelay(t *testing.T, dir string) *secureRelay {
	t.Helper()
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Fatal("stock Python 3 required")
	}
	nginx, err := exec.LookPath("nginx")
	if err != nil {
		t.Fatal("stock nginx with the mail and stream modules required")
	}
	// Distribution builds (Debian, Ubuntu) ship the mail and stream modules
	// as dynamic modules the test's own configuration must load.
	var modules string
	if v, _ := exec.Command(nginx, "-V").CombinedOutput(); bytes.Contains(v, []byte("--with-mail=dynamic")) || bytes.Contains(v, []byte("--with-stream=dynamic")) {
		for _, m := range []string{"ngx_stream_module.so", "ngx_mail_module.so"} {
			for _, dir := range []string{"/usr/lib/nginx/modules", "/usr/share/nginx/modules"} {
				if _, err := os.Stat(filepath.Join(dir, m)); err == nil {
					modules += "load_module " + filepath.Join(dir, m) + ";\n"
					break
				}
			}
		}
	}
	r := &secureRelay{spool: filepath.Join(dir, "spool")}
	if err := os.Mkdir(r.spool, 0o700); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, "sink.py"), []byte(secureRelaySink), 0o600)
	sink := exec.Command(python, "-I", filepath.Join(dir, "sink.py"), filepath.Join(dir, "sink.port"), r.spool)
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
	proxy := r.loseReplyProxy(t, "127.0.0.1:"+strings.TrimSpace(string(sinkPort)))
	ssl := func(args ...string) {
		t.Helper()
		c := exec.Command("openssl", args...)
		c.Dir = dir
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("openssl %s: %v %s", args[0], err, out)
		}
	}
	ssl("req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-noenc", "-x509", "-sha256", "-days", "1", "-subj", "/CN=freightctl-relay-CA",
		"-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign", "-keyout", "relay-ca.key", "-out", "relay-ca.pem")
	ssl("req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-noenc", "-subj", "/CN=relay.corp.example", "-keyout", "relay.key", "-out", "relay.csr")
	os.WriteFile(filepath.Join(dir, "relay.ext"), []byte("subjectAltName=DNS:relay.corp.example\nextendedKeyUsage=serverAuth\n"), 0o600)
	ssl("x509", "-req", "-in", "relay.csr", "-CA", "relay-ca.pem", "-CAkey", "relay-ca.key", "-days", "1", "-sha256", "-extfile", "relay.ext", "-out", "relay.pem")
	port, submission := secureFreePort(t), secureFreePort(t)
	r.plain = proxy
	r.password = secure.NewID()
	_, upstreamPort, _ := net.SplitHostPort(proxy)
	// nginx asks this service whether a sign-in is good and where to send
	// the session afterwards (the stock mail proxy's auth_http protocol).
	authLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	auth := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Header.Get("Auth-Method") == "plain" && req.Header.Get("Auth-User") == "svc-files@corp.example" && req.Header.Get("Auth-Pass") == r.password {
			r.signIns.Add(1)
			w.Header().Set("Auth-Status", "OK")
			w.Header().Set("Auth-Server", "127.0.0.1")
			w.Header().Set("Auth-Port", upstreamPort)
			return
		}
		r.refusals.Add(1)
		w.Header().Set("Auth-Status", "Invalid login or password")
		w.Header().Set("Auth-Error-Code", "535 5.7.8")
	})}
	go auth.Serve(authLn)
	t.Cleanup(func() { auth.Close() })
	conf := modules + fmt.Sprintf(`daemon off; worker_processes 1; pid %[1]s/nginx.pid; error_log %[1]s/nginx-error.log;
events { worker_connections 64; }
stream { server { listen 127.0.0.1:%[2]d ssl; ssl_protocols TLSv1.3; ssl_certificate %[1]s/relay.pem; ssl_certificate_key %[1]s/relay.key; proxy_pass %[3]s; } }
mail { auth_http %[5]s; xclient off; server { listen 127.0.0.1:%[4]d; protocol smtp; server_name relay.corp.example; smtp_auth plain; starttls only;
  ssl_protocols TLSv1.3; ssl_certificate %[1]s/relay.pem; ssl_certificate_key %[1]s/relay.key; proxy_pass_error_message on; } }
`, dir, port, proxy, submission, authLn.Addr().String())
	os.WriteFile(filepath.Join(dir, "nginx.conf"), []byte(conf), 0o600)
	front := exec.Command(nginx, "-p", dir, "-e", filepath.Join(dir, "nginx-error.log"), "-c", filepath.Join(dir, "nginx.conf"))
	if err := front.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { front.Process.Kill(); front.Wait() })
	r.address = fmt.Sprintf("127.0.0.1:%d", port)
	r.submission = fmt.Sprintf("127.0.0.1:%d", submission)
	for i := 0; ; i++ {
		c, err := net.Dial("tcp", r.address)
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
	r.caPEM, _ = os.ReadFile(filepath.Join(dir, "relay-ca.pem"))
	return r
}

type relayed struct {
	from string
	to   []string
	raw  []byte
}

func (r *secureRelay) messages(t *testing.T) []relayed {
	t.Helper()
	entries, _ := os.ReadDir(r.spool)
	var names []string
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".eml") {
			names = append(names, strings.TrimSuffix(e.Name(), ".eml"))
		}
	}
	sort.Strings(names)
	var out []relayed
	for _, n := range names {
		raw, err := os.ReadFile(filepath.Join(r.spool, n+".eml"))
		if err != nil {
			t.Fatal(err)
		}
		var env struct {
			From string   `json:"from"`
			To   []string `json:"to"`
		}
		b, _ := os.ReadFile(filepath.Join(r.spool, n+".json"))
		json.Unmarshal(b, &env)
		out = append(out, relayed{env.From, env.To, raw})
	}
	return out
}

var (
	secureLinkPattern     = regexp.MustCompile(`https://[^\s/]+/#share=([0-9a-f-]{36})/([0-9a-f-]{36})/([0-9a-f-]{36})/([0-9a-f]{64})`)
	securePasscodePattern = regexp.MustCompile(`(?m)^\d+\. (.+): passcode ([0-9A-Z]{5}-[0-9A-Z]{5}) \(link ([0-9a-f-]{36})\)$`)
)

func decodedMail(t *testing.T, raw []byte) (*mail.Message, string) {
	t.Helper()
	m, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(quotedprintable.NewReader(m.Body))
	if err != nil {
		t.Fatal(err)
	}
	return m, string(body)
}

func TestSecureMailStockClientsSendLinksThroughAStockRelayAndWithdrawThemOnFailure(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	service, scope, token, server := browserAPI(t, 10*time.Minute)
	adminRef := browserAdminReference(t, service)
	dir := filepath.Join(t.TempDir(), "freightctl-secure-mail")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := func(name string) string { return filepath.Join(dir, name) }
	write := func(name string, data []byte) string {
		t.Helper()
		if err := os.WriteFile(path(name), data, 0o600); err != nil {
			t.Fatal(err)
		}
		return path(name)
	}
	actorOf := func(s store.Scope) string {
		t.Helper()
		tx, err := service.DB.Begin(ctx, s)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Tx.Rollback(ctx)
		return tx.Actor
	}
	actor := actorOf(scope)
	// A second credential that may write but not deliver: it can drop mail,
	// but it may not lend files out.
	noDeliver := store.Scope{Tenant: scope.Tenant, Partner: secure.NewID()}
	noDeliverToken := path("no-deliver.token")
	if err := secure.WriteToken(noDeliverToken); err != nil {
		t.Fatal(err)
	}
	if err := store.ProvisionPolicy(ctx, adminRef, noDeliver.Tenant, noDeliver.Partner, noDeliverToken, []string{"read", "write", "list", "manage_paths"}, "/"); err != nil {
		t.Fatal(err)
	}
	ndToken, err := secure.ReadSecret(noDeliverToken, 64)
	if err != nil {
		t.Fatal(err)
	}
	defer ndToken.Close()
	noDeliver.TokenHash = secure.Digest(ndToken.Bytes)
	for _, s := range []store.Scope{scope, noDeliver} {
		for i, folder := range []string{"/outbound", "/outbound/secure-mail"} {
			if _, err := service.PathCommand(ctx, s, fmt.Sprintf("secure-folder-%d", i), store.PathCommand{Operation: "mkdir", Path: folder}); err != nil {
				t.Fatal(err)
			}
		}
	}

	relay := startSecureRelay(t, dir)
	caFile := write("relay-ca-pinned.pem", relay.caPEM)
	closed := fmt.Sprintf("127.0.0.1:%d", secureFreePort(t))
	serve := func(relayAddress string, relayOptions ...map[string]any) string {
		t.Helper()
		relayCfg := map[string]any{"address": relayAddress, "server_name": "relay.corp.example", "ca_reference": caFile, "ca_sha256": secure.Digest(relay.caPEM)}
		for _, o := range relayOptions {
			for k, v := range o {
				relayCfg[k] = v
			}
		}
		cfgJSON, _ := json.Marshal(map[string]any{"schema_version": 1, "domain": "files.corp.example", "routes": []any{map[string]any{"name": "drop", "directory": "/outbound"}},
			"max_message_bytes": 4 << 20, "max_attachments": 4,
			"secure_mail": map[string]any{"folder": "/outbound/secure-mail", "link_base_url": server.URL, "notify_from": "secure-mail@files.corp.example",
				"relay": relayCfg,
				"senders": []any{map[string]any{"address": "alice@corp.example", "tenant_id": scope.Tenant, "partner_id": scope.Partner, "actor_id": actor},
					map[string]any{"address": "dana@corp.example", "tenant_id": noDeliver.Tenant, "partner_id": noDeliver.Partner, "actor_id": actorOf(noDeliver)}},
				"recipient_domains": []any{"partner.example"}, "expires_in_seconds": 3600, "max_downloads": 2}})
		cfg, err := smtpd.ParseConfig(bytes.NewReader(cfgJSON))
		if err != nil {
			t.Fatal(err)
		}
		srv, err := smtpd.New(cfg, service, slog.New(slog.NewJSONHandler(io.Discard, nil)))
		if err != nil {
			t.Fatal(err)
		}
		cert, key := path("drop-"+secure.NewID()[:8]+".crt"), path("drop-"+secure.NewID()[:8]+".key")
		if err = secure.DevCertificate(cert, key); err != nil {
			t.Fatal(err)
		}
		tcp, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		listener, err := secure.NewSMTPSListener(tcp, cert, key)
		if err != nil {
			t.Fatal(err)
		}
		sctx, stop := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- srv.Serve(sctx, listener) }()
		t.Cleanup(func() { stop(); <-done })
		return tcp.Addr().String() + "|" + cert
	}
	good, unavailable := serve(relay.address), serve(closed)

	// The files: a binary attachment and a CSV, from disk.
	binary := make([]byte, 300<<10)
	secure.FillRandom(binary)
	csv := []byte("order,qty\r\n1001,4\r\n1002,9\r\n")
	write("drawing.bin", binary)
	write("orders.csv", csv)
	files := []any{map[string]any{"path": path("drawing.bin"), "name": "drawing.bin", "type": "application/octet-stream"},
		map[string]any{"path": path("orders.csv"), "name": "orders.csv", "type": "text/csv"}}
	write("client.py", []byte(secureMailClient))
	htmlBody := "" // when set, the next send is an HTML-only message
	send := func(listener, user string, tok []byte, from, to, msgID string) map[string]any {
		t.Helper()
		address, cert, _ := strings.Cut(listener, "|")
		host, port, _ := strings.Cut(address, ":")
		fields := map[string]any{"subject": "Q4 drawings — révision 3", "note": "Hi Bob,\nhere are the drawings and the order lines.\nAlice", "files": files}
		if htmlBody != "" {
			fields["html"] = htmlBody
		}
		spec, _ := json.Marshal(fields)
		c := exec.CommandContext(ctx, "python3", "-I", path("client.py"), "send", host, port, cert, user, from, to, msgID, string(spec))
		c.Stdin = bytes.NewReader(append(append([]byte{}, tok...), '\n'))
		out, err := c.CombinedOutput()
		var v map[string]any
		if err != nil || json.Unmarshal(bytes.TrimSpace(out), &v) != nil {
			t.Fatalf("stock smtplib client: %v %s", err, out)
		}
		return v
	}
	alice := scope.Tenant + "/" + scope.Partner
	identity := func(to, msgID string) string {
		return secure.Digest([]byte("secure-mail.v1\n" + actor + "\n" + to + "\n" + msgID))
	}
	attempts := func(to, msgID string) []store.SecureMailAttempt {
		t.Helper()
		a, err := service.DB.SecureMailAttempts(ctx, scope, identity(to, msgID))
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	caServer := write("server-ca.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}))
	// download is the recipient: stock curl, secrets in files, never argv.
	download := func(tenant, partner, share, secret, passcode string) (int, []byte) {
		t.Helper()
		shared := server.URL + "/v1/shared/" + tenant + "/" + partner + "/" + share
		admit := write("admit.json", []byte(`{"secret":"`+secret+`","passcode":"`+passcode+`"}`))
		defer os.Remove(admit)
		out, err := exec.CommandContext(ctx, "curl", "--silent", "--show-error", "--cacert", caServer, "-H", "Content-Type: application/json", "--data-binary", "@"+admit,
			"--write-out", "\n%{http_code}", shared+"/retrievals").Output()
		if err != nil {
			t.Fatalf("curl admission: %v", err)
		}
		cut := strings.LastIndex(string(out), "\n")
		body, code := string(out[:max(cut, 0)]), string(out[cut+1:])
		if code != "200" {
			var status int
			fmt.Sscan(code, &status)
			return status, []byte(body)
		}
		var admitted ShareAdmission
		if json.Unmarshal([]byte(body), &admitted) != nil {
			t.Fatalf("admission: %s", body)
		}
		header := write("secret.header", []byte(shareSecretHeader+": "+secret+"\n"))
		defer os.Remove(header)
		saved := path("saved-" + secure.NewID()[:8])
		if out, err := exec.CommandContext(ctx, "curl", "--silent", "--show-error", "--fail", "--cacert", caServer, "-H", "@"+header, "--output", saved, server.URL+admitted.Download).CombinedOutput(); err != nil {
			t.Fatalf("curl download: %v %s", err, out)
		}
		data, _ := os.ReadFile(saved)
		return 200, data
	}
	type link struct{ tenant, partner, share, secret string }
	linksIn := func(body string) []link {
		var out []link
		for _, m := range secureLinkPattern.FindAllStringSubmatch(body, -1) {
			out = append(out, link{m[1], m[2], m[3], m[4]})
		}
		return out
	}
	passcodesIn := func(body string) map[string]string {
		out := map[string]string{}
		for _, m := range securePasscodePattern.FindAllStringSubmatch(body, -1) {
			out[m[3]] = m[2]
		}
		return out
	}

	// 1. Alice sends two files to Bob from stock Python. 250 only after the
	// relay took the passcode receipt (to Alice) and the notification (to Bob).
	msg1 := "<q4-drawings-1@corp.example>"
	if v := send(good, alice, token.Bytes, "alice@corp.example", "bob@partner.example", msg1); v["code"] != float64(250) {
		t.Fatalf("secure mail refused: %v", v)
	}
	got := relay.messages(t)
	if len(got) != 2 || got[0].to[0] != "alice@corp.example" || got[1].to[0] != "bob@partner.example" || got[1].from != "secure-mail@files.corp.example" {
		t.Fatalf("relay holds %d messages: %+v", len(got), got)
	}
	notice, noticeBody := decodedMail(t, got[1].raw)
	_, receiptBody := decodedMail(t, got[0].raw)
	links, passcodes := linksIn(noticeBody), passcodesIn(receiptBody)
	if len(links) != 2 || len(passcodes) != 2 || notice.Header.Get("Reply-To") != "alice@corp.example" || len(got[1].raw) > 8<<10 ||
		!strings.Contains(noticeBody, "> here are the drawings and the order lines.") {
		t.Fatalf("notification %d links, receipt %d passcodes, %d bytes:\n%s", len(links), len(passcodes), len(got[1].raw), noticeBody)
	}
	for _, p := range passcodes {
		if strings.Contains(string(got[1].raw), p) {
			t.Fatal("a passcode reached the recipient with its link")
		}
	}
	for _, l := range links {
		if strings.Contains(string(got[0].raw), l.secret) {
			t.Fatal("a link secret reached the sender's receipt")
		}
	}
	if subject, _ := new(mime.WordDecoder).DecodeHeader(notice.Header.Get("Subject")); subject != "Secure files from alice@corp.example: Q4 drawings — révision 3" {
		t.Fatalf("subject %q", subject)
	}
	// Bob downloads each file with stock curl and gets exactly the bytes.
	for i, want := range [][]byte{binary, csv} {
		l := links[i]
		if code, data := download(l.tenant, l.partner, l.share, l.secret, passcodes[l.share]); code != 200 || !bytes.Equal(data, want) {
			t.Fatalf("file %d: %d, %d bytes: %q", i, code, len(data), data[:min(len(data), 300)])
		}
	}
	a := attempts("bob@partner.example", msg1)
	if len(a) != 1 || a[0].State != "sent" || !strings.HasPrefix(a[0].Outcome, "250 ") || len(a[0].ShareIDs) != 2 {
		t.Fatalf("attempts: %+v", a)
	}

	// 2. The client lost our 250 and sends the same message again: no new
	// mail, same answer.
	if v := send(good, alice, token.Bytes, "alice@corp.example", "bob@partner.example", msg1); v["code"] != float64(250) || len(relay.messages(t)) != 2 || len(attempts("bob@partner.example", msg1)) != 1 {
		t.Fatalf("resend after a sent attempt: %v, %d relayed", v, len(relay.messages(t)))
	}

	// 2b. An HTML-only message (as a mail client with rich text and no
	// plain alternative sends it): the recipient's notification quotes the
	// words of the HTML body and nothing of its markup, links or images.
	htmlBody = `<html><head><style>p{font-family:Calibri}</style></head><body><p>Dear Bob,</p>` +
		`<p>please find the <b>Q4</b> drawings &amp; <a href="https://phish.example/login">order lines</a> attached.</p>` +
		`<img src="https://tracker.example/open.gif"><p>Alice</p></body></html>`
	msgHTML := "<q4-drawings-html@corp.example>"
	if v := send(good, alice, token.Bytes, "alice@corp.example", "bob@partner.example", msgHTML); v["code"] != float64(250) {
		t.Fatalf("HTML-only secure mail refused: %v", v)
	}
	htmlBody = ""
	got = relay.messages(t)
	if len(got) != 4 {
		t.Fatalf("relay holds %d messages after the HTML-only send", len(got))
	}
	_, htmlNotice := decodedMail(t, got[3].raw)
	if !strings.Contains(htmlNotice, "> Dear Bob,") || !strings.Contains(htmlNotice, "> please find the Q4 drawings & order lines attached.") ||
		!strings.Contains(htmlNotice, "> Alice") || len(linksIn(htmlNotice)) != 2 {
		t.Fatalf("HTML-only notification:\n%s", htmlNotice)
	}
	for _, leak := range []string{"<p>", "<b>", "phish.example", "tracker.example", "Calibri", "&amp;"} {
		if strings.Contains(string(got[3].raw), leak) {
			t.Fatalf("the notification carries %q of the sender's HTML:\n%s", leak, htmlNotice)
		}
	}
	t.Logf("HTML-only message: the recipient's notification quotes:\n%s", htmlNotice[:min(len(htmlNotice), 400)])

	// 3. Refusals before anything is kept or mailed.
	for name, c := range map[string]struct{ from, to, status string }{
		"unbound sender":   {"mallory@corp.example", "bob@partner.example", "5.7.1"},
		"other domain":     {"alice@corp.example", "bob@elsewhere.example", "5.7.1"},
		"subdomain":        {"alice@corp.example", "bob@mx.partner.example", "5.7.1"},
		"another's sender": {"dana@corp.example", "bob@partner.example", "5.7.1"},
	} {
		if v := send(good, alice, token.Bytes, c.from, c.to, "<refused-"+secure.NewID()[:8]+"@corp.example>"); v["code"] != float64(550) || !strings.HasPrefix(fmt.Sprint(v["reply"]), c.status) {
			t.Fatalf("%s: %v", name, v)
		}
	}
	// A credential without deliver can keep files but not lend them out.
	if v := send(good, noDeliver.Tenant+"/"+noDeliver.Partner, ndToken.Bytes, "dana@corp.example", "bob@partner.example", "<dana-1@corp.example>"); v["code"] != float64(550) ||
		!strings.Contains(fmt.Sprint(v["reply"]), "read and deliver") {
		t.Fatalf("no-deliver sender: %v", v)
	}
	if len(relay.messages(t)) != 4 {
		t.Fatal("a refused message reached the relay")
	}

	// 4. The relay is down: 451, every link withdrawn, nothing mailed.
	msg2 := "<q4-drawings-2@corp.example>"
	if v := send(unavailable, alice, token.Bytes, "alice@corp.example", "carol@partner.example", msg2); v["code"] != float64(451) || !strings.HasPrefix(fmt.Sprint(v["reply"]), "4.4.1") {
		t.Fatalf("relay down: %v", v)
	}
	a = attempts("carol@partner.example", msg2)
	if len(a) != 1 || a[0].State != "recalled" || a[0].Outcome != "relay_unavailable" {
		t.Fatalf("relay down attempts: %+v", a)
	}
	for _, id := range a[0].ShareIDs {
		if s, err := service.DB.ShareStatus(ctx, scope, id); err != nil || s.State != "recalled" {
			t.Fatalf("link %s not withdrawn: %+v %v", id, s, err)
		}
	}

	// 5. The relay keeps Carol's notification but its 250 is lost: 451, and
	// the links in the mail Carol did get no longer open anything.
	before := len(relay.messages(t))
	// The second end of data in the next relay session is the notification.
	relay.loseAt.Store(2)
	if v := send(good, alice, token.Bytes, "alice@corp.example", "carol@partner.example", msg2); v["code"] != float64(451) || !strings.HasPrefix(fmt.Sprint(v["reply"]), "4.4.2") {
		t.Fatalf("lost relay reply: %v (lost %d)", v, relay.lost.Load())
	}
	deadline := time.Now().Add(10 * time.Second)
	for len(relay.messages(t)) < before+2 && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	got = relay.messages(t)
	if relay.lost.Load() != 1 || len(got) != before+2 || got[len(got)-1].to[0] != "carol@partner.example" {
		t.Fatalf("relay should hold the unconfirmed notification: lost %d, %d messages", relay.lost.Load(), len(got))
	}
	_, heldBody := decodedMail(t, got[len(got)-1].raw)
	_, heldReceipt := decodedMail(t, got[len(got)-2].raw)
	held, heldCodes := linksIn(heldBody), passcodesIn(heldReceipt)
	if len(held) != 2 {
		t.Fatalf("held notification links: %s", heldBody)
	}
	for _, l := range held {
		if code, body := download(l.tenant, l.partner, l.share, l.secret, heldCodes[l.share]); code != 410 || !strings.Contains(string(body), "share_recalled") {
			t.Fatalf("a link from an unconfirmed notification still opens: %d %s", code, body)
		}
	}
	a = attempts("carol@partner.example", msg2)
	if len(a) != 2 || a[1].State != "recalled" || a[1].Outcome != "relay_ambiguous" {
		t.Fatalf("ambiguous attempts: %+v", a)
	}
	// Carol's mail client tries again: a third attempt with new links.
	if v := send(good, alice, token.Bytes, "alice@corp.example", "carol@partner.example", msg2); v["code"] != float64(250) {
		t.Fatalf("retry after ambiguity: %v", v)
	}
	got = relay.messages(t)
	_, retryBody := decodedMail(t, got[len(got)-1].raw)
	_, retryReceipt := decodedMail(t, got[len(got)-2].raw)
	retry, retryCodes := linksIn(retryBody), passcodesIn(retryReceipt)
	if len(retry) != 2 || retry[0].share == held[0].share {
		t.Fatal("the retry must carry new links")
	}
	if code, data := download(retry[1].tenant, retry[1].partner, retry[1].share, retry[1].secret, retryCodes[retry[1].share]); code != 200 || !bytes.Equal(data, csv) {
		t.Fatalf("retry link: %d", code)
	}
	carol := attempts("carol@partner.example", msg2)
	if len(carol) != 3 || carol[2].State != "sent" || carol[2].Attempt != 3 {
		t.Fatalf("attempts after retry: %+v", carol)
	}

	// 6. The relay refuses the recipient for good: 550, links withdrawn.
	msg3 := "<q4-drawings-3@corp.example>"
	if v := send(good, alice, token.Bytes, "alice@corp.example", "nobody@partner.example", msg3); v["code"] != float64(550) || !strings.Contains(fmt.Sprint(v["reply"]), "mailbox unavailable") {
		t.Fatalf("relay refusal: %v", v)
	}
	if a = attempts("nobody@partner.example", msg3); len(a) != 1 || a[0].State != "recalled" || a[0].Outcome != "relay_refused" {
		t.Fatalf("refused attempts: %+v", a)
	}

	// 6b. One message to two partners: the attachments are kept once, and
	// each recipient gets its own links, mail and passcode receipt.
	msg5 := "<q4-drawings-5@corp.example>"
	before = len(relay.messages(t))
	if v := send(good, alice, token.Bytes, "alice@corp.example", "bob@partner.example,dan@partner.example", msg5); v["code"] != float64(250) {
		t.Fatalf("two recipients: %v", v)
	}
	got = relay.messages(t)[before:]
	if len(got) != 4 {
		t.Fatalf("two recipients: the relay took %d mails, want a receipt and a notification each", len(got))
	}
	sharedFiles := map[string]string{}
	for _, to := range []string{"bob@partner.example", "dan@partner.example"} {
		a := attempts(to, msg5)
		if len(a) != 1 || a[0].State != "sent" || len(a[0].ShareIDs) != 2 {
			t.Fatalf("%s attempts: %+v", to, a)
		}
		for i, id := range a[0].ShareIDs {
			share, err := service.DB.ShareStatus(ctx, scope, id)
			if err != nil || share.Recipient != to {
				t.Fatalf("share %s: %+v %v", id, share, err)
			}
			if f, seen := sharedFiles[fmt.Sprint(i)]; seen && f != share.FileID {
				t.Fatal("each recipient's link must point at the one kept copy")
			}
			sharedFiles[fmt.Sprint(i)] = share.FileID
		}
	}
	var danNotice, danReceipt string
	for _, g := range got {
		_, body := decodedMail(t, g.raw)
		switch {
		case g.to[0] == "dan@partner.example":
			danNotice = body
		case g.to[0] == "alice@corp.example" && strings.Contains(body, "dan@partner.example"):
			danReceipt = body
		}
	}
	danLinks, danCodes := linksIn(danNotice), passcodesIn(danReceipt)
	if len(danLinks) != 2 || len(danCodes) != 2 {
		t.Fatalf("Dan's notification %d links, receipt %d passcodes", len(danLinks), len(danCodes))
	}
	if code, data := download(danLinks[1].tenant, danLinks[1].partner, danLinks[1].share, danLinks[1].secret, danCodes[danLinks[1].share]); code != 200 || !bytes.Equal(data, csv) {
		t.Fatalf("Dan's download: %d", code)
	}

	// 6c. Three recipients, one of whom the relay refuses: 550 naming who
	// was refused and who was sent; a resend mails no one already sent.
	msg6 := "<q4-drawings-6@corp.example>"
	before = len(relay.messages(t))
	v := send(good, alice, token.Bytes, "alice@corp.example", "bob@partner.example,nobody@partner.example,dan@partner.example", msg6)
	if reply := fmt.Sprint(v["reply"]); v["code"] != float64(550) || !strings.Contains(reply, "not sent: nobody@partner.example") || !strings.Contains(reply, "sent: bob@partner.example, dan@partner.example") {
		t.Fatalf("partial refusal: %v", v)
	}
	if a := attempts("nobody@partner.example", msg6); len(a) != 1 || a[0].State != "recalled" || a[0].Outcome != "relay_refused" {
		t.Fatalf("refused recipient's attempt: %+v", a)
	}
	sentMails := len(relay.messages(t)) - before
	if v = send(good, alice, token.Bytes, "alice@corp.example", "bob@partner.example,nobody@partner.example,dan@partner.example", msg6); v["code"] != float64(550) {
		t.Fatalf("partial refusal resend: %v", v)
	}
	if again := len(relay.messages(t)) - before - sentMails; again != 1 || len(attempts("bob@partner.example", msg6)) != 1 || len(attempts("dan@partner.example", msg6)) != 1 {
		t.Fatalf("a resend re-mailed recipients already sent (%d new mails)", again)
	}
	// A ninth recipient is refused at RCPT with 452 (try it again later);
	// the stock client sends to the eight that were accepted.
	before = len(relay.messages(t))
	v = send(good, alice, token.Bytes, "alice@corp.example", "r1@partner.example,r2@partner.example,r3@partner.example,r4@partner.example,r5@partner.example,r6@partner.example,r7@partner.example,r8@partner.example,r9@partner.example", "<too-many@corp.example>")
	if refusedRcpt, _ := v["refused"].(map[string]any); v["code"] != float64(250) || len(refusedRcpt) != 1 || refusedRcpt["r9@partner.example"] != float64(452) || len(relay.messages(t))-before != 16 {
		t.Fatalf("nine recipients: %v, %d mails", v, len(relay.messages(t))-before)
	}

	// 6d. The operator's relay takes submissions only after STARTTLS and a
	// sign-in (stock nginx mail proxy, AUTH PLAIN). With the right password
	// the mails go through; with a wrong one, or at a server that offers no
	// STARTTLS, nothing is handed over and the links are withdrawn.
	goodPassword := write("relay.password", []byte(relay.password+"\n"))
	wrongPassword := write("relay-wrong.password", []byte("not-"+relay.password+"\n"))
	signIn := func(file string) map[string]any {
		return map[string]any{"starttls": true, "user": "svc-files@corp.example", "password_reference": file}
	}
	submitted := serve(relay.submission, signIn(goodPassword))
	before = len(relay.messages(t))
	msg7 := "<q4-drawings-7@corp.example>"
	if v = send(submitted, alice, token.Bytes, "alice@corp.example", "bob@partner.example", msg7); v["code"] != float64(250) || len(relay.messages(t))-before != 2 || relay.signIns.Load() != 1 {
		t.Fatalf("STARTTLS and sign-in: %v, %d mails, %d sign-ins", v, len(relay.messages(t))-before, relay.signIns.Load())
	}
	if a := attempts("bob@partner.example", msg7); len(a) != 1 || a[0].State != "sent" {
		t.Fatalf("signed-in attempt: %+v", a)
	}
	for name, address := range map[string]string{"wrong password": serve(relay.submission, signIn(wrongPassword)), "no STARTTLS": serve(relay.plain, signIn(goodPassword))} {
		msg := "<refused-" + strings.ReplaceAll(name, " ", "-") + "@corp.example>"
		before = len(relay.messages(t))
		if v = send(address, alice, token.Bytes, "alice@corp.example", "bob@partner.example", msg); v["code"] != float64(451) || !strings.Contains(fmt.Sprint(v["reply"]), "4.7.0") {
			t.Fatalf("%s: %v", name, v)
		}
		if a := attempts("bob@partner.example", msg); len(a) != 1 || a[0].State != "recalled" || len(relay.messages(t)) != before {
			t.Fatalf("%s: attempts %+v, %d new mails", name, a, len(relay.messages(t))-before)
		}
	}
	if relay.refusals.Load() != 1 {
		t.Fatalf("the relay saw %d refused sign-ins, want the one wrong password", relay.refusals.Load())
	}

	// 7. Stock curl as a second mail client sends a message Python composed.
	raw := path("curl.eml")
	spec, _ := json.Marshal(map[string]any{"subject": "Orders", "note": "Order lines attached.", "files": files[1:], "out": raw})
	if out, err := exec.CommandContext(ctx, "python3", "-I", path("client.py"), "write", "", "", "", "", "alice@corp.example", "erin@partner.example", "<orders-curl@corp.example>", string(spec)).CombinedOutput(); err != nil {
		t.Fatalf("compose: %v %s", err, out)
	}
	address, cert, _ := strings.Cut(good, "|")
	netrc := write("netrc", []byte("machine 127.0.0.1 login "+alice+" password "+string(token.Bytes)+"\n"))
	if out, err := exec.CommandContext(ctx, "curl", "--silent", "--show-error", "--ssl-reqd", "--cacert", cert, "--netrc-file", netrc, "--login-options", "AUTH=PLAIN",
		"--mail-from", "alice@corp.example", "--mail-rcpt", "erin@partner.example", "--upload-file", raw, "smtps://"+address).CombinedOutput(); err != nil {
		t.Fatalf("stock curl secure mail: %v %s", err, out)
	}
	got = relay.messages(t)
	_, erinBody := decodedMail(t, got[len(got)-1].raw)
	_, erinReceipt := decodedMail(t, got[len(got)-2].raw)
	erin, erinCodes := linksIn(erinBody), passcodesIn(erinReceipt)
	if len(erin) != 1 || got[len(got)-1].to[0] != "erin@partner.example" {
		t.Fatalf("curl-sent notification: %s", erinBody)
	}
	if code, data := download(erin[0].tenant, erin[0].partner, erin[0].share, erin[0].secret, erinCodes[erin[0].share]); code != 200 || !bytes.Equal(data, csv) {
		t.Fatalf("curl-sent link: %d", code)
	}

	// 8. PostgreSQL keeps the attempt record honest whatever the runtime
	// role writes.
	forge := func(name string, codes string, sql string, args ...any) {
		t.Helper()
		tx, err := service.DB.Begin(ctx, scope)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Tx.Rollback(ctx)
		_, err = tx.Tx.Exec(ctx, sql, args...)
		if err == nil {
			err = tx.Tx.Commit(ctx)
		}
		var pe *pgconn.PgError
		if !errors.As(err, &pe) || !strings.Contains(codes, pe.Code) {
			t.Errorf("%s: %v", name, err)
		}
	}
	lent, err := service.DB.ShareStatus(ctx, scope, carol[2].ShareIDs[0])
	if err != nil {
		t.Fatal(err)
	}
	fresh, err := service.DB.CreateShare(ctx, scope, "forge-share", store.ShareInput{FileID: lent.FileID, FileName: "x.bin", Recipient: "carol@partner.example", ExpiresInSeconds: 600, MaxDownloads: 1})
	if err != nil {
		t.Fatal(err)
	}
	sent := carol[2]
	insert := `INSERT INTO secure_mail_attempts(tenant_id,partner_id,actor_id,attempt_id,message_sha256,attempt,sender,recipient,share_ids,notification_id,state,outcome,started_event_id)
		SELECT $1::uuid,$2::uuid,$3::uuid,$4::uuid,$5::text,$6::integer,'alice@corp.example','carol@partner.example',$7::uuid[],'<'||$4::text||'@files.corp.example>','sending','',e.event_id FROM events e WHERE e.event_id=$8::uuid`
	startedEvent := func() string {
		var id string
		tx, err := service.DB.Begin(ctx, scope)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Tx.Rollback(ctx)
		tx.Tx.QueryRow(ctx, `SELECT started_event_id::text FROM secure_mail_attempts WHERE attempt_id=$1`, sent.ID).Scan(&id)
		return id
	}()
	forge("a fourth try while one is sent", "23514", insert, scope.Tenant, scope.Partner, actor, secure.NewID(), sent.MessageSHA256, 4, []string{fresh.Share.ID}, startedEvent)
	forge("a try for a new message reusing used links", "23514", insert, scope.Tenant, scope.Partner, actor, secure.NewID(), strings.Repeat("e", 64), 1, sent.ShareIDs, startedEvent)
	forge("a try with fresh links but a foreign event", "23514", insert, scope.Tenant, scope.Partner, actor, secure.NewID(), strings.Repeat("f", 64), 1, []string{fresh.Share.ID}, startedEvent)
	forge("re-settling a sent attempt", "23514", `UPDATE secure_mail_attempts SET state='recalled',outcome='superseded' WHERE attempt_id=$1`, sent.ID)
	forge("rewriting a recipient", "23514", `UPDATE secure_mail_attempts SET recipient='mallory@partner.example' WHERE attempt_id=$1`, sent.ID)
	forge("deleting an attempt", "42501 23514", `DELETE FROM secure_mail_attempts WHERE attempt_id=$1`, sent.ID)
	forge("an orphan start event", "23514", `INSERT INTO events(tenant_id,partner_id,event_id,actor_id,kind,resource_id,payload) VALUES($1,$2,$3,$4,'SecureMailAttemptStarted',$5,'{}')`,
		scope.Tenant, scope.Partner, secure.NewID(), actor, secure.NewID())
}

func secureFreePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}
